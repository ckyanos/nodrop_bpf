// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "monitor_compat.h"
#include "nodrop.skel.h"
#include "shared_defs.h"

#define NOD_DEFAULT_STORE_PATH "/tmp/nodrop_bpf"

static volatile sig_atomic_t g_stop;

struct nod_filter_config {
	uint32_t pid;
	uint32_t uid;
};

struct nod_runtime_config {
	bool live;
	bool self_only;
	bool pid_set;
	bool uid_set;
	uint32_t pid;
	uint32_t uid;
	uint32_t duration_sec;
	uint32_t stats_interval_sec;
	enum nod_monitor_output_format format;
	const char *output_path;
};

struct nod_event_sink {
	FILE *out;
	enum nod_monitor_output_format format;
};

struct nod_runtime_stats {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
};

struct nod_percpu_stats {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
};

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if(level == LIBBPF_DEBUG) {
		return 0;
	}

	return vfprintf(stderr, format, args);
}

static void handle_signal(int signo)
{
	(void)signo;
	g_stop = 1;
}

static uint32_t parse_env_u32(const char *name, uint32_t fallback)
{
	const char *value = getenv(name);
	char *endptr = NULL;
	unsigned long parsed;

	if(!value || value[0] == '\0') {
		return fallback;
	}

	errno = 0;
	parsed = strtoul(value, &endptr, 10);
	if(errno != 0 || endptr == value || *endptr != '\0') {
		fprintf(stderr, "invalid %s value: %s\n", name, value);
		return fallback;
	}

	return (uint32_t)parsed;
}

static int parse_cli_u32(const char *flag, const char *value, uint32_t *out)
{
	char *endptr = NULL;
	unsigned long parsed;

	if(!value || value[0] == '\0') {
		fprintf(stderr, "missing value for %s\n", flag);
		return -1;
	}

	errno = 0;
	parsed = strtoul(value, &endptr, 10);
	if(errno != 0 || endptr == value || *endptr != '\0') {
		fprintf(stderr, "invalid value for %s: %s\n", flag, value);
		return -1;
	}

	*out = (uint32_t)parsed;
	return 0;
}

static int ensure_store_dir(const char *path)
{
	if(mkdir(path, 0755) == 0) {
		return 0;
	}

	if(errno == EEXIST) {
		return 0;
	}

	return -1;
}

static int open_default_output_file(FILE **out, char *path_buf, size_t path_buf_sz)
{
	struct timeval tv = {};
	unsigned int tid;
	long long ts_us;

	if(!out || !path_buf || path_buf_sz == 0) {
		return -1;
	}

	if(ensure_store_dir(NOD_DEFAULT_STORE_PATH) != 0) {
		return -1;
	}

	if(gettimeofday(&tv, NULL) != 0) {
		return -1;
	}

	tid = (unsigned int)syscall(SYS_gettid);
	ts_us = (long long)tv.tv_sec * 1000000LL + (long long)tv.tv_usec;
	if(snprintf(path_buf, path_buf_sz, "%s/%u-%lld.buf", NOD_DEFAULT_STORE_PATH, tid, ts_us) >=
	   (int)path_buf_sz) {
		return -1;
	}

	*out = fopen(path_buf, "w");
	if(!*out) {
		return -1;
	}

	return 0;
}

static struct nod_filter_config resolve_filter_config(const struct nod_runtime_config *runtime)
{
	struct nod_filter_config config = {
		.pid = NOD_BPF_BOOTSTRAP_PID_UNSET,
		.uid = NOD_BPF_BOOTSTRAP_UID_UNSET,
	};

	if(runtime->self_only) {
		config.pid = (uint32_t)getpid();
	}
	config.pid = parse_env_u32("NODROP_TARGET_PID", config.pid);
	config.uid = parse_env_u32("NODROP_TARGET_UID", config.uid);
	if(runtime->pid_set) {
		config.pid = runtime->pid;
	}
	if(runtime->uid_set) {
		config.uid = runtime->uid;
	}
	return config;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	struct nod_event_sink *sink = ctx;
	FILE *out = stdout;
	enum nod_monitor_output_format format = NOD_MONITOR_FMT_TEXT;

	if(sink) {
		if(sink->out) {
			out = sink->out;
		}
		format = sink->format;
	}

	return nod_monitor_compat_print_event_ex(out, data, data_sz, format);
}

static int elapsed_reached(uint32_t duration_sec, const struct timespec *started_at)
{
	struct timespec now;
	time_t sec;

	if(duration_sec == 0) {
		return 0;
	}

	if(clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return 0;
	}

	sec = now.tv_sec - started_at->tv_sec;
	return sec >= (time_t)duration_sec;
}

static int read_runtime_stats(struct nodrop_bpf *skel, struct nod_runtime_stats *out)
{
	int map_fd;
	int ncpus;
	size_t values_sz;
	struct nod_percpu_stats *values;
	uint32_t key = 0;

	if(!skel || !out) {
		return -1;
	}

	map_fd = bpf_map__fd(skel->maps.stats);
	if(map_fd < 0) {
		return -1;
	}

	ncpus = libbpf_num_possible_cpus();
	if(ncpus <= 0) {
		return -1;
	}

	values_sz = (size_t)ncpus * sizeof(*values);
	values = calloc(1, values_sz);
	if(!values) {
		return -1;
	}

	if(bpf_map_lookup_elem(map_fd, &key, values) != 0) {
		free(values);
		return -1;
	}

	out->seen = 0;
	out->emitted = 0;
	out->dropped = 0;
	for(int i = 0; i < ncpus; ++i) {
		out->seen += values[i].seen;
		out->emitted += values[i].emitted;
		out->dropped += values[i].dropped;
	}

	free(values);
	return 0;
}

static int stats_interval_reached(uint32_t interval_sec,
				  const struct timespec *last_print_at,
				  struct timespec *now_out)
{
	struct timespec now;
	time_t sec;

	if(interval_sec == 0) {
		return 0;
	}

	if(clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return 0;
	}

	sec = now.tv_sec - last_print_at->tv_sec;
	if(sec >= (time_t)interval_sec && now_out) {
		*now_out = now;
	}
	return sec >= (time_t)interval_sec;
}

static void print_runtime_stats(FILE *out, const char *tag, const struct nod_runtime_stats *stats)
{
	fprintf(out,
		"%s stats seen=%llu emitted=%llu dropped=%llu\n",
		tag,
		(unsigned long long)stats->seen,
		(unsigned long long)stats->emitted,
		(unsigned long long)stats->dropped);
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s --live [--self] [--pid N] [--uid N] [--duration-sec N] [--stats-interval-sec N] [--format text|jsonl] [--output FILE]\n"
		"  --live             load/attach eBPF and start ringbuf consumer\n"
		"  --self             trace only this nodrop process\n"
		"  --pid N            trace only target pid\n"
		"  --uid N            trace only target uid\n"
		"  --duration-sec N   auto-stop after N seconds (0 means no limit)\n"
		"  --stats-interval-sec N  print runtime stats every N seconds (0 to disable)\n"
		"  --format FMT       output format: text (default) or jsonl\n"
		"  --output FILE      write parsed events to FILE (override default path)\n"
		"\n"
		"Default log path: /tmp/nodrop_bpf/<tid>-<timestamp_us>.buf\n"
		"\n"
		"Safe default: without --live, this tool does not touch kernel eBPF state.\n",
		prog);
}

int main(int argc, char **argv)
{
	struct ring_buffer *rb = NULL;
	struct nodrop_bpf *skel = NULL;
	struct nod_filter_config filter;
	struct nod_runtime_config runtime = {};
	struct timespec started_at = {};
	struct timespec last_stats_at = {};
	struct nod_event_sink sink = {};
	char auto_output_path[256] = {};
	FILE *event_out = stdout;
	int close_event_out = 0;
	int err;

	runtime.format = NOD_MONITOR_FMT_TEXT;

	for(int i = 1; i < argc; ++i) {
		if(strcmp(argv[i], "--live") == 0) {
			runtime.live = true;
		} else if(strcmp(argv[i], "--self") == 0) {
			runtime.self_only = true;
		} else if(strcmp(argv[i], "--pid") == 0) {
			if(i + 1 >= argc || parse_cli_u32("--pid", argv[++i], &runtime.pid) != 0) {
				return 2;
			}
			runtime.pid_set = true;
		} else if(strcmp(argv[i], "--uid") == 0) {
			if(i + 1 >= argc || parse_cli_u32("--uid", argv[++i], &runtime.uid) != 0) {
				return 2;
			}
			runtime.uid_set = true;
		} else if(strcmp(argv[i], "--duration-sec") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--duration-sec", argv[++i], &runtime.duration_sec) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--stats-interval-sec") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--stats-interval-sec", argv[++i], &runtime.stats_interval_sec) !=
				   0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--output") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --output\n");
				return 2;
			}
			runtime.output_path = argv[++i];
		} else if(strcmp(argv[i], "--format") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --format\n");
				return 2;
			}
			++i;
			if(strcmp(argv[i], "text") == 0) {
				runtime.format = NOD_MONITOR_FMT_TEXT;
			} else if(strcmp(argv[i], "jsonl") == 0) {
				runtime.format = NOD_MONITOR_FMT_JSONL;
			} else {
				fprintf(stderr, "invalid --format value: %s (expected text|jsonl)\n", argv[i]);
				return 2;
			}
		} else if(strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			print_usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "unknown argument: %s\n", argv[i]);
			print_usage(argv[0]);
			return 2;
		}
	}

	if(!runtime.live) {
		print_usage(argv[0]);
		fprintf(stderr, "No action taken.\n");
		return 0;
	}

	if(runtime.output_path) {
		event_out = fopen(runtime.output_path, "a");
		if(!event_out) {
			fprintf(stderr, "failed to open output file %s: %s\n",
				runtime.output_path,
				strerror(errno));
			return 1;
		}
		close_event_out = 1;
		fprintf(stderr, "event output: %s\n", runtime.output_path);
	} else {
		if(open_default_output_file(&event_out, auto_output_path, sizeof(auto_output_path)) != 0) {
			fprintf(stderr, "failed to open default output under %s: %s\n",
				NOD_DEFAULT_STORE_PATH,
				strerror(errno));
			return 1;
		}
		close_event_out = 1;
		fprintf(stderr, "event output: %s\n", auto_output_path);
	}
	sink.out = event_out;
	sink.format = runtime.format;

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	skel = nodrop_bpf__open();
	if(!skel) {
		fprintf(stderr, "failed to open nodrop skeleton\n");
		return 1;
	}

	filter = resolve_filter_config(&runtime);
	skel->rodata->target_pid = filter.pid;
	skel->rodata->target_uid = filter.uid;

	err = nodrop_bpf__load(skel);
	if(err) {
		fprintf(stderr, "failed to load nodrop skeleton: %d\n", err);
		goto cleanup;
	}

	err = nodrop_bpf__attach(skel);
	if(err) {
		fprintf(stderr, "failed to attach nodrop skeleton: %d\n", err);
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, &sink, NULL);
	if(!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer: %d\n", err);
		goto cleanup;
	}

	(void)clock_gettime(CLOCK_MONOTONIC, &started_at);
	last_stats_at = started_at;
	printf("nodrop eBPF framework running, pid filter=%u uid filter=%u\n", filter.pid, filter.uid);
	while(!g_stop) {
		err = ring_buffer__poll(rb, 250);
		if(err == -EINTR) {
			err = 0;
			break;
		}
		if(err < 0) {
			fprintf(stderr, "ring buffer poll failed: %d\n", err);
			break;
		}
		if(runtime.stats_interval_sec > 0 &&
		   stats_interval_reached(runtime.stats_interval_sec, &last_stats_at, &last_stats_at)) {
			struct nod_runtime_stats stats = {};
			if(read_runtime_stats(skel, &stats) == 0) {
				print_runtime_stats(stderr, "nodrop", &stats);
			}
		}
		if(elapsed_reached(runtime.duration_sec, &started_at)) {
			fprintf(stderr, "duration reached (%u sec), stopping\n", runtime.duration_sec);
			err = 0;
			break;
		}
	}

	{
		struct nod_runtime_stats stats = {};
		if(read_runtime_stats(skel, &stats) == 0) {
			print_runtime_stats(stderr, "nodrop-final", &stats);
		}
	}

cleanup:
	ring_buffer__free(rb);
	nodrop_bpf__destroy(skel);
	if(close_event_out) {
		fclose(event_out);
	}
	return err < 0 ? -err : 0;
}
