// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "nodrop.skel.h"
#include "../kmodule/bpf/event_fillers.h"
#include "../kmodule/bpf/nodrop_bpf_active_fillers.h"
#include "../include/nodrop_bpf/shared_defs.h"
#include "../include/nodrop_bpf/nodrop_bpf_abi.h"
#include "nodrop_runtime.h"
#include "nodrop_stats.h"
#include "nodrop_user.h"

#define NOD_DEFAULT_TARGET_UID 1000U
#define NOD_DEFAULT_THREAD_RING_SIZE_MB (NOD_BPF_THREAD_RINGBUF_BYTES >> 20)
#define NOD_MAX_THREAD_RING_SIZE_MB 1024U
#define NOD_TEARDOWN_RETRY_USEC 100000

static volatile sig_atomic_t g_stop;

enum nod_teardown_phase {
	NOD_TEARDOWN_QUIESCE_INGRESS = 0,
	NOD_TEARDOWN_STOP_RECORDING,
	NOD_TEARDOWN_THREADLET_EVIDENCE,
	NOD_TEARDOWN_EBPF_EVIDENCE,
	NOD_TEARDOWN_DISABLE_RUNTIME,
	NOD_TEARDOWN_COMPLETION_RECEIPT,
	NOD_TEARDOWN_COMPLETE,
};

struct nod_teardown_state {
	enum nod_teardown_phase phase;
	struct nod_runtime_stats ebpf;
	struct nodrop_bpf_status threadlet;
	struct nodrop_bpf_status disabled;
	struct timespec next_log;
	bool have_log_deadline;
};

static const char *teardown_phase_label(enum nod_teardown_phase phase)
{
	switch(phase) {
	case NOD_TEARDOWN_QUIESCE_INGRESS:
		return "quiesce-ingress";
	case NOD_TEARDOWN_STOP_RECORDING:
		return "stop-recording";
	case NOD_TEARDOWN_THREADLET_EVIDENCE:
		return "threadlet-evidence";
	case NOD_TEARDOWN_EBPF_EVIDENCE:
		return "ebpf-evidence";
	case NOD_TEARDOWN_DISABLE_RUNTIME:
		return "disable-runtime";
	case NOD_TEARDOWN_COMPLETION_RECEIPT:
		return "completion-receipt";
	case NOD_TEARDOWN_COMPLETE:
		return "complete";
	}
	return "unknown";
}

static void log_teardown_retry(struct nod_teardown_state *state, int rc)
{
	struct timespec now = {};
	bool due = true;

	if(clock_gettime(CLOCK_MONOTONIC, &now) == 0 && state->have_log_deadline) {
		due = now.tv_sec > state->next_log.tv_sec ||
		      (now.tv_sec == state->next_log.tv_sec &&
		       now.tv_nsec >= state->next_log.tv_nsec);
	}
	if(!due) {
		return;
	}
	if(state->phase == NOD_TEARDOWN_STOP_RECORDING && rc == -EINPROGRESS) {
		fprintf(stderr, "nodrop-bpf-drain=stop-pending\n");
	} else {
		fprintf(stderr, "nodrop-bpf-teardown phase=%s retry error=%d (%s)\n",
			teardown_phase_label(state->phase), rc,
			strerror(rc < 0 ? -rc : rc));
	}
	(void)fflush(stderr);
	if(clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
		state->next_log = now;
		state->next_log.tv_sec++;
		state->have_log_deadline = true;
	}
}

static bool valid_completion_run_id(const char *run_id)
{
	const unsigned char *cursor = (const unsigned char *)run_id;

	if(!run_id || run_id[0] == '\0' || strlen(run_id) > 255) {
		return false;
	}
	for(; *cursor; ++cursor) {
		if(*cursor < 0x21 || *cursor == 0x7f || *cursor == '=') {
			return false;
		}
	}
	return true;
}

static bool nod_prog_is_tail_filler(const char *name)
{
	return name &&
	       (strncmp(name, "tail_enter_", strlen("tail_enter_")) == 0 ||
		strncmp(name, "tail_exit_", strlen("tail_exit_")) == 0);
}

static void disable_tail_filler_autoattach(struct nodrop_bpf *skel)
{
	struct bpf_program *prog;

	bpf_object__for_each_program(prog, skel->obj) {
		if(nod_prog_is_tail_filler(bpf_program__name(prog))) {
			bpf_program__set_autoattach(prog, false);
		}
	}
}

struct nod_tail_filler_binding {
	uint32_t filler;
	const char *enter_prog;
	const char *exit_prog;
};

#define NOD_TAIL_BIND(nod_filler_id, tail_stem, enter_name, exit_name) \
	{ NODROP_BPF_FILLER_##nod_filler_id, enter_name, exit_name },

static const struct nod_tail_filler_binding nod_tail_filler_bindings[] = {
	NODROP_BPF_ACTIVE_FILLERS(NOD_TAIL_BIND)
};

#undef NOD_TAIL_BIND

static int prog_fd_by_name(struct nodrop_bpf *skel, const char *name)
{
	struct bpf_program *prog;

	prog = bpf_object__find_program_by_name(skel->obj, name);
	if(!prog) {
		fprintf(stderr, "missing BPF tail program: %s\n", name);
		return -1;
	}
	return bpf_program__fd(prog);
}

static int install_tail_filler(struct nodrop_bpf *skel,
			       uint32_t filler,
			       const char *enter_prog,
			       const char *exit_prog)
{
	int enter_fd;
	int exit_fd;

	enter_fd = prog_fd_by_name(skel, enter_prog);
	if(enter_fd < 0) {
		return -1;
	}
	exit_fd = prog_fd_by_name(skel, exit_prog);
	if(exit_fd < 0) {
		return -1;
	}
	if(bpf_map_update_elem(bpf_map__fd(skel->maps.sys_enter_filler_tail_table),
			       &filler,
			       &enter_fd,
			       BPF_ANY) != 0) {
		fprintf(stderr, "failed to install enter filler %u -> %s: %s\n",
			filler, enter_prog, strerror(errno));
		return -1;
	}
	if(bpf_map_update_elem(bpf_map__fd(skel->maps.sys_exit_filler_tail_table),
			       &filler,
			       &exit_fd,
			       BPF_ANY) != 0) {
		fprintf(stderr, "failed to install exit filler %u -> %s: %s\n",
			filler, exit_prog, strerror(errno));
		return -1;
	}
	return 0;
}

static int setup_tail_fillers(struct nodrop_bpf *skel)
{
	size_t i;

	for(i = 0; i < sizeof(nod_tail_filler_bindings) / sizeof(nod_tail_filler_bindings[0]); i++) {
		const struct nod_tail_filler_binding *binding = &nod_tail_filler_bindings[i];

		if(install_tail_filler(skel,
				       binding->filler,
				       binding->enter_prog,
				       binding->exit_prog) != 0) {
			return -1;
		}
	}

	return 0;
}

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
	if(errno != 0 || endptr == value || *endptr != '\0' || parsed > UINT32_MAX) {
		fprintf(stderr, "invalid value for %s: %s\n", flag, value);
		return -1;
	}

	*out = (uint32_t)parsed;
	return 0;
}

static int parse_cli_uid(const char *value, uint32_t *out)
{
	if(value && strcmp(value, "all") == 0) {
		*out = NOD_BPF_BOOTSTRAP_UID_UNSET;
		return 0;
	}
	return parse_cli_u32("--uid", value, out);
}

static const char *format_uid_scope(uint32_t uid, char *buf, size_t buf_sz)
{
	if(uid == NOD_BPF_BOOTSTRAP_UID_UNSET) {
		return "all";
	}
	(void)snprintf(buf, buf_sz, "%u", uid);
	return buf;
}

static int is_power_of_two_u32(uint32_t v)
{
	return v != 0 && (v & (v - 1U)) == 0;
}

static struct nod_filter_config resolve_filter_config(const struct nod_runtime_config *runtime)
{
	struct nod_filter_config config = {
		.pid = NOD_BPF_BOOTSTRAP_PID_UNSET,
		.tid = NOD_BPF_BOOTSTRAP_PID_UNSET,
		.uid = NOD_DEFAULT_TARGET_UID,
	};

	if(runtime->self_only) {
		config.pid = (uint32_t)getpid();
	}
	config.pid = parse_env_u32("NODROP_TARGET_PID", config.pid);
	config.tid = parse_env_u32("NODROP_TARGET_TID", config.tid);
	config.uid = parse_env_u32("NODROP_TARGET_UID", config.uid);
	if(runtime->comm_set) {
		snprintf(config.comm, sizeof(config.comm), "%s", runtime->comm);
		if(!runtime->uid_set) {
			config.uid = NOD_BPF_BOOTSTRAP_UID_UNSET;
		}
	}
	if(runtime->pid_set) {
		config.pid = runtime->pid;
	}
	if(runtime->tid_set) {
		config.tid = runtime->tid;
	}
	if(runtime->uid_set) {
		config.uid = runtime->uid;
	}
	return config;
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

static int process_alive(uint32_t pid)
{
	if(pid == 0) {
		return 0;
	}
	if(kill((pid_t)pid, 0) == 0) {
		return 1;
	}
	if(errno == EPERM) {
		return 1;
	}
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

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s --live [--self] [--pid N] [--comm NAME] [--tid N] [--uid all|N] [--script PATH] [--data-snaplen N] [--nodrop-bpf-ioctl PATH] [--thread-ring-size-mb N] [--duration-sec N] [--stats-interval-sec N] [--stats-file PATH]\n"
		"  --live             load/attach eBPF and use kfunc -> nodrop_bpf data plane\n"
		"  --self             trace only this nodrop process\n"
		"  --pid N            trace only target pid\n"
		"  --comm NAME        trace processes whose task comm matches NAME\n"
		"  --tid N            trace only target tid\n"
		"  --uid all|N        trace all uids or one target uid (omitted: legacy selector semantics)\n"
		"  --script PATH      execute an optional Lua policy in the same-thread monitor\n"
		"  --lua PATH         compatibility alias for --script\n"
		"  --data-snaplen N   max bytes captured for data params (0..80)\n"
		"  --nodrop-bpf-ioctl PATH        nodrop_bpf control/status ioctl path (default /proc/nodrop_bpf)\n"
		"  --thread-ring-size-mb N   accepted for config compatibility (power-of-two, default 8)\n"
		"  --duration-sec N   auto-stop after N seconds (0 means no limit)\n"
		"  --stats-interval-sec N  print runtime stats every N seconds (0 to disable)\n"
		"  --stats-file PATH  write latest runtime stats to PATH (for nodrop_bpf control plane)\n"
		"\n"
		"Safe default: without --live, this tool does not touch kernel eBPF state.\n",
		prog);
}

int main(int argc, char **argv)
{
	struct nodrop_bpf *skel = NULL;
	struct nod_filter_config filter;
	struct nod_runtime_config runtime = {};
	struct timespec started_at = {};
	struct timespec last_stats_at = {};
	char lua_path[PATH_MAX] = {};
	char uid_scope[32] = {};
	bool runtime_enabled = false;
	int err = 0;

	runtime.data_snaplen = parse_env_u32("NODROP_DATA_SNAPLEN", NOD_BPF_DEFAULT_DATA_SNAPLEN);
	runtime.thread_ring_size_mb =
		parse_env_u32("NODROP_THREAD_RING_SIZE_MB", NOD_DEFAULT_THREAD_RING_SIZE_MB);
	runtime.stats_file_path = getenv("NODROP_STATS_FILE");
	if(runtime.stats_file_path && runtime.stats_file_path[0] == '\0') {
		runtime.stats_file_path = NULL;
	}
	runtime.nodrop_bpf_ioctl_path = getenv("NODROP_BPF_IOCTL");
	if(!runtime.nodrop_bpf_ioctl_path || runtime.nodrop_bpf_ioctl_path[0] == '\0') {
		runtime.nodrop_bpf_ioctl_path = NODROP_BPF_IOCTL_PATH;
	}
	runtime.run_id = getenv("NODROP_RUN_ID");
	if(runtime.run_id && runtime.run_id[0] == '\0') {
		runtime.run_id = NULL;
	}
	runtime.completion_receipt_path = getenv("NODROP_COMPLETION_RECEIPT");
	if(runtime.completion_receipt_path && runtime.completion_receipt_path[0] == '\0') {
		runtime.completion_receipt_path = NULL;
	}
	if((runtime.run_id == NULL) != (runtime.completion_receipt_path == NULL) ||
	   (runtime.run_id && !valid_completion_run_id(runtime.run_id)) ||
	   (runtime.completion_receipt_path &&
	    strlen(runtime.completion_receipt_path) >= PATH_MAX)) {
		fprintf(stderr,
			"NODROP_RUN_ID and NODROP_COMPLETION_RECEIPT must be a valid non-empty pair\n");
		return 2;
	}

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
		} else if(strcmp(argv[i], "--comm") == 0 ||
			  strcmp(argv[i], "--name") == 0 ||
			  strcmp(argv[i], "--process-name") == 0) {
			if(i + 1 >= argc || argv[i + 1][0] == '\0') {
				return 2;
			}
			snprintf(runtime.comm, sizeof(runtime.comm), "%s", argv[++i]);
			runtime.comm_set = true;
		} else if(strcmp(argv[i], "--tid") == 0) {
			if(i + 1 >= argc || parse_cli_u32("--tid", argv[++i], &runtime.tid) != 0) {
				return 2;
			}
			runtime.tid_set = true;
		} else if(strcmp(argv[i], "--uid") == 0) {
			if(i + 1 >= argc || parse_cli_uid(argv[++i], &runtime.uid) != 0) {
				return 2;
			}
			runtime.uid_set = true;
		} else if(strcmp(argv[i], "--script") == 0 ||
			  strcmp(argv[i], "--lua") == 0) {
			struct stat st;
			if(i + 1 >= argc || !realpath(argv[++i], lua_path)) {
				fprintf(stderr, "invalid --script policy path: %s\n",
					i < argc ? argv[i] : "<missing>");
				return 2;
			}
			if(stat(lua_path, &st) != 0 || !S_ISREG(st.st_mode) || access(lua_path, R_OK) != 0) {
				fprintf(stderr, "Lua policy is not a readable regular file: %s\n", lua_path);
				return 2;
			}
			if(strlen(lua_path) >= NODROP_BPF_POLICY_PATH_MAX) {
				fprintf(stderr, "Lua policy path is too long: %s\n", lua_path);
				return 2;
			}
			runtime.lua_path = lua_path;
			runtime.lua_mtime_ns =
				(uint64_t)st.st_mtim.tv_sec * 1000000000ULL + (uint64_t)st.st_mtim.tv_nsec;
		} else if(strcmp(argv[i], "--data-snaplen") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--data-snaplen", argv[++i], &runtime.data_snaplen) != 0) {
				return 2;
			}
			if(runtime.data_snaplen > NOD_BPF_MAX_DATA_SNAPLEN) {
				fprintf(stderr,
					"invalid --data-snaplen value: %u (expected 0..%u)\n",
					runtime.data_snaplen,
					NOD_BPF_MAX_DATA_SNAPLEN);
				return 2;
			}
		} else if(strcmp(argv[i], "--nodrop-bpf-ioctl") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --nodrop-bpf-ioctl\n");
				return 2;
			}
			runtime.nodrop_bpf_ioctl_path = argv[++i];
		} else if(strcmp(argv[i], "--thread-ring-size-mb") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-ring-size-mb",
					 argv[++i],
					 &runtime.thread_ring_size_mb) != 0) {
				return 2;
			}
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
		} else if(strcmp(argv[i], "--stats-file") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --stats-file\n");
				return 2;
			}
			runtime.stats_file_path = argv[++i];
		} else if(strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			print_usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "unknown argument: %s\n", argv[i]);
			print_usage(argv[0]);
			return 2;
		}
	}

	if(runtime.data_snaplen > NOD_BPF_MAX_DATA_SNAPLEN) {
		fprintf(stderr,
			"invalid data snaplen: %u (expected 0..%u)\n",
			runtime.data_snaplen,
			NOD_BPF_MAX_DATA_SNAPLEN);
		return 2;
	}
	if(runtime.thread_ring_size_mb == 0 || runtime.thread_ring_size_mb > NOD_MAX_THREAD_RING_SIZE_MB) {
		fprintf(stderr,
			"invalid thread ring size mb: %u (expected 1..%u)\n",
			runtime.thread_ring_size_mb,
			NOD_MAX_THREAD_RING_SIZE_MB);
		return 2;
	}
	if(!is_power_of_two_u32(runtime.thread_ring_size_mb)) {
		fprintf(stderr,
			"invalid thread ring size mb: %u (expected power-of-two)\n",
			runtime.thread_ring_size_mb);
		return 2;
	}
	if(runtime.stats_file_path && runtime.stats_file_path[0] == '\0') {
		fprintf(stderr, "invalid stats file path\n");
		return 2;
	}
	if(!runtime.live) {
		print_usage(argv[0]);
		fprintf(stderr, "No action taken.\n");
		return 0;
	}
	fprintf(stderr,
		"nodrop_bpf threadlet-full kfunc enabled: eBPF events submit directly to nodrop_bpf module\n");
	if(runtime.lua_path) {
		fprintf(stderr, "nodrop-bpf-lua=%s\n", runtime.lua_path);
	}

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	skel = nodrop_bpf__open();
	if(!skel) {
		fprintf(stderr, "failed to open nodrop skeleton\n");
		err = -1;
		goto cleanup;
	}
	disable_tail_filler_autoattach(skel);

	filter = resolve_filter_config(&runtime);

	skel->rodata->target_pid = filter.pid;
	skel->rodata->target_tid = filter.tid;
	skel->rodata->target_uid = filter.uid;
	memcpy((void *)skel->rodata->target_comm, filter.comm, sizeof(skel->rodata->target_comm));
	skel->rodata->data_snaplen = runtime.data_snaplen;

	err = nodrop_bpf__load(skel);
	if(err) {
		fprintf(stderr, "failed to load nodrop skeleton: %d\n", err);
		goto cleanup;
	}
	err = setup_tail_fillers(skel);
	if(err) {
		fprintf(stderr, "failed to setup tail-called fillers\n");
		goto cleanup;
	}
	err = enable_nodrop_bpf_threadlet_runtime(&runtime, &filter);
	if(err) {
		goto cleanup;
	}
	runtime_enabled = true;

	err = nodrop_bpf__attach(skel);
	if(err) {
		fprintf(stderr, "failed to attach nodrop skeleton: %d\n", err);
		goto cleanup;
	}

	err = start_nodrop_bpf_threadlet_recording();
	if(err) {
		goto cleanup;
	}
	err = open_nodrop_bpf_admission(skel);
	if(err) {
		goto cleanup;
	}

	(void)clock_gettime(CLOCK_MONOTONIC, &started_at);
	last_stats_at = started_at;
	printf("nodrop eBPF framework running, pid filter=%u comm filter=%s tid filter=%u uid filter=%s snaplen=%u thread-ring-mb=%u\n",
	       filter.pid,
	       filter.comm[0] ? filter.comm : "<none>",
	       filter.tid,
	       format_uid_scope(filter.uid, uid_scope, sizeof(uid_scope)),
	       runtime.data_snaplen,
	       runtime.thread_ring_size_mb);
	fprintf(stderr, "nodrop-bpf-threadlet=1\n");

	while(!g_stop) {
		if(filter.pid != NOD_BPF_BOOTSTRAP_PID_UNSET && !process_alive(filter.pid)) {
			fprintf(stderr, "target pid=%u exited, stopping nodrop_bpf threadlet-full loop\n", filter.pid);
			err = 0;
			break;
		}
		usleep(20000);

		if(runtime.stats_interval_sec > 0 &&
		   stats_interval_reached(runtime.stats_interval_sec, &last_stats_at, &last_stats_at)) {
			(void)report_runtime_stats(skel, runtime.stats_file_path, "nodrop", NULL);
		}
		if(elapsed_reached(runtime.duration_sec, &started_at)) {
			fprintf(stderr, "duration reached (%u sec), stopping\n", runtime.duration_sec);
			err = 0;
			break;
		}
	}

cleanup:
	if(runtime_enabled) {
		struct nod_teardown_state teardown = {};

		while(teardown.phase != NOD_TEARDOWN_COMPLETE) {
			int cleanup_rc = 0;

			switch(teardown.phase) {
			case NOD_TEARDOWN_QUIESCE_INGRESS:
				cleanup_rc = quiesce_nodrop_bpf_ingress(skel);
				break;
			case NOD_TEARDOWN_STOP_RECORDING:
				cleanup_rc = stop_nodrop_bpf_threadlet_recording();
				break;
			case NOD_TEARDOWN_THREADLET_EVIDENCE:
				cleanup_rc = report_nodrop_bpf_threadlet_final_status(
					&teardown.threadlet);
				break;
			case NOD_TEARDOWN_EBPF_EVIDENCE:
				cleanup_rc = report_runtime_stats(
					skel, runtime.stats_file_path, "nodrop-final",
					&teardown.ebpf);
				break;
			case NOD_TEARDOWN_DISABLE_RUNTIME:
				cleanup_rc = disable_nodrop_bpf_threadlet_runtime(
					&teardown.disabled);
				break;
			case NOD_TEARDOWN_COMPLETION_RECEIPT:
				if(runtime.completion_receipt_path) {
					cleanup_rc = write_completion_receipt(
						runtime.completion_receipt_path,
						runtime.run_id,
						&teardown.ebpf,
						&teardown.threadlet,
						&teardown.disabled);
				}
				break;
			case NOD_TEARDOWN_COMPLETE:
				break;
			}
			if(cleanup_rc == 0) {
				teardown.phase++;
				teardown.have_log_deadline = false;
				continue;
			}
			log_teardown_retry(&teardown, cleanup_rc);
			usleep(NOD_TEARDOWN_RETRY_USEC);
		}
		runtime_enabled = false;
	}
	nodrop_bpf__destroy(skel);
	return err < 0 ? -err : 0;
}
