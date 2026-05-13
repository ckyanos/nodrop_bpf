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
#include "../include/ioctl.h"
#include "../include/nodrop_bpf/shared_defs.h"
#include "../include/nodrop_bpf/threadlet_abi.h"
#include "../include/nodrop_bpf/nodrop_bpf_abi.h"

#define NOD_PROTECTED_SET_MAX NOD_BPF_PROTECTED_SET_MAX
#define NOD_DEFAULT_TARGET_UID 1000U
#define NOD_DEFAULT_THREAD_SYNC_INTERVAL_MS 100U
#define NOD_DEFAULT_THREAD_RING_SIZE_MB (NOD_BPF_THREAD_RINGBUF_BYTES >> 20)
#define NOD_MAX_THREAD_RING_SIZE_MB 1024U

static volatile sig_atomic_t g_stop;
static int g_hybrid_ctl_fd = -1;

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

struct nod_filter_config {
	uint32_t pid;
	uint32_t tid;
	uint32_t uid;
	uint32_t protected_pid;
	uint32_t protected_tid;
	char comm[NOD_BPF_COMM_LEN];
};

struct nod_runtime_config {
	bool live;
	bool self_only;
	bool pid_set;
	bool tid_set;
	bool uid_set;
	bool comm_set;
	uint32_t pid;
	uint32_t tid;
	uint32_t uid;
	char comm[NOD_BPF_COMM_LEN];
	uint32_t protected_pids[NOD_PROTECTED_SET_MAX];
	uint32_t protected_tids[NOD_PROTECTED_SET_MAX];
	size_t protected_pid_count;
	size_t protected_tid_count;
	uint32_t data_snaplen;
	uint32_t drop_policy;
	uint32_t thread_isolation_enable;
	uint32_t thread_budget_events;
	uint32_t thread_reserved_events;
	uint32_t thread_bucket_count;
	uint32_t thread_bucket_budget_events;
	uint32_t isolation_channels;
	uint32_t strict_thread_isolation_enable;
	uint32_t nodrop_bpf_threadlet_enable;
	uint32_t thread_window_ms;
	uint32_t thread_sync_interval_ms;
	uint32_t thread_ring_size_mb;
	uint32_t duration_sec;
	uint32_t stats_interval_sec;
	const char *stats_file_path;
	const char *nodrop_bpf_ioctl_path;
};

struct nod_runtime_stats {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
	uint64_t dropped_ring_full;
	uint64_t dropped_not_ready;
	uint64_t skipped;
	uint64_t skip_tail_call_miss;
	uint64_t skip_filler_internal;
	uint64_t isolated;
	uint64_t drop_build_fail;
	uint64_t drop_submit_enospc;
	uint64_t drop_submit_not_ready;
	uint64_t drop_output_full;
	uint64_t fallback_exit_regs;
};

struct nod_percpu_stats {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
	uint64_t dropped_ring_full;
	uint64_t dropped_not_ready;
	uint64_t skipped;
	uint64_t skip_tail_call_miss;
	uint64_t skip_filler_internal;
	uint64_t isolated;
	uint64_t drop_build_fail;
	uint64_t drop_submit_enospc;
	uint64_t drop_submit_not_ready;
	uint64_t drop_output_full;
	uint64_t fallback_exit_regs;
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

static int is_power_of_two_u32(uint32_t v)
{
	return v != 0 && (v & (v - 1U)) == 0;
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

static int ensure_parent_dir(const char *path)
{
	char dir[PATH_MAX];
	char *slash;

	if(!path || path[0] == '\0') {
		return -1;
	}
	if(strlen(path) >= sizeof(dir)) {
		return -1;
	}

	snprintf(dir, sizeof(dir), "%s", path);
	slash = strrchr(dir, '/');
	if(!slash || slash == dir) {
		return 0;
	}

	*slash = '\0';
	return ensure_store_dir(dir);
}

static struct nod_filter_config resolve_filter_config(const struct nod_runtime_config *runtime)
{
	struct nod_filter_config config = {
		.pid = NOD_BPF_BOOTSTRAP_PID_UNSET,
		.tid = NOD_BPF_BOOTSTRAP_PID_UNSET,
		.uid = NOD_DEFAULT_TARGET_UID,
		.protected_pid = NOD_BPF_BOOTSTRAP_PID_UNSET,
		.protected_tid = NOD_BPF_BOOTSTRAP_PID_UNSET,
	};

	if(runtime->self_only) {
		config.pid = (uint32_t)getpid();
	}
	config.pid = parse_env_u32("NODROP_TARGET_PID", config.pid);
	config.tid = parse_env_u32("NODROP_TARGET_TID", config.tid);
	config.uid = parse_env_u32("NODROP_TARGET_UID", config.uid);
	config.protected_pid = parse_env_u32("NODROP_PROTECTED_PID", config.protected_pid);
	config.protected_tid = parse_env_u32("NODROP_PROTECTED_TID", config.protected_tid);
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
	if(runtime->protected_pid_count > 0) {
		config.protected_pid = runtime->protected_pids[0];
	}
	if(runtime->protected_tid_count > 0) {
		config.protected_tid = runtime->protected_tids[0];
	}
	return config;
}

static int add_id_to_set(uint32_t *ids,
			 size_t *count,
			 size_t max_count,
			 uint32_t id,
			 const char *flag_name)
{
	if(id == NOD_BPF_BOOTSTRAP_PID_UNSET) {
		fprintf(stderr, "invalid %s value: 0 (expected >=1)\n", flag_name);
		return -1;
	}
	for(size_t i = 0; i < *count; ++i) {
		if(ids[i] == id) {
			return 0;
		}
	}
	if(*count >= max_count) {
		fprintf(stderr, "too many %s values (max %zu)\n", flag_name, max_count);
		return -1;
	}
	ids[*count] = id;
	*count += 1;
	return 0;
}

static int populate_id_set_map(int map_fd, const uint32_t *ids, size_t count, const char *name)
{
	const uint8_t present = 1;

	if(map_fd < 0) {
		fprintf(stderr, "invalid %s map fd\n", name);
		return -1;
	}
	for(size_t i = 0; i < count; ++i) {
		if(bpf_map_update_elem(map_fd, &ids[i], &present, BPF_ANY) != 0) {
			fprintf(stderr,
				"failed to update %s map for id=%u: %s\n",
				name,
				ids[i],
				strerror(errno));
			return -1;
		}
	}
	return 0;
}

static int load_protected_sets(struct nodrop_bpf *skel,
			       const struct nod_runtime_config *runtime,
			       const struct nod_filter_config *filter)
{
	int pid_map_fd;
	int tid_map_fd;
	uint32_t pid_fallback[1] = {};
	uint32_t tid_fallback[1] = {};
	const uint32_t *pid_ids = runtime->protected_pids;
	const uint32_t *tid_ids = runtime->protected_tids;
	size_t pid_count = runtime->protected_pid_count;
	size_t tid_count = runtime->protected_tid_count;

	if(pid_count == 0 && filter->protected_pid != NOD_BPF_BOOTSTRAP_PID_UNSET) {
		pid_fallback[0] = filter->protected_pid;
		pid_ids = pid_fallback;
		pid_count = 1;
	}
	if(tid_count == 0 && filter->protected_tid != NOD_BPF_BOOTSTRAP_PID_UNSET) {
		tid_fallback[0] = filter->protected_tid;
		tid_ids = tid_fallback;
		tid_count = 1;
	}

	pid_map_fd = bpf_object__find_map_fd_by_name(skel->obj, "protected_pid_set");
	tid_map_fd = bpf_object__find_map_fd_by_name(skel->obj, "protected_tid_set");
	if(pid_map_fd < 0 || tid_map_fd < 0) {
		if(pid_count == 0 && tid_count == 0) {
			return 0;
		}
		fprintf(stderr,
			"missing protected set maps (pid_fd=%d tid_fd=%d) while protected ids are configured\n",
			pid_map_fd,
			tid_map_fd);
		return -1;
	}
	if(populate_id_set_map(pid_map_fd, pid_ids, pid_count, "protected_pid_set") != 0) {
		return -1;
	}
	if(populate_id_set_map(tid_map_fd, tid_ids, tid_count, "protected_tid_set") != 0) {
		return -1;
	}
	return 0;
}

static int enable_nodrop_bpf_threadlet_runtime(const struct nod_runtime_config *runtime,
						const struct nod_filter_config *filter)
{
	struct nodrop_bpf_enable_req req = {};
	int fd;

	if(!runtime || !filter) {
		return -EINVAL;
	}

	fd = open(runtime->nodrop_bpf_ioctl_path, O_RDWR);
	if(fd < 0) {
		fprintf(stderr,
			"failed to open nodrop_bpf control path %s: %s\n",
			runtime->nodrop_bpf_ioctl_path,
			strerror(errno));
		return -errno;
	}

	req.mode = filter->comm[0] != '\0' ? NODROP_BPF_MODE_COMM :
		   (filter->pid == NOD_BPF_BOOTSTRAP_PID_UNSET ? NODROP_BPF_MODE_GLOBAL
							       : NODROP_BPF_MODE_TARGETED);
	req.target_pid = filter->pid == NOD_BPF_BOOTSTRAP_PID_UNSET ? 0 : filter->pid;
	snprintf(req.target_comm, sizeof(req.target_comm), "%s", filter->comm);
	req.ring_size_mb = runtime->thread_ring_size_mb;
	req.max_channels = runtime->isolation_channels ? runtime->isolation_channels : 1;
	req.threadlet_mode = NODROP_BPF_THREADLET_MODE_FULL;
	req.nodrop_bpf_threadlet_enable = 1;
	req.flags = NODROP_BPF_FLAG_THREADLET_FULL | NODROP_BPF_FLAG_NO_FALLBACK |
		    NODROP_BPF_FLAG_NO_DUAL_WRITE;
	snprintf(req.bpffs_dir, sizeof(req.bpffs_dir), "%s", "/sys/fs/bpf/nodrop_bpf");

	if(ioctl(fd, NOD_IOCTL_NODROP_BPF_ENABLE, &req) != 0) {
		int saved = errno;
		fprintf(stderr, "failed to enable nodrop_bpf runtime: %s\n", strerror(saved));
		close(fd);
		return -saved;
	}
	g_hybrid_ctl_fd = fd;
	return 0;
}

static int start_nodrop_bpf_threadlet_recording(void)
{
	if(g_hybrid_ctl_fd < 0) {
		return -EINVAL;
	}
	if(ioctl(g_hybrid_ctl_fd, NOD_IOCTL_START_RECORDING) != 0) {
		int saved = errno;
		fprintf(stderr, "failed to start nodrop_bpf recording: %s\n", strerror(saved));
		return -saved;
	}
	return 0;
}

static void stop_nodrop_bpf_threadlet_runtime(void)
{
	if(g_hybrid_ctl_fd < 0) {
		return;
	}
	(void)ioctl(g_hybrid_ctl_fd, NOD_IOCTL_STOP_RECORDING);
	(void)ioctl(g_hybrid_ctl_fd, NOD_IOCTL_NODROP_BPF_DISABLE);
	close(g_hybrid_ctl_fd);
	g_hybrid_ctl_fd = -1;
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

static int thread_sync_interval_reached(const struct timespec *last_sync_at,
					uint64_t interval_ns,
					struct timespec *now_out)
{
	struct timespec now;
	int64_t sec_delta;
	int64_t nsec_delta;
	uint64_t elapsed_ns;

	if(clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		return 0;
	}

	sec_delta = (int64_t)now.tv_sec - (int64_t)last_sync_at->tv_sec;
	nsec_delta = (int64_t)now.tv_nsec - (int64_t)last_sync_at->tv_nsec;
	if(nsec_delta < 0) {
		sec_delta -= 1;
		nsec_delta += 1000000000LL;
	}
	if(sec_delta < 0) {
		return 0;
	}
	elapsed_ns = (uint64_t)sec_delta * 1000000000ULL + (uint64_t)nsec_delta;
	if(elapsed_ns < interval_ns) {
		return 0;
	}
	if(now_out) {
		*now_out = now;
	}
	return 1;
}

static int read_runtime_stats(struct nodrop_bpf *skel, struct nod_runtime_stats *out)
{
	int map_fd;
	int ncpus;
	size_t values_sz;
	struct nod_percpu_stats *values;
	uint64_t outcome_total;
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
	out->dropped_ring_full = 0;
	out->dropped_not_ready = 0;
	out->skipped = 0;
	out->skip_tail_call_miss = 0;
	out->skip_filler_internal = 0;
	out->isolated = 0;
	out->drop_build_fail = 0;
	out->drop_submit_enospc = 0;
	out->drop_submit_not_ready = 0;
	out->drop_output_full = 0;
	out->fallback_exit_regs = 0;
	for(int i = 0; i < ncpus; ++i) {
		out->seen += values[i].seen;
		out->emitted += values[i].emitted;
		out->dropped += values[i].dropped;
		out->dropped_ring_full += values[i].dropped_ring_full;
		out->dropped_not_ready += values[i].dropped_not_ready;
		out->skipped += values[i].skipped;
		out->skip_tail_call_miss += values[i].skip_tail_call_miss;
		out->skip_filler_internal += values[i].skip_filler_internal;
		out->isolated += values[i].isolated;
		out->drop_build_fail += values[i].drop_build_fail;
		out->drop_submit_enospc += values[i].drop_submit_enospc;
		out->drop_submit_not_ready += values[i].drop_submit_not_ready;
		out->drop_output_full += values[i].drop_output_full;
		out->fallback_exit_regs += values[i].fallback_exit_regs;
	}
	outcome_total = out->emitted + out->dropped + out->skipped + out->isolated;
	if(out->seen < outcome_total) {
		out->seen = outcome_total;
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

static int write_runtime_stats_file(const char *path,
				    struct nodrop_bpf *skel,
				    const char *tag,
				    const struct nod_runtime_stats *stats,
				    uint64_t attach_ok,
				    uint64_t attach_fail,
				    uint64_t active_threads)
{
	char tmp_path[PATH_MAX];
	FILE *fp;

	if(!path || path[0] == '\0' || !stats || !tag) {
		return 0;
	}
	if(snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path) >= (int)sizeof(tmp_path)) {
		return -1;
	}
	if(ensure_parent_dir(path) != 0) {
		return -1;
	}

	fp = fopen(tmp_path, "w");
	if(!fp) {
		return -1;
	}

	fprintf(fp, "tag=%s\n", tag);
	fprintf(fp, "seen=%llu\n", (unsigned long long)stats->seen);
	fprintf(fp, "emitted=%llu\n", (unsigned long long)stats->emitted);
	fprintf(fp, "dropped=%llu\n", (unsigned long long)stats->dropped);
	fprintf(fp,
		"dropped_ring_full=%llu\n",
		(unsigned long long)stats->dropped_ring_full);
	fprintf(fp,
		"dropped_not_ready=%llu\n",
		(unsigned long long)stats->dropped_not_ready);
	fprintf(fp, "skipped=%llu\n", (unsigned long long)stats->skipped);
	fprintf(fp,
		"skip_tail_call_miss=%llu\n",
		(unsigned long long)stats->skip_tail_call_miss);
	fprintf(fp,
		"skip_filler_internal=%llu\n",
		(unsigned long long)stats->skip_filler_internal);
	fprintf(fp, "isolated=%llu\n", (unsigned long long)stats->isolated);
	fprintf(fp, "drop_build_fail=%llu\n", (unsigned long long)stats->drop_build_fail);
	fprintf(fp,
		"drop_submit_enospc=%llu\n",
		(unsigned long long)stats->drop_submit_enospc);
	fprintf(fp,
		"drop_submit_not_ready=%llu\n",
		(unsigned long long)stats->drop_submit_not_ready);
	fprintf(fp, "drop_output_full=%llu\n", (unsigned long long)stats->drop_output_full);
	fprintf(fp, "fallback_exit_regs=%llu\n", (unsigned long long)stats->fallback_exit_regs);
	fprintf(fp, "attach_ok=%llu\n", (unsigned long long)attach_ok);
	fprintf(fp, "attach_fail=%llu\n", (unsigned long long)attach_fail);
	fprintf(fp, "active_threads=%llu\n", (unsigned long long)active_threads);
	if(skel) {
		int map_fd = bpf_map__fd(skel->maps.drop_build_fail_by_event);
		int ncpus = libbpf_num_possible_cpus();
		uint64_t *values = NULL;

		if(map_fd >= 0 && ncpus > 0) {
			values = calloc((size_t)ncpus, sizeof(*values));
		}
		if(values) {
			for(uint32_t event_type = 0; event_type < NODE_EVENT_MAX; ++event_type) {
				uint64_t total = 0;

				if(bpf_map_lookup_elem(map_fd, &event_type, values) != 0) {
					continue;
				}
				for(int cpu = 0; cpu < ncpus; ++cpu) {
					total += values[cpu];
				}
				if(total) {
					fprintf(fp,
						"drop_build_fail_event_%u=%llu\n",
						event_type,
						(unsigned long long)total);
				}
			}
			free(values);
		}
	}
	fclose(fp);

	if(rename(tmp_path, path) != 0) {
		(void)unlink(tmp_path);
		return -1;
	}
	return 0;
}

static void print_runtime_stats(FILE *out,
				const char *tag,
				const struct nod_runtime_stats *stats,
				uint64_t attach_ok,
				uint64_t attach_fail,
				uint64_t active_threads)
{
	fprintf(out,
		"%s stats seen=%llu emitted=%llu dropped=%llu dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu skip_tail_call_miss=%llu skip_filler_internal=%llu isolated=%llu drop_build_fail=%llu drop_submit_enospc=%llu drop_submit_not_ready=%llu drop_output_full=%llu fallback_exit_regs=%llu attach_ok=%llu attach_fail=%llu active_threads=%llu\n",
		tag,
		(unsigned long long)stats->seen,
		(unsigned long long)stats->emitted,
		(unsigned long long)stats->dropped,
		(unsigned long long)stats->dropped_ring_full,
		(unsigned long long)stats->dropped_not_ready,
		(unsigned long long)stats->skipped,
		(unsigned long long)stats->skip_tail_call_miss,
		(unsigned long long)stats->skip_filler_internal,
		(unsigned long long)stats->isolated,
		(unsigned long long)stats->drop_build_fail,
		(unsigned long long)stats->drop_submit_enospc,
		(unsigned long long)stats->drop_submit_not_ready,
		(unsigned long long)stats->drop_output_full,
		(unsigned long long)stats->fallback_exit_regs,
		(unsigned long long)attach_ok,
		(unsigned long long)attach_fail,
		(unsigned long long)active_threads);
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s --live [--self] [--pid N] [--comm NAME] [--tid N] [--uid N] [--protected-pid N] [--protected-tid N] [--data-snaplen N] [--drop-policy prefer-detail|prefer-integrity] [--thread-isolation-enable 0|1] [--thread-budget-events N] [--thread-reserved-events N] [--thread-bucket-count N] [--thread-bucket-budget-events N] [--isolation-channels N] [--strict-thread-isolation-enable 0|1] [--nodrop-bpf-threadlet-enable 1] [--nodrop-bpf-ioctl PATH] [--thread-sync-interval-ms N] [--thread-ring-size-mb N] [--thread-window-ms N] [--duration-sec N] [--stats-interval-sec N] [--stats-file PATH]\n"
		"  --live             load/attach eBPF and use kfunc -> nodrop_bpf data plane\n"
		"  --self             trace only this nodrop process\n"
		"  --pid N            trace only target pid\n"
		"  --comm NAME        trace processes whose task comm matches NAME\n"
		"  --tid N            trace only target tid\n"
		"  --uid N            trace only target uid (default 1000, matching nodrop-kmod NOD_TEST)\n"
		"  --protected-pid N  bypass thread budget for this pid (repeatable)\n"
		"  --protected-tid N  bypass thread budget for this tid (repeatable)\n"
		"  --data-snaplen N   max bytes captured for data params (0..80)\n"
		"  --drop-policy P    prefer-detail (default) | prefer-integrity (transitional)\n"
		"  --thread-isolation-enable 0|1  accepted for config compatibility; forced off in nodrop_bpf kfunc mode\n"
		"  --thread-budget-events N  per-thread budget events per window (default 1000)\n"
		"  --thread-reserved-events N  reserved critical events per-thread per window (default 200)\n"
		"  --thread-bucket-count N  number of hash buckets for noisy-thread sharding (default 64)\n"
		"  --thread-bucket-budget-events N  per-bucket budget events per window (default 4000)\n"
		"  --isolation-channels N  accepted for config compatibility; forced to 1 in nodrop_bpf kfunc mode\n"
		"  --strict-thread-isolation-enable 0|1  accepted for config compatibility; forced off in nodrop_bpf kfunc mode\n"
		"  --nodrop-bpf-threadlet-enable 1     eBPF->kmodule kfunc path is required (default 1)\n"
		"  --nodrop-bpf-ioctl PATH        nodrop_bpf control/status ioctl path (default /proc/nodrop_bpf)\n"
		"  --thread-sync-interval-ms N  accepted for config compatibility (default 100)\n"
		"  --thread-ring-size-mb N   accepted for config compatibility (power-of-two, default 8)\n"
		"  --thread-window-ms N      per-thread budget window in ms (default 1000)\n"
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
	size_t effective_protected_pid_count = 0;
	size_t effective_protected_tid_count = 0;
	int err = 0;

	runtime.data_snaplen = parse_env_u32("NODROP_DATA_SNAPLEN", NOD_BPF_DEFAULT_DATA_SNAPLEN);
	runtime.drop_policy =
		parse_env_u32("NODROP_DROP_POLICY", NOD_BPF_DROP_POLICY_PREFER_DETAIL);
	runtime.thread_isolation_enable =
		parse_env_u32("NODROP_THREAD_ISOLATION_ENABLE", NOD_BPF_DEFAULT_THREAD_ISOLATION_ENABLE);
	runtime.thread_budget_events =
		parse_env_u32("NODROP_THREAD_BUDGET_EVENTS", NOD_BPF_DEFAULT_THREAD_BUDGET_EVENTS);
	runtime.thread_reserved_events = parse_env_u32("NODROP_THREAD_RESERVED_EVENTS",
						      NOD_BPF_DEFAULT_THREAD_RESERVED_EVENTS);
	runtime.thread_bucket_count = parse_env_u32("NODROP_THREAD_BUCKET_COUNT",
					    NOD_BPF_DEFAULT_THREAD_BUCKET_COUNT);
	runtime.thread_bucket_budget_events =
		parse_env_u32("NODROP_THREAD_BUCKET_BUDGET_EVENTS",
			      NOD_BPF_DEFAULT_THREAD_BUCKET_BUDGET_EVENTS);
	runtime.isolation_channels =
		parse_env_u32("NODROP_ISOLATION_CHANNELS", NOD_BPF_DEFAULT_ISOLATION_CHANNELS);
	runtime.strict_thread_isolation_enable =
		parse_env_u32("NODROP_STRICT_THREAD_ISOLATION_ENABLE", 1);
	runtime.nodrop_bpf_threadlet_enable =
		parse_env_u32("NODROP_BPF_THREADLET_ENABLE",
			      NOD_BPF_DEFAULT_NODROP_BPF_THREADLET_ENABLE);
	runtime.thread_sync_interval_ms =
		parse_env_u32("NODROP_THREAD_SYNC_INTERVAL_MS",
			      NOD_DEFAULT_THREAD_SYNC_INTERVAL_MS);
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
	runtime.thread_window_ms = parse_env_u32("NODROP_THREAD_WINDOW_MS", 1000);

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
			if(i + 1 >= argc || parse_cli_u32("--uid", argv[++i], &runtime.uid) != 0) {
				return 2;
			}
			runtime.uid_set = true;
		} else if(strcmp(argv[i], "--protected-pid") == 0) {
			uint32_t protected_pid = 0;

			if(i + 1 >= argc ||
			   parse_cli_u32("--protected-pid", argv[++i], &protected_pid) != 0) {
				return 2;
			}
			if(add_id_to_set(runtime.protected_pids,
					 &runtime.protected_pid_count,
					 NOD_PROTECTED_SET_MAX,
					 protected_pid,
					 "--protected-pid") != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--protected-tid") == 0) {
			uint32_t protected_tid = 0;

			if(i + 1 >= argc ||
			   parse_cli_u32("--protected-tid", argv[++i], &protected_tid) != 0) {
				return 2;
			}
			if(add_id_to_set(runtime.protected_tids,
					 &runtime.protected_tid_count,
					 NOD_PROTECTED_SET_MAX,
					 protected_tid,
					 "--protected-tid") != 0) {
				return 2;
			}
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
		} else if(strcmp(argv[i], "--drop-policy") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --drop-policy\n");
				return 2;
			}
			++i;
			if(strcmp(argv[i], "prefer-detail") == 0) {
				runtime.drop_policy = NOD_BPF_DROP_POLICY_PREFER_DETAIL;
			} else if(strcmp(argv[i], "prefer-integrity") == 0) {
				runtime.drop_policy = NOD_BPF_DROP_POLICY_PREFER_INTEGRITY;
			} else {
				fprintf(stderr,
					"invalid --drop-policy value: %s (expected prefer-detail|prefer-integrity)\n",
					argv[i]);
				return 2;
			}
		} else if(strcmp(argv[i], "--thread-isolation-enable") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-isolation-enable",
					 argv[++i],
					 &runtime.thread_isolation_enable) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--thread-budget-events") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-budget-events",
					 argv[++i],
					 &runtime.thread_budget_events) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--thread-reserved-events") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-reserved-events",
					 argv[++i],
					 &runtime.thread_reserved_events) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--thread-bucket-count") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-bucket-count",
					 argv[++i],
					 &runtime.thread_bucket_count) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--thread-bucket-budget-events") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-bucket-budget-events",
					 argv[++i],
					 &runtime.thread_bucket_budget_events) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--isolation-channels") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--isolation-channels", argv[++i], &runtime.isolation_channels) !=
				   0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--strict-thread-isolation-enable") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--strict-thread-isolation-enable",
					 argv[++i],
					 &runtime.strict_thread_isolation_enable) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--nodrop-bpf-threadlet-enable") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--nodrop-bpf-threadlet-enable",
					 argv[++i],
					 &runtime.nodrop_bpf_threadlet_enable) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--nodrop-bpf-ioctl") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --nodrop-bpf-ioctl\n");
				return 2;
			}
			runtime.nodrop_bpf_ioctl_path = argv[++i];
		} else if(strcmp(argv[i], "--thread-sync-interval-ms") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-sync-interval-ms",
					 argv[++i],
					 &runtime.thread_sync_interval_ms) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--thread-ring-size-mb") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-ring-size-mb",
					 argv[++i],
					 &runtime.thread_ring_size_mb) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--thread-window-ms") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--thread-window-ms", argv[++i], &runtime.thread_window_ms) != 0) {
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
	if(runtime.drop_policy != NOD_BPF_DROP_POLICY_PREFER_DETAIL &&
	   runtime.drop_policy != NOD_BPF_DROP_POLICY_PREFER_INTEGRITY) {
		fprintf(stderr,
			"invalid drop policy: %u (expected %u or %u)\n",
			runtime.drop_policy,
			NOD_BPF_DROP_POLICY_PREFER_DETAIL,
			NOD_BPF_DROP_POLICY_PREFER_INTEGRITY);
		return 2;
	}
	if(runtime.thread_isolation_enable > 1) {
		fprintf(stderr, "invalid thread isolation enable: %u (expected 0 or 1)\n", runtime.thread_isolation_enable);
		return 2;
	}
	if(runtime.thread_budget_events == 0) {
		fprintf(stderr, "invalid thread budget events: 0 (expected >=1)\n");
		return 2;
	}
	if(runtime.thread_reserved_events > runtime.thread_budget_events) {
		fprintf(stderr,
			"invalid thread reserved events: %u (expected <= budget %u)\n",
			runtime.thread_reserved_events,
			runtime.thread_budget_events);
		return 2;
	}
	if(runtime.thread_bucket_count == 0 || runtime.thread_bucket_count > NOD_BPF_MAX_THREAD_BUCKETS) {
		fprintf(stderr,
			"invalid thread bucket count: %u (expected 1..%u)\n",
			runtime.thread_bucket_count,
			NOD_BPF_MAX_THREAD_BUCKETS);
		return 2;
	}
	if(runtime.thread_bucket_budget_events == 0) {
		fprintf(stderr, "invalid thread bucket budget events: 0 (expected >=1)\n");
		return 2;
	}
	if(runtime.isolation_channels == 0 ||
	   runtime.isolation_channels > NOD_BPF_MAX_ISOLATION_CHANNELS) {
		fprintf(stderr,
			"invalid isolation channels: %u (expected 1..%u)\n",
			runtime.isolation_channels,
			NOD_BPF_MAX_ISOLATION_CHANNELS);
		return 2;
	}
	if(runtime.strict_thread_isolation_enable > 1) {
		fprintf(stderr,
			"invalid strict thread isolation enable: %u (expected 0 or 1)\n",
			runtime.strict_thread_isolation_enable);
		return 2;
	}
	if(runtime.nodrop_bpf_threadlet_enable > 1) {
		fprintf(stderr,
			"invalid nodrop_bpf threadlet full enable: %u (expected 0 or 1)\n",
			runtime.nodrop_bpf_threadlet_enable);
		return 2;
	}
	if(runtime.nodrop_bpf_threadlet_enable == 0) {
		fprintf(stderr,
			"unsupported nodrop_bpf threadlet full enable: 0 (ringbuf userspace data path is retired; use 1)\n");
		return 2;
	}
	if(runtime.thread_sync_interval_ms == 0) {
		fprintf(stderr, "invalid thread sync interval ms: 0 (expected >=1)\n");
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
	if(runtime.thread_window_ms == 0) {
		fprintf(stderr, "invalid thread window ms: 0 (expected >=1)\n");
		return 2;
	}

	/* In the nodrop_bpf architecture, eBPF emits complete NoDrop raw events to kmod.
	 * Userspace ringbuf channel selection is retired, so force those knobs off. */
	runtime.thread_isolation_enable = 0;
	runtime.strict_thread_isolation_enable = 0;
	runtime.isolation_channels = 1;

	if(!runtime.live) {
		print_usage(argv[0]);
		fprintf(stderr, "No action taken.\n");
		return 0;
	}
	fprintf(stderr,
		"nodrop_bpf threadlet-full kfunc enabled: eBPF events submit directly to nodrop_bpf module\n");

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
	effective_protected_pid_count = runtime.protected_pid_count;
	effective_protected_tid_count = runtime.protected_tid_count;
	if(effective_protected_pid_count == 0 &&
	   filter.protected_pid != NOD_BPF_BOOTSTRAP_PID_UNSET) {
		effective_protected_pid_count = 1;
	}
	if(effective_protected_tid_count == 0 &&
	   filter.protected_tid != NOD_BPF_BOOTSTRAP_PID_UNSET) {
		effective_protected_tid_count = 1;
	}

	skel->rodata->target_pid = filter.pid;
	skel->rodata->target_tid = filter.tid;
	skel->rodata->target_uid = filter.uid;
	memcpy((void *)skel->rodata->target_comm, filter.comm, sizeof(skel->rodata->target_comm));
	skel->rodata->protected_pid = filter.protected_pid;
	skel->rodata->protected_tid = filter.protected_tid;
	skel->rodata->data_snaplen = runtime.data_snaplen;
	skel->rodata->drop_policy = runtime.drop_policy;
	skel->rodata->thread_isolation_enable = runtime.thread_isolation_enable;
	skel->rodata->thread_budget_events = runtime.thread_budget_events;
	skel->rodata->thread_reserved_events = runtime.thread_reserved_events;
	skel->rodata->thread_bucket_count = runtime.thread_bucket_count;
	skel->rodata->thread_bucket_budget_events = runtime.thread_bucket_budget_events;
	skel->rodata->isolation_channels = runtime.isolation_channels;
	skel->rodata->strict_thread_isolation_enable = runtime.strict_thread_isolation_enable;
	skel->rodata->nodrop_bpf_threadlet_enable = runtime.nodrop_bpf_threadlet_enable;
	skel->rodata->thread_window_ns = (uint64_t)runtime.thread_window_ms * 1000000ULL;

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
	err = load_protected_sets(skel, &runtime, &filter);
	if(err) {
		fprintf(stderr, "failed to load protected pid/tid sets\n");
		goto cleanup;
	}

	err = enable_nodrop_bpf_threadlet_runtime(&runtime, &filter);
	if(err) {
		goto cleanup;
	}

	err = nodrop_bpf__attach(skel);
	if(err) {
		fprintf(stderr, "failed to attach nodrop skeleton: %d\n", err);
		goto cleanup;
	}

	err = start_nodrop_bpf_threadlet_recording();
	if(err) {
		goto cleanup;
	}

	(void)clock_gettime(CLOCK_MONOTONIC, &started_at);
	last_stats_at = started_at;
	printf("nodrop eBPF framework running, pid filter=%u comm filter=%s tid filter=%u uid filter=%u protected-pid(first)=%u protected-tid(first)=%u protected-pid-count=%zu protected-tid-count=%zu snaplen=%u drop-policy=%s thread-isolation=%u budget=%u reserved=%u buckets=%u bucket-budget=%u channels=%u strict=%u managed-thread-channels=%u window-ms=%u strict-sync-ms=%u thread-ring-mb=%u\n",
	       filter.pid,
	       filter.comm[0] ? filter.comm : "<none>",
	       filter.tid,
	       filter.uid,
	       filter.protected_pid,
	       filter.protected_tid,
	       effective_protected_pid_count,
	       effective_protected_tid_count,
	       runtime.data_snaplen,
	       runtime.drop_policy == NOD_BPF_DROP_POLICY_PREFER_INTEGRITY ? "prefer-integrity"
							      : "prefer-detail",
	       runtime.thread_isolation_enable,
	       runtime.thread_budget_events,
	       runtime.thread_reserved_events,
	       runtime.thread_bucket_count,
	       runtime.thread_bucket_budget_events,
	       runtime.isolation_channels,
	       runtime.strict_thread_isolation_enable,
	       0U,
	       runtime.thread_window_ms,
	       runtime.thread_sync_interval_ms,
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
			struct nod_runtime_stats stats = {};
			if(read_runtime_stats(skel, &stats) == 0) {
				print_runtime_stats(stderr, "nodrop", &stats, 0, 0, 0);
				(void)write_runtime_stats_file(runtime.stats_file_path,
							      skel,
							      "nodrop",
							      &stats,
							      0,
							      0,
							      0);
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
			print_runtime_stats(stderr, "nodrop-final", &stats, 0, 0, 0);
			(void)write_runtime_stats_file(runtime.stats_file_path,
						      skel,
						      "nodrop-final",
						      &stats,
						      0,
						      0,
						      0);
		}
	}

cleanup:
	stop_nodrop_bpf_threadlet_runtime();
	nodrop_bpf__destroy(skel);
	return err < 0 ? -err : 0;
}
