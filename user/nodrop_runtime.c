#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "../include/ioctl.h"
#include "../include/nodrop_bpf/nodrop_bpf_abi.h"
#include "../include/nodrop_bpf/threadlet_abi.h"
#include "nodrop.skel.h"
#include "nodrop_runtime.h"

#define NOD_BPF_ADMISSION_CLOSED 0U
#define NOD_BPF_ADMISSION_OPEN 1U
#define NOD_BPF_DRAIN_POLL_USEC 10000

enum nod_ingress_quiesce_phase {
	NOD_INGRESS_OPEN = 0,
	NOD_INGRESS_ADMISSION_CLOSED,
	NOD_INGRESS_ENTER_CRITICAL_ZERO,
	NOD_INGRESS_SYS_ENTER_DETACHED,
	NOD_INGRESS_ARMED_EMPTY,
	NOD_INGRESS_SYS_EXIT_DETACHED,
};

static int g_nodrop_bpf_ctl_fd = -1;
static enum nod_ingress_quiesce_phase g_ingress_phase = NOD_INGRESS_OPEN;
static bool g_disable_ioctl_succeeded;

static int set_admission(struct nodrop_bpf *skel, uint32_t value)
{
	uint32_t key = 0;
	int map_fd;

	if(!skel) {
		return -EINVAL;
	}
	map_fd = bpf_map__fd(skel->maps.nodrop_bpf_admission);
	if(map_fd < 0) {
		return -ENODEV;
	}
	if(bpf_map_update_elem(map_fd, &key, &value, BPF_ANY) != 0) {
		return -errno;
	}
	return 0;
}

static int read_enter_critical_total(struct nodrop_bpf *skel, uint64_t *total)
{
	uint32_t key = 0;
	size_t stride = (sizeof(uint32_t) + 7U) & ~7U;
	unsigned char *values;
	int map_fd;
	int ncpus;

	if(!skel || !total) {
		return -EINVAL;
	}
	map_fd = bpf_map__fd(skel->maps.nodrop_bpf_sys_enter_critical);
	if(map_fd < 0) {
		return -ENODEV;
	}
	ncpus = libbpf_num_possible_cpus();
	if(ncpus <= 0) {
		return -EINVAL;
	}
	values = calloc((size_t)ncpus, stride);
	if(!values) {
		return -ENOMEM;
	}
	if(bpf_map_lookup_elem(map_fd, &key, values) != 0) {
		int saved = errno;

		free(values);
		return -saved;
	}
	*total = 0;
	for(int cpu = 0; cpu < ncpus; ++cpu) {
		uint32_t value;

		memcpy(&value, values + (size_t)cpu * stride, sizeof(value));
		*total += value;
	}
	free(values);
	return 0;
}

static int wait_enter_critical_zero(struct nodrop_bpf *skel)
{
	for(;;) {
		uint64_t total = 0;
		int rc = read_enter_critical_total(skel, &total);

		if(rc != 0) {
			return rc;
		}
		if(total == 0) {
			return 0;
		}
		usleep(NOD_BPF_DRAIN_POLL_USEC);
	}
}

static int first_armed_tid(struct nodrop_bpf *skel, uint32_t *tid)
{
	int map_fd;

	if(!skel || !tid) {
		return -EINVAL;
	}
	map_fd = bpf_map__fd(skel->maps.nodrop_bpf_armed_tids);
	if(map_fd < 0) {
		return -ENODEV;
	}
	if(bpf_map_get_next_key(map_fd, NULL, tid) == 0) {
		return 1;
	}
	return errno == ENOENT ? 0 : -errno;
}

static int wait_armed_tids_empty(struct nodrop_bpf *skel)
{
	struct timespec next_log = {};
	bool have_deadline = false;

	for(;;) {
		struct timespec now;
		uint32_t tid = 0;
		int rc = first_armed_tid(skel, &tid);

		if(rc <= 0) {
			return rc;
		}
		if(clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
			return -errno;
		}
		if(!have_deadline || now.tv_sec > next_log.tv_sec ||
		   (now.tv_sec == next_log.tv_sec && now.tv_nsec >= next_log.tv_nsec)) {
			fprintf(stderr, "nodrop-bpf-drain=armed-wait tid=%u\n", tid);
			fflush(stderr);
			next_log = now;
			next_log.tv_sec++;
			have_deadline = true;
		}
		usleep(NOD_BPF_DRAIN_POLL_USEC);
	}
}

static int stop_recording_with_resume(int fd)
{
	int attempt;

	for(attempt = 0; attempt < 100; ++attempt) {
		if(ioctl(fd, NOD_IOCTL_STOP_RECORDING) == 0) {
			return 0;
		}
		if(errno != EINPROGRESS) {
			return -errno;
		}
		/* In self/global capture the current control TID may need one
		 * same-thread monitor task-work pass before STOP can finish. */
		usleep(1000);
	}
	return -ETIMEDOUT;
}

int enable_nodrop_bpf_threadlet_runtime(const struct nod_runtime_config *runtime,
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
	snprintf(req.bpffs_dir, sizeof(req.bpffs_dir), "%s", "/sys/fs/bpf/nodrop_bpf");
	if(runtime->lua_path && runtime->lua_path[0] != '\0') {
		req.policy.enabled = 1;
		req.policy.mtime_ns = runtime->lua_mtime_ns;
		snprintf(req.policy.path, sizeof(req.policy.path), "%s", runtime->lua_path);
	}

	if(ioctl(fd, NOD_IOCTL_NODROP_BPF_ENABLE, &req) != 0) {
		int saved = errno;
		fprintf(stderr, "failed to enable nodrop_bpf runtime: %s\n", strerror(saved));
		close(fd);
		return -saved;
	}
	g_nodrop_bpf_ctl_fd = fd;
	g_ingress_phase = NOD_INGRESS_OPEN;
	g_disable_ioctl_succeeded = false;
	return 0;
}

int start_nodrop_bpf_threadlet_recording(void)
{
	if(g_nodrop_bpf_ctl_fd < 0) {
		return -EINVAL;
	}
	if(ioctl(g_nodrop_bpf_ctl_fd, NOD_IOCTL_START_RECORDING) != 0) {
		int saved = errno;
		fprintf(stderr, "failed to start nodrop_bpf recording: %s\n", strerror(saved));
		return -saved;
	}
	return 0;
}

int open_nodrop_bpf_admission(struct nodrop_bpf *skel)
{
	int rc = set_admission(skel, NOD_BPF_ADMISSION_OPEN);

	if(rc != 0) {
		fprintf(stderr, "failed to open nodrop_bpf admission: %s\n", strerror(-rc));
		return rc;
	}
	g_ingress_phase = NOD_INGRESS_OPEN;
	return 0;
}

int quiesce_nodrop_bpf_ingress(struct nodrop_bpf *skel)
{
	int rc = 0;

	if(!skel) {
		return -EINVAL;
	}
	while(g_ingress_phase != NOD_INGRESS_SYS_EXIT_DETACHED) {
		switch(g_ingress_phase) {
		case NOD_INGRESS_OPEN:
			rc = set_admission(skel, NOD_BPF_ADMISSION_CLOSED);
			if(rc != 0) {
				return rc;
			}
			g_ingress_phase = NOD_INGRESS_ADMISSION_CLOSED;
			fprintf(stderr, "nodrop-bpf-drain=admission-closed\n");
			break;
		case NOD_INGRESS_ADMISSION_CLOSED:
			rc = wait_enter_critical_zero(skel);
			if(rc != 0) {
				return rc;
			}
			g_ingress_phase = NOD_INGRESS_ENTER_CRITICAL_ZERO;
			fprintf(stderr, "nodrop-bpf-drain=enter-critical-zero\n");
			break;
		case NOD_INGRESS_ENTER_CRITICAL_ZERO:
			if(skel->links.handle_sys_enter) {
				struct bpf_link *link = skel->links.handle_sys_enter;

				skel->links.handle_sys_enter = NULL;
				rc = bpf_link__destroy(link);
				if(rc != 0) {
					return rc;
				}
			}
			g_ingress_phase = NOD_INGRESS_SYS_ENTER_DETACHED;
			fprintf(stderr, "nodrop-bpf-drain=sys-enter-detached\n");
			break;
		case NOD_INGRESS_SYS_ENTER_DETACHED:
			rc = wait_armed_tids_empty(skel);
			if(rc != 0) {
				return rc;
			}
			g_ingress_phase = NOD_INGRESS_ARMED_EMPTY;
			break;
		case NOD_INGRESS_ARMED_EMPTY:
			if(skel->links.handle_sys_exit) {
				struct bpf_link *link = skel->links.handle_sys_exit;

				skel->links.handle_sys_exit = NULL;
				rc = bpf_link__destroy(link);
				if(rc != 0) {
					return rc;
				}
			}
			g_ingress_phase = NOD_INGRESS_SYS_EXIT_DETACHED;
			fprintf(stderr, "nodrop-bpf-drain=sys-exit-detached\n");
			break;
		case NOD_INGRESS_SYS_EXIT_DETACHED:
			break;
		}
	}
	return 0;
}

int stop_nodrop_bpf_threadlet_recording(void)
{
	int rc;

	if(g_nodrop_bpf_ctl_fd < 0) {
		return -EBADF;
	}
	rc = stop_recording_with_resume(g_nodrop_bpf_ctl_fd);
	if(rc != 0) {
		return rc;
	}
	fprintf(stderr, "nodrop-bpf-drain=kernel-stop-complete\n");
	return 0;
}

int report_nodrop_bpf_threadlet_final_status(struct nodrop_bpf_status *out)
{
	struct nodrop_bpf_status status = {};

	if(g_nodrop_bpf_ctl_fd < 0) {
		return -EINVAL;
	}
	if(ioctl(g_nodrop_bpf_ctl_fd, NOD_IOCTL_NODROP_BPF_QUERY, &status) != 0) {
		return -errno;
	}
	fprintf(stderr,
		"nodrop-final threadlet seen=%llu emitted=%llu dropped=%llu "
		"dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu filtered=%llu "
		"active_threads=%u invariant_violation=%u last_error_code=%d\n",
		(unsigned long long)status.seen,
		(unsigned long long)status.emitted,
		(unsigned long long)status.dropped_total,
		(unsigned long long)status.dropped_ring_full,
		(unsigned long long)status.dropped_not_ready,
		(unsigned long long)status.skipped,
		(unsigned long long)status.filtered,
		status.threadlet_active_threads,
		status.invariant_violation,
		(int)status.last_error_code);
	if(out) {
		*out = status;
	}
	return 0;
}

int disable_nodrop_bpf_threadlet_runtime(struct nodrop_bpf_status *out)
{
	struct nodrop_bpf_status status = {};
	int fd;

	if(g_nodrop_bpf_ctl_fd < 0) {
		return -EBADF;
	}
	if(!g_disable_ioctl_succeeded) {
		if(ioctl(g_nodrop_bpf_ctl_fd, NOD_IOCTL_NODROP_BPF_DISABLE) != 0) {
			return -errno;
		}
		g_disable_ioctl_succeeded = true;
	}
	if(ioctl(g_nodrop_bpf_ctl_fd, NOD_IOCTL_NODROP_BPF_QUERY, &status) != 0) {
		return -errno;
	}
	if(status.enabled != 0 || status.runtime_state != NODROP_BPF_RUNTIME_DISABLED ||
	   status.nodrop_bpf_gate != 0 || status.active_threads != 0 ||
	   status.threadlet_active_threads != 0) {
		return -EAGAIN;
	}
	if(out) {
		*out = status;
	}
	fd = g_nodrop_bpf_ctl_fd;
	g_nodrop_bpf_ctl_fd = -1;
	(void)close(fd);
	fprintf(stderr, "nodrop-bpf-drain=runtime-disabled\n");
	return 0;
}
