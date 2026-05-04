// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "monitor_compat.h"
#include "nodrop.skel.h"
#include "../kernel/event_fillers.h"
#include "../../include/ioctl.h"
#include "../common/shared_defs.h"
#include "../lkm/threadlet_relay_abi.h"
#include "../lkm/hybrid_abi.h"

#define NOD_DEFAULT_STORE_PATH "/tmp/nodrop_bpf"
#define NOD_PROTECTED_SET_MAX NOD_BPF_PROTECTED_SET_MAX
#define NOD_THREAD_FINAL_DRAIN_MAX_ROUNDS 64
#define NOD_DEFAULT_THREAD_SYNC_INTERVAL_MS 100U
#define NOD_DEFAULT_THREAD_RING_SIZE_MB (NOD_BPF_THREAD_RINGBUF_BYTES >> 20)
#define NOD_MAX_THREAD_RING_SIZE_MB 1024U

static volatile sig_atomic_t g_stop;
static int g_hybrid_relay_fd = -1;
static int g_hybrid_ctl_fd = -1;
static uint64_t g_hybrid_relay_cb_seen = 0;
static uint64_t g_hybrid_relay_submit_ok = 0;
static uint64_t g_hybrid_relay_submit_fail = 0;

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

#define NOD_TAIL_BIND(filler_id, enter_name, exit_name) \
	{ NOD_BPF_FILLER_##filler_id, enter_name, exit_name }

static const struct nod_tail_filler_binding nod_tail_filler_bindings[] = {
	NOD_TAIL_BIND(proc_startupdate, "tail_enter_proc_startupdate", "tail_exit_proc_startupdate"),
	NOD_TAIL_BIND(sys_accept4_x, "tail_enter_sys_accept4_x", "tail_exit_sys_accept4_x"),
	NOD_TAIL_BIND(sys_accept_x, "tail_enter_sys_accept_x", "tail_exit_sys_accept_x"),
	NOD_TAIL_BIND(sys_access_x, "tail_enter_sys_access_x", "tail_exit_sys_access_x"),
	NOD_TAIL_BIND(sys_autofill, "tail_enter_sys_autofill", "tail_exit_sys_autofill"),
	NOD_TAIL_BIND(sys_bpf_x, "tail_enter_sys_bpf_x", "tail_exit_sys_bpf_x"),
	NOD_TAIL_BIND(sys_brk_x, "tail_enter_sys_brk_x", "tail_exit_sys_brk_x"),
	NOD_TAIL_BIND(sys_chmod_x, "tail_enter_sys_chmod_x", "tail_exit_sys_chmod_x"),
	NOD_TAIL_BIND(sys_chown_x, "tail_enter_sys_chown_x", "tail_exit_sys_chown_x"),
	NOD_TAIL_BIND(sys_close_x, "tail_enter_sys_close_x", "tail_exit_sys_close_x"),
	NOD_TAIL_BIND(sys_connect_x, "tail_enter_sys_connect_x", "tail_exit_sys_connect_x"),
	NOD_TAIL_BIND(sys_copy_file_range_x, "tail_enter_sys_copy_file_range_x", "tail_exit_sys_copy_file_range_x"),
	NOD_TAIL_BIND(sys_creat_x, "tail_enter_sys_creat_x", "tail_exit_sys_creat_x"),
	NOD_TAIL_BIND(sys_dup_x, "tail_enter_sys_dup_x", "tail_exit_sys_dup_x"),
	NOD_TAIL_BIND(sys_empty, "tail_enter_sys_empty", "tail_exit_sys_empty"),
	NOD_TAIL_BIND(sys_epoll_create_x, "tail_enter_sys_epoll_create_x", "tail_exit_sys_epoll_create_x"),
	NOD_TAIL_BIND(sys_epoll_wait_x, "tail_enter_sys_epoll_wait_x", "tail_exit_sys_epoll_wait_x"),
	NOD_TAIL_BIND(sys_eventfd_x, "tail_enter_sys_eventfd_x", "tail_exit_sys_eventfd_x"),
	NOD_TAIL_BIND(sys_fchdir_x, "tail_enter_sys_fchdir_x", "tail_exit_sys_fchdir_x"),
	NOD_TAIL_BIND(sys_fchmod_x, "tail_enter_sys_fchmod_x", "tail_exit_sys_fchmod_x"),
	NOD_TAIL_BIND(sys_fchmodat_x, "tail_enter_sys_fchmodat_x", "tail_exit_sys_fchmodat_x"),
	NOD_TAIL_BIND(sys_fchown_x, "tail_enter_sys_fchown_x", "tail_exit_sys_fchown_x"),
	NOD_TAIL_BIND(sys_fchownat_x, "tail_enter_sys_fchownat_x", "tail_exit_sys_fchownat_x"),
	NOD_TAIL_BIND(sys_fcntl_x, "tail_enter_sys_fcntl_x", "tail_exit_sys_fcntl_x"),
	NOD_TAIL_BIND(sys_flock_x, "tail_enter_sys_flock_x", "tail_exit_sys_flock_x"),
	NOD_TAIL_BIND(sys_fstat_x, "tail_enter_sys_fstat_x", "tail_exit_sys_fstat_x"),
	NOD_TAIL_BIND(sys_futex_x, "tail_enter_sys_futex_x", "tail_exit_sys_futex_x"),
	NOD_TAIL_BIND(sys_getcwd_x, "tail_enter_sys_getcwd_x", "tail_exit_sys_getcwd_x"),
	NOD_TAIL_BIND(sys_getdents64_x, "tail_enter_sys_getdents64_x", "tail_exit_sys_getdents64_x"),
	NOD_TAIL_BIND(sys_getdents_x, "tail_enter_sys_getdents_x", "tail_exit_sys_getdents_x"),
	NOD_TAIL_BIND(sys_getresuid_and_gid_x, "tail_enter_sys_getresuid_and_gid_x", "tail_exit_sys_getresuid_and_gid_x"),
	NOD_TAIL_BIND(sys_getrlimit_x, "tail_enter_sys_getrlimit_x", "tail_exit_sys_getrlimit_x"),
	NOD_TAIL_BIND(sys_getsockopt_x, "tail_enter_sys_getsockopt_x", "tail_exit_sys_getsockopt_x"),
	NOD_TAIL_BIND(sys_inotify_init1_x, "tail_enter_sys_inotify_init1_x", "tail_exit_sys_inotify_init1_x"),
	NOD_TAIL_BIND(sys_inotify_init_x, "tail_enter_sys_inotify_init_x", "tail_exit_sys_inotify_init_x"),
	NOD_TAIL_BIND(sys_ioctl_x, "tail_enter_sys_ioctl_x", "tail_exit_sys_ioctl_x"),
	NOD_TAIL_BIND(sys_kill_x, "tail_enter_sys_kill_x", "tail_exit_sys_kill_x"),
	NOD_TAIL_BIND(sys_lchown_x, "tail_enter_sys_lchown_x", "tail_exit_sys_lchown_x"),
	NOD_TAIL_BIND(sys_linkat_x, "tail_enter_sys_linkat_x", "tail_exit_sys_linkat_x"),
	NOD_TAIL_BIND(sys_listen_x, "tail_enter_sys_listen_x", "tail_exit_sys_listen_x"),
	NOD_TAIL_BIND(sys_lseek_x, "tail_enter_sys_lseek_x", "tail_exit_sys_lseek_x"),
	NOD_TAIL_BIND(sys_mkdir_x, "tail_enter_sys_mkdir_x", "tail_exit_sys_mkdir_x"),
	NOD_TAIL_BIND(sys_mkdirat_x, "tail_enter_sys_mkdirat_x", "tail_exit_sys_mkdirat_x"),
	NOD_TAIL_BIND(sys_mknod_x, "tail_enter_sys_mknod_x", "tail_exit_sys_mknod_x"),
	NOD_TAIL_BIND(sys_mknodat_x, "tail_enter_sys_mknodat_x", "tail_exit_sys_mknodat_x"),
	NOD_TAIL_BIND(sys_mmap2_x, "tail_enter_sys_mmap2_x", "tail_exit_sys_mmap2_x"),
	NOD_TAIL_BIND(sys_mmap_x, "tail_enter_sys_mmap_x", "tail_exit_sys_mmap_x"),
	NOD_TAIL_BIND(sys_mount_x, "tail_enter_sys_mount_x", "tail_exit_sys_mount_x"),
	NOD_TAIL_BIND(sys_mprotect_x, "tail_enter_sys_mprotect_x", "tail_exit_sys_mprotect_x"),
	NOD_TAIL_BIND(sys_munmap_x, "tail_enter_sys_munmap_x", "tail_exit_sys_munmap_x"),
	NOD_TAIL_BIND(sys_nanosleep_x, "tail_enter_sys_nanosleep_x", "tail_exit_sys_nanosleep_x"),
	NOD_TAIL_BIND(sys_newfstatat_x, "tail_enter_sys_newfstatat_x", "tail_exit_sys_newfstatat_x"),
	NOD_TAIL_BIND(sys_open_x, "tail_enter_sys_open_x", "tail_exit_sys_open_x"),
	NOD_TAIL_BIND(sys_openat2_x, "tail_enter_sys_openat2_x", "tail_exit_sys_openat2_x"),
	NOD_TAIL_BIND(sys_openat_x, "tail_enter_sys_openat_x", "tail_exit_sys_openat_x"),
	NOD_TAIL_BIND(sys_pipe_x, "tail_enter_sys_pipe_x", "tail_exit_sys_pipe_x"),
	NOD_TAIL_BIND(sys_poll_x, "tail_enter_sys_poll_x", "tail_exit_sys_poll_x"),
	NOD_TAIL_BIND(sys_ppoll_x, "tail_enter_sys_ppoll_x", "tail_exit_sys_ppoll_x"),
	NOD_TAIL_BIND(sys_pread64_x, "tail_enter_sys_pread64_x", "tail_exit_sys_pread64_x"),
	NOD_TAIL_BIND(sys_preadv_x, "tail_enter_sys_preadv_x", "tail_exit_sys_preadv_x"),
	NOD_TAIL_BIND(sys_prlimit_x, "tail_enter_sys_prlimit_x", "tail_exit_sys_prlimit_x"),
	NOD_TAIL_BIND(sys_process_vm_readv_x, "tail_enter_sys_process_vm_readv_x", "tail_exit_sys_process_vm_readv_x"),
	NOD_TAIL_BIND(sys_process_vm_writev_x, "tail_enter_sys_process_vm_writev_x", "tail_exit_sys_process_vm_writev_x"),
	NOD_TAIL_BIND(sys_ptrace_x, "tail_enter_sys_ptrace_x", "tail_exit_sys_ptrace_x"),
	NOD_TAIL_BIND(sys_pwrite64_x, "tail_enter_sys_pwrite64_x", "tail_exit_sys_pwrite64_x"),
	NOD_TAIL_BIND(sys_pwritev_x, "tail_enter_sys_pwritev_x", "tail_exit_sys_pwritev_x"),
	NOD_TAIL_BIND(sys_quotactl_x, "tail_enter_sys_quotactl_x", "tail_exit_sys_quotactl_x"),
	NOD_TAIL_BIND(sys_read_x, "tail_enter_sys_read_x", "tail_exit_sys_read_x"),
	NOD_TAIL_BIND(sys_readv_x, "tail_enter_sys_readv_x", "tail_exit_sys_readv_x"),
	NOD_TAIL_BIND(sys_recv_x, "tail_enter_sys_recv_x", "tail_exit_sys_recv_x"),
	NOD_TAIL_BIND(sys_recvfrom_x, "tail_enter_sys_recvfrom_x", "tail_exit_sys_recvfrom_x"),
	NOD_TAIL_BIND(sys_recvmmsg_x, "tail_enter_sys_recvmmsg_x", "tail_exit_sys_recvmmsg_x"),
	NOD_TAIL_BIND(sys_recvmsg_x, "tail_enter_sys_recvmsg_x", "tail_exit_sys_recvmsg_x"),
	NOD_TAIL_BIND(sys_renameat2_x, "tail_enter_sys_renameat2_x", "tail_exit_sys_renameat2_x"),
	NOD_TAIL_BIND(sys_renameat_x, "tail_enter_sys_renameat_x", "tail_exit_sys_renameat_x"),
	NOD_TAIL_BIND(sys_seccomp_x, "tail_enter_sys_seccomp_x", "tail_exit_sys_seccomp_x"),
	NOD_TAIL_BIND(sys_semctl_x, "tail_enter_sys_semctl_x", "tail_exit_sys_semctl_x"),
	NOD_TAIL_BIND(sys_semget_x, "tail_enter_sys_semget_x", "tail_exit_sys_semget_x"),
	NOD_TAIL_BIND(sys_semop_x, "tail_enter_sys_semop_x", "tail_exit_sys_semop_x"),
	NOD_TAIL_BIND(sys_send_x, "tail_enter_sys_send_x", "tail_exit_sys_send_x"),
	NOD_TAIL_BIND(sys_sendfile_x, "tail_enter_sys_sendfile_x", "tail_exit_sys_sendfile_x"),
	NOD_TAIL_BIND(sys_sendmmsg_x, "tail_enter_sys_sendmmsg_x", "tail_exit_sys_sendmmsg_x"),
	NOD_TAIL_BIND(sys_sendmsg_x, "tail_enter_sys_sendmsg_x", "tail_exit_sys_sendmsg_x"),
	NOD_TAIL_BIND(sys_sendto_x, "tail_enter_sys_sendto_x", "tail_exit_sys_sendto_x"),
	NOD_TAIL_BIND(sys_setgid_x, "tail_enter_sys_setgid_x", "tail_exit_sys_setgid_x"),
	NOD_TAIL_BIND(sys_setns_x, "tail_enter_sys_setns_x", "tail_exit_sys_setns_x"),
	NOD_TAIL_BIND(sys_setpgid_x, "tail_enter_sys_setpgid_x", "tail_exit_sys_setpgid_x"),
	NOD_TAIL_BIND(sys_setresgid_x, "tail_enter_sys_setresgid_x", "tail_exit_sys_setresgid_x"),
	NOD_TAIL_BIND(sys_setresuid_x, "tail_enter_sys_setresuid_x", "tail_exit_sys_setresuid_x"),
	NOD_TAIL_BIND(sys_setrlimit_x, "tail_enter_sys_setrlimit_x", "tail_exit_sys_setrlimit_x"),
	NOD_TAIL_BIND(sys_setsockopt_x, "tail_enter_sys_setsockopt_x", "tail_exit_sys_setsockopt_x"),
	NOD_TAIL_BIND(sys_setuid_x, "tail_enter_sys_setuid_x", "tail_exit_sys_setuid_x"),
	NOD_TAIL_BIND(sys_shutdown_x, "tail_enter_sys_shutdown_x", "tail_exit_sys_shutdown_x"),
	NOD_TAIL_BIND(sys_signalfd_x, "tail_enter_sys_signalfd_x", "tail_exit_sys_signalfd_x"),
	NOD_TAIL_BIND(sys_single_x, "tail_enter_sys_single_x", "tail_exit_sys_single_x"),
	NOD_TAIL_BIND(sys_socket_bind_x, "tail_enter_sys_socket_bind_x", "tail_exit_sys_socket_bind_x"),
	NOD_TAIL_BIND(sys_socket_x, "tail_enter_sys_socket_x", "tail_exit_sys_socket_x"),
	NOD_TAIL_BIND(sys_socketpair_x, "tail_enter_sys_socketpair_x", "tail_exit_sys_socketpair_x"),
	NOD_TAIL_BIND(sys_splice_x, "tail_enter_sys_splice_x", "tail_exit_sys_splice_x"),
	NOD_TAIL_BIND(sys_symlinkat_x, "tail_enter_sys_symlinkat_x", "tail_exit_sys_symlinkat_x"),
	NOD_TAIL_BIND(sys_tgkill_x, "tail_enter_sys_tgkill_x", "tail_exit_sys_tgkill_x"),
	NOD_TAIL_BIND(sys_timerfd_create_x, "tail_enter_sys_timerfd_create_x", "tail_exit_sys_timerfd_create_x"),
	NOD_TAIL_BIND(sys_tkill_x, "tail_enter_sys_tkill_x", "tail_exit_sys_tkill_x"),
	NOD_TAIL_BIND(sys_umount_x, "tail_enter_sys_umount_x", "tail_exit_sys_umount_x"),
	NOD_TAIL_BIND(sys_umount2_x, "tail_enter_sys_umount2_x", "tail_exit_sys_umount2_x"),
	NOD_TAIL_BIND(sys_unlinkat_x, "tail_enter_sys_unlinkat_x", "tail_exit_sys_unlinkat_x"),
	NOD_TAIL_BIND(sys_unshare_x, "tail_enter_sys_unshare_x", "tail_exit_sys_unshare_x"),
	NOD_TAIL_BIND(sys_write_x, "tail_enter_sys_write_x", "tail_exit_sys_write_x"),
	NOD_TAIL_BIND(sys_writev_x, "tail_enter_sys_writev_x", "tail_exit_sys_writev_x"),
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
};

struct nod_runtime_config {
	bool live;
	bool self_only;
	bool pid_set;
	bool tid_set;
	bool uid_set;
	uint32_t pid;
	uint32_t tid;
	uint32_t uid;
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
	uint32_t hybrid_threadlet_full_enable;
	bool hybrid_relay_only;
	uint32_t thread_window_ms;
	uint32_t thread_sync_interval_ms;
	uint32_t thread_ring_size_mb;
	uint32_t duration_sec;
	uint32_t stats_interval_sec;
	enum nod_monitor_output_format format;
	enum nod_monitor_data_format data_format;
	const char *output_path;
	const char *stats_file_path;
	const char *hybrid_relay_ioctl_path;
};

struct nod_tid_file_entry {
	uint32_t tid;
	FILE *out;
	char path[PATH_MAX];
};

struct nod_event_sink {
	char output_dir[PATH_MAX];
	FILE *fallback_out;
	enum nod_monitor_output_format format;
	struct nod_tid_file_entry *tid_files;
	size_t tid_file_count;
	size_t tid_file_cap;
	pthread_mutex_t lock;
	bool lock_initialized;
};

struct nod_thread_channel {
	uint32_t tid;
	uint32_t channel_id;
	int ring_fd;
	struct ring_buffer *rb;
	pthread_t worker;
	bool worker_started;
	volatile sig_atomic_t stop;
	struct nod_event_sink *sink;
};

struct nod_thread_isolation_ctx {
	struct nod_thread_channel **channels;
	size_t count;
	size_t capacity;
	int thread_rings_fd;
	int tid_channel_fd;
	int thread_state_fd;
	uint64_t attach_ok;
	uint64_t attach_fail;
	uint32_t target_pid;
	uint32_t thread_ring_size_bytes;
	bool global_mode;
	bool global_tid_cap_warned;
};

struct nod_runtime_stats {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
	uint64_t dropped_ring_full;
	uint64_t dropped_not_ready;
	uint64_t skipped;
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
	uint64_t isolated;
	uint64_t drop_build_fail;
	uint64_t drop_submit_enospc;
	uint64_t drop_submit_not_ready;
	uint64_t drop_output_full;
	uint64_t fallback_exit_regs;
};

static int handle_event(void *ctx, void *data, size_t data_sz);
static int submit_hybrid_event_to_kmod(const void *data, size_t data_sz);
static int sync_thread_isolation_channels(struct nod_thread_isolation_ctx *ctx,
					  struct nod_event_sink *sink);
static void destroy_thread_isolation(struct nod_thread_isolation_ctx *ctx);
static int final_drain_thread_channel(struct nod_thread_channel *channel);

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

static int parse_data_format(const char *value, enum nod_monitor_data_format *out)
{
	if(!value || !out) {
		return -1;
	}
	if(strcmp(value, "text-plain") == 0) {
		*out = NOD_MONITOR_DATA_TEXT_PLAIN;
		return 0;
	}
	if(strcmp(value, "raw") == 0) {
		*out = NOD_MONITOR_DATA_RAW;
		return 0;
	}
	return -1;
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

static int resolve_output_dir(const char *output_hint, char *dir_buf, size_t dir_buf_sz)
{
	struct stat st = {};
	const char *slash;
	size_t len;

	if(!dir_buf || dir_buf_sz == 0) {
		return -1;
	}

	if(!output_hint || output_hint[0] == '\0') {
		if(snprintf(dir_buf, dir_buf_sz, "%s", NOD_DEFAULT_STORE_PATH) >= (int)dir_buf_sz) {
			return -1;
		}
		return 0;
	}

	len = strlen(output_hint);
	if((stat(output_hint, &st) == 0 && S_ISDIR(st.st_mode)) || output_hint[len - 1] == '/') {
		if(snprintf(dir_buf, dir_buf_sz, "%s", output_hint) >= (int)dir_buf_sz) {
			return -1;
		}
	} else {
		slash = strrchr(output_hint, '/');
		if(!slash) {
			if(snprintf(dir_buf, dir_buf_sz, "%s", NOD_DEFAULT_STORE_PATH) >=
			   (int)dir_buf_sz) {
				return -1;
			}
		} else if(slash == output_hint) {
			if(snprintf(dir_buf, dir_buf_sz, "/") >= (int)dir_buf_sz) {
				return -1;
			}
		} else {
			size_t dir_len = (size_t)(slash - output_hint);
			if(dir_len + 1 > dir_buf_sz) {
				return -1;
			}
			memcpy(dir_buf, output_hint, dir_len);
			dir_buf[dir_len] = '\0';
		}
	}

	len = strlen(dir_buf);
	while(len > 1 && dir_buf[len - 1] == '/') {
		dir_buf[len - 1] = '\0';
		--len;
	}

	return 0;
}

static int init_event_sink(struct nod_event_sink *sink,
			   enum nod_monitor_output_format format,
			   const char *output_hint)
{
	if(!sink) {
		return -1;
	}

	memset(sink, 0, sizeof(*sink));
	sink->fallback_out = stdout;
	sink->format = format;

	if(resolve_output_dir(output_hint, sink->output_dir, sizeof(sink->output_dir)) != 0) {
		return -1;
	}
	if(ensure_store_dir(sink->output_dir) != 0) {
		return -1;
	}
	if(pthread_mutex_init(&sink->lock, NULL) != 0) {
		return -1;
	}
	sink->lock_initialized = true;
	return 0;
}

static void destroy_event_sink(struct nod_event_sink *sink)
{
	if(!sink) {
		return;
	}
	for(size_t i = 0; i < sink->tid_file_count; ++i) {
		if(sink->tid_files[i].out) {
			fclose(sink->tid_files[i].out);
			sink->tid_files[i].out = NULL;
		}
	}
	free(sink->tid_files);
	sink->tid_files = NULL;
	sink->tid_file_count = 0;
	sink->tid_file_cap = 0;
	if(sink->lock_initialized) {
		(void)pthread_mutex_destroy(&sink->lock);
		sink->lock_initialized = false;
	}
}

static FILE *get_event_output_for_tid(struct nod_event_sink *sink, uint32_t tid)
{
	struct timeval tv = {};
	long long ts_us;
	struct nod_tid_file_entry *new_arr;
	FILE *fp;

	if(!sink || tid == 0) {
		return sink ? sink->fallback_out : stdout;
	}

	for(size_t i = 0; i < sink->tid_file_count; ++i) {
		if(sink->tid_files[i].tid == tid) {
			return sink->tid_files[i].out;
		}
	}

	if(sink->tid_file_count == sink->tid_file_cap) {
		size_t new_cap = sink->tid_file_cap ? sink->tid_file_cap * 2 : 64;
		new_arr = realloc(sink->tid_files, new_cap * sizeof(*new_arr));
		if(!new_arr) {
			return sink->fallback_out;
		}
		sink->tid_files = new_arr;
		sink->tid_file_cap = new_cap;
	}

	if(gettimeofday(&tv, NULL) != 0) {
		return sink->fallback_out;
	}
	ts_us = (long long)tv.tv_sec * 1000000LL + (long long)tv.tv_usec;
	if(snprintf(sink->tid_files[sink->tid_file_count].path,
		    sizeof(sink->tid_files[sink->tid_file_count].path),
		    "%s/%u-%lld.buf",
		    sink->output_dir,
		    tid,
		    ts_us) >= (int)sizeof(sink->tid_files[sink->tid_file_count].path)) {
		return sink->fallback_out;
	}

	fp = fopen(sink->tid_files[sink->tid_file_count].path, "w");
	if(!fp) {
		return sink->fallback_out;
	}

	sink->tid_files[sink->tid_file_count].tid = tid;
	sink->tid_files[sink->tid_file_count].out = fp;
	fprintf(stderr,
		"event output (tid=%u): %s\n",
		tid,
		sink->tid_files[sink->tid_file_count].path);
	sink->tid_file_count += 1;
	return fp;
}

static void *thread_channel_worker_main(void *arg)
{
	struct nod_thread_channel *channel = arg;
	int err;

	while(!g_stop && !channel->stop) {
		err = ring_buffer__poll(channel->rb, 100);
		if(err == -EINTR) {
			continue;
		}
		if(err < 0) {
			fprintf(stderr,
				"thread ring poll failed (tid=%u): %d\n",
				channel->tid,
				err);
			break;
		}
	}
	return NULL;
}

static int ensure_thread_channel_capacity(struct nod_thread_isolation_ctx *ctx, size_t needed)
{
	size_t new_capacity;
	struct nod_thread_channel **new_channels;

	if(ctx->capacity >= needed) {
		return 0;
	}

	new_capacity = ctx->capacity ? ctx->capacity : 16;
	while(new_capacity < needed) {
		if(new_capacity > SIZE_MAX / 2) {
			return -1;
		}
		new_capacity *= 2;
	}

	new_channels = realloc(ctx->channels, new_capacity * sizeof(*new_channels));
	if(!new_channels) {
		return -1;
	}

	for(size_t i = ctx->capacity; i < new_capacity; ++i) {
		new_channels[i] = NULL;
	}
	ctx->channels = new_channels;
	ctx->capacity = new_capacity;
	return 0;
}

static ssize_t find_thread_channel_index(const struct nod_thread_isolation_ctx *ctx, uint32_t tid)
{
	for(size_t i = 0; i < ctx->count; ++i) {
		if(ctx->channels[i] && ctx->channels[i]->tid == tid) {
			return (ssize_t)i;
		}
	}
	return -1;
}

static uint64_t monotonic_now_ns(void)
{
	struct timespec ts = {};

	if(clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0;
	}
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void upsert_thread_binding(struct nod_thread_isolation_ctx *ctx,
				  uint32_t tid,
				  uint32_t channel_id,
				  unsigned int state,
				  int last_err,
				  uint64_t attach_ts_ns,
				  uint64_t last_seen_ts_ns)
{
	struct nod_bpf_thread_state_info info = {};

	if(ctx->tid_channel_fd >= 0 && channel_id != NOD_BPF_CHANNEL_UNBOUND) {
		(void)bpf_map_update_elem(ctx->tid_channel_fd, &tid, &channel_id, BPF_ANY);
	}

	if(ctx->thread_state_fd < 0) {
		return;
	}

	info.state = state;
	info.last_err = last_err;
	info.attach_ts_ns = attach_ts_ns;
	info.last_seen_ts_ns = last_seen_ts_ns;
	(void)bpf_map_update_elem(ctx->thread_state_fd, &tid, &info, BPF_ANY);
}

static int create_thread_channel(struct nod_thread_isolation_ctx *ctx,
				 uint32_t tid,
				 struct nod_event_sink *sink)
{
	struct nod_thread_channel *channel;
	int thread_err;
	int ring_fd = -1;
	struct ring_buffer *rb = NULL;
	uint64_t attach_ts_ns = monotonic_now_ns();
	uint32_t channel_id = tid;

	if(ensure_thread_channel_capacity(ctx, ctx->count + 1) != 0) {
		return -1;
	}

	upsert_thread_binding(ctx,
			      tid,
			      channel_id,
			      NOD_BPF_THREAD_STATE_READY,
			      0,
			      attach_ts_ns,
			      0);

	channel = calloc(1, sizeof(*channel));
	if(!channel) {
		upsert_thread_binding(ctx,
			      tid,
			      channel_id,
			      NOD_BPF_THREAD_STATE_FAILED,
			      -ENOMEM,
			      attach_ts_ns,
			      0);
		ctx->attach_fail += 1;
		return -1;
	}
	channel->ring_fd = -1;
	channel->channel_id = channel_id;

	ring_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF,
				 "nod_thr_ring",
				 0,
				 0,
				 ctx->thread_ring_size_bytes,
				 NULL);
	if(ring_fd < 0) {
		fprintf(stderr,
			"failed to create inner ring for tid=%u: %s\n",
			tid,
			strerror(errno));
		upsert_thread_binding(ctx,
			      tid,
			      channel_id,
			      NOD_BPF_THREAD_STATE_FAILED,
			      -errno,
			      attach_ts_ns,
			      0);
		ctx->attach_fail += 1;
		free(channel);
		return -1;
	}

	if(bpf_map_update_elem(ctx->thread_rings_fd, &tid, &ring_fd, BPF_ANY) != 0) {
		fprintf(stderr,
			"failed to bind tid=%u to thread_rings: %s\n",
			tid,
			strerror(errno));
		upsert_thread_binding(ctx,
			      tid,
			      channel_id,
			      NOD_BPF_THREAD_STATE_FAILED,
			      -errno,
			      attach_ts_ns,
			      0);
		ctx->attach_fail += 1;
		close(ring_fd);
		free(channel);
		return -1;
	}

	rb = ring_buffer__new(ring_fd, handle_event, sink, NULL);
	if(!rb) {
		fprintf(stderr,
			"failed to create ring reader for tid=%u: %s\n",
			tid,
			strerror(errno));
		(void)bpf_map_delete_elem(ctx->thread_rings_fd, &tid);
		upsert_thread_binding(ctx,
			      tid,
			      channel_id,
			      NOD_BPF_THREAD_STATE_FAILED,
			      -errno,
			      attach_ts_ns,
			      0);
		ctx->attach_fail += 1;
		close(ring_fd);
		free(channel);
		return -1;
	}
	channel->tid = tid;
	channel->ring_fd = ring_fd;
	channel->rb = rb;
	channel->sink = sink;

	thread_err = pthread_create(&channel->worker, NULL, thread_channel_worker_main, channel);
	if(thread_err != 0) {
		fprintf(stderr,
			"failed to start worker for tid=%u: %s\n",
			tid,
			strerror(thread_err));
		ring_buffer__free(rb);
		(void)bpf_map_delete_elem(ctx->thread_rings_fd, &tid);
		upsert_thread_binding(ctx,
			      tid,
			      channel_id,
			      NOD_BPF_THREAD_STATE_FAILED,
			      -thread_err,
			      attach_ts_ns,
			      0);
		ctx->attach_fail += 1;
		close(ring_fd);
		free(channel);
		return -1;
	}

	channel->worker_started = true;
	upsert_thread_binding(ctx,
			      tid,
			      channel_id,
			      NOD_BPF_THREAD_STATE_ACTIVE,
			      0,
			      attach_ts_ns,
			      0);
	ctx->attach_ok += 1;
	ctx->channels[ctx->count] = channel;
	ctx->count += 1;
	return 0;
}

static int final_drain_thread_channel(struct nod_thread_channel *channel)
{
	int total = 0;

	if(!channel || !channel->rb) {
		return 0;
	}

	for(int i = 0; i < NOD_THREAD_FINAL_DRAIN_MAX_ROUNDS; ++i) {
		int rc = ring_buffer__poll(channel->rb, 0);

		if(rc == -EINTR) {
			continue;
		}
		if(rc < 0) {
			fprintf(stderr,
				"final drain failed for tid=%u: %d\n",
				channel->tid,
				rc);
			break;
		}
		if(rc == 0) {
			break;
		}
		total += rc;
	}
	return total;
}

static void remove_thread_channel_at(struct nod_thread_isolation_ctx *ctx, size_t idx)
{
	struct nod_thread_channel **channel;
	uint32_t tid;
	int drained = 0;

	if(idx >= ctx->count) {
		return;
	}

	channel = &ctx->channels[idx];
	if(!*channel) {
		if(idx + 1 < ctx->count) {
			ctx->channels[idx] = ctx->channels[ctx->count - 1];
		}
		ctx->channels[ctx->count - 1] = NULL;
		ctx->count -= 1;
		return;
	}

	tid = (*channel)->tid;
	upsert_thread_binding(ctx,
			      tid,
			      (*channel)->channel_id,
			      NOD_BPF_THREAD_STATE_STOPPING,
			      0,
			      monotonic_now_ns(),
			      monotonic_now_ns());
	(*channel)->stop = 1;
	if((*channel)->worker_started) {
		(void)pthread_join((*channel)->worker, NULL);
	}
	drained = final_drain_thread_channel(*channel);
	if(drained > 0) {
		fprintf(stderr,
			"thread-exit final monitor drain tid=%u events=%d\n",
			tid,
			drained);
	}
	ring_buffer__free((*channel)->rb);
	if(ctx->thread_rings_fd >= 0 && tid != 0) {
		(void)bpf_map_delete_elem(ctx->thread_rings_fd, &tid);
	}
	if(ctx->tid_channel_fd >= 0 && tid != 0) {
		(void)bpf_map_delete_elem(ctx->tid_channel_fd, &tid);
	}
	if(ctx->thread_state_fd >= 0 && tid != 0) {
		(void)bpf_map_delete_elem(ctx->thread_state_fd, &tid);
	}
	if((*channel)->ring_fd >= 0) {
		close((*channel)->ring_fd);
	}
	free(*channel);
	*channel = NULL;

	if(idx + 1 < ctx->count) {
		ctx->channels[idx] = ctx->channels[ctx->count - 1];
	}
	ctx->channels[ctx->count - 1] = NULL;
	ctx->count -= 1;
}

static int list_process_tids(uint32_t pid, uint32_t *tids, size_t cap, size_t *out_count)
{
	char task_dir[64];
	DIR *dir;
	struct dirent *entry;

	*out_count = 0;

	if(snprintf(task_dir, sizeof(task_dir), "/proc/%u/task", pid) >= (int)sizeof(task_dir)) {
		return -1;
	}

	dir = opendir(task_dir);
	if(!dir) {
		if(errno == ENOENT || errno == ESRCH) {
			return 1;
		}
		fprintf(stderr, "failed to open %s: %s\n", task_dir, strerror(errno));
		return -1;
	}

	while((entry = readdir(dir)) != NULL) {
		unsigned long parsed_tid;
		char *endptr = NULL;

		if(entry->d_name[0] == '.') {
			continue;
		}

		errno = 0;
		parsed_tid = strtoul(entry->d_name, &endptr, 10);
		if(errno != 0 || endptr == entry->d_name || *endptr != '\0' || parsed_tid == 0 ||
		   parsed_tid > UINT32_MAX) {
			continue;
		}
		if(*out_count >= cap) {
			closedir(dir);
			fprintf(stderr,
				"thread count exceeds capacity for pid=%u (cap=%zu)\n",
				pid,
				cap);
			return -1;
		}
		tids[*out_count] = (uint32_t)parsed_tid;
		*out_count += 1;
	}

	closedir(dir);
	return 0;
}

static int list_all_tids(uint32_t *tids, size_t cap, size_t *out_count, bool *truncated)
{
	DIR *proc_dir;
	struct dirent *proc_entry;

	if(!tids || !out_count || !truncated) {
		return -1;
	}

	*out_count = 0;
	*truncated = false;

	proc_dir = opendir("/proc");
	if(!proc_dir) {
		fprintf(stderr, "failed to open /proc: %s\n", strerror(errno));
		return -1;
	}

	while((proc_entry = readdir(proc_dir)) != NULL) {
		unsigned long parsed_pid;
		char *pid_endptr = NULL;
		char task_dir[64];
		DIR *task;
		struct dirent *task_entry;

		if(proc_entry->d_name[0] == '.') {
			continue;
		}

		errno = 0;
		parsed_pid = strtoul(proc_entry->d_name, &pid_endptr, 10);
		if(errno != 0 || pid_endptr == proc_entry->d_name || *pid_endptr != '\0' ||
		   parsed_pid == 0 || parsed_pid > UINT32_MAX) {
			continue;
		}

		if(snprintf(task_dir, sizeof(task_dir), "/proc/%lu/task", parsed_pid) >=
		   (int)sizeof(task_dir)) {
			continue;
		}

		task = opendir(task_dir);
		if(!task) {
			if(errno == ENOENT || errno == ESRCH || errno == EACCES || errno == EPERM) {
				continue;
			}
			fprintf(stderr, "failed to open %s: %s\n", task_dir, strerror(errno));
			closedir(proc_dir);
			return -1;
		}

		while((task_entry = readdir(task)) != NULL) {
			unsigned long parsed_tid;
			char *tid_endptr = NULL;

			if(task_entry->d_name[0] == '.') {
				continue;
			}

			errno = 0;
			parsed_tid = strtoul(task_entry->d_name, &tid_endptr, 10);
			if(errno != 0 || tid_endptr == task_entry->d_name || *tid_endptr != '\0' ||
			   parsed_tid == 0 || parsed_tid > UINT32_MAX) {
				continue;
			}
			if(*out_count >= cap) {
				*truncated = true;
				continue;
			}
			tids[*out_count] = (uint32_t)parsed_tid;
			*out_count += 1;
		}

		closedir(task);
	}

	closedir(proc_dir);
	return 0;
}

static bool tid_in_list(uint32_t tid, const uint32_t *tids, size_t count)
{
	for(size_t i = 0; i < count; ++i) {
		if(tids[i] == tid) {
			return true;
		}
	}
	return false;
}

static int sync_thread_isolation_channels(struct nod_thread_isolation_ctx *ctx,
					  struct nod_event_sink *sink)
{
	uint32_t *tids = NULL;
	size_t tid_count = 0;
	bool truncated = false;
	int rc;

	tids = calloc(NOD_BPF_MAX_THREAD_RING_MAPS, sizeof(*tids));
	if(!tids) {
		return -1;
	}

	if(ctx->global_mode) {
		rc = list_all_tids(tids,
				   NOD_BPF_MAX_THREAD_RING_MAPS,
				   &tid_count,
				   &truncated);
		if(truncated && !ctx->global_tid_cap_warned) {
			fprintf(stderr,
				"strict global isolation reached thread cap=%u, extra tids are ignored\n",
				NOD_BPF_MAX_THREAD_RING_MAPS);
			ctx->global_tid_cap_warned = true;
		}
	} else {
		rc = list_process_tids(ctx->target_pid,
				       tids,
				       NOD_BPF_MAX_THREAD_RING_MAPS,
				       &tid_count);
		if(rc == 1) {
			while(ctx->count > 0) {
				remove_thread_channel_at(ctx, ctx->count - 1);
			}
			free(tids);
			return 1;
		}
	}
	if(rc != 0) {
		free(tids);
		return -1;
	}

	for(size_t i = 0; i < tid_count; ++i) {
		uint32_t tid = tids[i];

		if(find_thread_channel_index(ctx, tid) >= 0) {
			continue;
		}
		if(create_thread_channel(ctx, tid, sink) != 0) {
			free(tids);
			return -1;
		}
	}

	for(size_t i = 0; i < ctx->count;) {
		if(!ctx->channels[i] || !tid_in_list(ctx->channels[i]->tid, tids, tid_count)) {
			remove_thread_channel_at(ctx, i);
			continue;
		}
		++i;
	}

	free(tids);
	return 0;
}

static int setup_strict_thread_isolation(struct nodrop_bpf *skel,
					 struct nod_thread_isolation_ctx *ctx,
					 uint32_t target_pid,
					 bool global_mode,
					 struct nod_event_sink *sink)
{
	int rc;

	memset(ctx, 0, sizeof(*ctx));
	ctx->thread_rings_fd = bpf_object__find_map_fd_by_name(skel->obj, "thread_rings");
	if(ctx->thread_rings_fd < 0) {
		fprintf(stderr, "failed to find thread_rings map\n");
		return -1;
	}
	ctx->tid_channel_fd = bpf_object__find_map_fd_by_name(skel->obj, "tid_channel_map");
	ctx->thread_state_fd = bpf_object__find_map_fd_by_name(skel->obj, "thread_state_map");
	if(ctx->tid_channel_fd < 0 || ctx->thread_state_fd < 0) {
		fprintf(stderr,
			"failed to find strict isolation control maps (tid_channel_fd=%d thread_state_fd=%d)\n",
			ctx->tid_channel_fd,
			ctx->thread_state_fd);
		return -1;
	}

	ctx->target_pid = target_pid;
	ctx->global_mode = global_mode;
	if(ctx->thread_ring_size_bytes == 0) {
		ctx->thread_ring_size_bytes = NOD_BPF_THREAD_RINGBUF_BYTES;
	}
	rc = sync_thread_isolation_channels(ctx, sink);
	if(rc == 1 && !ctx->global_mode) {
		fprintf(stderr, "target pid=%u exited before isolation setup\n", target_pid);
		return -1;
	}
	if(rc != 0) {
		return -1;
	}
	if(ctx->count == 0) {
		if(ctx->global_mode) {
			fprintf(stderr, "no threads discovered for global strict isolation\n");
		} else {
			fprintf(stderr, "no threads discovered under pid=%u\n", target_pid);
		}
		return -1;
	}

	if(ctx->global_mode) {
		fprintf(stderr,
			"strict thread isolation enabled globally (%zu thread channels)\n",
			ctx->count);
	} else {
		fprintf(stderr,
			"strict thread isolation enabled for pid=%u (%zu thread channels)\n",
			target_pid,
			ctx->count);
	}
	return 0;
}

static void destroy_thread_isolation(struct nod_thread_isolation_ctx *ctx)
{
	if(!ctx) {
		return;
	}

	while(ctx->count > 0) {
		remove_thread_channel_at(ctx, ctx->count - 1);
	}
	free(ctx->channels);
	ctx->channels = NULL;
	ctx->capacity = 0;
	ctx->thread_rings_fd = -1;
	ctx->tid_channel_fd = -1;
	ctx->thread_state_fd = -1;
	ctx->attach_ok = 0;
	ctx->attach_fail = 0;
	ctx->target_pid = 0;
	ctx->global_mode = false;
	ctx->global_tid_cap_warned = false;
}

static struct nod_filter_config resolve_filter_config(const struct nod_runtime_config *runtime)
{
	struct nod_filter_config config = {
		.pid = NOD_BPF_BOOTSTRAP_PID_UNSET,
		.tid = NOD_BPF_BOOTSTRAP_PID_UNSET,
		.uid = NOD_BPF_BOOTSTRAP_UID_UNSET,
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

static int setup_isolation_ring_channels(struct nodrop_bpf *skel,
					 struct ring_buffer **rb,
					 const struct nod_runtime_config *runtime,
					 struct nod_event_sink *sink)
{
	char map_name[32];
	int fd;
	int err;
	uint32_t channels = runtime->isolation_channels;

	if(!rb || !skel) {
		return -1;
	}
	*rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, sink, NULL);
	if(!*rb) {
		return -errno;
	}
	for(uint32_t ch = 1; ch < channels; ++ch) {
		if(snprintf(map_name, sizeof(map_name), "events_%u", ch) >= (int)sizeof(map_name)) {
			return -EINVAL;
		}
		fd = bpf_object__find_map_fd_by_name(skel->obj, map_name);
		if(fd < 0) {
			fprintf(stderr, "failed to find ring map %s\n", map_name);
			return -ENOENT;
		}
		err = ring_buffer__add(*rb, fd, handle_event, sink);
		if(err) {
			fprintf(stderr, "failed to add ring map %s: %d\n", map_name, err);
			return err;
		}
	}
	return 0;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	struct nod_event_sink *sink = ctx;
	FILE *out = stdout;
	enum nod_monitor_output_format format = NOD_MONITOR_FMT_TEXT;
	int rc;
	uint32_t event_tid = 0;
	const struct nod_event_hdr *hdr = data;

	if(g_hybrid_relay_fd >= 0) {
		g_hybrid_relay_cb_seen++;
		return submit_hybrid_event_to_kmod(data, data_sz);
	}

	if(sink) {
		format = sink->format;
	}
	if(hdr && data_sz >= sizeof(*hdr) && hdr->magic == NOD_EVENT_HDR_MAGIC) {
		event_tid = hdr->pid;
	}

	if(sink && sink->lock_initialized) {
		(void)pthread_mutex_lock(&sink->lock);
	}
	if(sink) {
		out = get_event_output_for_tid(sink, event_tid);
	}
	rc = nod_monitor_compat_print_event_ex(out, data, data_sz, format);
	if(sink && sink->lock_initialized) {
		(void)pthread_mutex_unlock(&sink->lock);
	}
	return rc;
}

static int submit_hybrid_event_to_kmod(const void *data, size_t data_sz)
{
	const struct nod_event_hdr *hdr = data;
	const unsigned short *lengths;
	struct nod_hybrid_submit_req req = {};
	size_t header_sz;
	size_t payload_len;
	int rc;

	if(!hdr || data_sz < sizeof(*hdr) || hdr->magic != NOD_EVENT_HDR_MAGIC) {
		return 0;
	}
	if(hdr->nargs > NOD_THREADLET_MAX_ARGS) {
		g_hybrid_relay_submit_fail++;
		return 0;
	}

	header_sz = sizeof(*hdr) + (size_t)hdr->nargs * sizeof(unsigned short);
	if(header_sz > data_sz) {
		g_hybrid_relay_submit_fail++;
		return 0;
	}

	lengths = (const unsigned short *)((const unsigned char *)data + sizeof(*hdr));
	payload_len = data_sz - header_sz;
	if(payload_len > NOD_HYBRID_SUBMIT_MAX_PAYLOAD) {
		payload_len = NOD_HYBRID_SUBMIT_MAX_PAYLOAD;
	}

	req.hdr.event_type = hdr->type;
	req.hdr.nargs = (nod_threadlet_u16)hdr->nargs;
	req.hdr.len = (nod_threadlet_u32)(sizeof(req.hdr) + payload_len);
	req.hdr.tgid = hdr->pid;
	req.hdr.tid = hdr->pid;
	req.hdr.cpu = hdr->cpuid;
	req.hdr.flags = 0;
	req.hdr.ts_ns = hdr->ts;
	for(unsigned int i = 0; i < hdr->nargs; ++i) {
		req.hdr.arg_lens[i] = lengths[i];
	}
	req.payload_len = (nod_hybrid_u32)payload_len;
	if(payload_len > 0) {
		memcpy(req.payload, (const unsigned char *)data + header_sz, payload_len);
	}
	if(hdr->type == NODE_SYSCALL_EXIT || hdr->type == NODE_SYSCALL_EXIT_GROUP) {
		req.submit_flags |= NOD_THREADLET_SUBMIT_F_FROM_EXIT;
	}

	rc = ioctl(g_hybrid_relay_fd, NOD_IOCTL_HYBRID_SUBMIT, &req);
	if(rc == 0) {
		g_hybrid_relay_submit_ok++;
		return 0;
	}
	g_hybrid_relay_submit_fail++;
	return 0;
}

static int enable_hybrid_threadlet_full_runtime(const struct nod_runtime_config *runtime,
						const struct nod_filter_config *filter)
{
	struct nod_hybrid_enable_req req = {};
	int fd;

	if(!runtime || !filter) {
		return -EINVAL;
	}

	fd = open(runtime->hybrid_relay_ioctl_path, O_RDWR);
	if(fd < 0) {
		fprintf(stderr,
			"failed to open hybrid control path %s: %s\n",
			runtime->hybrid_relay_ioctl_path,
			strerror(errno));
		return -errno;
	}

	req.mode = filter->pid == NOD_BPF_BOOTSTRAP_PID_UNSET ? NOD_HYBRID_MODE_GLOBAL
							       : NOD_HYBRID_MODE_TARGETED;
	req.target_pid = filter->pid == NOD_BPF_BOOTSTRAP_PID_UNSET ? 0 : filter->pid;
	req.ring_size_mb = runtime->thread_ring_size_mb;
	req.max_channels = runtime->isolation_channels ? runtime->isolation_channels : 1;
	req.relay_mode = NOD_HYBRID_RELAY_MODE_THREADLET_FULL;
	req.hybrid_threadlet_full_enable = 1;
	req.flags = NOD_HYBRID_FLAG_THREADLET_FULL | NOD_HYBRID_FLAG_NO_FALLBACK |
		    NOD_HYBRID_FLAG_NO_DUAL_WRITE;
	snprintf(req.bpffs_dir, sizeof(req.bpffs_dir), "%s", "/sys/fs/bpf/nodrop_hybrid");

	if(ioctl(fd, NOD_IOCTL_HYBRID_ENABLE, &req) != 0) {
		int saved = errno;
		fprintf(stderr, "failed to enable nodrop_hybrid runtime: %s\n", strerror(saved));
		close(fd);
		return -saved;
	}
	g_hybrid_ctl_fd = fd;
	return 0;
}

static int start_hybrid_threadlet_full_recording(void)
{
	if(g_hybrid_ctl_fd < 0) {
		return -EINVAL;
	}
	if(ioctl(g_hybrid_ctl_fd, NOD_IOCTL_START_RECORDING) != 0) {
		int saved = errno;
		fprintf(stderr, "failed to start nodrop_hybrid recording: %s\n", strerror(saved));
		return -saved;
	}
	return 0;
}

static void stop_hybrid_threadlet_full_runtime(void)
{
	if(g_hybrid_ctl_fd < 0) {
		return;
	}
	(void)ioctl(g_hybrid_ctl_fd, NOD_IOCTL_STOP_RECORDING);
	(void)ioctl(g_hybrid_ctl_fd, NOD_IOCTL_HYBRID_DISABLE);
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
		"%s stats seen=%llu emitted=%llu dropped=%llu dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu isolated=%llu drop_build_fail=%llu drop_submit_enospc=%llu drop_submit_not_ready=%llu drop_output_full=%llu fallback_exit_regs=%llu attach_ok=%llu attach_fail=%llu active_threads=%llu\n",
		tag,
		(unsigned long long)stats->seen,
		(unsigned long long)stats->emitted,
		(unsigned long long)stats->dropped,
		(unsigned long long)stats->dropped_ring_full,
		(unsigned long long)stats->dropped_not_ready,
		(unsigned long long)stats->skipped,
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
		"Usage: %s --live [--self] [--pid N] [--tid N] [--uid N] [--protected-pid N] [--protected-tid N] [--data-snaplen N] [--data-format text-plain|raw] [--drop-policy prefer-detail|prefer-integrity] [--thread-isolation-enable 0|1] [--thread-budget-events N] [--thread-reserved-events N] [--thread-bucket-count N] [--thread-bucket-budget-events N] [--isolation-channels N] [--strict-thread-isolation-enable 0|1] [--hybrid-threadlet-full-enable 0|1] [--hybrid-relay-ioctl PATH] [--thread-sync-interval-ms N] [--thread-ring-size-mb N] [--thread-window-ms N] [--duration-sec N] [--stats-interval-sec N] [--stats-file PATH] [--format text|jsonl] [--output PATH]\n"
		"  --live             load/attach eBPF and start ringbuf consumer\n"
		"  --self             trace only this nodrop process\n"
		"  --pid N            trace only target pid\n"
		"  --tid N            trace only target tid\n"
		"  --uid N            trace only target uid\n"
		"  --protected-pid N  bypass thread budget for this pid (repeatable)\n"
		"  --protected-tid N  bypass thread budget for this tid (repeatable)\n"
		"  --data-snaplen N   max bytes captured for data params (0..80)\n"
		"  --data-format F    data rendering: text-plain (default) | raw\n"
		"  --drop-policy P    prefer-detail (default) | prefer-integrity (transitional)\n"
		"  --thread-isolation-enable 0|1  enable thread-level budget isolation\n"
		"  --thread-budget-events N  per-thread budget events per window (default 1000)\n"
		"  --thread-reserved-events N  reserved critical events per-thread per window (default 200)\n"
		"  --thread-bucket-count N  number of hash buckets for noisy-thread sharding (default 64)\n"
		"  --thread-bucket-budget-events N  per-bucket budget events per window (default 4000)\n"
		"  --isolation-channels N  number of ringbuf channels for isolated output (default 1, max 8)\n"
		"  --strict-thread-isolation-enable 0|1  enable per-thread dedicated ring channels (with --pid: targeted; without --pid: global)\n"
		"  --hybrid-threadlet-full-enable 0|1   enable eBPF->kmodule kfunc path (no userspace event output, default 1)\n"
		"  --hybrid-relay-ioctl PATH            legacy hybrid relay ioctl path (default /proc/nodrop_hybrid)\n"
		"  --thread-sync-interval-ms N  strict mode thread discovery sync interval (default 100)\n"
		"  --thread-ring-size-mb N   strict mode per-thread ring size in MiB (power-of-two, default 8)\n"
		"  --thread-window-ms N      per-thread budget window in ms (default 1000)\n"
		"  --duration-sec N   auto-stop after N seconds (0 means no limit)\n"
		"  --stats-interval-sec N  print runtime stats every N seconds (0 to disable)\n"
		"  --stats-file PATH  write latest runtime stats to PATH (for hybrid control plane)\n"
		"  --format FMT       output format: text (default) or jsonl\n"
		"  --output PATH      directory hint for output location (file name is always <tid>-<timestamp_us>.buf)\n"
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
	struct nod_thread_isolation_ctx thread_iso = {};
	struct timespec started_at = {};
	struct timespec last_stats_at = {};
	struct timespec last_thread_sync_at = {};
	struct nod_event_sink sink = {};
	bool use_strict_thread_isolation = false;
	bool strict_global_mode = false;
	size_t effective_protected_pid_count = 0;
	size_t effective_protected_tid_count = 0;
	int err = 0;

	runtime.format = NOD_MONITOR_FMT_TEXT;
	runtime.data_format = NOD_MONITOR_DATA_TEXT_PLAIN;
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
	runtime.hybrid_threadlet_full_enable =
		parse_env_u32("NODROP_HYBRID_THREADLET_FULL_ENABLE",
			      NOD_BPF_DEFAULT_HYBRID_THREADLET_FULL_ENABLE);
	runtime.thread_sync_interval_ms =
		parse_env_u32("NODROP_THREAD_SYNC_INTERVAL_MS",
			      NOD_DEFAULT_THREAD_SYNC_INTERVAL_MS);
	runtime.thread_ring_size_mb =
		parse_env_u32("NODROP_THREAD_RING_SIZE_MB", NOD_DEFAULT_THREAD_RING_SIZE_MB);
	runtime.stats_file_path = getenv("NODROP_STATS_FILE");
	if(runtime.stats_file_path && runtime.stats_file_path[0] == '\0') {
		runtime.stats_file_path = NULL;
	}
	runtime.hybrid_relay_ioctl_path = getenv("NODROP_HYBRID_RELAY_IOCTL");
	if(!runtime.hybrid_relay_ioctl_path || runtime.hybrid_relay_ioctl_path[0] == '\0') {
		runtime.hybrid_relay_ioctl_path = NOD_HYBRID_IOCTL_PATH;
	}
	runtime.thread_window_ms = parse_env_u32("NODROP_THREAD_WINDOW_MS", 1000);
	{
		const char *fmt = getenv("NODROP_DATA_FORMAT");
		if(fmt && fmt[0] != '\0' && parse_data_format(fmt, &runtime.data_format) != 0) {
			fprintf(stderr,
				"invalid NODROP_DATA_FORMAT value: %s (expected text-plain|raw)\n",
				fmt);
			return 2;
		}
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
			} else if(strcmp(argv[i], "--data-format") == 0) {
				if(i + 1 >= argc) {
					fprintf(stderr, "missing value for --data-format\n");
					return 2;
				}
				if(parse_data_format(argv[++i], &runtime.data_format) != 0) {
					fprintf(stderr,
						"invalid --data-format value: %s (expected text-plain|raw)\n",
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
		} else if(strcmp(argv[i], "--hybrid-threadlet-full-enable") == 0) {
			if(i + 1 >= argc ||
			   parse_cli_u32("--hybrid-threadlet-full-enable",
					 argv[++i],
					 &runtime.hybrid_threadlet_full_enable) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--hybrid-relay-ioctl") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --hybrid-relay-ioctl\n");
				return 2;
			}
			runtime.hybrid_relay_ioctl_path = argv[++i];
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
	if(runtime.hybrid_threadlet_full_enable > 1) {
		fprintf(stderr,
			"invalid hybrid threadlet full enable: %u (expected 0 or 1)\n",
			runtime.hybrid_threadlet_full_enable);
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
	if(runtime.hybrid_threadlet_full_enable) {
		use_strict_thread_isolation = false;
		strict_global_mode = false;
		runtime.thread_isolation_enable = 0;
		runtime.strict_thread_isolation_enable = 0;
		runtime.hybrid_relay_only = true;
	}

	if(!runtime.live) {
		print_usage(argv[0]);
		fprintf(stderr, "No action taken.\n");
		return 0;
	}
	nod_monitor_compat_set_data_format(runtime.data_format);

	if(runtime.hybrid_threadlet_full_enable == 0) {
		if(init_event_sink(&sink, runtime.format, runtime.output_path) != 0) {
			if(runtime.output_path) {
				fprintf(stderr,
					"failed to initialize nodrop output under hint %s: %s\n",
					runtime.output_path,
					strerror(errno));
			} else {
				fprintf(stderr, "failed to initialize default output under %s: %s\n",
					NOD_DEFAULT_STORE_PATH,
					strerror(errno));
			}
			return 1;
		}
		fprintf(stderr, "event output dir: %s\n", sink.output_dir);
		if(runtime.output_path) {
			fprintf(stderr,
				"note: enforced nodrop naming (<tid>-<timestamp_us>.buf), --output is treated as a directory hint\n");
		}
	} else {
		fprintf(stderr,
			"hybrid threadlet-full kfunc enabled: eBPF events submit directly to nodrop_hybrid module\n");
	}
	thread_iso.thread_rings_fd = -1;
	thread_iso.tid_channel_fd = -1;
	thread_iso.thread_state_fd = -1;
	thread_iso.thread_ring_size_bytes = runtime.thread_ring_size_mb << 20;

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
	if(runtime.thread_isolation_enable && runtime.strict_thread_isolation_enable) {
		if(filter.pid == (uint32_t)getpid()) {
			fprintf(stderr,
				"strict thread isolation disabled: self-tracing would recurse into worker threads\n");
		} else {
			use_strict_thread_isolation = true;
			strict_global_mode = (filter.pid == NOD_BPF_BOOTSTRAP_PID_UNSET);
		}
	}
	if(use_strict_thread_isolation && strict_global_mode) {
		uint32_t self_pid = (uint32_t)getpid();

		if(add_id_to_set(runtime.protected_pids,
				 &runtime.protected_pid_count,
				 NOD_PROTECTED_SET_MAX,
				 self_pid,
				 "--protected-pid(auto-self)") != 0) {
			fprintf(stderr, "failed to protect nodrop collector pid=%u in strict global mode\n", self_pid);
			err = -1;
			goto cleanup;
		}
	}
	runtime.strict_thread_isolation_enable = use_strict_thread_isolation ? 1 : 0;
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
	skel->rodata->hybrid_threadlet_full_enable = runtime.hybrid_threadlet_full_enable;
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

	if(runtime.hybrid_threadlet_full_enable) {
		err = enable_hybrid_threadlet_full_runtime(&runtime, &filter);
		if(err) {
			goto cleanup;
		}
	}

	err = nodrop_bpf__attach(skel);
	if(err) {
		fprintf(stderr, "failed to attach nodrop skeleton: %d\n", err);
		goto cleanup;
	}

	if(runtime.hybrid_threadlet_full_enable) {
		err = start_hybrid_threadlet_full_recording();
		if(err) {
			goto cleanup;
		}
		rb = NULL;
	} else if(use_strict_thread_isolation) {
		err = setup_strict_thread_isolation(
			skel, &thread_iso, filter.pid, strict_global_mode, &sink);
		if(err) {
			fprintf(stderr, "failed to setup strict thread isolation: %d\n", err);
			goto cleanup;
		}
	} else {
		err = setup_isolation_ring_channels(skel, &rb, &runtime, &sink);
		if(err) {
			fprintf(stderr, "failed to create isolation ring buffers: %d\n", err);
			goto cleanup;
		}
	}

	(void)clock_gettime(CLOCK_MONOTONIC, &started_at);
	last_stats_at = started_at;
	last_thread_sync_at = started_at;
	printf("nodrop eBPF framework running, pid filter=%u tid filter=%u uid filter=%u protected-pid(first)=%u protected-tid(first)=%u protected-pid-count=%zu protected-tid-count=%zu snaplen=%u drop-policy=%s thread-isolation=%u budget=%u reserved=%u buckets=%u bucket-budget=%u channels=%u strict=%u managed-thread-channels=%zu window-ms=%u strict-sync-ms=%u thread-ring-mb=%u\n",
	       filter.pid,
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
	       thread_iso.count,
	       runtime.thread_window_ms,
	       runtime.thread_sync_interval_ms,
	       runtime.thread_ring_size_mb);
	if(runtime.hybrid_threadlet_full_enable) {
		fprintf(stderr, "hybrid-threadlet-full=1\n");
	}
	if(use_strict_thread_isolation && strict_global_mode) {
		fprintf(stderr, "strict mode scope: global\n");
	} else if(use_strict_thread_isolation) {
		fprintf(stderr, "strict mode scope: pid=%u\n", filter.pid);
	}
	while(!g_stop) {
		if(runtime.hybrid_threadlet_full_enable) {
			if(filter.pid != NOD_BPF_BOOTSTRAP_PID_UNSET && !process_alive(filter.pid)) {
				fprintf(stderr, "target pid=%u exited, stopping hybrid threadlet-full loop\n", filter.pid);
				err = 0;
				break;
			}
			usleep(20000);
		} else if(use_strict_thread_isolation) {
			struct timespec sync_now = {};
			int sync_rc = 0;

			uint64_t interval_ns =
				(uint64_t)runtime.thread_sync_interval_ms * 1000000ULL;
			unsigned int sleep_us = runtime.thread_sync_interval_ms * 1000U;

			if(thread_sync_interval_reached(&last_thread_sync_at, interval_ns, &sync_now)) {
				sync_rc = sync_thread_isolation_channels(&thread_iso, &sink);
				last_thread_sync_at = sync_now;
				if(sync_rc == 1 && !thread_iso.global_mode) {
					fprintf(stderr,
						"target pid=%u exited, stopping strict isolation loop\n",
						filter.pid);
					err = 0;
					break;
				}
				if(sync_rc != 0) {
					fprintf(stderr, "thread isolation sync failed\n");
					err = -1;
					break;
				}
			}
			if(sleep_us > 100000U) {
				sleep_us = 100000U;
			}
			if(sleep_us < 1000U) {
				sleep_us = 1000U;
			}
			usleep(sleep_us);
		} else {
			err = ring_buffer__poll(rb, 250);
			if(err == -EINTR) {
				err = 0;
				break;
			}
			if(err < 0) {
				fprintf(stderr, "ring buffer poll failed: %d\n", err);
				break;
			}
		}
		if(runtime.stats_interval_sec > 0 &&
		   stats_interval_reached(runtime.stats_interval_sec, &last_stats_at, &last_stats_at)) {
			struct nod_runtime_stats stats = {};
			if(read_runtime_stats(skel, &stats) == 0) {
				print_runtime_stats(stderr,
						   "nodrop",
						   &stats,
						   thread_iso.attach_ok,
						   thread_iso.attach_fail,
						   thread_iso.count);
				(void)write_runtime_stats_file(runtime.stats_file_path,
							      "nodrop",
							      &stats,
							      thread_iso.attach_ok,
							      thread_iso.attach_fail,
							      thread_iso.count);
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
			print_runtime_stats(stderr,
					   "nodrop-final",
					   &stats,
					   thread_iso.attach_ok,
					   thread_iso.attach_fail,
					   thread_iso.count);
			(void)write_runtime_stats_file(runtime.stats_file_path,
						      "nodrop-final",
						      &stats,
						      thread_iso.attach_ok,
						      thread_iso.attach_fail,
						      thread_iso.count);
		}
		if(runtime.hybrid_threadlet_full_enable) {
			fprintf(stderr,
				"hybrid-kfunc-final relay_cb_seen=%llu relay_submit_ok=%llu relay_submit_fail=%llu\n",
				(unsigned long long)g_hybrid_relay_cb_seen,
				(unsigned long long)g_hybrid_relay_submit_ok,
				(unsigned long long)g_hybrid_relay_submit_fail);
		}
	}

cleanup:
	stop_hybrid_threadlet_full_runtime();
	ring_buffer__free(rb);
	if(g_hybrid_relay_fd >= 0) {
		close(g_hybrid_relay_fd);
		g_hybrid_relay_fd = -1;
	}
	destroy_thread_isolation(&thread_iso);
	nodrop_bpf__destroy(skel);
	destroy_event_sink(&sink);
	return err < 0 ? -err : 0;
}
