#ifndef NODROP_BPF_LKM_ABI_H_
#define NODROP_BPF_LKM_ABI_H_

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
typedef __u32 nodrop_bpf_u32;
typedef __s32 nodrop_bpf_s32;
typedef __u64 nodrop_bpf_u64;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint32_t nodrop_bpf_u32;
typedef int32_t nodrop_bpf_s32;
typedef uint64_t nodrop_bpf_u64;
#endif

#ifndef NOD_IOCTL_MAGIC
#define NOD_IOCTL_MAGIC 'n'
#endif

#define NODROP_BPF_BPFFS_DIR_MAX 256
#define NODROP_BPF_COMM_LEN 16
#define NODROP_BPF_IOCTL_NAME "nodrop_bpf"
#define NODROP_BPF_IOCTL_PATH "/proc/" NODROP_BPF_IOCTL_NAME
#define NODROP_BPF_RESOURCE_SNAPSHOT_VERSION 4
#define NODROP_BPF_RESOURCE_SNAPSHOT_MAX 1024
#define NODROP_BPF_RESOURCE_SNAPSHOT_F_TRUNCATED (1U << 0)

enum nodrop_bpf_mode {
	NODROP_BPF_MODE_DISABLED = 0,
	NODROP_BPF_MODE_TARGETED = 1,
	NODROP_BPF_MODE_GLOBAL = 2,
	NODROP_BPF_MODE_COMM = 3,
};

enum nodrop_bpf_runtime_state {
	NODROP_BPF_RUNTIME_DISABLED = 0,
	NODROP_BPF_RUNTIME_ENABLED = 1,
	NODROP_BPF_RUNTIME_RECORDING = 2,
	NODROP_BPF_RUNTIME_STOPPING = 3,
};

enum nodrop_bpf_resource_stall_family {
	NODROP_BPF_RESOURCE_STALL_NONE = 0,
	NODROP_BPF_RESOURCE_STALL_FD = 1,
	NODROP_BPF_RESOURCE_STALL_FS = 2,
	NODROP_BPF_RESOURCE_STALL_NET = 3,
};

struct nodrop_bpf_enable_req {
	nodrop_bpf_u32 mode;
	nodrop_bpf_u32 target_pid;
	nodrop_bpf_u32 ring_size_mb;
	nodrop_bpf_u32 resource_aware;
	char target_comm[NODROP_BPF_COMM_LEN];
	char bpffs_dir[NODROP_BPF_BPFFS_DIR_MAX];
};

struct nodrop_bpf_status {
	nodrop_bpf_u32 enabled;
	nodrop_bpf_u32 mode;
	nodrop_bpf_u32 target_pid;
	char target_comm[NODROP_BPF_COMM_LEN];
	nodrop_bpf_u32 active_threads;
	nodrop_bpf_u64 seen;
	nodrop_bpf_u64 emitted;
	nodrop_bpf_u64 dropped_total;
	nodrop_bpf_u64 dropped_ring_full;
	nodrop_bpf_u64 dropped_not_ready;
	nodrop_bpf_u64 skipped;
	nodrop_bpf_u64 filtered;
	nodrop_bpf_u64 attach_ok;
	nodrop_bpf_u64 attach_fail;
	nodrop_bpf_u32 kfunc_ready;
	nodrop_bpf_u32 threadlet_ready;
	nodrop_bpf_u32 threadlet_active_threads;
	nodrop_bpf_u32 nodrop_bpf_gate;
	nodrop_bpf_u32 runtime_state;
	nodrop_bpf_u32 resource_aware;
	nodrop_bpf_u64 flush_event_exit;
	nodrop_bpf_u64 flush_process_exit;
	nodrop_bpf_u64 flush_stop;
	nodrop_bpf_u64 flush_watermark;
	nodrop_bpf_u64 flush_resource_pressure;
	nodrop_bpf_u64 flush_cost_pressure;
	nodrop_bpf_u64 flush_cgroup_fairness;
	nodrop_bpf_u64 flush_sched_pressure;
	nodrop_bpf_u64 flush_stall_pressure;
	nodrop_bpf_u64 hint_generated;
	nodrop_bpf_u64 hint_seen;
	nodrop_bpf_u64 hint_dropped;
	nodrop_bpf_u64 hint_applied;
	nodrop_bpf_u64 hint_expired;
	nodrop_bpf_u64 sched_hint_seen;
	nodrop_bpf_u64 sched_hint_dropped;
	nodrop_bpf_u64 stall_hint_seen;
	nodrop_bpf_u64 stall_hint_dropped;
	nodrop_bpf_u64 resource_pressure_threads;
	nodrop_bpf_u64 resource_pressure_cgroups;
	nodrop_bpf_u64 resource_watermark_bytes;
	nodrop_bpf_u64 pressure_normal;
	nodrop_bpf_u64 pressure_high;
	nodrop_bpf_s32 last_error_code;
	nodrop_bpf_u32 invariant_violation;
};

struct nodrop_bpf_resource_snapshot_entry {
	nodrop_bpf_u32 tid;
	nodrop_bpf_u32 tgid;
	nodrop_bpf_u32 nod_status;
	nodrop_bpf_u32 flush_pending;
	nodrop_bpf_u32 pending_flush_reason;
	nodrop_bpf_u32 last_policy_reason;
	nodrop_bpf_u32 last_policy_watermark_bytes;
	nodrop_bpf_u32 last_policy_event_budget;
	nodrop_bpf_u64 policy_applied_count;
	nodrop_bpf_u64 flush_resource_pressure_count;
	nodrop_bpf_u64 flush_cost_pressure_count;
	nodrop_bpf_u64 flush_cgroup_fairness_count;
	nodrop_bpf_u64 flush_sched_pressure_count;
	nodrop_bpf_u64 flush_stall_pressure_count;
	nodrop_bpf_u32 hint_valid;
	nodrop_bpf_u64 cgroup_id;
	nodrop_bpf_u32 event_rate;
	nodrop_bpf_u32 bytes_rate;
	nodrop_bpf_u32 event_cost_class;
	nodrop_bpf_u32 syscall_latency_ns;
	nodrop_bpf_u32 migration_count;
	nodrop_bpf_u32 sched_hint_valid;
	nodrop_bpf_u64 sched_oncpu_ns;
	nodrop_bpf_u64 sched_offcpu_ns;
	nodrop_bpf_u32 sched_runqueue_latency_ns;
	nodrop_bpf_u32 sched_switch_count;
	nodrop_bpf_u32 sched_wakeup_count;
	nodrop_bpf_u64 last_sched_hint_age_ms;
	nodrop_bpf_u32 stall_hint_valid;
	nodrop_bpf_u32 stall_family;
	nodrop_bpf_u32 stall_latency_ns;
	nodrop_bpf_u32 stall_count;
	nodrop_bpf_u64 last_stall_hint_age_ms;
	nodrop_bpf_u32 pressure_level;
	nodrop_bpf_u32 window_seq;
	nodrop_bpf_u32 cgroup_pressure;
	nodrop_bpf_u64 last_hint_age_ms;
	nodrop_bpf_u32 policy_reason;
	nodrop_bpf_u32 policy_watermark_bytes;
	nodrop_bpf_u32 policy_event_budget;
	nodrop_bpf_u64 bpf_flush_flags;
	nodrop_bpf_u32 bpf_flush_reason;
	nodrop_bpf_u64 buffer_nevents;
	nodrop_bpf_u32 buffer_tail;
	nodrop_bpf_u64 buffer_event_count;
	nodrop_bpf_u32 reserved[2];
};

struct nodrop_bpf_resource_snapshot_req {
	nodrop_bpf_u32 version;
	nodrop_bpf_u32 flags;
	nodrop_bpf_u32 entry_size;
	nodrop_bpf_u32 max_entries;
	nodrop_bpf_u32 count;
	nodrop_bpf_u32 total;
	nodrop_bpf_u32 filter_tgid;
	nodrop_bpf_u32 filter_tid;
	nodrop_bpf_u32 runtime_state;
	nodrop_bpf_u32 mode;
	nodrop_bpf_u32 target_pid;
	nodrop_bpf_u32 resource_aware;
	nodrop_bpf_u64 runtime_generation;
	nodrop_bpf_u64 dropped_total;
	nodrop_bpf_u32 invariant_violation;
	nodrop_bpf_u32 reserved;
	nodrop_bpf_u64 entries_ptr;
};

#define NOD_IOCTL_NODROP_BPF_ENABLE _IOW(NOD_IOCTL_MAGIC, 9, struct nodrop_bpf_enable_req)
#define NOD_IOCTL_NODROP_BPF_DISABLE _IO(NOD_IOCTL_MAGIC, 10)
#define NOD_IOCTL_NODROP_BPF_QUERY _IOR(NOD_IOCTL_MAGIC, 11, struct nodrop_bpf_status)
#define NOD_IOCTL_NODROP_BPF_RESOURCE_SNAPSHOT \
	_IOWR(NOD_IOCTL_MAGIC, 12, struct nodrop_bpf_resource_snapshot_req)

#endif
