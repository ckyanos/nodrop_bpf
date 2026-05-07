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

enum nodrop_bpf_mode {
	NODROP_BPF_MODE_DISABLED = 0,
	NODROP_BPF_MODE_TARGETED = 1,
	NODROP_BPF_MODE_GLOBAL = 2,
	NODROP_BPF_MODE_COMM = 3,
};

enum nodrop_bpf_threadlet_mode {
	NODROP_BPF_THREADLET_MODE_NONE = 0,
	NODROP_BPF_THREADLET_MODE_FULL = 1,
};

enum nodrop_bpf_runtime_state {
	NODROP_BPF_RUNTIME_DISABLED = 0,
	NODROP_BPF_RUNTIME_ENABLED = 1,
	NODROP_BPF_RUNTIME_RECORDING = 2,
	NODROP_BPF_RUNTIME_STOPPING = 3,
};

#define NODROP_BPF_FLAG_THREADLET_FULL (1U << 0)
#define NODROP_BPF_FLAG_NO_FALLBACK (1U << 1)
#define NODROP_BPF_FLAG_NO_DUAL_WRITE (1U << 2)

struct nodrop_bpf_enable_req {
	nodrop_bpf_u32 mode;
	nodrop_bpf_u32 target_pid;
	nodrop_bpf_u32 ring_size_mb;
	nodrop_bpf_u32 max_channels;
	nodrop_bpf_u32 threadlet_mode;
	nodrop_bpf_u32 nodrop_bpf_threadlet_enable;
	nodrop_bpf_u32 flags;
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
	nodrop_bpf_u64 isolated;
	nodrop_bpf_u64 attach_ok;
	nodrop_bpf_u64 attach_fail;
	nodrop_bpf_u32 threadlet_mode;
	nodrop_bpf_u32 nodrop_bpf_threadlet_enable;
	nodrop_bpf_u32 kfunc_ready;
	nodrop_bpf_u32 threadlet_ready;
	nodrop_bpf_u32 threadlet_active_threads;
	nodrop_bpf_u32 dual_write_detected;
	nodrop_bpf_u32 nodrop_bpf_gate;
	nodrop_bpf_u32 runtime_state;
	nodrop_bpf_u64 flush_event_exit;
	nodrop_bpf_u64 flush_process_exit;
	nodrop_bpf_u64 flush_stop;
	nodrop_bpf_u64 flush_watermark;
	nodrop_bpf_s32 last_error_code;
	nodrop_bpf_u32 invariant_violation;
};

#define NOD_IOCTL_NODROP_BPF_ENABLE _IOW(NOD_IOCTL_MAGIC, 9, struct nodrop_bpf_enable_req)
#define NOD_IOCTL_NODROP_BPF_DISABLE _IO(NOD_IOCTL_MAGIC, 10)
#define NOD_IOCTL_NODROP_BPF_QUERY _IOR(NOD_IOCTL_MAGIC, 11, struct nodrop_bpf_status)

#endif
