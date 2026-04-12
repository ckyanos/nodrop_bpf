#ifndef NODROP_BPF_LKM_HYBRID_ABI_H_
#define NODROP_BPF_LKM_HYBRID_ABI_H_

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#include "threadlet_relay_abi.h"
typedef __u32 nod_hybrid_u32;
typedef __s32 nod_hybrid_s32;
typedef __u64 nod_hybrid_u64;
#else
#include <stdint.h>
#include <sys/ioctl.h>
#include "threadlet_relay_abi.h"
typedef uint32_t nod_hybrid_u32;
typedef int32_t nod_hybrid_s32;
typedef uint64_t nod_hybrid_u64;
#endif

#ifndef NOD_IOCTL_MAGIC
#define NOD_IOCTL_MAGIC 'n'
#endif

#define NOD_HYBRID_BPFFS_DIR_MAX 256
#define NOD_HYBRID_SUBMIT_MAX_PAYLOAD 1024
#define NOD_HYBRID_IOCTL_NAME "nodrop_hybrid"
#define NOD_HYBRID_IOCTL_PATH "/proc/" NOD_HYBRID_IOCTL_NAME

enum nod_hybrid_mode {
	NOD_HYBRID_MODE_DISABLED = 0,
	NOD_HYBRID_MODE_TARGETED = 1,
	NOD_HYBRID_MODE_GLOBAL = 2,
};

enum nod_hybrid_relay_mode {
	NOD_HYBRID_RELAY_MODE_NONE = 0,
	NOD_HYBRID_RELAY_MODE_THREADLET_FULL = 1,
};

enum nod_hybrid_runtime_state {
	NOD_HYBRID_RUNTIME_DISABLED = 0,
	NOD_HYBRID_RUNTIME_ENABLED = 1,
	NOD_HYBRID_RUNTIME_RECORDING = 2,
	NOD_HYBRID_RUNTIME_STOPPING = 3,
};

#define NOD_HYBRID_FLAG_THREADLET_FULL (1U << 0)
#define NOD_HYBRID_FLAG_NO_FALLBACK (1U << 1)
#define NOD_HYBRID_FLAG_NO_DUAL_WRITE (1U << 2)

struct nod_hybrid_enable_req {
	nod_hybrid_u32 mode;
	nod_hybrid_u32 target_pid;
	nod_hybrid_u32 ring_size_mb;
	nod_hybrid_u32 max_channels;
	nod_hybrid_u32 relay_mode;
	nod_hybrid_u32 hybrid_threadlet_full_enable;
	nod_hybrid_u32 flags;
	char bpffs_dir[NOD_HYBRID_BPFFS_DIR_MAX];
};

struct nod_hybrid_status {
	nod_hybrid_u32 enabled;
	nod_hybrid_u32 mode;
	nod_hybrid_u32 target_pid;
	nod_hybrid_u32 active_threads;
	nod_hybrid_u64 seen;
	nod_hybrid_u64 emitted;
	nod_hybrid_u64 dropped_total;
	nod_hybrid_u64 dropped_ring_full;
	nod_hybrid_u64 dropped_not_ready;
	nod_hybrid_u64 skipped;
	nod_hybrid_u64 isolated;
	nod_hybrid_u64 attach_ok;
	nod_hybrid_u64 attach_fail;
	nod_hybrid_u32 relay_mode;
	nod_hybrid_u32 hybrid_threadlet_full_enable;
	nod_hybrid_u32 kfunc_ready;
	nod_hybrid_u32 relay_ready;
	nod_hybrid_u32 threadlet_active_threads;
	nod_hybrid_u32 dual_write_detected;
	nod_hybrid_u32 hybrid_full_gate;
	nod_hybrid_u32 runtime_state;
	nod_hybrid_u64 flush_event_exit;
	nod_hybrid_u64 flush_process_exit;
	nod_hybrid_u64 flush_stop;
	nod_hybrid_u64 flush_watermark;
	nod_hybrid_s32 last_error_code;
	nod_hybrid_u32 invariant_violation;
};

struct nod_hybrid_submit_req {
	struct nod_threadlet_evt_hdr hdr;
	nod_hybrid_u32 payload_len;
	nod_hybrid_u64 submit_flags;
	unsigned char payload[NOD_HYBRID_SUBMIT_MAX_PAYLOAD];
};

#define NOD_IOCTL_HYBRID_ENABLE _IOW(NOD_IOCTL_MAGIC, 9, struct nod_hybrid_enable_req)
#define NOD_IOCTL_HYBRID_DISABLE _IO(NOD_IOCTL_MAGIC, 10)
#define NOD_IOCTL_HYBRID_QUERY _IOR(NOD_IOCTL_MAGIC, 11, struct nod_hybrid_status)
#define NOD_IOCTL_HYBRID_SUBMIT _IOW(NOD_IOCTL_MAGIC, 12, struct nod_hybrid_submit_req)

#endif
