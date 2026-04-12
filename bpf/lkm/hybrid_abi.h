#ifndef NODROP_BPF_LKM_HYBRID_ABI_H_
#define NODROP_BPF_LKM_HYBRID_ABI_H_

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
typedef __u32 nod_hybrid_u32;
typedef __s32 nod_hybrid_s32;
typedef __u64 nod_hybrid_u64;
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint32_t nod_hybrid_u32;
typedef int32_t nod_hybrid_s32;
typedef uint64_t nod_hybrid_u64;
#endif

#ifndef NOD_IOCTL_MAGIC
#define NOD_IOCTL_MAGIC 'n'
#endif

#define NOD_HYBRID_BPFFS_DIR_MAX 256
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
};

#define NOD_IOCTL_HYBRID_ENABLE _IOW(NOD_IOCTL_MAGIC, 9, struct nod_hybrid_enable_req)
#define NOD_IOCTL_HYBRID_DISABLE _IO(NOD_IOCTL_MAGIC, 10)
#define NOD_IOCTL_HYBRID_QUERY _IOR(NOD_IOCTL_MAGIC, 11, struct nod_hybrid_status)

#endif
