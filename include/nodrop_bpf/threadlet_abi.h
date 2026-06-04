#ifndef NODROP_BPF_LKM_THREADLET_ABI_H_
#define NODROP_BPF_LKM_THREADLET_ABI_H_

#ifdef __KERNEL__
#include <linux/types.h>
typedef __u16 nod_threadlet_u16;
typedef __u32 nod_threadlet_u32;
typedef __u64 nod_threadlet_u64;
#else
#include <stdint.h>
typedef uint16_t nod_threadlet_u16;
typedef uint32_t nod_threadlet_u32;
typedef uint64_t nod_threadlet_u64;
#endif

#define NOD_THREADLET_MAX_ARGS 32

enum nod_threadlet_result {
	NOD_THREADLET_OK = 0,
	NOD_THREADLET_DROP_RING_FULL = 1,
	NOD_THREADLET_DROP_NOT_READY = 2,
	NOD_THREADLET_SKIPPED = 3,
	NOD_THREADLET_ISOLATED = 4,
	NOD_THREADLET_EINVAL = 5,
};

enum nod_threadlet_flush_reason {
	NOD_THREADLET_FLUSH_NONE = 0,
	NOD_THREADLET_FLUSH_EVENT_EXIT = 1,
	NOD_THREADLET_FLUSH_PROCESS_EXIT = 2,
	NOD_THREADLET_FLUSH_STOP = 3,
	NOD_THREADLET_FLUSH_BUFFER_WATERMARK = 4,
	NOD_THREADLET_FLUSH_RESOURCE_PRESSURE = 5,
	NOD_THREADLET_FLUSH_COST_PRESSURE = 6,
	NOD_THREADLET_FLUSH_CGROUP_FAIRNESS = 7,
	NOD_THREADLET_FLUSH_SCHED_PRESSURE = 8,
	NOD_THREADLET_FLUSH_STALL_PRESSURE = 9,
};

#define NOD_THREADLET_SUBMIT_F_FORCE_FLUSH (1ULL << 0)
#define NOD_THREADLET_SUBMIT_F_FROM_EXIT (1ULL << 1)

struct nod_threadlet_evt_hdr {
	nod_threadlet_u16 event_type;
	nod_threadlet_u16 nargs;
	nod_threadlet_u32 len;
	nod_threadlet_u32 tgid;
	nod_threadlet_u32 tid;
	nod_threadlet_u16 cpu;
	nod_threadlet_u16 flags;
	nod_threadlet_u64 ts_ns;
	nod_threadlet_u16 arg_lens[NOD_THREADLET_MAX_ARGS];
};

#endif
