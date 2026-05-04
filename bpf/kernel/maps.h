#ifndef NODROP_BPF_MAPS_H_
#define NODROP_BPF_MAPS_H_

#include <bpf/bpf_helpers.h>
#include "../common/shared_defs.h"
#include "event_fillers.h"

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, NOD_BPF_FILLER_MAX);
	__type(key, uint32_t);
	__type(value, uint32_t);
} sys_enter_filler_tail_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, NOD_BPF_FILLER_MAX);
	__type(key, uint32_t);
	__type(value, uint32_t);
} sys_exit_filler_tail_table SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events_1 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events_2 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events_3 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events_4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events_5 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events_6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events_7 SEC(".maps");

struct nod_bpf_thread_ring_inner {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, NOD_BPF_THREAD_RINGBUF_BYTES);
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, NOD_BPF_MAX_THREAD_RING_MAPS);
	__type(key, uint32_t);
	__array(values, struct nod_bpf_thread_ring_inner);
} thread_rings SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NOD_BPF_MAX_THREAD_RING_MAPS);
	__type(key, uint32_t);
	__type(value, uint32_t);
} tid_channel_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NOD_BPF_MAX_THREAD_RING_MAPS);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_thread_state_info);
} thread_state_map SEC(".maps");

struct nod_bpf_stats {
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

struct nod_bpf_scratch {
	unsigned char data[NOD_BPF_MAX_EVENT_SIZE];
};

struct nod_bpf_open_args {
	unsigned short event_type;
	int dirfd;
	unsigned long long pathname_ptr;
	unsigned int flags;
	unsigned int mode;
	unsigned int resolve;
};

struct nod_bpf_rw_args {
	unsigned short event_type;
	int fd;
	unsigned long long buf_ptr;
	unsigned int size;
	unsigned int seg_size;
	unsigned long long pos;
};

struct nod_bpf_close_args {
	unsigned short event_type;
	int fd;
};

struct nod_bpf_fcntl_args {
	unsigned short event_type;
	int fd;
	unsigned int cmd;
};

struct nod_bpf_ioctl_args {
	unsigned short event_type;
	int fd;
	unsigned long long request;
	unsigned long long argument;
};

struct nod_bpf_dup_args {
	unsigned short event_type;
	int fd;
};

struct nod_bpf_lseek_args {
	unsigned short event_type;
	int fd;
	unsigned long long offset;
	unsigned int whence;
};

struct nod_bpf_epollwait_args {
	unsigned short event_type;
	int maxevents;
};

struct nod_bpf_poll_args {
	unsigned short event_type;
	unsigned int nfds;
	int timeout;
};

struct nod_bpf_ppoll_args {
	unsigned short event_type;
	unsigned int nfds;
	unsigned long long timeout_ptr;
	unsigned long long sigmask_ptr;
};

struct nod_bpf_exec_args {
	unsigned short event_type;
	int dirfd;
	unsigned int flags;
	unsigned int ppid;
	unsigned short pathname_len;
	char comm[NOD_BPF_COMM_LEN];
	char pathname[NOD_BPF_MAX_PATH];
};

struct nod_bpf_clone_args {
	unsigned short event_type;
	unsigned long long flags;
};

struct nod_bpf_net_args {
	unsigned short event_type;
	int fd;
	int addrlen;
	unsigned int arg0;
	unsigned int arg1;
	unsigned int arg2;
	unsigned long long buf_ptr;
	unsigned long long addr_ptr;
	unsigned long long addrlen_ptr;
};

struct nod_bpf_misc_args {
	unsigned short event_type;
	int sarg0;
	int sarg1;
	unsigned int arg0;
	unsigned int arg1;
	unsigned long long ptr0;
	unsigned long long ptr1;
	unsigned long long ptr2;
};

struct nod_bpf_thread_budget {
	uint64_t window_start_ns;
	uint32_t used_normal;
	uint32_t used_critical;
	uint32_t reserved;
};

struct nod_bpf_bucket_budget {
	uint64_t window_start_ns;
	uint32_t used;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_stats);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_scratch);
} scratch_buffer SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_sys_enter_args);
} sys_enter_args_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_sys_exit_args);
} sys_exit_args_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, uint8_t);
} hybrid_armed_tids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_open_args);
} inflight_open SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_rw_args);
} inflight_rw SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_close_args);
} inflight_close SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_fcntl_args);
} inflight_fcntl SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_ioctl_args);
} inflight_ioctl SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_dup_args);
} inflight_dup SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_lseek_args);
} inflight_lseek SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_epollwait_args);
} inflight_epollwait SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_poll_args);
} inflight_poll SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_ppoll_args);
} inflight_ppoll SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_exec_args);
} inflight_exec SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_clone_args);
} inflight_clone SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_net_args);
} inflight_net SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_misc_args);
} inflight_misc SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 131072);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_thread_budget);
} thread_budget SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NOD_BPF_MAX_THREAD_BUCKETS);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_bucket_budget);
} bucket_budget SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NOD_BPF_PROTECTED_SET_MAX);
	__type(key, uint32_t);
	__type(value, uint8_t);
} protected_tid_set SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NOD_BPF_PROTECTED_SET_MAX);
	__type(key, uint32_t);
	__type(value, uint8_t);
} protected_pid_set SEC(".maps");

#endif
