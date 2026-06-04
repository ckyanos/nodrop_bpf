#ifndef NODROP_BPF_MAPS_H_
#define NODROP_BPF_MAPS_H_

#include <bpf/bpf_helpers.h>
#include "../../include/nodrop_bpf/shared_defs.h"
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

struct nod_bpf_stats {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
	uint64_t dropped_ring_full;
	uint64_t dropped_not_ready;
	uint64_t skipped;
	uint64_t skip_tail_call_miss;
	uint64_t skip_filler_internal;
	uint64_t filtered;
	uint64_t drop_build_fail;
	uint64_t drop_submit_enospc;
	uint64_t drop_submit_not_ready;
	uint64_t drop_output_full;
};

struct nod_bpf_scratch {
	unsigned char data[NOD_BPF_MAX_EVENT_SIZE];
};

struct nod_bpf_resource_state {
	uint64_t enter_ns;
	uint64_t window_start_ns;
	uint64_t last_hint_ns;
	uint64_t last_sched_hint_ns;
	uint64_t last_stall_hint_ns;
	uint64_t event_count;
	uint64_t event_bytes;
	uint64_t cgroup_id;
	uint64_t sched_oncpu_start_ns;
	uint64_t sched_last_switch_out_ns;
	uint64_t sched_wakeup_ns;
	uint64_t oncpu_ns;
	uint64_t offcpu_ns;
	uint64_t runqueue_latency_ns;
	uint64_t stall_max_latency_ns;
	uint32_t last_cpu;
	uint32_t migration_count;
	uint32_t sched_switch_count;
	uint32_t sched_wakeup_count;
	uint32_t stall_count;
	uint8_t pressure_level;
	uint8_t window_seq;
	uint8_t stall_family;
	uint8_t stall_seq;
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

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_stats);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, NODE_EVENT_MAX);
	__type(key, uint32_t);
	__type(value, uint64_t);
} drop_build_fail_by_event SEC(".maps");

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
} nodrop_bpf_armed_tids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, uint32_t);
	__type(value, struct nod_bpf_resource_state);
} resource_state SEC(".maps");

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

#endif
