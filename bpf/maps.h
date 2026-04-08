#ifndef NODROP_BPF_MAPS_H_
#define NODROP_BPF_MAPS_H_

#include <bpf/bpf_helpers.h>
#include "shared_defs.h"

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} events SEC(".maps");

struct nod_bpf_stats {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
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

#endif
