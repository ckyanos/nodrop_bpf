#ifndef NODROP_BPF_HELPERS_H_
#define NODROP_BPF_HELPERS_H_

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "maps.h"

extern const volatile unsigned int target_pid;
extern const volatile unsigned int target_tid;
extern const volatile unsigned int target_uid;
extern const volatile char target_comm[NOD_BPF_COMM_LEN];
extern const volatile unsigned int data_snaplen;

static __always_inline uint32_t nod_bpf_pid(void)
{
	return (uint32_t)(bpf_get_current_pid_tgid() >> 32);
}

static __always_inline uint32_t nod_bpf_tid(void)
{
	return (uint32_t)bpf_get_current_pid_tgid();
}

static __always_inline uint32_t nod_bpf_uid(void)
{
	return (uint32_t)bpf_get_current_uid_gid();
}

static __always_inline bool nod_bpf_target_pid_enabled(void)
{
	return target_pid != NOD_BPF_BOOTSTRAP_PID_UNSET;
}

static __always_inline bool nod_bpf_target_uid_enabled(void)
{
	return target_uid != NOD_BPF_BOOTSTRAP_UID_UNSET;
}

static __always_inline bool nod_bpf_target_comm_enabled(void)
{
	return target_comm[0] != '\0';
}

static __always_inline bool nod_bpf_current_comm_matches_target(void)
{
	char comm[NOD_BPF_COMM_LEN] = {};

	if(bpf_get_current_comm(comm, sizeof(comm)) < 0) {
		return false;
	}
#pragma unroll
	for(int i = 0; i < NOD_BPF_COMM_LEN; i++) {
		if(comm[i] != target_comm[i]) {
			return false;
		}
		if(target_comm[i] == '\0') {
			return true;
		}
	}
	return true;
}

static __always_inline unsigned int nod_bpf_data_slot_len(void)
{
	unsigned int len = data_snaplen;

	if(len > NOD_BPF_MAX_DATA_SNAPLEN) {
		len = NOD_BPF_MAX_DATA_SNAPLEN;
	}
	return len;
}

static __always_inline bool nod_bpf_target_tid_enabled(void)
{
	return target_tid != NOD_BPF_BOOTSTRAP_PID_UNSET;
}

static __always_inline void nod_bpf_cleanup_current_tid_state(void)
{
	uint32_t tid = nod_bpf_tid();

	bpf_map_delete_elem(&nodrop_bpf_armed_tids, &tid);
	bpf_map_delete_elem(&inflight_open, &tid);
	bpf_map_delete_elem(&inflight_rw, &tid);
	bpf_map_delete_elem(&inflight_exec, &tid);
	bpf_map_delete_elem(&inflight_clone, &tid);
	bpf_map_delete_elem(&inflight_net, &tid);
}

static __always_inline bool nod_bpf_should_trace_current_stable(void)
{
	if(nod_bpf_target_pid_enabled() && nod_bpf_pid() != target_pid) {
		return false;
	}

	if(nod_bpf_target_tid_enabled() && nod_bpf_tid() != target_tid) {
		return false;
	}

	if(nod_bpf_target_comm_enabled() && !nod_bpf_current_comm_matches_target()) {
		return false;
	}

	return true;
}

static __always_inline bool nod_bpf_should_trace_current_uid(void)
{
	return !nod_bpf_target_uid_enabled() || nod_bpf_uid() == target_uid;
}

static __always_inline bool nod_bpf_should_trace_current(void)
{
	return nod_bpf_should_trace_current_stable() &&
	       nod_bpf_should_trace_current_uid();
}

static __always_inline struct nod_bpf_stats *nod_bpf_get_stats(void)
{
	const uint32_t key = 0;

	return bpf_map_lookup_elem(&stats, &key);
}

static __always_inline struct nod_bpf_scratch *nod_bpf_get_scratch(void)
{
	const uint32_t key = 0;

	return bpf_map_lookup_elem(&scratch_buffer, &key);
}

#endif
