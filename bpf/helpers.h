#ifndef NODROP_BPF_HELPERS_H_
#define NODROP_BPF_HELPERS_H_

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "maps.h"

extern const volatile unsigned int target_pid;
extern const volatile unsigned int target_uid;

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

static __always_inline bool nod_bpf_should_trace_current(void)
{
	if(nod_bpf_target_pid_enabled() && nod_bpf_pid() != target_pid) {
		return false;
	}

	if(nod_bpf_target_uid_enabled() && nod_bpf_uid() != target_uid) {
		return false;
	}

	return true;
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
