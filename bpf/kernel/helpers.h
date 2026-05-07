#ifndef NODROP_BPF_HELPERS_H_
#define NODROP_BPF_HELPERS_H_

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "maps.h"

extern const volatile unsigned int target_pid;
extern const volatile unsigned int target_tid;
extern const volatile unsigned int target_uid;
extern const volatile char target_comm[NOD_BPF_COMM_LEN];
extern const volatile unsigned int protected_pid;
extern const volatile unsigned int protected_tid;
extern const volatile unsigned int data_snaplen;
extern const volatile unsigned int drop_policy;
extern const volatile unsigned int thread_isolation_enable;
extern const volatile unsigned int thread_budget_events;
extern const volatile unsigned int thread_reserved_events;
extern const volatile unsigned int thread_bucket_count;
extern const volatile unsigned int thread_bucket_budget_events;
extern const volatile unsigned int isolation_channels;
extern const volatile unsigned int strict_thread_isolation_enable;
extern const volatile unsigned int nodrop_bpf_threadlet_enable;
extern const volatile unsigned long long thread_window_ns;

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

static __always_inline bool nod_bpf_prefer_integrity(void)
{
	return drop_policy == NOD_BPF_DROP_POLICY_PREFER_INTEGRITY;
}

static __always_inline bool nod_bpf_target_tid_enabled(void)
{
	return target_tid != NOD_BPF_BOOTSTRAP_PID_UNSET;
}

static __always_inline bool nod_bpf_thread_isolation_enabled(void)
{
	return thread_isolation_enable != 0;
}

static __always_inline bool nod_bpf_strict_thread_isolation_enabled(void)
{
	return strict_thread_isolation_enable != 0;
}

static __always_inline uint32_t nod_bpf_effective_isolation_channels(void)
{
	uint32_t channels = isolation_channels;

	if(channels == 0 || channels > NOD_BPF_MAX_ISOLATION_CHANNELS) {
		channels = NOD_BPF_DEFAULT_ISOLATION_CHANNELS;
	}
	return channels;
}

static __always_inline uint32_t nod_bpf_thread_bucket_of_tid(uint32_t tid)
{
	uint32_t buckets = thread_bucket_count;

	if(buckets == 0 || buckets > NOD_BPF_MAX_THREAD_BUCKETS) {
		buckets = NOD_BPF_DEFAULT_THREAD_BUCKET_COUNT;
	}
	return tid % buckets;
}

static __always_inline uint32_t nod_bpf_output_channel_for_tid(uint32_t tid)
{
	uint32_t channels = nod_bpf_effective_isolation_channels();
	uint32_t bucket;

	if(!nod_bpf_thread_isolation_enabled() || channels <= 1) {
		return 0;
	}
	bucket = nod_bpf_thread_bucket_of_tid(tid);
	return bucket % channels;
}

static __always_inline bool nod_bpf_bucket_budget_allow_event(uint32_t tid, uint64_t now_ns, uint64_t window_ns)
{
	uint32_t bucket = nod_bpf_thread_bucket_of_tid(tid);
	uint32_t budget = thread_bucket_budget_events;
	struct nod_bpf_bucket_budget *state;
	struct nod_bpf_bucket_budget init = {};

	if(budget == 0) {
		budget = NOD_BPF_DEFAULT_THREAD_BUCKET_BUDGET_EVENTS;
	}

	state = bpf_map_lookup_elem(&bucket_budget, &bucket);
	if(!state) {
		init.window_start_ns = now_ns;
		init.used = 1;
		bpf_map_update_elem(&bucket_budget, &bucket, &init, BPF_ANY);
		return true;
	}

	if(now_ns - state->window_start_ns >= window_ns) {
		state->window_start_ns = now_ns;
		state->used = 0;
	}
	if(state->used < budget) {
		state->used += 1;
		return true;
	}
	return false;
}

static __always_inline bool nod_bpf_is_protected_current(void)
{
	bool protected_pid_on = protected_pid != NOD_BPF_BOOTSTRAP_PID_UNSET;
	bool protected_tid_on = protected_tid != NOD_BPF_BOOTSTRAP_PID_UNSET;
	uint32_t pid = nod_bpf_pid();
	uint32_t tid = nod_bpf_tid();
	uint8_t *present;

	if(!protected_pid_on && !protected_tid_on) {
		/* continue to check dynamic protected sets */
	}
	if(protected_pid_on && pid == protected_pid) {
		return true;
	}
	if(protected_tid_on && tid == protected_tid) {
		return true;
	}

	present = bpf_map_lookup_elem(&protected_pid_set, &pid);
	if(present) {
		return true;
	}
	present = bpf_map_lookup_elem(&protected_tid_set, &tid);
	if(present) {
		return true;
	}
	return false;
}

static __always_inline bool nod_bpf_event_is_critical(unsigned short event_type)
{
	switch(event_type) {
	case NODE_SYSCALL_EXECVE_19:
	case NODE_SYSCALL_EXECVEAT:
	case NODE_SYSCALL_CLONE_20:
	case NODE_SYSCALL_FORK_20:
	case NODE_SYSCALL_VFORK_20:
	case NODE_SYSCALL_CLONE3:
	case NODE_SYSCALL_EXIT:
	case NODE_SYSCALL_EXIT_GROUP:
	case NODE_SYSCALL_OPENAT_2:
	case NODE_SYSCALL_OPENAT2:
		return true;
	default:
		return false;
	}
}

static __always_inline bool nod_bpf_thread_budget_allow_event(unsigned short event_type)
{
	uint32_t tid;
	uint64_t now_ns;
	uint64_t window_ns;
	uint32_t budget;
	uint32_t reserve;
	uint32_t normal_budget;
	bool critical;
	struct nod_bpf_thread_budget *state;
	struct nod_bpf_thread_budget init = {};

	if(!nod_bpf_thread_isolation_enabled()) {
		return true;
	}
	if(nod_bpf_is_protected_current()) {
		return true;
	}

	tid = nod_bpf_tid();
	now_ns = bpf_ktime_get_ns();
	window_ns = thread_window_ns;
	budget = thread_budget_events;
	reserve = thread_reserved_events;
	critical = nod_bpf_event_is_critical(event_type);

	if(window_ns == 0) {
		window_ns = NOD_BPF_DEFAULT_THREAD_WINDOW_NS;
	}
	if(budget == 0) {
		budget = NOD_BPF_DEFAULT_THREAD_BUDGET_EVENTS;
	}
	if(reserve > budget) {
		reserve = budget;
	}
	normal_budget = budget - reserve;
	if(!nod_bpf_bucket_budget_allow_event(tid, now_ns, window_ns)) {
		return false;
	}

	state = bpf_map_lookup_elem(&thread_budget, &tid);
	if(!state) {
		init.window_start_ns = now_ns;
		if(critical) {
			init.used_critical = 1;
			init.used_normal = 0;
		} else {
			if(normal_budget == 0) {
				return false;
			}
			init.used_critical = 0;
			init.used_normal = 1;
		}
		bpf_map_update_elem(&thread_budget, &tid, &init, BPF_ANY);
		return true;
	}

	if(now_ns - state->window_start_ns >= window_ns) {
		state->window_start_ns = now_ns;
		state->used_normal = 0;
		state->used_critical = 0;
	}
	if(critical) {
		uint32_t total = state->used_normal + state->used_critical;
		if(state->used_critical < reserve || total < budget) {
			state->used_critical += 1;
			return true;
		}
		return false;
	}
	if(state->used_normal < normal_budget) {
		state->used_normal += 1;
		return true;
	}
	return false;
}

static __always_inline void nod_bpf_cleanup_current_tid_state(void)
{
	uint32_t tid = nod_bpf_tid();

	bpf_map_delete_elem(&inflight_open, &tid);
	bpf_map_delete_elem(&inflight_rw, &tid);
	bpf_map_delete_elem(&inflight_exec, &tid);
	bpf_map_delete_elem(&inflight_clone, &tid);
	bpf_map_delete_elem(&inflight_net, &tid);
	bpf_map_delete_elem(&thread_budget, &tid);
}

static __always_inline bool nod_bpf_should_trace_current(void)
{
	if(nod_bpf_target_pid_enabled() && nod_bpf_pid() != target_pid) {
		return false;
	}

	if(nod_bpf_target_tid_enabled() && nod_bpf_tid() != target_tid) {
		return false;
	}

	if(nod_bpf_target_uid_enabled() && nod_bpf_uid() != target_uid) {
		return false;
	}

	if(nod_bpf_target_comm_enabled() && !nod_bpf_current_comm_matches_target()) {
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
