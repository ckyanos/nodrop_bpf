// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../common/shared_defs.h"
#include "event_table.h"
#include "types.h"
#include "maps.h"
#include "helpers.h"
#include "filler_helpers.h"
#include "nodrop_bpf_tail_called/nodrop_bpf_filler_impls.h"
#include "nodrop_bpf_tail_called/fillers.h"
#include "syscall_table.h"

const volatile uint32_t target_pid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t target_tid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t target_uid = NOD_BPF_BOOTSTRAP_UID_UNSET;
const volatile char target_comm[NOD_BPF_COMM_LEN] = {};
const volatile uint32_t protected_pid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t protected_tid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t data_snaplen = NOD_BPF_DEFAULT_DATA_SNAPLEN;
const volatile uint32_t drop_policy = NOD_BPF_DROP_POLICY_PREFER_DETAIL;
const volatile uint32_t thread_isolation_enable = NOD_BPF_DEFAULT_THREAD_ISOLATION_ENABLE;
const volatile uint32_t thread_budget_events = NOD_BPF_DEFAULT_THREAD_BUDGET_EVENTS;
const volatile uint32_t thread_reserved_events = NOD_BPF_DEFAULT_THREAD_RESERVED_EVENTS;
const volatile uint32_t thread_bucket_count = NOD_BPF_DEFAULT_THREAD_BUCKET_COUNT;
const volatile uint32_t thread_bucket_budget_events =
	NOD_BPF_DEFAULT_THREAD_BUCKET_BUDGET_EVENTS;
const volatile uint32_t isolation_channels = NOD_BPF_DEFAULT_ISOLATION_CHANNELS;
const volatile uint32_t strict_thread_isolation_enable = 0;
const volatile uint32_t nodrop_bpf_threadlet_enable =
	NOD_BPF_DEFAULT_NODROP_BPF_THREADLET_ENABLE;
const volatile uint64_t thread_window_ns = NOD_BPF_DEFAULT_THREAD_WINDOW_NS;

static __always_inline void nod_bpf_cleanup_autofill_state(struct nod_bpf_syscall_dispatch *dispatch)
{
	uint32_t tid = nod_bpf_tid();

	if(!dispatch) {
		return;
	}

	switch(dispatch->filler) {
	case NODROP_BPF_FILLER_sys_empty:
	case NODROP_BPF_FILLER_sys_shutdown:
		bpf_map_delete_elem(&inflight_net, &tid);
		break;
	case NODROP_BPF_FILLER_sys_setns:
	case NODROP_BPF_FILLER_sys_unshare:
		bpf_map_delete_elem(&inflight_misc, &tid);
		break;
	default:
		break;
	}
}

static __always_inline struct nod_bpf_sys_enter_args *nod_bpf_enter_scratch(void)
{
	uint32_t scratch_key = 0;

	return bpf_map_lookup_elem(&sys_enter_args_scratch, &scratch_key);
}

static __always_inline struct nod_bpf_sys_exit_args *nod_bpf_exit_scratch(void)
{
	uint32_t scratch_key = 0;

	return bpf_map_lookup_elem(&sys_exit_args_scratch, &scratch_key);
}

static __always_inline unsigned short nod_bpf_event_type_from_syscall(long syscall_id)
{
	struct nod_bpf_syscall_dispatch dispatch = {};

	if(!nod_bpf_lookup_syscall_dispatch(syscall_id, &dispatch)) {
		return NODE_GENERIC;
	}
	return dispatch.event_type;
}

static __always_inline bool nod_bpf_event_is_exec_startupdate(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_EXECVE_8 ||
	       event_type == NODE_SYSCALL_EXECVE_14 ||
	       event_type == NODE_SYSCALL_EXECVE_15 ||
	       event_type == NODE_SYSCALL_EXECVE_16 ||
	       event_type == NODE_SYSCALL_EXECVE_17 ||
	       event_type == NODE_SYSCALL_EXECVE_18 ||
	       event_type == NODE_SYSCALL_EXECVE_19 ||
	       event_type == NODE_SYSCALL_EXECVEAT;
}

static __always_inline void nod_bpf_emit_autofill_exit_and_cleanup(struct nod_bpf_sys_exit_args *args)
{
	struct nod_bpf_syscall_dispatch dispatch = {};

	nod_bpf_count_seen();
	nod_bpf_emit_autofill_exit_event(nod_bpf_event_type_from_syscall(args->id), args);
	if(nod_bpf_lookup_syscall_dispatch(args->id, &dispatch)) {
		nod_bpf_cleanup_autofill_state(&dispatch);
	}
}

#include "nodrop_bpf_tail_called/programs.h"

SEC("tp_btf/sys_enter")
int BPF_PROG(handle_sys_enter, struct pt_regs *regs, long id)
{
	uint32_t scratch_key = 0;
	struct nod_bpf_sys_enter_args *args;

	if(!nod_bpf_should_trace_current()) {
		return 0;
	}
	args = bpf_map_lookup_elem(&sys_enter_args_scratch, &scratch_key);
	if(!args) {
		return 0;
	}

	if(nodrop_bpf_threadlet_enable) {
		uint32_t tid = nod_bpf_tid();
		uint8_t armed = 1;

		bpf_map_update_elem(&nodrop_bpf_armed_tids, &tid, &armed, BPF_ANY);
	}

	args->unused = 0;
	args->id = id;
	args->args[0] = PT_REGS_PARM1_CORE_SYSCALL(regs);
	args->args[1] = PT_REGS_PARM2_CORE_SYSCALL(regs);
	args->args[2] = PT_REGS_PARM3_CORE_SYSCALL(regs);
	args->args[3] = PT_REGS_PARM4_CORE_SYSCALL(regs);
	args->args[4] = PT_REGS_PARM5_CORE_SYSCALL(regs);
	args->args[5] = PT_REGS_PARM6_CORE_SYSCALL(regs);

	struct nod_bpf_syscall_dispatch dispatch = {};
	if(!nod_bpf_lookup_syscall_dispatch(id, &dispatch)) {
		return 0;
	}
	bpf_tail_call(ctx, &sys_enter_filler_tail_table, dispatch.filler);
	nod_bpf_count_tail_call_miss();
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(handle_sys_exit, struct pt_regs *regs, long ret)
{
	uint32_t scratch_key = 0;
	struct nod_bpf_sys_exit_args *args;

	if(!nod_bpf_should_trace_current()) {
		return 0;
	}
	args = bpf_map_lookup_elem(&sys_exit_args_scratch, &scratch_key);
	if(!args) {
		return 0;
	}

	if(nodrop_bpf_threadlet_enable) {
		uint32_t tid = nod_bpf_tid();
		uint8_t *armed = bpf_map_lookup_elem(&nodrop_bpf_armed_tids, &tid);

		if(!armed) {
			return 0;
		}
	}

	args->unused = 0;
	args->id = BPF_CORE_READ(regs, orig_ax);
	args->ret = ret;
	args->args[0] = PT_REGS_PARM1_CORE_SYSCALL(regs);
	args->args[1] = PT_REGS_PARM2_CORE_SYSCALL(regs);
	args->args[2] = PT_REGS_PARM3_CORE_SYSCALL(regs);
	args->args[3] = PT_REGS_PARM4_CORE_SYSCALL(regs);
	args->args[4] = PT_REGS_PARM5_CORE_SYSCALL(regs);
	args->args[5] = PT_REGS_PARM6_CORE_SYSCALL(regs);

	struct nod_bpf_syscall_dispatch dispatch = {};
	if(!nod_bpf_lookup_syscall_dispatch(args->id, &dispatch)) {
		return 0;
	}
	bpf_tail_call(ctx, &sys_exit_filler_tail_table, dispatch.filler);
	nod_bpf_count_tail_call_miss();
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
