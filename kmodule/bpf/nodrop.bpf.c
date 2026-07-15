// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../../include/nodrop_bpf/shared_defs.h"
#include "event_table.h"
#include "types.h"
#include "maps.h"
#include "helpers.h"
#include "filler_helpers.h"
#include "tailcalls/nodrop_bpf_filler_impls.h"
#include "tailcalls/fillers.h"
#include "syscall_table.h"

const volatile uint32_t target_pid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t target_tid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t target_uid = NOD_BPF_BOOTSTRAP_UID_UNSET;
const volatile char target_comm[NOD_BPF_COMM_LEN] = {};
const volatile uint32_t data_snaplen = NOD_BPF_DEFAULT_DATA_SNAPLEN;

#define NOD_BPF_ADMISSION_OPEN 1U

static __always_inline volatile uint32_t *nod_bpf_enter_critical_acquire(void)
{
	uint32_t key = 0;
	volatile uint32_t *admission;
	volatile uint32_t *critical;

	admission = bpf_map_lookup_elem(&nodrop_bpf_admission, &key);
	if(!admission || *admission != NOD_BPF_ADMISSION_OPEN) {
		return NULL;
	}
	critical = bpf_map_lookup_elem(&nodrop_bpf_sys_enter_critical, &key);
	if(!critical) {
		return NULL;
	}
	*critical += 1;
	/* A close racing the optimistic first read wins unless this second read
	 * also observed OPEN. Userspace waits for every per-CPU critical value to
	 * reach zero before it treats the armed map as insertion-stable. */
	if(*admission != NOD_BPF_ADMISSION_OPEN) {
		*critical -= 1;
		return NULL;
	}
	return critical;
}

static __always_inline void nod_bpf_enter_critical_release(volatile uint32_t *critical)
{
	if(critical) {
		*critical -= 1;
	}
}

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

static __always_inline bool nod_bpf_event_is_enter_only(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_EXIT ||
	       event_type == NODE_SYSCALL_EXIT_GROUP;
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

#include "tailcalls/programs.h"

SEC("tp_btf/sys_enter")
int BPF_PROG(handle_sys_enter, struct pt_regs *regs, long id)
{
	uint32_t scratch_key = 0;
	struct nod_bpf_sys_enter_args *args;
	struct nod_bpf_syscall_dispatch dispatch = {};
	volatile uint32_t *enter_critical;
	uint32_t tid;
	uint8_t armed = 1;

	if(!nod_bpf_should_trace_current_stable()) {
		return 0;
	}
	if(nod_bpf_current_is_monitor_internal()) {
		return 0;
	}
	if(!nod_bpf_should_trace_current_uid()) {
		return 0;
	}
	enter_critical = nod_bpf_enter_critical_acquire();
	if(!enter_critical) {
		return 0;
	}
	tid = nod_bpf_tid();
	/* Never let an unmatched marker from an earlier eligible syscall authorize
	 * this syscall's exit path. Arm again only after every entry-side check. */
	bpf_map_delete_elem(&nodrop_bpf_armed_tids, &tid);
	args = bpf_map_lookup_elem(&sys_enter_args_scratch, &scratch_key);
	if(!args) {
		goto out_critical;
	}
	if(!nod_bpf_lookup_syscall_dispatch(id, &dispatch)) {
		goto out_critical;
	}
	/* exit/exit_group never return through the ordinary syscall-exit path.
	 * Their event is emitted entirely by the enter filler, and the ftrace
	 * handoff may synthesize an -EAGAIN return while the same thread runs the
	 * monitor. Never let that synthetic return authorize a duplicate event. */
	if(!nod_bpf_event_is_enter_only(dispatch.event_type)) {
		if(bpf_map_update_elem(&nodrop_bpf_armed_tids, &tid, &armed,
				       BPF_ANY) != 0) {
			/* The matching exit cannot be identified safely. Account the event as
			 * an explicit loss instead of running an unpaired entry filler. */
			nod_bpf_count_seen();
			nod_bpf_count_dropped_not_ready();
			nod_bpf_enter_critical_release(enter_critical);
			return 0;
		}
	}

	args->unused = 0;
	args->id = id;
	args->args[0] = PT_REGS_PARM1_CORE_SYSCALL(regs);
	args->args[1] = PT_REGS_PARM2_CORE_SYSCALL(regs);
	args->args[2] = PT_REGS_PARM3_CORE_SYSCALL(regs);
	args->args[3] = PT_REGS_PARM4_CORE_SYSCALL(regs);
	args->args[4] = PT_REGS_PARM5_CORE_SYSCALL(regs);
	args->args[5] = PT_REGS_PARM6_CORE_SYSCALL(regs);

	nod_bpf_enter_critical_release(enter_critical);
	bpf_tail_call(ctx, &sys_enter_filler_tail_table, dispatch.filler);
	nod_bpf_count_tail_call_miss();
	return 0;

out_critical:
	nod_bpf_enter_critical_release(enter_critical);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(handle_sys_exit, struct pt_regs *regs, long ret)
{
	uint32_t scratch_key = 0;
	struct nod_bpf_sys_exit_args *args;
	uint32_t tid = nod_bpf_tid();
	uint8_t *armed = bpf_map_lookup_elem(&nodrop_bpf_armed_tids, &tid);

	if(!armed) {
		return 0;
	}
	bpf_map_delete_elem(&nodrop_bpf_armed_tids, &tid);
	args = bpf_map_lookup_elem(&sys_exit_args_scratch, &scratch_key);
	if(!args) {
		return 0;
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
