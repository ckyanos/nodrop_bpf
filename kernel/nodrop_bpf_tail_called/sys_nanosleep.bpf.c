/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_nanosleep, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *enter_args = nod_bpf_enter_scratch();
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	if(!enter_args) {
		return 0;
	}
	args.event_type = NODE_SYSCALL_NANOSLEEP;
	args.ptr0 = (unsigned long long)enter_args->args[0];
	bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_nanosleep, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *exit_args = nod_bpf_exit_scratch();
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();

	if(!exit_args) {
		return 0;
	}
	nod_bpf_count_seen();
	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_NANOSLEEP) {
		nod_bpf_count_skipped();
		return 0;
	}
	if(!nod_bpf_thread_budget_allow_event(NODE_SYSCALL_NANOSLEEP)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_NANOSLEEP) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_timespec_ns(&builder, args->ptr0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, exit_args->ret) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
	}
out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return 0;
}
