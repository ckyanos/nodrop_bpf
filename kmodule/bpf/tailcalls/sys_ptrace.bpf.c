/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_ptrace, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *enter_args = nod_bpf_enter_scratch();
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	if(!enter_args) {
		return 0;
	}

	args.event_type = nod_bpf_event_type_from_syscall(enter_args->id);
	args.arg0 = (unsigned int)enter_args->args[0];
	args.sarg0 = (int)enter_args->args[1];
	args.ptr0 = (unsigned long long)enter_args->args[2];
	args.ptr1 = (unsigned long long)enter_args->args[3];
	bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_ptrace, struct pt_regs *regs, long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	uint16_t request;
	unsigned long long addr;

	nod_bpf_count_seen();
	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args) {
		nod_bpf_count_skipped();
		return 0;
	}

	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}

	request = nod_bpf_ptrace_request_to_nod(args->arg0);
	addr = ret < 0 ? 0 : args->ptr0;

	if(nod_bpf_builder_push_u16(&builder, request) < 0 ||
	   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_ptrace_addr(&builder, addr) < 0 ||
	   nod_bpf_builder_push_ptrace_data(&builder, request, args->ptr1, ret) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
	}

out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return 0;
}
