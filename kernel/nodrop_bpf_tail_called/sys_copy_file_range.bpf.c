/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_copy_file_range, struct pt_regs *regs, long id)
{
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_copy_file_range, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	if(!nod_bpf_thread_budget_allow_event(NODE_SYSCALL_COPY_FILE_RANGE)) {
		nod_bpf_count_isolated();
		return 0;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_COPY_FILE_RANGE) < 0) {
		nod_bpf_count_dropped();
		return 0;
	}
	if(nod_bpf_builder_push_s64(&builder, (int)args->args[0]) < 0 ||
	   nod_bpf_builder_push_u64(&builder, args->args[1]) < 0 ||
	   nod_bpf_builder_push_u64(&builder, args->args[4]) < 0 ||
	   nod_bpf_builder_push_s64(&builder, args->ret) < 0 ||
	   nod_bpf_builder_push_s64(&builder, (int)args->args[2]) < 0 ||
	   nod_bpf_builder_push_u64(&builder, args->args[3]) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
	}
	return 0;
}
