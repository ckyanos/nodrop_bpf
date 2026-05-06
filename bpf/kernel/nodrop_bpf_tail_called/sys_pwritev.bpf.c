/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_pwritev, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_store_rw_args(NODE_SYSCALL_PWRITEV, args);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_pwritev, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	return nod_bpf_emit_rw_event(NODE_SYSCALL_PWRITEV, args);
}
