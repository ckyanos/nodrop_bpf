/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_readv_preadv, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch();
	unsigned short event_type;

	if(!args) {
		return 0;
	}
	event_type = nod_bpf_event_type_from_syscall(args->id);
	nod_bpf_store_rw_args(event_type, args);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_readv_preadv, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();
	unsigned short event_type;

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	event_type = nod_bpf_event_type_from_syscall(args->id);
	return nod_bpf_emit_rw_event(event_type, args);
}
