/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_TAIL_PROG(sys_sendmmsg_x,
	nod_bpf_store_sendmmsg_args(args),
	nod_bpf_emit_sendmmsg_or_recvmmsg_event(args->ret))
