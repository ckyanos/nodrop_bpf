/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_TAIL_PROG(sys_signalfd_x,
	nod_bpf_store_signalfd_args(args),
	nod_bpf_emit_signalfd_event(args->ret))
