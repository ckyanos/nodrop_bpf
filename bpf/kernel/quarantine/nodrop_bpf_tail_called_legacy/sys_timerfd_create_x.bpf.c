/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_TAIL_PROG(sys_timerfd_create_x,
	nod_bpf_store_timerfd_args(args),
	nod_bpf_emit_timerfd_event(args->ret))
