/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_TAIL_PROG(sys_fstat_x,
	nod_bpf_store_fstat_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_fstat_event(args->ret))
