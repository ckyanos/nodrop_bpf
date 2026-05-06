/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_TAIL_PROG(sys_fchdir_x,
	nod_bpf_store_fchdir_args(args),
	nod_bpf_emit_fchdir_event(args->ret))
