/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_TAIL_PROG(sys_umount2_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_proc_misc_event(args->ret))
