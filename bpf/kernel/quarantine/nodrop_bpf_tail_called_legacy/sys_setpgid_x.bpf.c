/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_setpgid_x,
	nod_bpf_store_setpgid_args(nod_bpf_event_type_from_syscall(args->id), args))
