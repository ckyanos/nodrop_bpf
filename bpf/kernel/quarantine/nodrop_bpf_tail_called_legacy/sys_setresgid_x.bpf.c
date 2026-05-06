/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_setresgid_x,
	nod_bpf_store_setres_ids_args(nod_bpf_event_type_from_syscall(args->id), args))
