/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_TAIL_PROG(sys_getdents64_x,
	nod_bpf_store_getdents_fd(nod_bpf_event_type_from_syscall(args->id), (int)args->args[0]),
	nod_bpf_emit_getdents_event(args->ret))
