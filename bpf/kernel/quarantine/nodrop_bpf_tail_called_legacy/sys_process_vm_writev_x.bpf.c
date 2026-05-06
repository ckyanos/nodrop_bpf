/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_process_vm_writev_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_process_vm_writev_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
