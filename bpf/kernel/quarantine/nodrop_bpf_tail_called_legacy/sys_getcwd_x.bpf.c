/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_getcwd_x, nod_bpf_store_getcwd_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_getcwd_x,
	nod_bpf_count_seen();
	nod_bpf_emit_getcwd_event(args->ret))
