/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_EXACT_TAIL_PROG(sys_epoll_wait_x,
	,
	nod_bpf_emit_epollwait_event(args))
