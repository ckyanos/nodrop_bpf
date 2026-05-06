/* Active NoDrop tail-called filler. Included by programs.h. */

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_empty, )
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_empty, nod_bpf_count_seen())
