/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_brk_munmap_mmap,
	nod_bpf_store_syscall_event_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_brk_munmap_mmap,
	nod_bpf_count_seen();
	nod_bpf_emit_syscall_event(args->ret))
