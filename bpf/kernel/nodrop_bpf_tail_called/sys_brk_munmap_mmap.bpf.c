/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

static __always_inline void nod_bpf_brk_mmap_args_from_sys_args(struct nod_bpf_misc_args *args,
								unsigned short event_type,
								const unsigned long *sys_args)
{
	args->event_type = event_type;
	switch(event_type) {
	case NODE_SYSCALL_BRK_4:
		args->ptr0 = (unsigned long long)sys_args[0];
		break;
	case NODE_SYSCALL_MMAP:
	case NODE_SYSCALL_MMAP2:
		args->ptr0 = (unsigned long long)sys_args[0];
		args->ptr1 = (unsigned long long)sys_args[1];
		args->arg0 = (unsigned int)sys_args[2];
		args->arg1 = (unsigned int)sys_args[3];
		args->sarg0 = (int)sys_args[4];
		args->ptr2 = (unsigned long long)sys_args[5];
		break;
	case NODE_SYSCALL_MUNMAP:
		args->ptr0 = (unsigned long long)sys_args[0];
		args->ptr1 = (unsigned long long)sys_args[1];
		break;
	default:
		break;
	}
}

static __noinline int nod_bpf_brk_mmap_emit(const struct nod_bpf_misc_args *args, long ret)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t vm_size = 0;
	uint32_t vm_rss = 0;
	uint32_t vm_swap = 0;

	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		return 0;
	}

	nod_bpf_current_mm_sizes(&vm_size, &vm_rss, &vm_swap);
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		return -1;
	}

	switch(args->event_type) {
	case NODE_SYSCALL_BRK_4:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, (unsigned long long)ret) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_size) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_rss) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_swap) < 0) {
			goto drop;
		}
		break;
	case NODE_SYSCALL_MMAP:
	case NODE_SYSCALL_MMAP2:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, nod_bpf_prot_flags_to_nod(args->arg0)) < 0 ||
		   nod_bpf_builder_push_u32(&builder, nod_bpf_mmap_flags_to_nod(args->arg1)) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_u64(&builder, (unsigned long long)ret) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_size) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_rss) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_swap) < 0) {
			goto drop;
		}
		break;
	case NODE_SYSCALL_MUNMAP:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_size) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_rss) < 0 ||
		   nod_bpf_builder_push_u32(&builder, vm_swap) < 0) {
			goto drop;
		}
		break;
	default:
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_skipped();
		return -1;
	}

	if(nod_bpf_builder_emit(&builder) < 0) {
		goto drop;
	}
	return 0;

drop:
	nod_bpf_builder_abort(&builder);
	return -1;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_brk_munmap_mmap, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *enter_args = nod_bpf_enter_scratch();
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	if(!enter_args) {
		return 0;
	}

	nod_bpf_brk_mmap_args_from_sys_args(&args,
					    nod_bpf_event_type_from_syscall(enter_args->id),
					    enter_args->args);
	bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_brk_munmap_mmap, struct pt_regs *regs, long ret)
{
	struct nod_bpf_misc_args *args;
	uint32_t tid = nod_bpf_tid();

	nod_bpf_count_seen();
	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args) {
		nod_bpf_count_skipped();
		return 0;
	}

	if(nod_bpf_brk_mmap_emit(args, ret) < 0) {
		nod_bpf_count_dropped();
	}
	bpf_map_delete_elem(&inflight_misc, &tid);
	return 0;
}
