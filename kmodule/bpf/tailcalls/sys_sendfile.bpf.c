/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

static __always_inline void nod_bpf_sendfile_args_from_sys_args(struct nod_bpf_misc_args *args,
								unsigned short event_type,
								const unsigned long *sys_args)
{
	args->event_type = event_type;
	args->sarg0 = (int)sys_args[0];
	args->sarg1 = (int)sys_args[1];
	args->ptr0 = (unsigned long long)sys_args[2];
	args->ptr1 = (unsigned long long)sys_args[3];
}

static __noinline int nod_bpf_sendfile_emit(const struct nod_bpf_misc_args *args, long ret)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	unsigned long long offset;

	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		return 0;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		return -1;
	}

	offset = nod_bpf_read_user_off_t_or_zero(args->ptr0);
	if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
	   nod_bpf_builder_push_u64(&builder, offset) < 0 ||
	   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_u64(&builder, nod_bpf_read_user_off_t_or_zero(args->ptr0)) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		return -1;
	}
	return 0;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_sendfile, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *enter_args = nod_bpf_enter_scratch();
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	if(!enter_args) {
		return 0;
	}

	nod_bpf_sendfile_args_from_sys_args(&args,
					    nod_bpf_event_type_from_syscall(enter_args->id),
					    enter_args->args);
	bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_sendfile, struct pt_regs *regs, long ret)
{
	struct nod_bpf_misc_args *args;
	uint32_t tid = nod_bpf_tid();

	nod_bpf_count_seen();
	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args) {
		nod_bpf_count_skipped();
		return 0;
	}

	if(nod_bpf_sendfile_emit(args, ret) < 0) {
		nod_bpf_count_dropped();
	}
	bpf_map_delete_elem(&inflight_misc, &tid);
	return 0;
}
