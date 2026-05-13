/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

static __always_inline int
nod_bpf_getres_ids_store(unsigned short event_type, const struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	if(event_type != NODE_SYSCALL_GETRESUID && event_type != NODE_SYSCALL_GETRESGID) {
		return -1;
	}

	args.event_type = event_type;
	args.ptr0 = (unsigned long long)ctx->args[0];
	args.ptr1 = (unsigned long long)ctx->args[1];
	args.ptr2 = (unsigned long long)ctx->args[2];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_getres_ids_emit(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	uint32_t id0 = 0;
	uint32_t id1 = 0;
	uint32_t id2 = 0;
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || (args->event_type != NODE_SYSCALL_GETRESUID &&
		     args->event_type != NODE_SYSCALL_GETRESGID)) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	if(bpf_probe_read_user(&id0, sizeof(id0), (const void *)args->ptr0) < 0 ||
	   bpf_probe_read_user(&id1, sizeof(id1), (const void *)args->ptr1) < 0 ||
	   bpf_probe_read_user(&id2, sizeof(id2), (const void *)args->ptr2) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_u32(&builder, id0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, id1) < 0 ||
	   nod_bpf_builder_push_u32(&builder, id2) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;

out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return rc;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_getresuid_and_gid, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch();
	unsigned short event_type;

	if(!args) {
		return 0;
	}
	event_type = nod_bpf_event_type_from_syscall(args->id);
	nod_bpf_getres_ids_store(event_type, args);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_getresuid_and_gid, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	nod_bpf_getres_ids_emit(args->ret);
	return 0;
}
