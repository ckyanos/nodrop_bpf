/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

static __always_inline int nod_bpf_openat2_store(const struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_open_args args = {};
	struct nod_bpf_open_how how = {};
	uint32_t tid = nod_bpf_tid();

	if(bpf_probe_read_user(&how, sizeof(how), (const void *)ctx->args[2]) < 0) {
		return -1;
	}
	args.event_type = NODE_SYSCALL_OPENAT2;
	args.dirfd = nod_bpf_normalize_dirfd((long)ctx->args[0]);
	args.pathname_ptr = (unsigned long long)ctx->args[1];
	args.flags = nod_bpf_open_flags_to_nod(how.flags);
	args.mode = nod_bpf_open_mode_to_nod(how.flags, how.mode);
	args.resolve = nod_bpf_openat2_resolve_to_nod(how.resolve);
	return bpf_map_update_elem(&inflight_open, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_openat2_emit(long ret)
{
	struct nod_bpf_open_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_open, &tid);
	if(!args || args->event_type != NODE_SYSCALL_OPENAT2) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_OPENAT2) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_s64(&builder, args->dirfd) < 0 ||
	   nod_bpf_builder_push_user_str(&builder, (const char *)args->pathname_ptr) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->flags) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->mode) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->resolve) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;

out:
	bpf_map_delete_elem(&inflight_open, &tid);
	return rc;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_openat2, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_openat2_store(args);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_openat2, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	nod_bpf_openat2_emit(args->ret);
	return 0;
}
