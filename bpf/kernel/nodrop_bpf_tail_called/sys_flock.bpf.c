/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

#define NOD_BPF_LINUX_LOCK_SH 1U
#define NOD_BPF_LINUX_LOCK_EX 2U
#define NOD_BPF_LINUX_LOCK_NB 4U
#define NOD_BPF_LINUX_LOCK_UN 8U

static __always_inline uint32_t nod_bpf_flock_flags_to_nod(unsigned int flags)
{
	uint32_t res = 0;

	if(flags & NOD_BPF_LINUX_LOCK_EX) res |= NOD_LOCK_EX;
	if(flags & NOD_BPF_LINUX_LOCK_SH) res |= NOD_LOCK_SH;
	if(flags & NOD_BPF_LINUX_LOCK_UN) res |= NOD_LOCK_UN;
	if(flags & NOD_BPF_LINUX_LOCK_NB) res |= NOD_LOCK_NB;
	return res;
}

static __always_inline int nod_bpf_flock_store(const struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_FLOCK;
	args.sarg0 = (int)ctx->args[0];
	args.arg0 = nod_bpf_flock_flags_to_nod((unsigned int)ctx->args[1]);
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_flock_emit(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_FLOCK) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_FLOCK) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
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
int BPF_PROG(tail_enter_sys_flock, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_flock_store(args);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_flock, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	nod_bpf_flock_emit(args->ret);
	return 0;
}
