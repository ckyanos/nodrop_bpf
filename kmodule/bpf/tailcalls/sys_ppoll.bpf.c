/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

static __always_inline int nod_bpf_ppoll_emit(const struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	unsigned int nfds;
	unsigned long long timeout_ptr;
	unsigned long long sigmask_ptr;
	unsigned long long sigmask = 0;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	nfds = (unsigned int)ctx->args[1];
	timeout_ptr = (unsigned long long)ctx->args[2];
	sigmask_ptr = (unsigned long long)ctx->args[3];

	if(!nod_bpf_thread_budget_allow_event(NODE_SYSCALL_PPOLL)) {
		nod_bpf_count_isolated();
		return -1;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_PPOLL) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}
	if(sigmask_ptr &&
	   bpf_probe_read_user(&sigmask, sizeof(sigmask), (const void *)sigmask_ptr) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
		return -1;
	}

	if(nod_bpf_builder_push_poll_fds(&builder, ctx->args[0], nfds, true) < 0 ||
	   nod_bpf_builder_push_timespec_ns(&builder, timeout_ptr) < 0 ||
	   nod_bpf_builder_push_u64(&builder, sigmask) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ctx->ret) < 0 ||
	   nod_bpf_builder_push_poll_fds(&builder, ctx->args[0], nfds, false) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_ppoll, struct pt_regs *regs, long id)
{
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_ppoll, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	nod_bpf_ppoll_emit(args);
	return 0;
}
