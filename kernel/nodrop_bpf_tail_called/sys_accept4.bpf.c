/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

static __always_inline int nod_bpf_accept4_store(unsigned short event_type,
						 const struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = event_type;
	args.fd = (int)ctx->args[0];
	return bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline int nod_bpf_accept4_emit(long ret)
{
	struct nod_bpf_net_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t key = nod_bpf_tid();
	unsigned int queuepct = 0;
	unsigned int queuelen = 0;
	unsigned int queuemax = 0;
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!args || args->event_type != NODE_SOCKET_ACCEPT4_5) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SOCKET_ACCEPT4_5) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}

	nod_bpf_accept_queue_from_fd(args->fd, &queuepct, &queuelen, &queuemax);
	if(nod_bpf_builder_push_s64(&builder, 0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_socktuple_from_fd(&builder, (int)ret, true) < 0 ||
	   nod_bpf_builder_push_u32(&builder, queuepct) < 0 ||
	   nod_bpf_builder_push_u32(&builder, queuelen) < 0 ||
	   nod_bpf_builder_push_u32(&builder, queuemax) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;

out:
	bpf_map_delete_elem(&inflight_net, &key);
	return rc;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_accept4, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch();
	unsigned short event_type;

	if(!args) {
		return 0;
	}
	event_type = nod_bpf_event_type_from_syscall(args->id);
	nod_bpf_accept4_store(event_type, args);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_accept4, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	nod_bpf_accept4_emit(args->ret);
	return 0;
}
