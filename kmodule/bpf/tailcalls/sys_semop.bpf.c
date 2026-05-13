/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_semop, struct pt_regs *regs, long id)
{
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_semop, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_sembuf_user sop0 = {};
	struct nod_bpf_sembuf_user sop1 = {};
	unsigned long long sops;
	unsigned int nsops;

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	if(!nod_bpf_thread_budget_allow_event(NODE_SYSCALL_SEMOP)) {
		nod_bpf_count_isolated();
		return 0;
	}
	sops = args->args[1];
	nsops = (unsigned int)args->args[2];
	if(sops && nsops > 0) {
		bpf_probe_read_user(&sop0, sizeof(sop0), (const void *)sops);
	}
	if(sops && nsops > 1) {
		bpf_probe_read_user(&sop1, sizeof(sop1),
				    (const void *)(sops + sizeof(struct nod_bpf_sembuf_user)));
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_SEMOP) < 0) {
		nod_bpf_count_dropped();
		return 0;
	}
	if(nod_bpf_builder_push_s64(&builder, (int)args->args[0]) < 0 ||
	   nod_bpf_builder_push_s64(&builder, args->ret) < 0 ||
	   nod_bpf_builder_push_u32(&builder, nsops) < 0 ||
	   nod_bpf_builder_push_u16(&builder, sop0.sem_num) < 0 ||
	   nod_bpf_builder_push_s64(&builder, sop0.sem_op) < 0 ||
	   nod_bpf_builder_push_u16(&builder, nod_bpf_semop_flags_to_nod(sop0.sem_flg)) < 0 ||
	   nod_bpf_builder_push_u16(&builder, sop1.sem_num) < 0 ||
	   nod_bpf_builder_push_s64(&builder, sop1.sem_op) < 0 ||
	   nod_bpf_builder_push_u16(&builder, nod_bpf_semop_flags_to_nod(sop1.sem_flg)) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
	}
	return 0;
}
