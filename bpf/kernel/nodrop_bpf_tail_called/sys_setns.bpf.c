/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

#ifndef NOD_BPF_LINUX_CLONE_VM
#define NOD_BPF_LINUX_CLONE_VM 0x00000100UL
#define NOD_BPF_LINUX_CLONE_FS 0x00000200UL
#define NOD_BPF_LINUX_CLONE_FILES 0x00000400UL
#define NOD_BPF_LINUX_CLONE_SIGHAND 0x00000800UL
#define NOD_BPF_LINUX_CLONE_PTRACE 0x00002000UL
#define NOD_BPF_LINUX_CLONE_VFORK 0x00004000UL
#define NOD_BPF_LINUX_CLONE_PARENT 0x00008000UL
#define NOD_BPF_LINUX_CLONE_THREAD 0x00010000UL
#define NOD_BPF_LINUX_CLONE_NEWNS 0x00020000UL
#define NOD_BPF_LINUX_CLONE_SYSVSEM 0x00040000UL
#define NOD_BPF_LINUX_CLONE_SETTLS 0x00080000UL
#define NOD_BPF_LINUX_CLONE_PARENT_SETTID 0x00100000UL
#define NOD_BPF_LINUX_CLONE_CHILD_CLEARTID 0x00200000UL
#define NOD_BPF_LINUX_CLONE_UNTRACED 0x00800000UL
#define NOD_BPF_LINUX_CLONE_CHILD_SETTID 0x01000000UL
#define NOD_BPF_LINUX_CLONE_NEWCGROUP 0x02000000UL
#define NOD_BPF_LINUX_CLONE_NEWUTS 0x04000000UL
#define NOD_BPF_LINUX_CLONE_NEWIPC 0x08000000UL
#define NOD_BPF_LINUX_CLONE_NEWUSER 0x10000000UL
#define NOD_BPF_LINUX_CLONE_NEWPID 0x20000000UL
#define NOD_BPF_LINUX_CLONE_NEWNET 0x40000000UL
#define NOD_BPF_LINUX_CLONE_IO 0x80000000UL
#endif

static __always_inline uint32_t nod_bpf_clone_flags_to_nod(unsigned long flags)
{
	uint32_t res = 0;

	if(flags & NOD_BPF_LINUX_CLONE_FILES) res |= NOD_CL_CLONE_FILES;
	if(flags & NOD_BPF_LINUX_CLONE_FS) res |= NOD_CL_CLONE_FS;
	if(flags & NOD_BPF_LINUX_CLONE_IO) res |= NOD_CL_CLONE_IO;
	if(flags & NOD_BPF_LINUX_CLONE_NEWIPC) res |= NOD_CL_CLONE_NEWIPC;
	if(flags & NOD_BPF_LINUX_CLONE_NEWNET) res |= NOD_CL_CLONE_NEWNET;
	if(flags & NOD_BPF_LINUX_CLONE_NEWNS) res |= NOD_CL_CLONE_NEWNS;
	if(flags & NOD_BPF_LINUX_CLONE_NEWPID) res |= NOD_CL_CLONE_NEWPID;
	if(flags & NOD_BPF_LINUX_CLONE_NEWUTS) res |= NOD_CL_CLONE_NEWUTS;
	if(flags & NOD_BPF_LINUX_CLONE_PARENT_SETTID) res |= NOD_CL_CLONE_PARENT_SETTID;
	if(flags & NOD_BPF_LINUX_CLONE_PARENT) res |= NOD_CL_CLONE_PARENT;
	if(flags & NOD_BPF_LINUX_CLONE_PTRACE) res |= NOD_CL_CLONE_PTRACE;
	if(flags & NOD_BPF_LINUX_CLONE_SIGHAND) res |= NOD_CL_CLONE_SIGHAND;
	if(flags & NOD_BPF_LINUX_CLONE_SYSVSEM) res |= NOD_CL_CLONE_SYSVSEM;
	if(flags & NOD_BPF_LINUX_CLONE_THREAD) res |= NOD_CL_CLONE_THREAD;
	if(flags & NOD_BPF_LINUX_CLONE_UNTRACED) res |= NOD_CL_CLONE_UNTRACED;
	if(flags & NOD_BPF_LINUX_CLONE_VM) res |= NOD_CL_CLONE_VM;
	if(flags & NOD_BPF_LINUX_CLONE_NEWUSER) res |= NOD_CL_CLONE_NEWUSER;
	if(flags & NOD_BPF_LINUX_CLONE_CHILD_CLEARTID) res |= NOD_CL_CLONE_CHILD_CLEARTID;
	if(flags & NOD_BPF_LINUX_CLONE_CHILD_SETTID) res |= NOD_CL_CLONE_CHILD_SETTID;
	if(flags & NOD_BPF_LINUX_CLONE_SETTLS) res |= NOD_CL_CLONE_SETTLS;
	if(flags & NOD_BPF_LINUX_CLONE_VFORK) res |= NOD_CL_CLONE_VFORK;
	if(flags & NOD_BPF_LINUX_CLONE_NEWCGROUP) res |= NOD_CL_CLONE_NEWCGROUP;
	return res;
}

static __always_inline int nod_bpf_setns_store(const struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_SETNS;
	args.sarg0 = (int)ctx->args[0];
	args.arg0 = nod_bpf_clone_flags_to_nod((unsigned long)ctx->args[1]);
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_setns_emit(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_SETNS) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_SETNS) < 0) {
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
int BPF_PROG(tail_enter_sys_setns, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_setns_store(args);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_setns, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();

	if(!args) {
		return 0;
	}
	nod_bpf_count_seen();
	nod_bpf_setns_emit(args->ret);
	return 0;
}
