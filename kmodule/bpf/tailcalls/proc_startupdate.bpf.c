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

static __always_inline uint32_t nod_bpf_proc_clone_flags_to_nod(unsigned long flags)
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

static __always_inline bool nod_bpf_proc_is_clone_like(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_CLONE_11 ||
	       event_type == NODE_SYSCALL_CLONE_17 ||
	       event_type == NODE_SYSCALL_CLONE_20 ||
	       event_type == NODE_SYSCALL_CLONE3;
}

static __always_inline bool nod_bpf_proc_has_cgroups_param(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_CLONE_20 ||
	       event_type == NODE_SYSCALL_FORK_20 ||
	       event_type == NODE_SYSCALL_VFORK_20 ||
	       event_type == NODE_SYSCALL_CLONE3;
}

static __always_inline bool nod_bpf_proc_has_vpid_params(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_CLONE_11 ||
	       event_type == NODE_SYSCALL_FORK ||
	       event_type == NODE_SYSCALL_VFORK ||
	       event_type == NODE_SYSCALL_CLONE_20 ||
	       event_type == NODE_SYSCALL_FORK_20 ||
	       event_type == NODE_SYSCALL_VFORK_20 ||
	       event_type == NODE_SYSCALL_CLONE3;
}

static __always_inline int nod_bpf_proc_store_args(unsigned short event_type,
						   const struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_clone_args args = {};
	uint32_t tid = nod_bpf_tid();
	unsigned long long flags = 0;

	switch(event_type) {
	case NODE_SYSCALL_CLONE_11:
	case NODE_SYSCALL_CLONE_17:
	case NODE_SYSCALL_CLONE_20:
		flags = (unsigned long long)ctx->args[0];
		break;
	case NODE_SYSCALL_FORK:
	case NODE_SYSCALL_FORK_17:
	case NODE_SYSCALL_FORK_20:
	case NODE_SYSCALL_VFORK:
	case NODE_SYSCALL_VFORK_17:
	case NODE_SYSCALL_VFORK_20:
		flags = 0;
		break;
	case NODE_SYSCALL_CLONE3:
		if(ctx->args[0]) {
			bpf_probe_read_user(&flags, sizeof(flags), (const void *)ctx->args[0]);
		}
		break;
	default:
		return -1;
	}

	args.event_type = event_type;
	args.flags = flags;
	return bpf_map_update_elem(&inflight_clone, &tid, &args, BPF_ANY);
}

static __always_inline uint32_t nod_bpf_proc_parent_pid(struct task_struct *task)
{
	struct task_struct *parent;

	if(!task) {
		return 0;
	}
	parent = BPF_CORE_READ(task, real_parent);
	if(!parent) {
		return 0;
	}
	return (uint32_t)BPF_CORE_READ(parent, pid);
}

static __always_inline struct pid *nod_bpf_proc_pid_struct(struct task_struct *task,
							    enum pid_type type)
{
	struct pid *pid = NULL;

	if(!task) {
		return NULL;
	}
	switch(type) {
	case PIDTYPE_PID:
		BPF_CORE_READ_INTO(&pid, task, thread_pid);
		break;
	case PIDTYPE_TGID:
		BPF_CORE_READ_INTO(&pid, task, signal, pids[type]);
		break;
	default:
		break;
	}
	return pid;
}

static __always_inline int32_t nod_bpf_proc_pid_vnr(struct task_struct *task,
						    enum pid_type type)
{
	struct pid *pid = nod_bpf_proc_pid_struct(task, type);
	struct pid_namespace *ns = NULL;
	struct upid upid = {};
	uint32_t pid_level = 0;
	uint32_t ns_level = 0;

	if(!pid) {
		return 0;
	}
	BPF_CORE_READ_INTO(&pid_level, pid, level);
	BPF_CORE_READ_INTO(&ns, pid, numbers[pid_level].ns);
	if(!ns) {
		return 0;
	}
	BPF_CORE_READ_INTO(&ns_level, ns, level);
	if(ns_level > pid_level) {
		return 0;
	}
	BPF_CORE_READ_INTO(&upid, pid, numbers[ns_level]);
	if(upid.ns != ns) {
		return 0;
	}
	return upid.nr;
}

static __always_inline int nod_bpf_proc_emit_common(struct nod_bpf_event_builder *builder,
						    unsigned short event_type,
						    long ret,
						    uint64_t flags)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm = NULL;
	char comm[NOD_BPF_COMM_LEN] = {};
	uint32_t tid = nod_bpf_tid();
	uint32_t pid = nod_bpf_pid();
	uint32_t ppid = nod_bpf_proc_parent_pid(task);
	uint32_t uid = nod_bpf_uid();
	uint32_t gid = nod_bpf_current_gid();
	uint64_t fdlimit = nod_bpf_current_fdlimit();
	uint64_t pgft_maj = 0;
	uint64_t pgft_min = 0;
	uint32_t vm_size = 0;
	uint32_t vm_rss = 0;
	uint32_t vm_swap = 0;
	int32_t vtid = 0;
	int32_t vpid = 0;

	if(task) {
		mm = BPF_CORE_READ(task, mm);
		pgft_maj = (uint64_t)BPF_CORE_READ(task, maj_flt);
		pgft_min = (uint64_t)BPF_CORE_READ(task, min_flt);
		vm_size = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_vm_size_kb(mm));
		vm_rss = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_rss_kb(mm));
		vm_swap = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_swap_kb(mm));
		vtid = nod_bpf_proc_pid_vnr(task, PIDTYPE_PID);
		vpid = nod_bpf_proc_pid_vnr(task, PIDTYPE_TGID);
	}
	if(bpf_get_current_comm(&comm, sizeof(comm)) < 0) {
		comm[0] = '\0';
	}

	if(nod_bpf_builder_push_s64(builder, ret) < 0 ||
	   nod_bpf_seq_push_current_exe_args(builder) < 0 ||
	   nod_bpf_builder_push_s64(builder, (int64_t)tid) < 0 ||
	   nod_bpf_builder_push_s64(builder, (int64_t)pid) < 0 ||
	   nod_bpf_builder_push_s64(builder, (int64_t)ppid) < 0 ||
	   nod_bpf_seq_push_empty(builder) < 0 ||
	   nod_bpf_builder_push_s64(builder, (int64_t)fdlimit) < 0 ||
	   nod_bpf_builder_push_u64(builder, pgft_maj) < 0 ||
	   nod_bpf_builder_push_u64(builder, pgft_min) < 0 ||
	   nod_bpf_builder_push_u32(builder, vm_size) < 0 ||
	   nod_bpf_builder_push_u32(builder, vm_rss) < 0 ||
	   nod_bpf_builder_push_u32(builder, vm_swap) < 0 ||
	   nod_bpf_builder_push_mem(builder, comm, NOD_BPF_COMM_LEN) < 0) {
		return -1;
	}

	if(nod_bpf_proc_has_cgroups_param(event_type) &&
	   nod_bpf_seq_push_empty(builder) < 0) {
		return -1;
	}
	if(nod_bpf_builder_push_u32(builder, (uint32_t)flags) < 0 ||
	   nod_bpf_builder_push_u32(builder, uid) < 0 ||
	   nod_bpf_builder_push_u32(builder, gid) < 0) {
		return -1;
	}
	if(nod_bpf_proc_has_vpid_params(event_type)) {
		if(nod_bpf_builder_push_s64(builder, (int64_t)vtid) < 0 ||
		   nod_bpf_builder_push_s64(builder, (int64_t)vpid) < 0) {
			return -1;
		}
	}
	return 0;
}

static __always_inline int nod_bpf_proc_emit(unsigned short event_type,
					     const struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_clone_args *stored;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	uint64_t flags = 0;
	long ret;
	int rc = -1;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	ret = ctx->ret;

	stored = bpf_map_lookup_elem(&inflight_clone, &tid);
	if(stored && stored->event_type == event_type) {
		flags = stored->flags;
	} else if(nod_bpf_proc_is_clone_like(event_type)) {
		nod_bpf_count_skipped();
		goto out;
	} else if(event_type != NODE_SYSCALL_FORK &&
		  event_type != NODE_SYSCALL_FORK_17 &&
		  event_type != NODE_SYSCALL_FORK_20 &&
		  event_type != NODE_SYSCALL_VFORK &&
		  event_type != NODE_SYSCALL_VFORK_17 &&
		  event_type != NODE_SYSCALL_VFORK_20) {
		nod_bpf_count_skipped();
		goto out;
	}

	if(!nod_bpf_thread_budget_allow_event(event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}

	flags = nod_bpf_proc_clone_flags_to_nod((unsigned long)flags);
	if(ret > 0) {
		flags |= NOD_CL_CHILD_IN_PIDNS;
	}
	if(nod_bpf_proc_emit_common(&builder, event_type, ret, flags) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;

out:
	bpf_map_delete_elem(&inflight_clone, &tid);
	return rc;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_proc_startupdate, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch();
	unsigned short event_type;

	if(!args) {
		return 0;
	}
	event_type = nod_bpf_event_type_from_syscall(args->id);
	nod_bpf_proc_store_args(event_type, args);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_proc_startupdate, struct pt_regs *regs, long ret)
{
	struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch();
	unsigned short event_type;

	if(!args) {
		return 0;
	}
	event_type = nod_bpf_event_type_from_syscall(args->id);
	nod_bpf_count_seen();
	nod_bpf_proc_emit(event_type, args);
	return 0;
}
