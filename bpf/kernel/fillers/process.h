#ifndef NODROP_BPF_FILLERS_PROCESS_H_
#define NODROP_BPF_FILLERS_PROCESS_H_

#include "common.h"

#define NOD_BPF_AT_EMPTY_PATH 0x1000
#define NOD_BPF_AT_SYMLINK_NOFOLLOW 0x100
#define NOD_BPF_CL_CHILD_IN_PIDNS (1ULL << 0)
#define NOD_BPF_EXEC_EXE_MAX 128
#define NOD_BPF_EXEC_ARGS_MAX 192
#define NOD_BPF_EXEC_ENV_MAX 192
#define NOD_BPF_EXEC_CWD_MAX 1
#define NOD_BPF_EXECVE_FILENAME_OFF 0
#define NOD_BPF_EXECVE_RES_OFF (NOD_BPF_EXECVE_FILENAME_OFF + NOD_BPF_MAX_PATH)
#define NOD_BPF_EXECVE_EXE_OFF (NOD_BPF_EXECVE_RES_OFF + sizeof(int64_t))
#define NOD_BPF_EXECVE_ARGS_OFF (NOD_BPF_EXECVE_EXE_OFF + NOD_BPF_EXEC_EXE_MAX)
#define NOD_BPF_EXECVE_TID_OFF (NOD_BPF_EXECVE_ARGS_OFF + NOD_BPF_EXEC_ARGS_MAX)
#define NOD_BPF_EXECVE_PID_OFF (NOD_BPF_EXECVE_TID_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVE_PTID_OFF (NOD_BPF_EXECVE_PID_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVE_CWD_OFF (NOD_BPF_EXECVE_PTID_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVE_FDLIMIT_OFF (NOD_BPF_EXECVE_CWD_OFF + NOD_BPF_EXEC_CWD_MAX)
#define NOD_BPF_EXECVE_PGFT_MAJ_OFF (NOD_BPF_EXECVE_FDLIMIT_OFF + sizeof(uint64_t))
#define NOD_BPF_EXECVE_PGFT_MIN_OFF (NOD_BPF_EXECVE_PGFT_MAJ_OFF + sizeof(uint64_t))
#define NOD_BPF_EXECVE_VM_SIZE_OFF (NOD_BPF_EXECVE_PGFT_MIN_OFF + sizeof(uint64_t))
#define NOD_BPF_EXECVE_VM_RSS_OFF (NOD_BPF_EXECVE_VM_SIZE_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVE_VM_SWAP_OFF (NOD_BPF_EXECVE_VM_RSS_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVE_COMM_OFF (NOD_BPF_EXECVE_VM_SWAP_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVE_CGROUPS_OFF (NOD_BPF_EXECVE_COMM_OFF + NOD_BPF_COMM_LEN)
#define NOD_BPF_EXECVE_ENV_OFF (NOD_BPF_EXECVE_CGROUPS_OFF + 1)
#define NOD_BPF_EXECVE_TTY_OFF (NOD_BPF_EXECVE_ENV_OFF + NOD_BPF_EXEC_ENV_MAX)
#define NOD_BPF_EXECVE_PGID_OFF (NOD_BPF_EXECVE_TTY_OFF + sizeof(int32_t))
#define NOD_BPF_EXECVE_LOGINUID_OFF (NOD_BPF_EXECVE_PGID_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVE_FLAGS_OFF (NOD_BPF_EXECVE_LOGINUID_OFF + sizeof(int32_t))
#define NOD_BPF_EXECVE_PAYLOAD_SIZE (NOD_BPF_EXECVE_FLAGS_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_DIRFD_OFF 0
#define NOD_BPF_EXECVEAT_PATH_OFF (NOD_BPF_EXECVEAT_DIRFD_OFF + sizeof(int64_t))
#define NOD_BPF_EXECVEAT_FLAGS1_OFF (NOD_BPF_EXECVEAT_PATH_OFF + NOD_BPF_MAX_PATH)
#define NOD_BPF_EXECVEAT_RES_OFF (NOD_BPF_EXECVEAT_FLAGS1_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_EXE_OFF (NOD_BPF_EXECVEAT_RES_OFF + sizeof(int64_t))
#define NOD_BPF_EXECVEAT_ARGS_OFF (NOD_BPF_EXECVEAT_EXE_OFF + NOD_BPF_EXEC_EXE_MAX)
#define NOD_BPF_EXECVEAT_TID_OFF (NOD_BPF_EXECVEAT_ARGS_OFF + NOD_BPF_EXEC_ARGS_MAX)
#define NOD_BPF_EXECVEAT_PID_OFF (NOD_BPF_EXECVEAT_TID_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_PTID_OFF (NOD_BPF_EXECVEAT_PID_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_CWD_OFF (NOD_BPF_EXECVEAT_PTID_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_FDLIMIT_OFF (NOD_BPF_EXECVEAT_CWD_OFF + NOD_BPF_EXEC_CWD_MAX)
#define NOD_BPF_EXECVEAT_PGFT_MAJ_OFF (NOD_BPF_EXECVEAT_FDLIMIT_OFF + sizeof(uint64_t))
#define NOD_BPF_EXECVEAT_PGFT_MIN_OFF (NOD_BPF_EXECVEAT_PGFT_MAJ_OFF + sizeof(uint64_t))
#define NOD_BPF_EXECVEAT_VM_SIZE_OFF (NOD_BPF_EXECVEAT_PGFT_MIN_OFF + sizeof(uint64_t))
#define NOD_BPF_EXECVEAT_VM_RSS_OFF (NOD_BPF_EXECVEAT_VM_SIZE_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_VM_SWAP_OFF (NOD_BPF_EXECVEAT_VM_RSS_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_COMM_OFF (NOD_BPF_EXECVEAT_VM_SWAP_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_CGROUPS_OFF (NOD_BPF_EXECVEAT_COMM_OFF + NOD_BPF_COMM_LEN)
#define NOD_BPF_EXECVEAT_ENV_OFF (NOD_BPF_EXECVEAT_CGROUPS_OFF + 1)
#define NOD_BPF_EXECVEAT_TTY_OFF (NOD_BPF_EXECVEAT_ENV_OFF + NOD_BPF_EXEC_ENV_MAX)
#define NOD_BPF_EXECVEAT_PGID_OFF (NOD_BPF_EXECVEAT_TTY_OFF + sizeof(int32_t))
#define NOD_BPF_EXECVEAT_LOGINUID_OFF (NOD_BPF_EXECVEAT_PGID_OFF + sizeof(uint32_t))
#define NOD_BPF_EXECVEAT_FLAGS2_OFF (NOD_BPF_EXECVEAT_LOGINUID_OFF + sizeof(int32_t))
#define NOD_BPF_EXECVEAT_PAYLOAD_SIZE (NOD_BPF_EXECVEAT_FLAGS2_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_EXE_MAX 128
#define NOD_BPF_CLONE_ARGS_MAX 192
#define NOD_BPF_CLONE_CWD_MAX 1
#define NOD_BPF_CLONE_CGROUPS_MAX 1
#define NOD_BPF_CLONE_RES_OFF 0
#define NOD_BPF_CLONE_EXE_OFF (NOD_BPF_CLONE_RES_OFF + sizeof(int64_t))
#define NOD_BPF_CLONE_ARGS_OFF (NOD_BPF_CLONE_EXE_OFF + NOD_BPF_CLONE_EXE_MAX)
#define NOD_BPF_CLONE_TID_OFF (NOD_BPF_CLONE_ARGS_OFF + NOD_BPF_CLONE_ARGS_MAX)
#define NOD_BPF_CLONE_PID_OFF (NOD_BPF_CLONE_TID_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_PTID_OFF (NOD_BPF_CLONE_PID_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_CWD_OFF (NOD_BPF_CLONE_PTID_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_FDLIMIT_OFF (NOD_BPF_CLONE_CWD_OFF + NOD_BPF_CLONE_CWD_MAX)
#define NOD_BPF_CLONE_PGFT_MAJ_OFF (NOD_BPF_CLONE_FDLIMIT_OFF + sizeof(int64_t))
#define NOD_BPF_CLONE_PGFT_MIN_OFF (NOD_BPF_CLONE_PGFT_MAJ_OFF + sizeof(uint64_t))
#define NOD_BPF_CLONE_VM_SIZE_OFF (NOD_BPF_CLONE_PGFT_MIN_OFF + sizeof(uint64_t))
#define NOD_BPF_CLONE_VM_RSS_OFF (NOD_BPF_CLONE_VM_SIZE_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_VM_SWAP_OFF (NOD_BPF_CLONE_VM_RSS_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_COMM_OFF (NOD_BPF_CLONE_VM_SWAP_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_CGROUPS_OFF (NOD_BPF_CLONE_COMM_OFF + NOD_BPF_COMM_LEN)
#define NOD_BPF_CLONE_FLAGS_OFF (NOD_BPF_CLONE_CGROUPS_OFF + NOD_BPF_CLONE_CGROUPS_MAX)
#define NOD_BPF_CLONE_UID_OFF (NOD_BPF_CLONE_FLAGS_OFF + sizeof(uint64_t))
#define NOD_BPF_CLONE_GID_OFF (NOD_BPF_CLONE_UID_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_VTID_OFF (NOD_BPF_CLONE_GID_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_VPID_OFF (NOD_BPF_CLONE_VTID_OFF + sizeof(uint32_t))
#define NOD_BPF_CLONE_PAYLOAD_SIZE (NOD_BPF_CLONE_VPID_OFF + sizeof(uint32_t))
#define NOD_BPF_RLIMIT_NOFILE 7
#define NOD_BPF_PAGE_SHIFT 12

static __always_inline uint32_t nod_bpf_current_gid(void)
{
	return (uint32_t)(bpf_get_current_uid_gid() >> 32);
}

static __always_inline unsigned short nod_bpf_bounded_cstr_len(const unsigned char *buf,
							       unsigned short max_len)
{
#pragma unroll
	for(int i = 0; i < NOD_BPF_CLONE_ARGS_MAX; ++i) {
		if(i >= max_len) {
			return max_len;
		}
		if(buf[i] == '\0') {
			return (unsigned short)i;
		}
	}

	return max_len;
}

static __always_inline uint32_t nod_bpf_current_ppid(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct task_struct *parent;

	if(!task) {
		return 0;
	}

	parent = BPF_CORE_READ(task, real_parent);
	if(!parent) {
		return 0;
	}

	return BPF_CORE_READ(parent, tgid);
}

static __always_inline uint32_t nod_bpf_execveat_flags_to_nod(unsigned long long flags)
{
	uint32_t res = 0;

	if(flags & NOD_BPF_AT_EMPTY_PATH) {
		res |= 1U << 0;
	}
	if(flags & NOD_BPF_AT_SYMLINK_NOFOLLOW) {
		res |= 1U << 1;
	}
	return res;
}

static __always_inline int nod_bpf_store_exec_args(unsigned short event_type,
						   struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_exec_args args = {};
	uint32_t tid = nod_bpf_tid();
	unsigned long long pathname_ptr = 0;
	long path_len;

	args.event_type = event_type;
	args.ppid = nod_bpf_current_ppid();
	if(bpf_get_current_comm(&args.comm, sizeof(args.comm)) < 0) {
		args.comm[0] = '\0';
	}
	if(event_type == NODE_SYSCALL_EXECVE_19) {
		pathname_ptr = (unsigned long long)ctx->args[0];
	} else if(event_type == NODE_SYSCALL_EXECVEAT) {
		args.dirfd = (int)ctx->args[0];
		pathname_ptr = (unsigned long long)ctx->args[1];
		args.flags = nod_bpf_execveat_flags_to_nod(ctx->args[4]);
	} else {
		return -1;
	}

	path_len = bpf_probe_read_user_str(&args.pathname,
					   sizeof(args.pathname),
					   (const char *)pathname_ptr);
	if(path_len < 0) {
		static const char invalid[] = "(INVAL)";

#pragma unroll
		for(int i = 0; i < (int)sizeof(invalid); ++i) {
			args.pathname[i] = invalid[i];
		}
		args.pathname_len = sizeof(invalid) - 1;
	} else {
		if(path_len > 0) {
			path_len--;
		}
		args.pathname_len = (unsigned short)path_len;
	}

	return bpf_map_update_elem(&inflight_exec, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_clone_args(unsigned short event_type,
						    unsigned long long flags)
{
	struct nod_bpf_clone_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.flags = flags;
	return bpf_map_update_elem(&inflight_clone, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_clone_args_from_enter(unsigned short event_type,
							       struct nod_bpf_sys_enter_args *ctx)
{
	unsigned long long flags = 0;

	switch(event_type) {
	case NODE_SYSCALL_CLONE_11:
	case NODE_SYSCALL_CLONE_20:
		flags = (unsigned long long)ctx->args[0];
		break;
	case NODE_SYSCALL_FORK_20:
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

	return nod_bpf_store_clone_args(event_type, flags);
}

static __always_inline uint64_t nod_bpf_current_fdlimit(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct signal_struct *signal;
	struct rlimit limit = {};

	if(!task) {
		return 0;
	}

	signal = BPF_CORE_READ(task, signal);
	if(!signal) {
		return 0;
	}

	BPF_CORE_READ_INTO(&limit, signal, rlim[NOD_BPF_RLIMIT_NOFILE]);
	return (uint64_t)limit.rlim_cur;
}

static __always_inline uint32_t nod_bpf_clamp_u64_to_u32(uint64_t value)
{
	return value > 0xffffffffULL ? 0xffffffffU : (uint32_t)value;
}

static __always_inline uint64_t nod_bpf_mm_vm_size_kb(struct mm_struct *mm)
{
	if(!mm) {
		return 0;
	}

	return (uint64_t)BPF_CORE_READ(mm, total_vm) << (NOD_BPF_PAGE_SHIFT - 10);
}

static __always_inline unsigned short nod_bpf_read_current_exe_and_args(unsigned char *exe_dst,
									 unsigned char *args_dst)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm;
	unsigned long arg_start;
	unsigned long arg_end;
	unsigned long exe_end;
	long exe_len;
	long args_len;

	if(!task) {
		exe_dst[0] = '\0';
		args_dst[0] = '\0';
		return 1;
	}

	mm = BPF_CORE_READ(task, mm);
	if(!mm) {
		exe_dst[0] = '\0';
		args_dst[0] = '\0';
		return 1;
	}

	arg_start = BPF_CORE_READ(mm, arg_start);
	arg_end = BPF_CORE_READ(mm, arg_end);
	if(!arg_start || arg_end <= arg_start) {
		exe_dst[0] = '\0';
		args_dst[0] = '\0';
		return 1;
	}

	exe_len = bpf_probe_read_user_str(exe_dst, NOD_BPF_CLONE_EXE_MAX, (const void *)arg_start);
	if(exe_len < 0) {
		exe_dst[0] = '\0';
		args_dst[0] = '\0';
		return 1;
	}

	exe_end = arg_start + (unsigned long)exe_len;
	if(exe_end >= arg_end) {
		args_dst[0] = '\0';
		return 1;
	}

	if(exe_end >= arg_end) {
		args_dst[0] = '\0';
		return 1;
	}

	args_len = bpf_probe_read_user_str(args_dst, NOD_BPF_CLONE_ARGS_MAX, (const void *)exe_end);
	if(args_len < 0) {
		args_dst[0] = '\0';
		return 1;
	}
	if(args_len > 0) {
		args_len--;
	}
	return (unsigned short)args_len;
}

static __always_inline unsigned short nod_bpf_read_current_env(unsigned char *env_dst)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm;
	unsigned long env_start;
	unsigned long env_end;
	long env_len;

	if(!task) {
		env_dst[0] = '\0';
		return 1;
	}

	mm = BPF_CORE_READ(task, mm);
	if(!mm) {
		env_dst[0] = '\0';
		return 1;
	}

	env_start = BPF_CORE_READ(mm, env_start);
	env_end = BPF_CORE_READ(mm, env_end);
	if(!env_start || env_end <= env_start) {
		env_dst[0] = '\0';
		return 1;
	}

	env_len = bpf_probe_read_user_str(env_dst, NOD_BPF_EXEC_ENV_MAX, (const void *)env_start);
	if(env_len < 0) {
		env_dst[0] = '\0';
		return 1;
	}
	if(env_len > 0) {
		env_len--;
	}

	return (unsigned short)env_len;
}

static __noinline int nod_bpf_seq_push_kernel(struct nod_bpf_event_builder *builder,
					      const void *src,
					      unsigned int len)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   len > builder->capacity - off ||
	   len > NOD_BPF_BUILDER_MAX_PAYLOAD - off) {
		return -1;
	}
	if(len && bpf_probe_read_kernel(builder->payload + off, len, src) < 0) {
		return -1;
	}
	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	builder->lengths[idx] = (unsigned short)len;
	builder->payload_off = off + len;
	builder->curarg = idx + 1;
	return 0;
}

static __noinline int nod_bpf_seq_push_empty(struct nod_bpf_event_builder *builder)
{
	static const char empty[] = "";

	return nod_bpf_seq_push_kernel(builder, empty, sizeof(empty));
}

static __noinline int nod_bpf_seq_push_two_empty(struct nod_bpf_event_builder *builder)
{
	if(nod_bpf_seq_push_empty(builder) < 0) {
		return -1;
	}
	return nod_bpf_seq_push_empty(builder);
}

static __noinline int nod_bpf_seq_push_current_exe_args(struct nod_bpf_event_builder *builder)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm;
	unsigned long arg_start;
	unsigned long arg_end;
	unsigned long exe_end;
	unsigned int off;
	unsigned int max_copy;
	unsigned int idx;
	unsigned int stored_len;
	long exe_len;
	long args_len;

	if(!task) {
		return nod_bpf_seq_push_two_empty(builder);
	}

	mm = BPF_CORE_READ(task, mm);
	if(!mm) {
		return nod_bpf_seq_push_two_empty(builder);
	}

	arg_start = BPF_CORE_READ(mm, arg_start);
	arg_end = BPF_CORE_READ(mm, arg_end);
	if(!arg_start || arg_end <= arg_start) {
		return nod_bpf_seq_push_two_empty(builder);
	}

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	off = builder->payload_off;
	if(off >= builder->capacity || off >= NOD_BPF_BUILDER_MAX_PAYLOAD) {
		return -1;
	}
	max_copy = NOD_BPF_EXEC_EXE_MAX;
	if(max_copy > builder->capacity - off) {
		max_copy = builder->capacity - off;
	}
	if(max_copy > NOD_BPF_BUILDER_MAX_PAYLOAD - off) {
		max_copy = NOD_BPF_BUILDER_MAX_PAYLOAD - off;
	}
	exe_len = bpf_probe_read_user_str(builder->payload + off, max_copy, (const void *)arg_start);
	if(exe_len < 0) {
		return nod_bpf_seq_push_two_empty(builder);
	}
	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	stored_len = (unsigned int)exe_len;
	if(stored_len > 0) {
		stored_len--;
	}
	builder->lengths[idx] = (unsigned short)stored_len;
	builder->payload_off = off + stored_len;
	builder->curarg = idx + 1;

	exe_end = arg_start + (unsigned long)exe_len;
	if(exe_end >= arg_end) {
		return nod_bpf_seq_push_empty(builder);
	}

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	off = builder->payload_off;
	if(off >= builder->capacity || off >= NOD_BPF_BUILDER_MAX_PAYLOAD) {
		return -1;
	}
	max_copy = NOD_BPF_EXEC_ARGS_MAX;
	if(max_copy > builder->capacity - off) {
		max_copy = builder->capacity - off;
	}
	if(max_copy > NOD_BPF_BUILDER_MAX_PAYLOAD - off) {
		max_copy = NOD_BPF_BUILDER_MAX_PAYLOAD - off;
	}
	args_len = bpf_probe_read_user_str(builder->payload + off, max_copy, (const void *)exe_end);
	if(args_len < 0) {
		return nod_bpf_seq_push_empty(builder);
	}
	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	stored_len = (unsigned int)args_len;
	if(stored_len > 0) {
		stored_len--;
	}
	builder->lengths[idx] = (unsigned short)stored_len;
	builder->payload_off = off + stored_len;
	builder->curarg = idx + 1;
	return 0;
}

static __noinline int nod_bpf_seq_push_current_env(struct nod_bpf_event_builder *builder)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm;
	unsigned long env_start;
	unsigned long env_end;
	unsigned int off;
	unsigned int max_copy;
	unsigned int idx;
	unsigned int stored_len;
	long env_len;

	if(!task) {
		return nod_bpf_seq_push_empty(builder);
	}
	mm = BPF_CORE_READ(task, mm);
	if(!mm) {
		return nod_bpf_seq_push_empty(builder);
	}
	env_start = BPF_CORE_READ(mm, env_start);
	env_end = BPF_CORE_READ(mm, env_end);
	if(!env_start || env_end <= env_start) {
		return nod_bpf_seq_push_empty(builder);
	}
	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	off = builder->payload_off;
	if(off >= builder->capacity || off >= NOD_BPF_BUILDER_MAX_PAYLOAD) {
		return -1;
	}
	max_copy = NOD_BPF_EXEC_ENV_MAX;
	if(max_copy > builder->capacity - off) {
		max_copy = builder->capacity - off;
	}
	if(max_copy > NOD_BPF_BUILDER_MAX_PAYLOAD - off) {
		max_copy = NOD_BPF_BUILDER_MAX_PAYLOAD - off;
	}
	env_len = bpf_probe_read_user_str(builder->payload + off, max_copy, (const void *)env_start);
	if(env_len < 0) {
		return nod_bpf_seq_push_empty(builder);
	}
	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	stored_len = (unsigned int)env_len;
	if(stored_len > 0) {
		stored_len--;
	}
	builder->lengths[idx] = (unsigned short)stored_len;
	builder->payload_off = off + stored_len;
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_emit_exec_event(long ret)
{
	struct nod_bpf_exec_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_event_hdr *hdr;
	unsigned short *lengths;
	unsigned char *payload;
	uint32_t tid = nod_bpf_tid();
	uint32_t pid = nod_bpf_pid();
	char comm[NOD_BPF_COMM_LEN] = {};
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm = NULL;
	uint64_t fdlimit = nod_bpf_current_fdlimit();
	uint64_t pgft_maj = 0;
	uint64_t pgft_min = 0;
	uint32_t vm_size = 0;
	uint32_t vm_rss = 0;
	unsigned int event_size;
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_exec, &tid);
	if(!args) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch) {
		nod_bpf_count_dropped();
		goto out;
	}

	hdr = (struct nod_event_hdr *)scratch->data;
	if(task) {
		mm = BPF_CORE_READ(task, mm);
		pgft_maj = (uint64_t)BPF_CORE_READ(task, maj_flt);
		pgft_min = (uint64_t)BPF_CORE_READ(task, min_flt);
		vm_size = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_vm_size_kb(mm));
	}
	if(args->event_type == NODE_SYSCALL_EXECVE_19) {
		lengths = (unsigned short *)(scratch->data + sizeof(*hdr));
		payload = scratch->data + sizeof(*hdr) + 21 * sizeof(*lengths);
		nod_bpf_fill_header(hdr, args->event_type);
		hdr->nargs = 21;

		__builtin_memcpy(payload + NOD_BPF_EXECVE_FILENAME_OFF, args->pathname, NOD_BPF_MAX_PATH);
		lengths[0] = args->pathname_len;
		*(long long *)(payload + NOD_BPF_EXECVE_RES_OFF) = ret;
		lengths[1] = sizeof(long long);
		lengths[2] = nod_bpf_read_current_exe_and_args(payload + NOD_BPF_EXECVE_EXE_OFF,
							       payload + NOD_BPF_EXECVE_ARGS_OFF);
		lengths[3] = nod_bpf_bounded_cstr_len(payload + NOD_BPF_EXECVE_ARGS_OFF, NOD_BPF_EXEC_ARGS_MAX);
		*(uint32_t *)(payload + NOD_BPF_EXECVE_TID_OFF) = tid;
		lengths[4] = sizeof(uint32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVE_PID_OFF) = pid;
		lengths[5] = sizeof(uint32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVE_PTID_OFF) = args->ppid;
		lengths[6] = sizeof(uint32_t);
		payload[NOD_BPF_EXECVE_CWD_OFF] = '\0';
		lengths[7] = NOD_BPF_EXEC_CWD_MAX;
		*(uint64_t *)(payload + NOD_BPF_EXECVE_FDLIMIT_OFF) = fdlimit;
		lengths[8] = sizeof(uint64_t);
		*(uint64_t *)(payload + NOD_BPF_EXECVE_PGFT_MAJ_OFF) = pgft_maj;
		lengths[9] = sizeof(uint64_t);
		*(uint64_t *)(payload + NOD_BPF_EXECVE_PGFT_MIN_OFF) = pgft_min;
		lengths[10] = sizeof(uint64_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVE_VM_SIZE_OFF) = vm_size;
		lengths[11] = sizeof(uint32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVE_VM_RSS_OFF) = vm_rss;
		lengths[12] = sizeof(uint32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVE_VM_SWAP_OFF) = 0;
		lengths[13] = sizeof(uint32_t);
		__builtin_memcpy(comm, args->comm, sizeof(comm));
#pragma unroll
		for(int i = 0; i < NOD_BPF_COMM_LEN; ++i) {
			payload[NOD_BPF_EXECVE_COMM_OFF + i] = comm[i];
		}
		lengths[14] = NOD_BPF_COMM_LEN;
		payload[NOD_BPF_EXECVE_CGROUPS_OFF] = '\0';
		lengths[15] = 1;
		lengths[16] = nod_bpf_read_current_env(payload + NOD_BPF_EXECVE_ENV_OFF);
		*(int32_t *)(payload + NOD_BPF_EXECVE_TTY_OFF) = 0;
		lengths[17] = sizeof(int32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVE_PGID_OFF) = 0;
		lengths[18] = sizeof(uint32_t);
		*(int32_t *)(payload + NOD_BPF_EXECVE_LOGINUID_OFF) = -1;
		lengths[19] = sizeof(int32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVE_FLAGS_OFF) = 0;
		lengths[20] = sizeof(uint32_t);

		event_size = sizeof(*hdr) + 21 * sizeof(*lengths) + NOD_BPF_EXECVE_PAYLOAD_SIZE;
	} else if(args->event_type == NODE_SYSCALL_EXECVEAT) {
		lengths = (unsigned short *)(scratch->data + sizeof(*hdr));
		payload = scratch->data + sizeof(*hdr) + 23 * sizeof(*lengths);
		nod_bpf_fill_header(hdr, args->event_type);
		hdr->nargs = 23;
		*(long long *)(payload + NOD_BPF_EXECVEAT_DIRFD_OFF) = args->dirfd;
		lengths[0] = sizeof(int64_t);
		__builtin_memcpy(payload + NOD_BPF_EXECVEAT_PATH_OFF, args->pathname, NOD_BPF_MAX_PATH);
		lengths[1] = args->pathname_len;
		*(unsigned int *)(payload + NOD_BPF_EXECVEAT_FLAGS1_OFF) = args->flags;
		lengths[2] = sizeof(uint32_t);
		*(long long *)(payload + NOD_BPF_EXECVEAT_RES_OFF) = ret;
		lengths[3] = sizeof(int64_t);
		lengths[4] = nod_bpf_read_current_exe_and_args(payload + NOD_BPF_EXECVEAT_EXE_OFF,
							       payload + NOD_BPF_EXECVEAT_ARGS_OFF);
		lengths[5] = nod_bpf_bounded_cstr_len(payload + NOD_BPF_EXECVEAT_ARGS_OFF, NOD_BPF_EXEC_ARGS_MAX);
		*(uint32_t *)(payload + NOD_BPF_EXECVEAT_TID_OFF) = tid;
		lengths[6] = sizeof(uint32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVEAT_PID_OFF) = pid;
		lengths[7] = sizeof(uint32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVEAT_PTID_OFF) = args->ppid;
		lengths[8] = sizeof(uint32_t);
		payload[NOD_BPF_EXECVEAT_CWD_OFF] = '\0';
		lengths[9] = NOD_BPF_EXEC_CWD_MAX;
		*(uint64_t *)(payload + NOD_BPF_EXECVEAT_FDLIMIT_OFF) = fdlimit;
		lengths[10] = sizeof(uint64_t);
		*(uint64_t *)(payload + NOD_BPF_EXECVEAT_PGFT_MAJ_OFF) = pgft_maj;
		lengths[11] = sizeof(uint64_t);
		*(uint64_t *)(payload + NOD_BPF_EXECVEAT_PGFT_MIN_OFF) = pgft_min;
		lengths[12] = sizeof(uint64_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVEAT_VM_SIZE_OFF) = vm_size;
		lengths[13] = sizeof(uint32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVEAT_VM_RSS_OFF) = vm_rss;
		lengths[14] = sizeof(uint32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVEAT_VM_SWAP_OFF) = 0;
		lengths[15] = sizeof(uint32_t);
		__builtin_memcpy(comm, args->comm, sizeof(comm));
#pragma unroll
		for(int i = 0; i < NOD_BPF_COMM_LEN; ++i) {
			payload[NOD_BPF_EXECVEAT_COMM_OFF + i] = comm[i];
		}
		lengths[16] = NOD_BPF_COMM_LEN;
		payload[NOD_BPF_EXECVEAT_CGROUPS_OFF] = '\0';
		lengths[17] = 1;
		lengths[18] = nod_bpf_read_current_env(payload + NOD_BPF_EXECVEAT_ENV_OFF);
		*(int32_t *)(payload + NOD_BPF_EXECVEAT_TTY_OFF) = 0;
		lengths[19] = sizeof(int32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVEAT_PGID_OFF) = 0;
		lengths[20] = sizeof(uint32_t);
		*(int32_t *)(payload + NOD_BPF_EXECVEAT_LOGINUID_OFF) = -1;
		lengths[21] = sizeof(int32_t);
		*(uint32_t *)(payload + NOD_BPF_EXECVEAT_FLAGS2_OFF) = 0;
		lengths[22] = sizeof(uint32_t);

		event_size = sizeof(*hdr) + 23 * sizeof(*lengths) + NOD_BPF_EXECVEAT_PAYLOAD_SIZE;
	} else {
		goto out;
	}

	hdr->len = event_size;
	if(nod_bpf_emit_event_data(scratch->data, event_size) != NOD_BPF_EMIT_OK) {
		goto out;
	}
	rc = 0;

out:
	bpf_map_delete_elem(&inflight_exec, &tid);
	return rc;
}

static __always_inline int nod_bpf_emit_exit_event(unsigned short event_type, long code)
{
	struct nod_bpf_scratch *scratch;
	struct nod_event_hdr *hdr;
	unsigned short *lengths;
	unsigned char *payload;
	unsigned int event_size;
	int rc = -1;

	scratch = nod_bpf_get_scratch();
	if(!scratch) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	hdr = (struct nod_event_hdr *)scratch->data;
	lengths = (unsigned short *)(scratch->data + sizeof(*hdr));
	payload = scratch->data + sizeof(*hdr) + sizeof(*lengths);

	nod_bpf_fill_header(hdr, event_type);
	hdr->nargs = 1;
	lengths[0] = sizeof(int32_t);
	*(int32_t *)payload = (int32_t)code;

	event_size = sizeof(*hdr) + sizeof(*lengths) + sizeof(int32_t);
	hdr->len = event_size;
	if(nod_bpf_emit_event_data(scratch->data, event_size) != NOD_BPF_EMIT_OK) {
		goto out;
	}
	rc = 0;

out:
	nod_bpf_cleanup_current_tid_state();
	return rc;
}

static __always_inline int nod_bpf_clone_args_from_exit(struct nod_bpf_clone_args *args,
							unsigned short event_type,
							const struct nod_bpf_sys_exit_args *ctx)
{
	unsigned long long flags = 0;

	if(!args || !ctx) {
		return -1;
	}

	switch(event_type) {
	case NODE_SYSCALL_CLONE_11:
	case NODE_SYSCALL_CLONE_20:
		flags = (unsigned long long)ctx->args[0];
		break;
	case NODE_SYSCALL_FORK_20:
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

	args->event_type = event_type;
	args->flags = flags;
	return 0;
}

static __always_inline int nod_bpf_emit_clone_event(unsigned short event_type,
						    struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_clone_args *args;
	struct nod_bpf_clone_args fallback_args = {};
	struct nod_bpf_scratch *scratch;
	struct nod_event_hdr *hdr;
	unsigned short *lengths;
	unsigned char *payload;
	uint32_t tid = nod_bpf_tid();
	uint32_t pid = nod_bpf_pid();
	uint32_t ppid = nod_bpf_current_ppid();
	uint32_t uid = nod_bpf_uid();
	uint32_t gid = nod_bpf_current_gid();
	char comm[NOD_BPF_COMM_LEN] = {};
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm = NULL;
	uint64_t fdlimit = nod_bpf_current_fdlimit();
	uint64_t pgft_maj = 0;
	uint64_t pgft_min = 0;
	uint32_t vm_size = 0;
	uint32_t vm_rss = 0;
	unsigned int event_size;
	uint64_t flags;
	long ret;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	ret = ctx->ret;

	if(task) {
		mm = BPF_CORE_READ(task, mm);
		pgft_maj = (uint64_t)BPF_CORE_READ(task, maj_flt);
		pgft_min = (uint64_t)BPF_CORE_READ(task, min_flt);
		vm_size = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_vm_size_kb(mm));
		vm_rss = 0;
	}

	args = bpf_map_lookup_elem(&inflight_clone, &tid);
	if(!args) {
		if(nod_bpf_clone_args_from_exit(&fallback_args, event_type, ctx) != 0) {
			nod_bpf_count_skipped();
			return -1;
		}
		nod_bpf_count_fallback_exit_regs();
		args = &fallback_args;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch) {
		nod_bpf_count_dropped();
		goto out;
	}

	hdr = (struct nod_event_hdr *)scratch->data;
	lengths = (unsigned short *)(scratch->data + sizeof(*hdr));
	payload = scratch->data + sizeof(*hdr) + 20 * sizeof(*lengths);

	nod_bpf_fill_header(hdr, args->event_type);
	hdr->nargs = 20;

#pragma unroll
	for(int i = 0; i < 20; ++i) {
		lengths[i] = 0;
	}

	if(bpf_get_current_comm(&comm, sizeof(comm)) < 0) {
		comm[0] = '\0';
	}

	flags = args->flags;
	if(ret > 0) {
		flags |= NOD_BPF_CL_CHILD_IN_PIDNS;
	}

	*(int64_t *)(payload + 0) = (int64_t)ret;
	lengths[0] = sizeof(int64_t);
	nod_bpf_read_current_exe_and_args(payload + NOD_BPF_CLONE_EXE_OFF,
					  payload + NOD_BPF_CLONE_ARGS_OFF);
	lengths[1] = nod_bpf_bounded_cstr_len(payload + NOD_BPF_CLONE_EXE_OFF, NOD_BPF_CLONE_EXE_MAX);
	lengths[2] = nod_bpf_bounded_cstr_len(payload + NOD_BPF_CLONE_ARGS_OFF, NOD_BPF_CLONE_ARGS_MAX);
	*(uint32_t *)(payload + NOD_BPF_CLONE_TID_OFF) = tid;
	lengths[3] = sizeof(uint32_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_PID_OFF) = pid;
	lengths[4] = sizeof(uint32_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_PTID_OFF) = ppid;
	lengths[5] = sizeof(uint32_t);
	payload[NOD_BPF_CLONE_CWD_OFF] = '\0';
	lengths[6] = NOD_BPF_CLONE_CWD_MAX;
	*(int64_t *)(payload + NOD_BPF_CLONE_FDLIMIT_OFF) = (int64_t)fdlimit;
	lengths[7] = sizeof(int64_t);
	*(uint64_t *)(payload + NOD_BPF_CLONE_PGFT_MAJ_OFF) = pgft_maj;
	lengths[8] = sizeof(uint64_t);
	*(uint64_t *)(payload + NOD_BPF_CLONE_PGFT_MIN_OFF) = pgft_min;
	lengths[9] = sizeof(uint64_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_VM_SIZE_OFF) = vm_size;
	lengths[10] = sizeof(uint32_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_VM_RSS_OFF) = vm_rss;
	lengths[11] = sizeof(uint32_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_VM_SWAP_OFF) = 0;
	lengths[12] = sizeof(uint32_t);
	__builtin_memcpy(payload + NOD_BPF_CLONE_COMM_OFF, comm, NOD_BPF_COMM_LEN);
	lengths[13] = NOD_BPF_COMM_LEN;
	payload[NOD_BPF_CLONE_CGROUPS_OFF] = '\0';
	lengths[14] = NOD_BPF_CLONE_CGROUPS_MAX;
	*(uint64_t *)(payload + NOD_BPF_CLONE_FLAGS_OFF) = flags;
	lengths[15] = sizeof(uint64_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_UID_OFF) = uid;
	lengths[16] = sizeof(uint32_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_GID_OFF) = gid;
	lengths[17] = sizeof(uint32_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_VTID_OFF) = tid;
	lengths[18] = sizeof(uint32_t);
	*(uint32_t *)(payload + NOD_BPF_CLONE_VPID_OFF) = pid;
	lengths[19] = sizeof(uint32_t);

	event_size = sizeof(*hdr) + 20 * sizeof(*lengths) + NOD_BPF_CLONE_PAYLOAD_SIZE;
	hdr->len = event_size;
	if(nod_bpf_emit_event_data(scratch->data, event_size) != NOD_BPF_EMIT_OK) {
		goto out;
	}
	bpf_map_delete_elem(&inflight_clone, &tid);
	return 0;

out:
	bpf_map_delete_elem(&inflight_clone, &tid);
	return -1;
}

static __always_inline int nod_bpf_store_signal_args(unsigned short event_type,
						     struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	if(event_type == NODE_SYSCALL_TGKILL) {
		args.sarg0 = (int)ctx->args[0];
		args.sarg1 = (int)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
	} else {
		args.sarg0 = (int)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
	}
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_signal_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(args->event_type != NODE_SYSCALL_KILL &&
	   args->event_type != NODE_SYSCALL_TKILL &&
	   args->event_type != NODE_SYSCALL_TGKILL) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_TGKILL) {
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else {
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	}
	if(nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;

out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return rc;
}

static __always_inline int nod_bpf_store_getres_ids_args(unsigned short event_type,
							 struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.ptr0 = (unsigned long long)ctx->args[0];
	args.ptr1 = (unsigned long long)ctx->args[1];
	args.ptr2 = (unsigned long long)ctx->args[2];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_get_ids_event(unsigned short event_type, long ret)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};

	if(!nod_bpf_thread_budget_allow_event(event_type)) {
		nod_bpf_count_isolated();
		return -1;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, event_type) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}
	if(nod_bpf_builder_push_s64(&builder, ret) < 0 || nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;
}

static __always_inline int nod_bpf_emit_getres_ids_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	unsigned int id0 = 0;
	unsigned int id1 = 0;
	unsigned int id2 = 0;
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
	if(ret >= 0) {
		bpf_probe_read_user(&id0, sizeof(id0), (const void *)args->ptr0);
		bpf_probe_read_user(&id1, sizeof(id1), (const void *)args->ptr1);
		bpf_probe_read_user(&id2, sizeof(id2), (const void *)args->ptr2);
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

static __always_inline int nod_bpf_store_set_ids_args(unsigned short event_type,
						      struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.arg0 = (unsigned int)ctx->args[0];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_set_ids_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || (args->event_type != NODE_SYSCALL_SETUID && args->event_type != NODE_SYSCALL_SETGID)) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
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

static __always_inline int nod_bpf_store_setres_ids_args(unsigned short event_type,
							 struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.arg0 = (unsigned int)ctx->args[0];
	args.arg1 = (unsigned int)ctx->args[1];
	args.sarg0 = (int)ctx->args[2];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_setres_ids_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || (args->event_type != NODE_SYSCALL_SETRESUID &&
		     args->event_type != NODE_SYSCALL_SETRESGID)) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
	   nod_bpf_builder_push_u32(&builder, (unsigned int)args->sarg0) < 0 ||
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

static __always_inline int nod_bpf_store_setpgid_args(unsigned short event_type,
						      struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.sarg0 = (int)ctx->args[0];
	args.sarg1 = (int)ctx->args[1];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_setpgid_event(unsigned short event_type, long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	if(event_type == NODE_SYSCALL_SETSID) {
		if(!nod_bpf_thread_budget_allow_event(event_type)) {
			nod_bpf_count_isolated();
			return -1;
		}
		scratch = nod_bpf_get_scratch();
		if(!scratch || nod_bpf_builder_init(&builder, scratch, event_type) < 0) {
			nod_bpf_count_dropped();
			return -1;
		}
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 || nod_bpf_builder_emit(&builder) < 0) {
			nod_bpf_count_dropped();
			return -1;
		}
		return 0;
	}

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_SETPGID) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_SETPGID) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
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

static __always_inline int nod_bpf_store_proc_misc_args(unsigned short event_type,
							struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	switch(event_type) {
	case NODE_SYSCALL_GETSID:
		args.sarg0 = (int)ctx->args[0];
		break;
	case NODE_SYSCALL_UMASK:
	case NODE_SYSCALL_PERSONALITY:
		args.arg0 = (unsigned int)ctx->args[0];
		break;
	case NODE_SYSCALL_GETPRIORITY:
		args.arg0 = (unsigned int)ctx->args[0];
		args.arg1 = (unsigned int)ctx->args[1];
		break;
	case NODE_SYSCALL_SETPRIORITY:
		args.arg0 = (unsigned int)ctx->args[0];
		args.arg1 = (unsigned int)ctx->args[1];
		args.sarg0 = (int)ctx->args[2];
		break;
	case NODE_SYSCALL_GETRUSAGE:
		args.arg0 = (unsigned int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_TIMES:
	case NODE_SYSCALL_UNAME:
		args.ptr0 = (unsigned long long)ctx->args[0];
		break;
	case NODE_SYSCALL_GETTIMEOFDAY:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_GETRANDOM:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_NANOSLEEP:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_CLOCK_GETTIME:
	case NODE_SYSCALL_CLOCK_GETRES:
		args.arg0 = (unsigned int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_TIME:
		args.ptr0 = (unsigned long long)ctx->args[0];
		break;
	case NODE_SYSCALL_FSYNC:
	case NODE_SYSCALL_FDATASYNC:
	case NODE_SYSCALL_SYNCFS:
		args.sarg0 = (int)ctx->args[0];
		break;
	case NODE_SYSCALL_SYNC:
		break;
	case NODE_SYSCALL_STATFS:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_FSTATFS:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_TRUNCATE:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_FTRUNCATE:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_FALLOCATE:
		args.sarg0 = (int)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.ptr0 = (unsigned long long)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_SYNC_FILE_RANGE:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		args.arg0 = (unsigned int)ctx->args[3];
		break;
	case NODE_SYSCALL_ACCESS:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		break;
	case NODE_SYSCALL_FACCESSAT:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_CHOWN:
	case NODE_SYSCALL_LCHOWN:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.arg1 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_FCHOWN:
		args.sarg0 = (int)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.arg1 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_MKNOD:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_MKNODAT:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_UTIME:
	case NODE_SYSCALL_UTIMES:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_UTIMENSAT:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		args.arg0 = (unsigned int)ctx->args[3];
		break;
	case NODE_SYSCALL_RENAME:
	case NODE_SYSCALL_SYMLINK:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_RENAMEAT:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.sarg1 = (int)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_READLINK:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		args.ptr2 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_FCHOWNAT:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
		args.arg1 = (unsigned int)ctx->args[3];
		args.sarg1 = (int)ctx->args[4];
		break;
	case NODE_SYSCALL_RENAMEAT2:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.sarg1 = (int)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		args.arg0 = (unsigned int)ctx->args[4];
		break;
	case NODE_SYSCALL_SYMLINKAT:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.sarg0 = (int)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_READLINKAT:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		args.ptr2 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_NEWFSTATAT:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		args.arg0 = (unsigned int)ctx->args[3];
		break;
	case NODE_SYSCALL_STATX:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
		args.arg1 = (unsigned int)ctx->args[3];
		args.ptr1 = (unsigned long long)ctx->args[4];
		break;
	case NODE_SYSCALL_GETCPU:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		args.ptr2 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_SYSINFO:
		args.ptr0 = (unsigned long long)ctx->args[0];
		break;
	case NODE_SYSCALL_GETGROUPS:
	case NODE_SYSCALL_SETGROUPS:
		args.arg0 = (unsigned int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_CAPGET:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_SCHED_SETAFFINITY:
	case NODE_SYSCALL_SCHED_GETAFFINITY:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_SET_TID_ADDRESS:
		args.ptr0 = (unsigned long long)ctx->args[0];
		break;
	case NODE_SYSCALL_SET_ROBUST_LIST:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_GET_ROBUST_LIST:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_READV:
	case NODE_SYSCALL_WRITEV:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_PREADV:
	case NODE_SYSCALL_PWRITEV:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		args.ptr2 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_SPLICE:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.sarg1 = (int)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		args.ptr2 = (unsigned long long)ctx->args[4];
		args.arg0 = (unsigned int)ctx->args[5];
		break;
	case NODE_SYSCALL_OPEN:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.arg1 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_CREAT:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		break;
	case NODE_SYSCALL_RMDIR_2:
	case NODE_SYSCALL_CHROOT:
	case NODE_SYSCALL_BRK_4:
		args.ptr0 = (unsigned long long)ctx->args[0];
		break;
	case NODE_SYSCALL_SEMGET:
		args.sarg0 = (int)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.arg1 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_SEMOP:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_SEMCTL:
		args.sarg0 = (int)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.arg1 = (unsigned int)ctx->args[2];
		args.ptr0 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_SECCOMP:
		args.arg0 = (unsigned int)ctx->args[0];
		args.arg1 = (unsigned int)ctx->args[1];
		args.ptr0 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_USERFAULTFD:
		args.arg0 = (unsigned int)ctx->args[0];
		break;
	case NODE_SYSCALL_COPY_FILE_RANGE:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.sarg1 = (int)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		args.ptr2 = (unsigned long long)ctx->args[4];
		args.arg0 = (unsigned int)ctx->args[5];
		break;
	case NODE_SYSCALL_BPF:
		args.arg0 = (unsigned int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg1 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_EPOLL_CREATE:
	case NODE_SYSCALL_INOTIFY_INIT1:
		args.arg0 = (unsigned int)ctx->args[0];
		break;
	case NODE_SYSCALL_EPOLL_CTL:
		args.sarg0 = (int)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.sarg1 = (int)ctx->args[2];
		args.ptr0 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_INOTIFY_INIT:
		break;
	case NODE_SYSCALL_SENDFILE:
		args.sarg0 = (int)ctx->args[0];
		args.sarg1 = (int)ctx->args[1];
		args.ptr0 = (unsigned long long)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_SYSLOG:
		args.arg0 = (unsigned int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg1 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_UMOUNT2:
	case NODE_SYSCALL_UMOUNT:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		break;
	case NODE_SYSCALL_PTRACE:
		args.arg0 = (unsigned int)ctx->args[0];
		args.sarg0 = (int)ctx->args[1];
		args.ptr0 = (unsigned long long)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_LSTAT:
	case NODE_SYSCALL_STAT:
	case NODE_SYSCALL_STAT64:
	case NODE_SYSCALL_LSTAT64:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_MMAP:
	case NODE_SYSCALL_MMAP2:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
		args.arg1 = (unsigned int)ctx->args[3];
		args.sarg0 = (int)ctx->args[4];
		args.ptr2 = (unsigned long long)ctx->args[5];
		break;
	case NODE_SYSCALL_MPROTECT:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
		break;
	case NODE_SYSCALL_MUNMAP:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_MOUNT:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		args.ptr2 = (unsigned long long)ctx->args[2];
		args.arg0 = (unsigned int)ctx->args[3];
		args.sarg0 = (long long)ctx->args[4];
		break;
	case NODE_SYSCALL_SELECT:
		break;
	case NODE_SYSCALL_PROCESS_VM_READV:
	case NODE_SYSCALL_PROCESS_VM_WRITEV:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		args.ptr2 = (unsigned long long)ctx->args[3];
		args.arg0 = (unsigned int)ctx->args[4];
		args.arg1 = (unsigned int)ctx->args[5];
		break;
	case NODE_SYSCALL_QUOTACTL:
		args.arg0 = (unsigned int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg1 = (unsigned int)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		break;
	case NODE_SYSCALL_PAUSE:
		break;
	case NODE_SYSCALL_SCHED_SETPARAM:
	case NODE_SYSCALL_SCHED_GETPARAM:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_SCHED_SETSCHEDULER:
		args.sarg0 = (int)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
		args.ptr0 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_SCHED_GETSCHEDULER:
		args.sarg0 = (int)ctx->args[0];
		break;
	case NODE_SYSCALL_SCHED_GET_PRIORITY_MAX:
		args.arg0 = (unsigned int)ctx->args[0];
		break;
	case NODE_SYSCALL_GETITIMER:
		args.arg0 = (unsigned int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_SETITIMER:
		args.arg0 = (unsigned int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.ptr1 = (unsigned long long)ctx->args[2];
		break;
	case NODE_SYSCALL_ALARM:
		args.arg0 = (unsigned int)ctx->args[0];
		break;
	case NODE_SYSCALL_SCHED_GET_PRIORITY_MIN:
		args.arg0 = (unsigned int)ctx->args[0];
		break;
	case NODE_SYSCALL_SCHED_RR_GET_INTERVAL:
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		break;
	case NODE_SYSCALL_SCHED_YIELD:
		break;
	default:
		return -1;
	}

	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_proc_misc_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || (args->event_type != NODE_SYSCALL_GETSID &&
		     args->event_type != NODE_SYSCALL_UMASK &&
		     args->event_type != NODE_SYSCALL_PERSONALITY &&
		     args->event_type != NODE_SYSCALL_GETPRIORITY &&
		     args->event_type != NODE_SYSCALL_SETPRIORITY &&
		     args->event_type != NODE_SYSCALL_GETRUSAGE &&
		     args->event_type != NODE_SYSCALL_SCHED_YIELD &&
		     args->event_type != NODE_SYSCALL_TIMES &&
		     args->event_type != NODE_SYSCALL_UNAME &&
		     args->event_type != NODE_SYSCALL_GETTIMEOFDAY &&
		     args->event_type != NODE_SYSCALL_GETRANDOM &&
		     args->event_type != NODE_SYSCALL_NANOSLEEP &&
		     args->event_type != NODE_SYSCALL_CLOCK_GETTIME &&
		     args->event_type != NODE_SYSCALL_CLOCK_GETRES &&
		     args->event_type != NODE_SYSCALL_TIME &&
		     args->event_type != NODE_SYSCALL_FSYNC &&
		     args->event_type != NODE_SYSCALL_FDATASYNC &&
		     args->event_type != NODE_SYSCALL_SYNC &&
		     args->event_type != NODE_SYSCALL_SYNCFS &&
		     args->event_type != NODE_SYSCALL_STATFS &&
		     args->event_type != NODE_SYSCALL_FSTATFS &&
		     args->event_type != NODE_SYSCALL_TRUNCATE &&
		     args->event_type != NODE_SYSCALL_FTRUNCATE &&
		     args->event_type != NODE_SYSCALL_FALLOCATE &&
		     args->event_type != NODE_SYSCALL_SYNC_FILE_RANGE &&
		     args->event_type != NODE_SYSCALL_ACCESS &&
		     args->event_type != NODE_SYSCALL_FACCESSAT &&
		     args->event_type != NODE_SYSCALL_CHOWN &&
		     args->event_type != NODE_SYSCALL_FCHOWN &&
		     args->event_type != NODE_SYSCALL_LCHOWN &&
		     args->event_type != NODE_SYSCALL_MKNOD &&
		     args->event_type != NODE_SYSCALL_MKNODAT &&
		     args->event_type != NODE_SYSCALL_UTIME &&
		     args->event_type != NODE_SYSCALL_UTIMES &&
		     args->event_type != NODE_SYSCALL_UTIMENSAT &&
		     args->event_type != NODE_SYSCALL_RENAME &&
		     args->event_type != NODE_SYSCALL_RENAMEAT &&
		     args->event_type != NODE_SYSCALL_SYMLINK &&
		     args->event_type != NODE_SYSCALL_READLINK &&
		     args->event_type != NODE_SYSCALL_FCHOWNAT &&
		     args->event_type != NODE_SYSCALL_RENAMEAT2 &&
		     args->event_type != NODE_SYSCALL_SYMLINKAT &&
		     args->event_type != NODE_SYSCALL_READLINKAT &&
		     args->event_type != NODE_SYSCALL_NEWFSTATAT &&
		     args->event_type != NODE_SYSCALL_STATX &&
		     args->event_type != NODE_SYSCALL_GETCPU &&
		     args->event_type != NODE_SYSCALL_SYSINFO &&
		     args->event_type != NODE_SYSCALL_GETGROUPS &&
		     args->event_type != NODE_SYSCALL_SETGROUPS &&
		     args->event_type != NODE_SYSCALL_CAPGET &&
		     args->event_type != NODE_SYSCALL_SCHED_SETAFFINITY &&
		     args->event_type != NODE_SYSCALL_SCHED_GETAFFINITY &&
		     args->event_type != NODE_SYSCALL_SET_TID_ADDRESS &&
		     args->event_type != NODE_SYSCALL_SET_ROBUST_LIST &&
		     args->event_type != NODE_SYSCALL_GET_ROBUST_LIST &&
		     args->event_type != NODE_SYSCALL_READV &&
		     args->event_type != NODE_SYSCALL_WRITEV &&
		     args->event_type != NODE_SYSCALL_PREADV &&
		     args->event_type != NODE_SYSCALL_PWRITEV &&
		     args->event_type != NODE_SYSCALL_SPLICE &&
		     args->event_type != NODE_SYSCALL_OPEN &&
		     args->event_type != NODE_SYSCALL_CREAT &&
		     args->event_type != NODE_SYSCALL_RMDIR_2 &&
		     args->event_type != NODE_SYSCALL_CHROOT &&
		     args->event_type != NODE_SYSCALL_BRK_4 &&
		     args->event_type != NODE_SYSCALL_SEMGET &&
		     args->event_type != NODE_SYSCALL_SEMOP &&
		     args->event_type != NODE_SYSCALL_SEMCTL &&
		     args->event_type != NODE_SYSCALL_SECCOMP &&
		     args->event_type != NODE_SYSCALL_USERFAULTFD &&
		     args->event_type != NODE_SYSCALL_COPY_FILE_RANGE &&
		     args->event_type != NODE_SYSCALL_BPF &&
		     args->event_type != NODE_SYSCALL_EPOLL_CREATE &&
		     args->event_type != NODE_SYSCALL_EPOLL_CTL &&
		     args->event_type != NODE_SYSCALL_INOTIFY_INIT1 &&
		     args->event_type != NODE_SYSCALL_INOTIFY_INIT &&
		     args->event_type != NODE_SYSCALL_SENDFILE &&
		     args->event_type != NODE_SYSCALL_SYSLOG &&
		     args->event_type != NODE_SYSCALL_UMOUNT2 &&
		     args->event_type != NODE_SYSCALL_UMOUNT &&
		     args->event_type != NODE_SYSCALL_PTRACE &&
		     args->event_type != NODE_SYSCALL_LSTAT &&
		     args->event_type != NODE_SYSCALL_STAT &&
		     args->event_type != NODE_SYSCALL_STAT64 &&
		     args->event_type != NODE_SYSCALL_LSTAT64 &&
		     args->event_type != NODE_SYSCALL_MMAP &&
		     args->event_type != NODE_SYSCALL_MMAP2 &&
		     args->event_type != NODE_SYSCALL_MPROTECT &&
		     args->event_type != NODE_SYSCALL_MUNMAP &&
		     args->event_type != NODE_SYSCALL_MOUNT &&
		     args->event_type != NODE_SYSCALL_SELECT &&
		     args->event_type != NODE_SYSCALL_PROCESS_VM_READV &&
		     args->event_type != NODE_SYSCALL_PROCESS_VM_WRITEV &&
		     args->event_type != NODE_SYSCALL_QUOTACTL &&
		     args->event_type != NODE_SYSCALL_PAUSE &&
		     args->event_type != NODE_SYSCALL_SCHED_SETPARAM &&
		     args->event_type != NODE_SYSCALL_SCHED_GETPARAM &&
		     args->event_type != NODE_SYSCALL_SCHED_SETSCHEDULER &&
		     args->event_type != NODE_SYSCALL_SCHED_GETSCHEDULER &&
		     args->event_type != NODE_SYSCALL_SCHED_GET_PRIORITY_MAX &&
		     args->event_type != NODE_SYSCALL_GETITIMER &&
		     args->event_type != NODE_SYSCALL_SETITIMER &&
		     args->event_type != NODE_SYSCALL_ALARM &&
		     args->event_type != NODE_SYSCALL_SCHED_GET_PRIORITY_MIN &&
		     args->event_type != NODE_SYSCALL_SCHED_RR_GET_INTERVAL)) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}

	switch(args->event_type) {
	case NODE_SYSCALL_GETSID:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_UMASK:
	case NODE_SYSCALL_PERSONALITY:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_GETPRIORITY:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SETPRIORITY:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_GETRUSAGE:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SCHED_YIELD:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_TIMES:
	case NODE_SYSCALL_UNAME:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_GETTIMEOFDAY:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_GETRANDOM:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_NANOSLEEP:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_CLOCK_GETTIME:
	case NODE_SYSCALL_CLOCK_GETRES:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_TIME:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_FSYNC:
	case NODE_SYSCALL_FDATASYNC:
	case NODE_SYSCALL_SYNCFS:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SYNC:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_STATFS:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_FSTATFS:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_TRUNCATE:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_FTRUNCATE:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_FALLOCATE:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SYNC_FILE_RANGE:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_ACCESS:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_FACCESSAT:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_CHOWN:
	case NODE_SYSCALL_LCHOWN:
		if(nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_FCHOWN:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_MKNOD:
		if(nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_MKNODAT:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_UTIME:
	case NODE_SYSCALL_UTIMES:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_UTIMENSAT:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_RENAME:
	case NODE_SYSCALL_SYMLINK:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_RENAMEAT:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_READLINK:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_FCHOWNAT:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_RENAMEAT2:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SYMLINKAT:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_READLINKAT:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_NEWFSTATAT:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_STATX:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_GETCPU:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SYSINFO:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_GETGROUPS:
	case NODE_SYSCALL_SETGROUPS:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_CAPGET:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SCHED_SETAFFINITY:
	case NODE_SYSCALL_SCHED_GETAFFINITY:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SET_TID_ADDRESS:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SET_ROBUST_LIST:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_GET_ROBUST_LIST:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_READV:
	case NODE_SYSCALL_WRITEV:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_PREADV:
	case NODE_SYSCALL_PWRITEV:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SPLICE:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_OPEN:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, 0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_CREAT:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, 0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_RMDIR_2:
	case NODE_SYSCALL_CHROOT:
	case NODE_SYSCALL_BRK_4:
		if(args->event_type == NODE_SYSCALL_BRK_4) {
			if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
			   nod_bpf_builder_push_s64(&builder, ret) < 0) {
				nod_bpf_count_dropped();
				goto out;
			}
			break;
		}
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SEMGET:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SEMOP:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SEMCTL:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SECCOMP:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_USERFAULTFD:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_COPY_FILE_RANGE:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_BPF:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_EPOLL_CREATE:
	case NODE_SYSCALL_INOTIFY_INIT1:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_INOTIFY_INIT:
		if(nod_bpf_builder_push_u32(&builder, 0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_EPOLL_CTL:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SENDFILE:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SYSLOG:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_UMOUNT2:
	case NODE_SYSCALL_UMOUNT:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		if(nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_PTRACE:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_LSTAT:
	case NODE_SYSCALL_STAT:
	case NODE_SYSCALL_STAT64:
	case NODE_SYSCALL_LSTAT64:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_MMAP:
	case NODE_SYSCALL_MMAP2:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_MPROTECT:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_MUNMAP:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_MOUNT:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr2) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SELECT:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_PROCESS_VM_READV:
	case NODE_SYSCALL_PROCESS_VM_WRITEV:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr2) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_QUOTACTL:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_PAUSE:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SCHED_SETPARAM:
	case NODE_SYSCALL_SCHED_GETPARAM:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SCHED_SETSCHEDULER:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SCHED_GETSCHEDULER:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SCHED_GET_PRIORITY_MAX:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_GETITIMER:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SETITIMER:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_ALARM:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SCHED_GET_PRIORITY_MIN:
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_SCHED_RR_GET_INTERVAL:
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	default:
		nod_bpf_count_skipped();
		goto out;
	}

	if(nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;
out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return rc;
}

static __always_inline int nod_bpf_store_setns_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_SETNS;
	args.sarg0 = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_setns_event(long ret)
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

static __always_inline int nod_bpf_store_unshare_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_UNSHARE;
	args.arg0 = (unsigned int)ctx->args[0];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_unshare_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_UNSHARE) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_UNSHARE) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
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

static __always_inline int nod_bpf_store_pipe_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_PIPE;
	args.ptr0 = (unsigned long long)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_pipe_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int fds[2] = {-1, -1};
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_PIPE) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	if(ret == 0 && args->ptr0) {
		bpf_probe_read_user(&fds, sizeof(fds), (const void *)args->ptr0);
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_PIPE) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_s64(&builder, fds[0]) < 0 ||
	   nod_bpf_builder_push_s64(&builder, fds[1]) < 0 ||
	   nod_bpf_builder_push_u64(&builder, 0) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;
out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return rc;
}

static __always_inline int nod_bpf_store_eventfd_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_EVENTFD;
	args.arg0 = (unsigned int)ctx->args[0];
	args.arg1 = (unsigned int)ctx->args[1];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_eventfd_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_EVENTFD) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_EVENTFD) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_u64(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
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

static __always_inline int nod_bpf_store_signalfd_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_SIGNALFD;
	args.sarg0 = (int)ctx->args[0];
	args.ptr0 = (unsigned long long)ctx->args[1];
	args.arg0 = (unsigned int)ctx->args[3];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_signalfd_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	unsigned int mask = 0;
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_SIGNALFD) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	if(args->ptr0) {
		bpf_probe_read_user(&mask, sizeof(mask), (const void *)args->ptr0);
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_SIGNALFD) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, mask) < 0 ||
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

static __always_inline int nod_bpf_store_timerfd_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_TIMERFD_CREATE;
	args.arg0 = (unsigned int)ctx->args[0];
	args.arg1 = (unsigned int)ctx->args[1];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_timerfd_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_TIMERFD_CREATE) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_TIMERFD_CREATE) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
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

static __always_inline int nod_bpf_store_futex_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_FUTEX;
	args.ptr0 = (unsigned long long)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	args.arg1 = (unsigned int)ctx->args[2];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_futex_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_FUTEX) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_FUTEX) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_u64(&builder, args->arg1) < 0 ||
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

struct nod_bpf_rlimit_user {
	unsigned long long rlim_cur;
	unsigned long long rlim_max;
};

static __always_inline int nod_bpf_store_rlimit_args(unsigned short event_type,
						     struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.arg0 = (unsigned int)ctx->args[0];
	args.ptr0 = (unsigned long long)ctx->args[1];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_rlimit_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	struct nod_bpf_rlimit_user lim = {};
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || (args->event_type != NODE_SYSCALL_GETRLIMIT &&
		     args->event_type != NODE_SYSCALL_SETRLIMIT)) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	if(args->ptr0 &&
	   (args->event_type == NODE_SYSCALL_SETRLIMIT || ret >= 0)) {
		bpf_probe_read_user(&lim, sizeof(lim), (const void *)args->ptr0);
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_s64(&builder, (long long)lim.rlim_cur) < 0 ||
	   nod_bpf_builder_push_s64(&builder, (long long)lim.rlim_max) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;
out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return rc;
}

static __always_inline int nod_bpf_store_prlimit_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_PRLIMIT;
	args.sarg0 = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	args.ptr0 = (unsigned long long)ctx->args[2];
	args.ptr1 = (unsigned long long)ctx->args[3];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __noinline int nod_bpf_emit_prlimit_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	struct nod_bpf_rlimit_user new_lim = {};
	struct nod_bpf_rlimit_user old_lim = {};
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_PRLIMIT) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	if(args->ptr0) {
		bpf_probe_read_user(&new_lim, sizeof(new_lim), (const void *)args->ptr0);
	}
	if(args->ptr1 && ret >= 0) {
		bpf_probe_read_user(&old_lim, sizeof(old_lim), (const void *)args->ptr1);
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_PRLIMIT) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_s64(&builder, (long long)new_lim.rlim_cur) < 0 ||
	   nod_bpf_builder_push_s64(&builder, (long long)new_lim.rlim_max) < 0 ||
	   nod_bpf_builder_push_s64(&builder, (long long)old_lim.rlim_cur) < 0 ||
	   nod_bpf_builder_push_s64(&builder, (long long)old_lim.rlim_max) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;
out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return rc;
}

#endif
