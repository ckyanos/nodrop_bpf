#ifndef NODROP_BPF_FILLERS_COMMON_H_
#define NODROP_BPF_FILLERS_COMMON_H_

#include "../filler_helpers.h"

static __always_inline int
nod_bpf_autofill_push_value(struct nod_bpf_event_builder *builder,
			    const struct nod_bpf_autofill_spec *spec,
			    const unsigned long *sys_args,
			    long ret)
{
	unsigned long long raw = 0;

	if(!builder || !spec) {
		return -1;
	}

	switch(spec->source) {
	case NOD_BPF_AUTOFILL_ARG:
		if(!sys_args || spec->arg_index >= NOD_BPF_MAX_ARGS) {
			return -1;
		}
		raw = (unsigned long long)sys_args[spec->arg_index];
		break;
	case NOD_BPF_AUTOFILL_RET:
		raw = (unsigned long long)ret;
		break;
	case NOD_BPF_AUTOFILL_DEFAULT:
		raw = (unsigned long long)spec->default_val;
		break;
	default:
		return -1;
	}

	switch(spec->width) {
	case NOD_BPF_AUTOFILL_S32:
		return nod_bpf_builder_push_s32(builder, (int)(long long)raw);
	case NOD_BPF_AUTOFILL_U32:
		return nod_bpf_builder_push_u32(builder, (unsigned int)raw);
	case NOD_BPF_AUTOFILL_S64:
		return nod_bpf_builder_push_s64(builder, (long long)raw);
	case NOD_BPF_AUTOFILL_U64:
		return nod_bpf_builder_push_u64(builder, raw);
	case NOD_BPF_AUTOFILL_STR:
		return nod_bpf_builder_push_user_str(builder, (const char *)raw);
	default:
		return -1;
	}
}

static __always_inline int
nod_bpf_emit_autofill_event(unsigned short event_type,
			    const unsigned long *sys_args,
			    long ret)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	unsigned int nargs = nod_bpf_event_nparams(event_type);

	if(!nargs || nargs > NOD_BPF_MAX_EVENT_PARAMS) {
		nod_bpf_count_dropped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(event_type)) {
		nod_bpf_count_isolated();
		return -1;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, event_type) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}

#define NOD_BPF_PUSH_ARG_S32(idx) \
	do { if(!sys_args || nod_bpf_builder_push_s32(&builder, (int)sys_args[(idx)]) < 0) goto drop; } while(0)
#define NOD_BPF_PUSH_ARG_U32(idx) \
	do { if(!sys_args || nod_bpf_builder_push_u32(&builder, (unsigned int)sys_args[(idx)]) < 0) goto drop; } while(0)
#define NOD_BPF_PUSH_ARG_S64(idx) \
	do { if(!sys_args || nod_bpf_builder_push_s64(&builder, (long long)sys_args[(idx)]) < 0) goto drop; } while(0)
#define NOD_BPF_PUSH_ARG_U64(idx) \
	do { if(!sys_args || nod_bpf_builder_push_u64(&builder, (unsigned long long)sys_args[(idx)]) < 0) goto drop; } while(0)
#define NOD_BPF_PUSH_RET_S64() \
	do { if(nod_bpf_builder_push_s64(&builder, (long long)ret) < 0) goto drop; } while(0)
#define NOD_BPF_PUSH_AUTOFILL_PARAM(idx) \
	do { \
		struct nod_bpf_autofill_spec spec = {}; \
		if(nargs > (idx)) { \
			if(!nod_bpf_event_autofill_lookup(event_type, (idx), &spec) || \
			   nod_bpf_autofill_push_value(&builder, &spec, sys_args, ret) < 0) { \
				goto drop; \
			} \
		} \
	} while(0)

	switch(event_type) {
	case NODE_SYSCALL_CLOSE:
		NOD_BPF_PUSH_ARG_S64(0);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_EXIT:
	case NODE_SYSCALL_EXIT_GROUP:
		NOD_BPF_PUSH_ARG_S32(0);
		break;
	case NODE_SOCKET_SOCKET:
		NOD_BPF_PUSH_ARG_U32(0);
		NOD_BPF_PUSH_ARG_U32(1);
		NOD_BPF_PUSH_ARG_U32(2);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SOCKET_LISTEN:
	case NODE_SOCKET_SHUTDOWN:
		NOD_BPF_PUSH_ARG_S64(0);
		NOD_BPF_PUSH_ARG_U32(1);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_FCNTL:
		NOD_BPF_PUSH_ARG_S64(0);
		NOD_BPF_PUSH_ARG_U32(1);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_IOCTL_3:
		NOD_BPF_PUSH_ARG_S64(0);
		NOD_BPF_PUSH_ARG_U64(1);
		NOD_BPF_PUSH_ARG_U64(2);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_DUP:
		NOD_BPF_PUSH_ARG_S64(0);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_KILL:
	case NODE_SYSCALL_TKILL:
		NOD_BPF_PUSH_ARG_S64(0);
		NOD_BPF_PUSH_ARG_U32(1);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_TGKILL:
		NOD_BPF_PUSH_ARG_S64(0);
		NOD_BPF_PUSH_ARG_S64(1);
		NOD_BPF_PUSH_ARG_U32(2);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_SETRESUID:
	case NODE_SYSCALL_SETRESGID:
		NOD_BPF_PUSH_ARG_U32(0);
		NOD_BPF_PUSH_ARG_U32(1);
		NOD_BPF_PUSH_ARG_U32(2);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_SETUID:
	case NODE_SYSCALL_SETGID:
		NOD_BPF_PUSH_ARG_U32(0);
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_GETUID:
	case NODE_SYSCALL_GETEUID:
	case NODE_SYSCALL_GETGID:
	case NODE_SYSCALL_GETEGID:
	case NODE_SYSCALL_GETPID:
	case NODE_SYSCALL_GETPPID:
	case NODE_SYSCALL_GETTID:
	case NODE_SYSCALL_GETPGRP:
	case NODE_SYSCALL_GETPGID:
	case NODE_SYSCALL_SETSID:
		NOD_BPF_PUSH_RET_S64();
		break;
	case NODE_SYSCALL_SETPGID:
		NOD_BPF_PUSH_ARG_S64(0);
		NOD_BPF_PUSH_ARG_S64(1);
		NOD_BPF_PUSH_RET_S64();
		break;
	default:
		NOD_BPF_PUSH_AUTOFILL_PARAM(0);
		NOD_BPF_PUSH_AUTOFILL_PARAM(1);
		NOD_BPF_PUSH_AUTOFILL_PARAM(2);
		NOD_BPF_PUSH_AUTOFILL_PARAM(3);
		NOD_BPF_PUSH_AUTOFILL_PARAM(4);
		NOD_BPF_PUSH_AUTOFILL_PARAM(5);
		NOD_BPF_PUSH_AUTOFILL_PARAM(6);
		NOD_BPF_PUSH_AUTOFILL_PARAM(7);
		break;
	}

	if(nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;

drop:
	nod_bpf_count_dropped();
	return -1;

#undef NOD_BPF_PUSH_RET_S64
#undef NOD_BPF_PUSH_AUTOFILL_PARAM
#undef NOD_BPF_PUSH_ARG_U64
#undef NOD_BPF_PUSH_ARG_S64
#undef NOD_BPF_PUSH_ARG_U32
#undef NOD_BPF_PUSH_ARG_S32
}

static __always_inline int
nod_bpf_emit_autofill_exit_event(unsigned short event_type,
				 const struct nod_bpf_sys_exit_args *ctx)
{
	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	return nod_bpf_emit_autofill_event(event_type, ctx->args, ctx->ret);
}

static __always_inline int
nod_bpf_emit_autofill_enter_event(unsigned short event_type,
				  const struct nod_bpf_sys_enter_args *ctx)
{
	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	return nod_bpf_emit_autofill_event(event_type, ctx->args, 0);
}

#endif
