// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../common/shared_defs.h"
#include "event_abi.h"
#include "types.h"
#include "maps.h"
#include "helpers.h"
#include "filler_helpers.h"
#include "fillers/common.h"
#include "fillers/fs.h"
#include "fillers/net.h"
#include "fillers/process.h"
#include "syscall_table.h"

const volatile uint32_t target_pid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t target_tid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t target_uid = NOD_BPF_BOOTSTRAP_UID_UNSET;
const volatile uint32_t protected_pid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t protected_tid = NOD_BPF_BOOTSTRAP_PID_UNSET;
const volatile uint32_t data_snaplen = NOD_BPF_DEFAULT_DATA_SNAPLEN;
const volatile uint32_t drop_policy = NOD_BPF_DROP_POLICY_PREFER_DETAIL;
const volatile uint32_t thread_isolation_enable = NOD_BPF_DEFAULT_THREAD_ISOLATION_ENABLE;
const volatile uint32_t thread_budget_events = NOD_BPF_DEFAULT_THREAD_BUDGET_EVENTS;
const volatile uint32_t thread_reserved_events = NOD_BPF_DEFAULT_THREAD_RESERVED_EVENTS;
const volatile uint32_t thread_bucket_count = NOD_BPF_DEFAULT_THREAD_BUCKET_COUNT;
const volatile uint32_t thread_bucket_budget_events =
	NOD_BPF_DEFAULT_THREAD_BUCKET_BUDGET_EVENTS;
const volatile uint32_t isolation_channels = NOD_BPF_DEFAULT_ISOLATION_CHANNELS;
const volatile uint32_t strict_thread_isolation_enable = 0;
const volatile uint32_t hybrid_threadlet_full_enable =
	NOD_BPF_DEFAULT_HYBRID_THREADLET_FULL_ENABLE;
const volatile uint64_t thread_window_ns = NOD_BPF_DEFAULT_THREAD_WINDOW_NS;

static __noinline int nod_bpf_dispatch_enter(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_syscall_dispatch dispatch = {};

	if(!nod_bpf_lookup_syscall_dispatch(ctx->id, &dispatch)) {
		return 0;
	}

	switch(dispatch.enter_action) {
	case NOD_BPF_ENTER_OPEN:
		nod_bpf_store_open_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_CLOSE:
		nod_bpf_store_close_args(ctx);
		break;
	case NOD_BPF_ENTER_FCNTL:
		nod_bpf_store_fcntl_args(ctx);
		break;
	case NOD_BPF_ENTER_IOCTL:
		nod_bpf_store_ioctl_args(ctx);
		break;
	case NOD_BPF_ENTER_DUP:
		nod_bpf_store_dup_args(ctx);
		break;
	case NOD_BPF_ENTER_LSEEK:
		nod_bpf_store_lseek_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_EPOLLWAIT:
		nod_bpf_store_epollwait_args(ctx);
		break;
	case NOD_BPF_ENTER_POLL:
		nod_bpf_store_poll_args(ctx);
		break;
	case NOD_BPF_ENTER_PPOLL:
		nod_bpf_store_ppoll_args(ctx);
		break;
	case NOD_BPF_ENTER_RW:
		nod_bpf_store_rw_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_SOCKET:
		nod_bpf_store_socket_args(ctx);
		break;
	case NOD_BPF_ENTER_GETNAME:
		nod_bpf_store_getname_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_SOCKETPAIR:
		nod_bpf_store_socketpair_args(ctx);
		break;
	case NOD_BPF_ENTER_BIND:
		nod_bpf_store_bind_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_CONNECT:
		nod_bpf_store_connect_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_ACCEPT:
		nod_bpf_store_accept_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_SENDTO:
		nod_bpf_store_sendto_args(ctx);
		break;
	case NOD_BPF_ENTER_RECVFROM:
		nod_bpf_store_recvfrom_args(ctx);
		break;
	case NOD_BPF_ENTER_SEND:
		nod_bpf_store_send_args(ctx);
		break;
	case NOD_BPF_ENTER_RECV:
		nod_bpf_store_recv_args(ctx);
		break;
	case NOD_BPF_ENTER_SENDMSG:
		nod_bpf_store_sendmsg_args(ctx);
		break;
	case NOD_BPF_ENTER_RECVMSG:
		nod_bpf_store_recvmsg_args(ctx);
		break;
	case NOD_BPF_ENTER_SETSOCKOPT:
		nod_bpf_store_setsockopt_args(ctx);
		break;
	case NOD_BPF_ENTER_GETSOCKOPT:
		nod_bpf_store_getsockopt_args(ctx);
		break;
	case NOD_BPF_ENTER_SENDMMSG:
		nod_bpf_store_sendmmsg_args(ctx);
		break;
	case NOD_BPF_ENTER_RECVMMSG:
		nod_bpf_store_recvmmsg_args(ctx);
		break;
	case NOD_BPF_ENTER_LISTEN:
		nod_bpf_store_listen_args(ctx);
		break;
	case NOD_BPF_ENTER_SHUTDOWN:
		nod_bpf_store_shutdown_args(ctx);
		break;
	case NOD_BPF_ENTER_EXEC:
		nod_bpf_store_exec_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_CLONE:
		nod_bpf_store_clone_args_from_enter(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_FSTAT:
		nod_bpf_store_fstat_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_GETCWD:
		nod_bpf_store_getcwd_args(ctx);
		break;
	case NOD_BPF_ENTER_CHDIR:
		nod_bpf_store_chdir_args(ctx);
		break;
	case NOD_BPF_ENTER_FCHDIR:
		nod_bpf_store_fchdir_args(ctx);
		break;
	case NOD_BPF_ENTER_FLOCK:
		nod_bpf_store_flock_args(ctx);
		break;
	case NOD_BPF_ENTER_SIGNAL:
		nod_bpf_store_signal_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_GET_IDS:
		break;
	case NOD_BPF_ENTER_GETRES_IDS:
		nod_bpf_store_getres_ids_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_GETDENTS:
		if(dispatch.event_type == NODE_SYSCALL_GETDENTS) {
			nod_bpf_store_getdents_fd(NODE_SYSCALL_GETDENTS, (int)ctx->args[0]);
		} else if(dispatch.event_type == NODE_SYSCALL_GETDENTS64) {
			nod_bpf_store_getdents_fd(NODE_SYSCALL_GETDENTS64, (int)ctx->args[0]);
		}
		break;
	case NOD_BPF_ENTER_CHMOD:
		if(dispatch.event_type == NODE_SYSCALL_CHMOD) {
			nod_bpf_store_chmod_path((unsigned long long)ctx->args[0], (unsigned int)ctx->args[1]);
		} else if(dispatch.event_type == NODE_SYSCALL_FCHMOD) {
			nod_bpf_store_fchmod_fd((int)ctx->args[0], (unsigned int)ctx->args[1]);
		} else if(dispatch.event_type == NODE_SYSCALL_FCHMODAT) {
			nod_bpf_store_fchmodat_args_simple((int)ctx->args[0],
							   (unsigned long long)ctx->args[1],
							   (unsigned int)ctx->args[2]);
		}
		break;
	case NOD_BPF_ENTER_MKDIR:
		if(dispatch.event_type == NODE_SYSCALL_MKDIR_2) {
			nod_bpf_store_mkdir2_args((unsigned long long)ctx->args[0], (unsigned int)ctx->args[1]);
		} else if(dispatch.event_type == NODE_SYSCALL_MKDIRAT) {
			nod_bpf_store_mkdirat_args_simple((int)ctx->args[0],
							  (unsigned long long)ctx->args[1],
							  (unsigned int)ctx->args[2]);
		}
		break;
	case NOD_BPF_ENTER_LINK:
		if(dispatch.event_type == NODE_SYSCALL_LINK_2) {
			nod_bpf_store_link2_args((unsigned long long)ctx->args[0],
						 (unsigned long long)ctx->args[1]);
		} else if(dispatch.event_type == NODE_SYSCALL_LINKAT_2) {
			nod_bpf_store_linkat2_args_simple((int)ctx->args[0],
							  (unsigned long long)ctx->args[1],
							  (int)ctx->args[2],
							  (unsigned long long)ctx->args[3],
							  (unsigned int)ctx->args[4]);
		}
		break;
	case NOD_BPF_ENTER_UNLINK:
		if(dispatch.event_type == NODE_SYSCALL_UNLINK_2) {
			nod_bpf_store_unlink2_args((unsigned long long)ctx->args[0]);
		} else if(dispatch.event_type == NODE_SYSCALL_UNLINKAT_2) {
			nod_bpf_store_unlinkat2_args_simple((int)ctx->args[0],
							    (unsigned long long)ctx->args[1],
							    (unsigned int)ctx->args[2]);
		}
		break;
	case NOD_BPF_ENTER_SET_IDS:
		nod_bpf_store_set_ids_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_SETRES_IDS:
		nod_bpf_store_setres_ids_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_SETPGID:
		nod_bpf_store_setpgid_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_PIPE:
		nod_bpf_store_pipe_args(ctx);
		break;
	case NOD_BPF_ENTER_EVENTFD:
		nod_bpf_store_eventfd_args(ctx);
		break;
	case NOD_BPF_ENTER_TIMERFD:
		nod_bpf_store_timerfd_args(ctx);
		break;
	case NOD_BPF_ENTER_FUTEX:
		nod_bpf_store_futex_args(ctx);
		break;
	case NOD_BPF_ENTER_SIGNALFD:
		nod_bpf_store_signalfd_args(ctx);
		break;
	case NOD_BPF_ENTER_SETNS:
		nod_bpf_store_setns_args(ctx);
		break;
	case NOD_BPF_ENTER_UNSHARE:
		nod_bpf_store_unshare_args(ctx);
		break;
	case NOD_BPF_ENTER_RLIMIT:
		nod_bpf_store_rlimit_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_PRLIMIT:
		nod_bpf_store_prlimit_args(ctx);
		break;
	case NOD_BPF_ENTER_PROC_MISC:
		nod_bpf_store_proc_misc_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_EXIT:
		nod_bpf_count_seen();
		nod_bpf_emit_autofill_enter_event(dispatch.event_type, ctx);
		break;
	default:
		break;
	}

	return 0;
}

static __noinline bool nod_bpf_dispatch_exit_fs(struct nod_bpf_syscall_dispatch *dispatch,
						struct nod_bpf_sys_exit_args *ctx)
{
	switch(dispatch->exit_action) {
	case NOD_BPF_EXIT_OPEN:
		nod_bpf_count_seen();
		nod_bpf_emit_open_event(dispatch->event_type, ctx);
		return true;
	case NOD_BPF_EXIT_CLOSE:
		nod_bpf_count_seen();
		nod_bpf_emit_close_event(ctx);
		return true;
	case NOD_BPF_EXIT_FCNTL:
		nod_bpf_count_seen();
		nod_bpf_emit_fcntl_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_IOCTL:
		nod_bpf_count_seen();
		nod_bpf_emit_ioctl_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_DUP:
		nod_bpf_count_seen();
		nod_bpf_emit_dup_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_LSEEK:
		nod_bpf_count_seen();
		nod_bpf_emit_lseek_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_EPOLLWAIT:
		nod_bpf_count_seen();
		nod_bpf_emit_epollwait_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_POLL:
		nod_bpf_count_seen();
		nod_bpf_emit_poll_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_PPOLL:
		nod_bpf_count_seen();
		nod_bpf_emit_ppoll_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_RW:
		nod_bpf_count_seen();
		nod_bpf_emit_rw_event(dispatch->event_type, ctx);
		return true;
	case NOD_BPF_EXIT_FSTAT:
		nod_bpf_count_seen();
		nod_bpf_emit_fstat_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_GETCWD:
		nod_bpf_count_seen();
		nod_bpf_emit_getcwd_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_CHDIR:
		nod_bpf_count_seen();
		nod_bpf_emit_chdir_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_FCHDIR:
		nod_bpf_count_seen();
		nod_bpf_emit_fchdir_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_FLOCK:
		nod_bpf_count_seen();
		nod_bpf_emit_flock_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_GETDENTS:
		nod_bpf_count_seen();
		nod_bpf_emit_getdents_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_CHMOD:
		nod_bpf_count_seen();
		nod_bpf_emit_chmod_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_MKDIR:
		nod_bpf_count_seen();
		nod_bpf_emit_mkdir_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_LINK:
		nod_bpf_count_seen();
		nod_bpf_emit_link_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_UNLINK:
		nod_bpf_count_seen();
		nod_bpf_emit_unlink_event(ctx->ret);
		return true;
	default:
		return false;
	}
}

static __noinline bool nod_bpf_dispatch_exit_net(struct nod_bpf_syscall_dispatch *dispatch,
						 struct nod_bpf_sys_exit_args *ctx)
{
	switch(dispatch->exit_action) {
	case NOD_BPF_EXIT_SOCKET:
		nod_bpf_count_seen();
		nod_bpf_emit_socket_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_GETNAME:
		nod_bpf_count_seen();
		nod_bpf_emit_getname_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SOCKETPAIR:
		nod_bpf_count_seen();
		nod_bpf_emit_socketpair_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_BIND_CONNECT:
		nod_bpf_count_seen();
		nod_bpf_emit_bind_or_connect_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_ACCEPT:
		nod_bpf_count_seen();
		nod_bpf_emit_accept_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SEND_RECV:
		nod_bpf_count_seen();
		nod_bpf_emit_sendto_or_recvfrom_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SENDMSG_RECVMSG:
		nod_bpf_count_seen();
		nod_bpf_emit_sendmsg_or_recvmsg_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SOCKOPT:
		nod_bpf_count_seen();
		nod_bpf_emit_sockopt_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SENDMMSG_RECVMMSG:
		nod_bpf_count_seen();
		nod_bpf_emit_sendmmsg_or_recvmmsg_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_LISTEN:
		nod_bpf_count_seen();
		nod_bpf_emit_listen_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SHUTDOWN:
		nod_bpf_count_seen();
		nod_bpf_emit_shutdown_event(ctx->ret);
		return true;
	default:
		return false;
	}
}

static __noinline bool nod_bpf_dispatch_exit_proc(struct nod_bpf_syscall_dispatch *dispatch,
						  struct nod_bpf_sys_exit_args *ctx)
{
	switch(dispatch->exit_action) {
	case NOD_BPF_EXIT_EXEC:
		nod_bpf_count_seen();
		nod_bpf_emit_exec_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_CLONE:
		nod_bpf_count_seen();
		nod_bpf_emit_clone_event(dispatch->event_type, ctx);
		return true;
	case NOD_BPF_EXIT_SIGNAL:
		nod_bpf_count_seen();
		nod_bpf_emit_signal_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_GET_IDS:
		nod_bpf_count_seen();
		nod_bpf_emit_get_ids_event(dispatch->event_type, ctx->ret);
		return true;
	case NOD_BPF_EXIT_GETRES_IDS:
		nod_bpf_count_seen();
		nod_bpf_emit_getres_ids_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SET_IDS:
		nod_bpf_count_seen();
		nod_bpf_emit_set_ids_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SETRES_IDS:
		nod_bpf_count_seen();
		nod_bpf_emit_setres_ids_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SETPGID:
		nod_bpf_count_seen();
		nod_bpf_emit_setpgid_event(dispatch->event_type, ctx->ret);
		return true;
	case NOD_BPF_EXIT_PIPE:
		nod_bpf_count_seen();
		nod_bpf_emit_pipe_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_EVENTFD:
		nod_bpf_count_seen();
		nod_bpf_emit_eventfd_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_TIMERFD:
		nod_bpf_count_seen();
		nod_bpf_emit_timerfd_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_FUTEX:
		nod_bpf_count_seen();
		nod_bpf_emit_futex_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SIGNALFD:
		nod_bpf_count_seen();
		nod_bpf_emit_signalfd_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_SETNS:
		nod_bpf_count_seen();
		nod_bpf_emit_setns_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_UNSHARE:
		nod_bpf_count_seen();
		nod_bpf_emit_unshare_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_RLIMIT:
		nod_bpf_count_seen();
		nod_bpf_emit_rlimit_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_PRLIMIT:
		nod_bpf_count_seen();
		nod_bpf_emit_prlimit_event(ctx->ret);
		return true;
	case NOD_BPF_EXIT_PROC_MISC:
		nod_bpf_count_seen();
		nod_bpf_emit_proc_misc_event(ctx->ret);
		return true;
	default:
		return false;
	}
}

static __always_inline void nod_bpf_cleanup_autofill_state(unsigned char exit_action)
{
	uint32_t tid = nod_bpf_tid();

	switch(exit_action) {
	case NOD_BPF_EXIT_CLOSE:
		bpf_map_delete_elem(&inflight_close, &tid);
		break;
	case NOD_BPF_EXIT_FCNTL:
		bpf_map_delete_elem(&inflight_fcntl, &tid);
		break;
	case NOD_BPF_EXIT_IOCTL:
		bpf_map_delete_elem(&inflight_ioctl, &tid);
		break;
	case NOD_BPF_EXIT_DUP:
		bpf_map_delete_elem(&inflight_dup, &tid);
		break;
	case NOD_BPF_EXIT_SOCKET:
	case NOD_BPF_EXIT_LISTEN:
	case NOD_BPF_EXIT_SHUTDOWN:
		bpf_map_delete_elem(&inflight_net, &tid);
		break;
	case NOD_BPF_EXIT_SIGNAL:
	case NOD_BPF_EXIT_SET_IDS:
	case NOD_BPF_EXIT_SETRES_IDS:
	case NOD_BPF_EXIT_SETPGID:
		bpf_map_delete_elem(&inflight_misc, &tid);
		break;
	default:
		break;
	}
}

static __noinline bool nod_bpf_dispatch_exit_autofill(struct nod_bpf_syscall_dispatch *dispatch,
						      struct nod_bpf_sys_exit_args *ctx)
{
	switch(dispatch->exit_action) {
	case NOD_BPF_EXIT_CLOSE:
	case NOD_BPF_EXIT_FCNTL:
	case NOD_BPF_EXIT_IOCTL:
	case NOD_BPF_EXIT_DUP:
	case NOD_BPF_EXIT_SOCKET:
	case NOD_BPF_EXIT_LISTEN:
	case NOD_BPF_EXIT_SHUTDOWN:
	case NOD_BPF_EXIT_SIGNAL:
	case NOD_BPF_EXIT_GET_IDS:
	case NOD_BPF_EXIT_SET_IDS:
	case NOD_BPF_EXIT_SETRES_IDS:
	case NOD_BPF_EXIT_SETPGID:
		nod_bpf_count_seen();
		nod_bpf_emit_autofill_exit_event(dispatch->event_type, ctx);
		nod_bpf_cleanup_autofill_state(dispatch->exit_action);
		return true;
	default:
		return false;
	}
}

static __noinline int nod_bpf_dispatch_exit(struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_syscall_dispatch dispatch = {};

	if(!nod_bpf_lookup_syscall_dispatch(ctx->id, &dispatch)) {
		return 0;
	}

	if(nod_bpf_dispatch_exit_autofill(&dispatch, ctx)) {
		return 0;
	}
	if(nod_bpf_dispatch_exit_fs(&dispatch, ctx)) {
		return 0;
	}
	if(nod_bpf_dispatch_exit_net(&dispatch, ctx)) {
		return 0;
	}
	if(nod_bpf_dispatch_exit_proc(&dispatch, ctx)) {
		return 0;
	}

	return 0;
}

static __noinline bool nod_bpf_dispatch_exit_fast_getids(struct nod_bpf_sys_exit_args *ctx)
{
	long sid = ctx->id;

#ifdef __X32_SYSCALL_BIT
	if(sid & __X32_SYSCALL_BIT) {
		sid &= ~__X32_SYSCALL_BIT;
	}
#endif

	switch(sid) {
	case 39:
		nod_bpf_count_seen();
		nod_bpf_emit_autofill_exit_event(NODE_SYSCALL_GETPID, ctx);
		return true;
	case 110:
		nod_bpf_count_seen();
		nod_bpf_emit_autofill_exit_event(NODE_SYSCALL_GETPPID, ctx);
		return true;
	case 111:
		nod_bpf_count_seen();
		nod_bpf_emit_autofill_exit_event(NODE_SYSCALL_GETPGRP, ctx);
		return true;
	case 121:
		nod_bpf_count_seen();
		nod_bpf_emit_autofill_exit_event(NODE_SYSCALL_GETPGID, ctx);
		return true;
	case 186:
		nod_bpf_count_seen();
		nod_bpf_emit_autofill_exit_event(NODE_SYSCALL_GETTID, ctx);
		return true;
	default:
		return false;
	}
}

SEC("tp_btf/sys_enter")
int BPF_PROG(handle_sys_enter, struct pt_regs *regs, long id)
{
	uint32_t scratch_key = 0;
	struct nod_bpf_sys_enter_args *args;

	if(!nod_bpf_should_trace_current()) {
		return 0;
	}
	args = bpf_map_lookup_elem(&sys_enter_args_scratch, &scratch_key);
	if(!args) {
		return 0;
	}

	if(hybrid_threadlet_full_enable) {
		uint32_t tid = nod_bpf_tid();
		uint8_t armed = 1;

		bpf_map_update_elem(&hybrid_armed_tids, &tid, &armed, BPF_ANY);
	}

	args->unused = 0;
	args->id = id;
	args->args[0] = PT_REGS_PARM1_CORE_SYSCALL(regs);
	args->args[1] = PT_REGS_PARM2_CORE_SYSCALL(regs);
	args->args[2] = PT_REGS_PARM3_CORE_SYSCALL(regs);
	args->args[3] = PT_REGS_PARM4_CORE_SYSCALL(regs);
	args->args[4] = PT_REGS_PARM5_CORE_SYSCALL(regs);
	args->args[5] = PT_REGS_PARM6_CORE_SYSCALL(regs);

	return nod_bpf_dispatch_enter(args);
}

SEC("tp_btf/sys_exit")
int BPF_PROG(handle_sys_exit, struct pt_regs *regs, long ret)
{
	uint32_t scratch_key = 0;
	struct nod_bpf_sys_exit_args *args;

	if(!nod_bpf_should_trace_current()) {
		return 0;
	}
	args = bpf_map_lookup_elem(&sys_exit_args_scratch, &scratch_key);
	if(!args) {
		return 0;
	}

	if(hybrid_threadlet_full_enable) {
		uint32_t tid = nod_bpf_tid();
		uint8_t *armed = bpf_map_lookup_elem(&hybrid_armed_tids, &tid);

		if(!armed) {
			return 0;
		}
	}

	args->unused = 0;
	args->id = BPF_CORE_READ(regs, orig_ax);
	args->ret = ret;
	args->args[0] = PT_REGS_PARM1_CORE_SYSCALL(regs);
	args->args[1] = PT_REGS_PARM2_CORE_SYSCALL(regs);
	args->args[2] = PT_REGS_PARM3_CORE_SYSCALL(regs);
	args->args[3] = PT_REGS_PARM4_CORE_SYSCALL(regs);
	args->args[4] = PT_REGS_PARM5_CORE_SYSCALL(regs);
	args->args[5] = PT_REGS_PARM6_CORE_SYSCALL(regs);

	if(nod_bpf_dispatch_exit_fast_getids(args)) {
		return 0;
	}

	return nod_bpf_dispatch_exit(args);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
