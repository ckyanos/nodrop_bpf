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

static __always_inline void nod_bpf_cleanup_autofill_state(struct nod_bpf_syscall_dispatch *dispatch)
{
	uint32_t tid = nod_bpf_tid();

	if(!dispatch) {
		return;
	}

	switch(dispatch->filler) {
	case NOD_BPF_FILLER_sys_fcntl_x:
		bpf_map_delete_elem(&inflight_fcntl, &tid);
		break;
	case NOD_BPF_FILLER_sys_close_x:
		bpf_map_delete_elem(&inflight_close, &tid);
		break;
	case NOD_BPF_FILLER_sys_ioctl_x:
		bpf_map_delete_elem(&inflight_ioctl, &tid);
		break;
	case NOD_BPF_FILLER_sys_dup_x:
		bpf_map_delete_elem(&inflight_dup, &tid);
		break;
	case NOD_BPF_FILLER_sys_socket_x:
	case NOD_BPF_FILLER_sys_listen_x:
	case NOD_BPF_FILLER_sys_shutdown_x:
		bpf_map_delete_elem(&inflight_net, &tid);
		break;
	case NOD_BPF_FILLER_sys_kill_x:
	case NOD_BPF_FILLER_sys_tkill_x:
	case NOD_BPF_FILLER_sys_tgkill_x:
	case NOD_BPF_FILLER_sys_setuid_x:
	case NOD_BPF_FILLER_sys_setgid_x:
	case NOD_BPF_FILLER_sys_setresuid_x:
	case NOD_BPF_FILLER_sys_setresgid_x:
	case NOD_BPF_FILLER_sys_setpgid_x:
		bpf_map_delete_elem(&inflight_misc, &tid);
		break;
	case NOD_BPF_FILLER_sys_empty:
		switch(dispatch->event_type) {
		case NODE_SYSCALL_CLOSE:
			bpf_map_delete_elem(&inflight_close, &tid);
			break;
		case NODE_SYSCALL_IOCTL_3:
			bpf_map_delete_elem(&inflight_ioctl, &tid);
			break;
		case NODE_SYSCALL_DUP:
			bpf_map_delete_elem(&inflight_dup, &tid);
			break;
		case NODE_SOCKET_SOCKET:
		case NODE_SOCKET_LISTEN:
			bpf_map_delete_elem(&inflight_net, &tid);
			break;
		case NODE_SYSCALL_KILL:
		case NODE_SYSCALL_TKILL:
		case NODE_SYSCALL_TGKILL:
		case NODE_SYSCALL_SETUID:
		case NODE_SYSCALL_SETGID:
		case NODE_SYSCALL_SETRESUID:
		case NODE_SYSCALL_SETRESGID:
		case NODE_SYSCALL_SETPGID:
			bpf_map_delete_elem(&inflight_misc, &tid);
			break;
		default:
			break;
		}
		break;
	default:
		break;
	}
}

static __always_inline struct nod_bpf_sys_enter_args *nod_bpf_enter_scratch(void)
{
	uint32_t scratch_key = 0;

	return bpf_map_lookup_elem(&sys_enter_args_scratch, &scratch_key);
}

static __always_inline struct nod_bpf_sys_exit_args *nod_bpf_exit_scratch(void)
{
	uint32_t scratch_key = 0;

	return bpf_map_lookup_elem(&sys_exit_args_scratch, &scratch_key);
}

static __always_inline unsigned short nod_bpf_event_type_from_syscall(long syscall_id)
{
	struct nod_bpf_syscall_dispatch dispatch = {};

	if(!nod_bpf_lookup_syscall_dispatch(syscall_id, &dispatch)) {
		return NODE_GENERIC;
	}
	return dispatch.event_type;
}

static __always_inline bool nod_bpf_event_is_exec_startupdate(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_EXECVE_8 ||
	       event_type == NODE_SYSCALL_EXECVE_14 ||
	       event_type == NODE_SYSCALL_EXECVE_15 ||
	       event_type == NODE_SYSCALL_EXECVE_16 ||
	       event_type == NODE_SYSCALL_EXECVE_17 ||
	       event_type == NODE_SYSCALL_EXECVE_18 ||
	       event_type == NODE_SYSCALL_EXECVE_19 ||
	       event_type == NODE_SYSCALL_EXECVEAT;
}

static __always_inline void nod_bpf_emit_autofill_exit_and_cleanup(struct nod_bpf_sys_exit_args *args)
{
	struct nod_bpf_syscall_dispatch dispatch = {};

	nod_bpf_count_seen();
	nod_bpf_emit_autofill_exit_event(nod_bpf_event_type_from_syscall(args->id), args);
	if(nod_bpf_lookup_syscall_dispatch(args->id, &dispatch)) {
		nod_bpf_cleanup_autofill_state(&dispatch);
	}
}

#define NOD_BPF_ENTER_TAIL_PROG(prog_name, body) \
	SEC("tp_btf/sys_enter") \
	int BPF_PROG(prog_name, struct pt_regs *regs, long id) \
	{ \
		struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch(); \
		if(!args) { \
			return 0; \
		} \
		body; \
		return 0; \
	}

#define NOD_BPF_EXIT_TAIL_PROG(prog_name, body) \
	SEC("tp_btf/sys_exit") \
	int BPF_PROG(prog_name, struct pt_regs *regs, long ret) \
	{ \
		struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch(); \
		if(!args) { \
			return 0; \
		} \
		body; \
		return 0; \
	}

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_openat,
	nod_bpf_store_open_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_openat,
	nod_bpf_count_seen();
	nod_bpf_emit_open_event(nod_bpf_event_type_from_syscall(args->id), args))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_rw,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_rw,
	nod_bpf_count_seen();
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_close, nod_bpf_store_close_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_autofill, nod_bpf_emit_autofill_exit_and_cleanup(args))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_empty, )
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_empty, nod_bpf_count_seen())

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_fcntl, nod_bpf_store_fcntl_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_ioctl, nod_bpf_store_ioctl_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_dup, nod_bpf_store_dup_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_lseek,
	nod_bpf_store_lseek_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_lseek,
	nod_bpf_count_seen();
	nod_bpf_emit_lseek_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_epoll_wait, nod_bpf_store_epollwait_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_epoll_wait,
	nod_bpf_count_seen();
	nod_bpf_emit_epollwait_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_poll, nod_bpf_store_poll_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_poll,
	nod_bpf_count_seen();
	nod_bpf_emit_poll_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_ppoll, nod_bpf_store_ppoll_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_ppoll,
	nod_bpf_count_seen();
	nod_bpf_emit_ppoll_event(args->ret))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_socket, nod_bpf_store_socket_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_getname,
	nod_bpf_store_getname_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_getname,
	nod_bpf_count_seen();
	nod_bpf_emit_getname_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_socketpair, nod_bpf_store_socketpair_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_socketpair,
	nod_bpf_count_seen();
	nod_bpf_emit_socketpair_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_bind,
	nod_bpf_store_bind_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_connect,
	nod_bpf_store_connect_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_bind_connect,
	nod_bpf_count_seen();
	nod_bpf_emit_bind_or_connect_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_accept,
	nod_bpf_store_accept_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_accept,
	nod_bpf_count_seen();
	nod_bpf_emit_accept_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_sendto, nod_bpf_store_sendto_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_recvfrom, nod_bpf_store_recvfrom_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_send, nod_bpf_store_send_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_recv, nod_bpf_store_recv_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_send_recv,
	nod_bpf_count_seen();
	nod_bpf_emit_sendto_or_recvfrom_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_sendmsg, nod_bpf_store_sendmsg_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_recvmsg, nod_bpf_store_recvmsg_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_sendmsg_recvmsg,
	nod_bpf_count_seen();
	nod_bpf_emit_sendmsg_or_recvmsg_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_setsockopt, nod_bpf_store_setsockopt_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_getsockopt, nod_bpf_store_getsockopt_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_sockopt,
	nod_bpf_count_seen();
	nod_bpf_emit_sockopt_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_sendmmsg, nod_bpf_store_sendmmsg_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_recvmmsg, nod_bpf_store_recvmmsg_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_sendmmsg_recvmmsg,
	nod_bpf_count_seen();
	nod_bpf_emit_sendmmsg_or_recvmmsg_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_listen, nod_bpf_store_listen_args(args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_shutdown, nod_bpf_store_shutdown_args(args))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_exec,
	nod_bpf_store_exec_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_exec,
	nod_bpf_count_seen();
	nod_bpf_emit_exec_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_proc_startupdate,
	unsigned short event_type = nod_bpf_event_type_from_syscall(args->id);
	if(nod_bpf_event_is_exec_startupdate(event_type)) {
		nod_bpf_store_exec_args(event_type, args);
	} else {
		nod_bpf_store_clone_args_from_enter(event_type, args);
	})
NOD_BPF_EXIT_TAIL_PROG(tail_exit_proc_startupdate,
	unsigned short event_type = nod_bpf_event_type_from_syscall(args->id);
	nod_bpf_count_seen();
	if(nod_bpf_event_is_exec_startupdate(event_type)) {
		nod_bpf_emit_exec_event(args->ret);
	} else {
		nod_bpf_emit_clone_event(event_type, args);
	})

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_fstat,
	nod_bpf_store_fstat_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_fstat,
	nod_bpf_count_seen();
	nod_bpf_emit_fstat_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_getcwd_x, nod_bpf_store_getcwd_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_getcwd_x,
	nod_bpf_count_seen();
	nod_bpf_emit_getcwd_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_chdir, nod_bpf_store_chdir_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_chdir,
	nod_bpf_count_seen();
	nod_bpf_emit_chdir_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_fchdir, nod_bpf_store_fchdir_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_fchdir,
	nod_bpf_count_seen();
	nod_bpf_emit_fchdir_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_flock, nod_bpf_store_flock_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_flock,
	nod_bpf_count_seen();
	nod_bpf_emit_flock_event(args->ret))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_chmod,
	nod_bpf_store_chmod_path((unsigned long long)args->args[0], (unsigned int)args->args[1]))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_fchmod,
	nod_bpf_store_fchmod_fd((int)args->args[0], (unsigned int)args->args[1]))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_fchmodat,
	nod_bpf_store_fchmodat_args_simple((int)args->args[0],
					   (unsigned long long)args->args[1],
					   (unsigned int)args->args[2]))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_chmod,
	nod_bpf_count_seen();
	nod_bpf_emit_chmod_event(args->ret))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_mkdir,
	nod_bpf_store_mkdir2_args((unsigned long long)args->args[0], (unsigned int)args->args[1]))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_mkdirat,
	nod_bpf_store_mkdirat_args_simple((int)args->args[0],
					  (unsigned long long)args->args[1],
					  (unsigned int)args->args[2]))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_mkdir,
	nod_bpf_count_seen();
	nod_bpf_emit_mkdir_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_link,
	nod_bpf_store_link2_args((unsigned long long)args->args[0], (unsigned long long)args->args[1]))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_linkat,
	nod_bpf_store_linkat2_args_simple((int)args->args[0],
					  (unsigned long long)args->args[1],
					  (int)args->args[2],
					  (unsigned long long)args->args[3],
					  (unsigned int)args->args[4]))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_link,
	nod_bpf_count_seen();
	nod_bpf_emit_link_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_unlink,
	nod_bpf_store_unlink2_args((unsigned long long)args->args[0]))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_unlinkat,
	nod_bpf_store_unlinkat2_args_simple((int)args->args[0],
					    (unsigned long long)args->args[1],
					    (unsigned int)args->args[2]))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_unlink,
	nod_bpf_count_seen();
	nod_bpf_emit_unlink_event(args->ret))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_pipe, nod_bpf_store_pipe_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_pipe,
	nod_bpf_count_seen();
	nod_bpf_emit_pipe_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_eventfd, nod_bpf_store_eventfd_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_eventfd,
	nod_bpf_count_seen();
	nod_bpf_emit_eventfd_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_timerfd_create, nod_bpf_store_timerfd_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_timerfd_create,
	nod_bpf_count_seen();
	nod_bpf_emit_timerfd_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_futex, nod_bpf_store_futex_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_futex,
	nod_bpf_count_seen();
	nod_bpf_emit_futex_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_signalfd, nod_bpf_store_signalfd_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_signalfd,
	nod_bpf_count_seen();
	nod_bpf_emit_signalfd_event(args->ret))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_signal,
	nod_bpf_store_signal_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_set_ids,
	nod_bpf_store_set_ids_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_setres_ids,
	nod_bpf_store_setres_ids_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_setpgid,
	nod_bpf_store_setpgid_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_getres_ids,
	nod_bpf_store_getres_ids_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_getres_ids,
	nod_bpf_count_seen();
	nod_bpf_emit_getres_ids_event(args->ret))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_getdents,
	nod_bpf_store_getdents_fd(nod_bpf_event_type_from_syscall(args->id), (int)args->args[0]))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_getdents,
	nod_bpf_count_seen();
	nod_bpf_emit_getdents_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_setns, nod_bpf_store_setns_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_setns,
	nod_bpf_count_seen();
	nod_bpf_emit_setns_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_unshare, nod_bpf_store_unshare_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_unshare,
	nod_bpf_count_seen();
	nod_bpf_emit_unshare_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_rlimit,
	nod_bpf_store_rlimit_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_rlimit,
	nod_bpf_count_seen();
	nod_bpf_emit_rlimit_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_prlimit, nod_bpf_store_prlimit_args(args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_prlimit,
	nod_bpf_count_seen();
	nod_bpf_emit_prlimit_event(args->ret))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_proc_misc,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_proc_misc,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_access_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_access_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_bpf_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_bpf_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_brk_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_brk_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_chown_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_chown_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_copy_file_range_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_copy_file_range_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_creat_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_creat_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_epoll_create_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_epoll_create_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_fchown_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_fchown_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_fchownat_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_fchownat_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_inotify_init1_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_inotify_init1_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_inotify_init_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_inotify_init_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_lchown_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_lchown_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_mknod_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_mknod_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_mknodat_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_mknodat_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_mmap2_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_mmap2_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_mmap_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_mmap_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_mount_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_mount_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_mprotect_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_mprotect_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_munmap_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_munmap_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_nanosleep_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_nanosleep_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_newfstatat_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_newfstatat_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_open_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_open_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_process_vm_readv_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_process_vm_readv_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_process_vm_writev_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_process_vm_writev_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_ptrace_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_ptrace_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_quotactl_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_quotactl_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_renameat2_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_renameat2_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_renameat_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_renameat_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_seccomp_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_seccomp_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_semctl_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_semctl_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_semget_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_semget_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_semop_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_semop_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_sendfile_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_sendfile_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_single_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_single_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_splice_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_splice_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_symlinkat_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_symlinkat_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_umount_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXIT_TAIL_PROG(tail_exit_sys_umount_x,
	nod_bpf_count_seen();
	nod_bpf_emit_proc_misc_event(args->ret))

#define NOD_BPF_EXACT_TAIL_PROG(filler_name, enter_body, exit_body) \
	NOD_BPF_ENTER_TAIL_PROG(tail_enter_##filler_name, enter_body) \
	NOD_BPF_EXIT_TAIL_PROG(tail_exit_##filler_name, \
		nod_bpf_count_seen(); \
		exit_body)

#define NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(filler_name, enter_body) \
	NOD_BPF_ENTER_TAIL_PROG(tail_enter_##filler_name, enter_body) \
	NOD_BPF_EXIT_TAIL_PROG(tail_exit_##filler_name, nod_bpf_emit_autofill_exit_and_cleanup(args))

NOD_BPF_EXACT_TAIL_PROG(sys_accept_x,
	nod_bpf_store_accept_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_accept_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_accept4_x,
	nod_bpf_store_accept_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_accept_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_chmod_x,
	nod_bpf_store_chmod_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_chmod_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_connect_x,
	nod_bpf_store_connect_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_bind_or_connect_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_epoll_wait_x,
	nod_bpf_store_epollwait_args(args),
	nod_bpf_emit_epollwait_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_eventfd_x,
	nod_bpf_store_eventfd_args(args),
	nod_bpf_emit_eventfd_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_fchdir_x,
	nod_bpf_store_fchdir_args(args),
	nod_bpf_emit_fchdir_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_fchmod_x,
	nod_bpf_store_chmod_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_chmod_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_fchmodat_x,
	nod_bpf_store_chmod_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_chmod_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_flock_x,
	nod_bpf_store_flock_args(args),
	nod_bpf_emit_flock_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_fstat_x,
	nod_bpf_store_fstat_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_fstat_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_futex_x,
	nod_bpf_store_futex_args(args),
	nod_bpf_emit_futex_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_getdents_x,
	nod_bpf_store_getdents_fd(nod_bpf_event_type_from_syscall(args->id), (int)args->args[0]),
	nod_bpf_emit_getdents_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_getdents64_x,
	nod_bpf_store_getdents_fd(nod_bpf_event_type_from_syscall(args->id), (int)args->args[0]),
	nod_bpf_emit_getdents_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_getresuid_and_gid_x,
	nod_bpf_store_getres_ids_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_getres_ids_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_getrlimit_x,
	nod_bpf_store_rlimit_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rlimit_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_getsockopt_x,
	nod_bpf_store_getsockopt_args(args),
	nod_bpf_emit_sockopt_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_linkat_x,
	nod_bpf_store_link_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_link_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_lseek_x,
	nod_bpf_store_lseek_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_lseek_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_mkdir_x,
	nod_bpf_store_mkdir_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_mkdir_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_mkdirat_x,
	nod_bpf_store_mkdir_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_mkdir_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_openat_x,
	nod_bpf_store_open_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_open_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_openat2_x,
	nod_bpf_store_open_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_open_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_pipe_x,
	nod_bpf_store_pipe_args(args),
	nod_bpf_emit_pipe_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_poll_x,
	nod_bpf_store_poll_args(args),
	nod_bpf_emit_poll_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_ppoll_x,
	nod_bpf_store_ppoll_args(args),
	nod_bpf_emit_ppoll_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_pread64_x,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_preadv_x,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_prlimit_x,
	nod_bpf_store_prlimit_args(args),
	nod_bpf_emit_prlimit_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_pwrite64_x,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_pwritev_x,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_read_x,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_readv_x,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_recv_x,
	nod_bpf_store_recv_args(args),
	nod_bpf_emit_sendto_or_recvfrom_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_recvfrom_x,
	nod_bpf_store_recvfrom_args(args),
	nod_bpf_emit_sendto_or_recvfrom_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_recvmmsg_x,
	nod_bpf_store_recvmmsg_args(args),
	nod_bpf_emit_sendmmsg_or_recvmmsg_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_recvmsg_x,
	nod_bpf_store_recvmsg_args(args),
	nod_bpf_emit_sendmsg_or_recvmsg_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_send_x,
	nod_bpf_store_send_args(args),
	nod_bpf_emit_sendto_or_recvfrom_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_sendmmsg_x,
	nod_bpf_store_sendmmsg_args(args),
	nod_bpf_emit_sendmmsg_or_recvmmsg_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_sendmsg_x,
	nod_bpf_store_sendmsg_args(args),
	nod_bpf_emit_sendmsg_or_recvmsg_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_sendto_x,
	nod_bpf_store_sendto_args(args),
	nod_bpf_emit_sendto_or_recvfrom_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_setns_x,
	nod_bpf_store_setns_args(args),
	nod_bpf_emit_setns_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_setrlimit_x,
	nod_bpf_store_rlimit_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rlimit_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_setsockopt_x,
	nod_bpf_store_setsockopt_args(args),
	nod_bpf_emit_sockopt_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_signalfd_x,
	nod_bpf_store_signalfd_args(args),
	nod_bpf_emit_signalfd_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_socket_bind_x,
	nod_bpf_store_bind_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_bind_or_connect_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_socketpair_x,
	nod_bpf_store_socketpair_args(args),
	nod_bpf_emit_socketpair_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_timerfd_create_x,
	nod_bpf_store_timerfd_args(args),
	nod_bpf_emit_timerfd_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_umount2_x,
	nod_bpf_store_proc_misc_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_proc_misc_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_unlinkat_x,
	nod_bpf_store_unlink_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_unlink_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_unshare_x,
	nod_bpf_store_unshare_args(args),
	nod_bpf_emit_unshare_event(args->ret))
NOD_BPF_EXACT_TAIL_PROG(sys_write_x,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_TAIL_PROG(sys_writev_x,
	nod_bpf_store_rw_args(nod_bpf_event_type_from_syscall(args->id), args),
	nod_bpf_emit_rw_event(nod_bpf_event_type_from_syscall(args->id), args))

NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_close_x, nod_bpf_store_close_args(args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_dup_x, nod_bpf_store_dup_args(args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_fcntl_x, nod_bpf_store_fcntl_args(args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_ioctl_x, nod_bpf_store_ioctl_args(args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_kill_x,
	nod_bpf_store_signal_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_listen_x, nod_bpf_store_listen_args(args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_setgid_x,
	nod_bpf_store_set_ids_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_setpgid_x,
	nod_bpf_store_setpgid_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_setresgid_x,
	nod_bpf_store_setres_ids_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_setresuid_x,
	nod_bpf_store_setres_ids_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_setuid_x,
	nod_bpf_store_set_ids_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_shutdown_x, nod_bpf_store_shutdown_args(args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_socket_x, nod_bpf_store_socket_args(args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_tgkill_x,
	nod_bpf_store_signal_args(nod_bpf_event_type_from_syscall(args->id), args))
NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(sys_tkill_x,
	nod_bpf_store_signal_args(nod_bpf_event_type_from_syscall(args->id), args))

#undef NOD_BPF_EXACT_AUTOFILL_TAIL_PROG
#undef NOD_BPF_EXACT_TAIL_PROG

NOD_BPF_ENTER_TAIL_PROG(tail_enter_sys_autofill,
	unsigned short event_type = nod_bpf_event_type_from_syscall(args->id);
	if(event_type == NODE_SYSCALL_EXIT || event_type == NODE_SYSCALL_EXIT_GROUP) {
		nod_bpf_count_seen();
		nod_bpf_emit_autofill_enter_event(event_type, args);
	})

#undef NOD_BPF_EXIT_TAIL_PROG
#undef NOD_BPF_ENTER_TAIL_PROG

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

	struct nod_bpf_syscall_dispatch dispatch = {};
	if(!nod_bpf_lookup_syscall_dispatch(id, &dispatch)) {
		return 0;
	}

	bpf_tail_call(ctx, &sys_enter_filler_tail_table, dispatch.filler);
	nod_bpf_count_skipped();
	return 0;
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

	struct nod_bpf_syscall_dispatch dispatch = {};
	if(!nod_bpf_lookup_syscall_dispatch(args->id, &dispatch)) {
		return 0;
	}

	bpf_tail_call(ctx, &sys_exit_filler_tail_table, dispatch.filler);
	nod_bpf_count_skipped();
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
