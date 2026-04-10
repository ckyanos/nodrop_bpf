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
const volatile uint64_t thread_window_ns = NOD_BPF_DEFAULT_THREAD_WINDOW_NS;

static __always_inline int nod_bpf_dispatch_enter(struct nod_bpf_sys_enter_args *ctx)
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
	case NOD_BPF_ENTER_RW:
		nod_bpf_store_rw_args(dispatch.event_type, ctx);
		break;
	case NOD_BPF_ENTER_SOCKET:
		nod_bpf_store_socket_args(ctx);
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
	case NOD_BPF_ENTER_EXIT:
		nod_bpf_count_seen();
		nod_bpf_emit_exit_event(dispatch.event_type, (long)ctx->args[0]);
		break;
	default:
		break;
	}

	return 0;
}

static __always_inline int nod_bpf_dispatch_exit(struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_syscall_dispatch dispatch = {};

	if(!nod_bpf_lookup_syscall_dispatch(ctx->id, &dispatch)) {
		return 0;
	}

	switch(dispatch.exit_action) {
	case NOD_BPF_EXIT_OPEN:
		nod_bpf_count_seen();
		nod_bpf_emit_open_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_CLOSE:
		nod_bpf_count_seen();
		nod_bpf_emit_close_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_FCNTL:
		nod_bpf_count_seen();
		nod_bpf_emit_fcntl_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_IOCTL:
		nod_bpf_count_seen();
		nod_bpf_emit_ioctl_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_RW:
		nod_bpf_count_seen();
		nod_bpf_emit_rw_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_SOCKET:
		nod_bpf_count_seen();
		nod_bpf_emit_socket_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_BIND_CONNECT:
		nod_bpf_count_seen();
		nod_bpf_emit_bind_or_connect_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_ACCEPT:
		nod_bpf_count_seen();
		nod_bpf_emit_accept_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_SEND_RECV:
		nod_bpf_count_seen();
		nod_bpf_emit_sendto_or_recvfrom_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_LISTEN:
		nod_bpf_count_seen();
		nod_bpf_emit_listen_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_SHUTDOWN:
		nod_bpf_count_seen();
		nod_bpf_emit_shutdown_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_EXEC:
		nod_bpf_count_seen();
		nod_bpf_emit_exec_event(ctx->ret);
		break;
	case NOD_BPF_EXIT_CLONE:
		nod_bpf_count_seen();
		nod_bpf_emit_clone_event(ctx->ret);
		break;
	default:
		break;
	}

	return 0;
}

SEC("tp/raw_syscalls/sys_enter")
int handle_sys_enter(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	return nod_bpf_dispatch_enter(ctx);
}

SEC("tp/raw_syscalls/sys_exit")
int handle_sys_exit(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	return nod_bpf_dispatch_exit(ctx);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
