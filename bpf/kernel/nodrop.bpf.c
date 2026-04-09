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

SEC("tp/syscalls/sys_enter_openat")
int handle_sys_enter_openat(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_open_args(NODE_SYSCALL_OPENAT_2, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_openat")
int handle_sys_exit_openat(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_open_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_openat2")
int handle_sys_enter_openat2(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_open_args(NODE_SYSCALL_OPENAT2, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_openat2")
int handle_sys_exit_openat2(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_open_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_read")
int handle_sys_enter_read(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_rw_args(NODE_SYSCALL_READ, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_read")
int handle_sys_exit_read(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_rw_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_socket")
int handle_sys_enter_socket(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_socket_args(ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_socket")
int handle_sys_exit_socket(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_socket_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_bind")
int handle_sys_enter_bind(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_bind_args(NODE_SOCKET_BIND, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_bind")
int handle_sys_exit_bind(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_bind_or_connect_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_connect")
int handle_sys_enter_connect(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_connect_args(NODE_SOCKET_CONNECT, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_connect")
int handle_sys_exit_connect(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_bind_or_connect_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_accept")
int handle_sys_enter_accept(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_accept_args(NODE_SOCKET_ACCEPT_5, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_accept")
int handle_sys_exit_accept(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_accept_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_accept4")
int handle_sys_enter_accept4(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_accept_args(NODE_SOCKET_ACCEPT4_5, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_accept4")
int handle_sys_exit_accept4(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_accept_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_sendto")
int handle_sys_enter_sendto(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_sendto_args(ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_sendto")
int handle_sys_exit_sendto(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_sendto_or_recvfrom_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_recvfrom")
int handle_sys_enter_recvfrom(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_recvfrom_args(ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_recvfrom")
int handle_sys_exit_recvfrom(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_sendto_or_recvfrom_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_write")
int handle_sys_enter_write(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_rw_args(NODE_SYSCALL_WRITE, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_write")
int handle_sys_exit_write(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_rw_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_pread64")
int handle_sys_enter_pread64(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_rw_args(NODE_SYSCALL_PREAD, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_pread64")
int handle_sys_exit_pread64(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_rw_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_pwrite64")
int handle_sys_enter_pwrite64(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_rw_args(NODE_SYSCALL_PWRITE, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_pwrite64")
int handle_sys_exit_pwrite64(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_rw_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_execve")
int handle_sys_enter_execve(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_exec_args(NODE_SYSCALL_EXECVE_19, ctx);
	return 0;
}

SEC("tp/syscalls/sys_enter_clone")
int handle_sys_enter_clone(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_clone_args_from_enter(NODE_SYSCALL_CLONE_20, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_clone")
int handle_sys_exit_clone(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_clone_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_fork")
int handle_sys_enter_fork(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_clone_args_from_enter(NODE_SYSCALL_FORK_20, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_fork")
int handle_sys_exit_fork(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_clone_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_vfork")
int handle_sys_enter_vfork(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_clone_args_from_enter(NODE_SYSCALL_VFORK_20, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_vfork")
int handle_sys_exit_vfork(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_clone_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_exit_execve")
int handle_sys_exit_execve(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_exec_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_execveat")
int handle_sys_enter_execveat(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_exec_args(NODE_SYSCALL_EXECVEAT, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_execveat")
int handle_sys_exit_execveat(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_exec_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_clone3")
int handle_sys_enter_clone3(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_store_clone_args_from_enter(NODE_SYSCALL_CLONE3, ctx);
	return 0;
}

SEC("tp/syscalls/sys_exit_clone3")
int handle_sys_exit_clone3(struct nod_bpf_sys_exit_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_clone_event(ctx->ret);
	return 0;
}

SEC("tp/syscalls/sys_enter_exit")
int handle_sys_enter_exit(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_exit_event(NODE_SYSCALL_EXIT, (long)ctx->args[0]);
	return 0;
}

SEC("tp/syscalls/sys_enter_exit_group")
int handle_sys_enter_exit_group(struct nod_bpf_sys_enter_args *ctx)
{
	if(!nod_bpf_should_trace_current()) {
		return 0;
	}

	nod_bpf_count_seen();
	nod_bpf_emit_exit_event(NODE_SYSCALL_EXIT_GROUP, (long)ctx->args[0]);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
