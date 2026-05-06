#ifndef NODROP_BPF_TAIL_CALLED_SOCKET_EVENT_HELPERS_H_
#define NODROP_BPF_TAIL_CALLED_SOCKET_EVENT_HELPERS_H_

#include "nodrop_bpf_autofill.h"

#define NOD_BPF_AF_UNIX 1
#define NOD_BPF_AF_INET 2
#define NOD_BPF_AF_INET6 10

struct nod_bpf_sockaddr_storage {
	unsigned short family;
	unsigned char data[126];
};

struct nod_bpf_sockaddr_in {
	unsigned short family;
	unsigned short port_be;
	unsigned int addr_be;
	unsigned char zero[8];
};

struct nod_bpf_sockaddr_in6 {
	unsigned short family;
	unsigned short port_be;
	unsigned int flowinfo;
	unsigned char addr[16];
	unsigned int scope_id;
};

struct nod_bpf_sockaddr_un {
	unsigned short family;
	char path[108];
};

struct nod_bpf_iovec {
	unsigned long long iov_base;
	unsigned long long iov_len;
};

struct nod_bpf_msghdr {
	unsigned long long msg_name;
	unsigned int msg_namelen;
	unsigned int __pad0;
	unsigned long long msg_iov;
	unsigned long long msg_iovlen;
	unsigned long long msg_control;
	unsigned long long msg_controllen;
	unsigned int msg_flags;
	unsigned int __pad1;
};

struct nod_bpf_mmsghdr {
	struct nod_bpf_msghdr msg_hdr;
	unsigned int msg_len;
	unsigned int __pad;
};

struct nod_bpf_net_sockaddr {
	unsigned short family;
	unsigned short port_be;
	unsigned int v4_addr_be;
	unsigned char v6_addr[16];
	char unix_path[48];
};

static __always_inline void nod_bpf_store_socket_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_SOCKET;
	args.arg0 = (unsigned int)ctx->args[0];
	args.arg1 = (unsigned int)ctx->args[1];
	args.arg2 = (unsigned int)ctx->args[2];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_getname_args(unsigned short event_type,
						       struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = event_type;
	args.fd = (int)ctx->args[0];
	args.addr_ptr = (unsigned long long)ctx->args[1];
	args.addrlen_ptr = (unsigned long long)ctx->args[2];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_socketpair_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_SOCKETPAIR;
	args.arg0 = (unsigned int)ctx->args[0];
	args.arg1 = (unsigned int)ctx->args[1];
	args.arg2 = (unsigned int)ctx->args[2];
	args.addr_ptr = (unsigned long long)ctx->args[3];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_bind_args(unsigned short event_type,
						    struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = event_type;
	args.fd = (int)ctx->args[0];
	args.addr_ptr = (unsigned long long)ctx->args[1];
	args.addrlen = (int)ctx->args[2];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_connect_args(unsigned short event_type,
						       struct nod_bpf_sys_enter_args *ctx)
{
	nod_bpf_store_bind_args(event_type, ctx);
}

static __always_inline void nod_bpf_store_accept_args(unsigned short event_type,
						      struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = event_type;
	args.fd = (int)ctx->args[0];
	args.addr_ptr = (unsigned long long)ctx->args[1];
	args.addrlen_ptr = (unsigned long long)ctx->args[2];
	if(event_type == NODE_SOCKET_ACCEPT4_5) {
		args.arg0 = (unsigned int)ctx->args[3];
	}
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_sendto_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_SENDTO;
	args.fd = (int)ctx->args[0];
	args.buf_ptr = (unsigned long long)ctx->args[1];
	args.arg0 = (unsigned int)ctx->args[2];
	args.addr_ptr = (unsigned long long)ctx->args[4];
	args.addrlen = (int)ctx->args[5];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_recvfrom_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_RECVFROM;
	args.fd = (int)ctx->args[0];
	args.buf_ptr = (unsigned long long)ctx->args[1];
	args.arg0 = (unsigned int)ctx->args[2];
	args.addr_ptr = (unsigned long long)ctx->args[4];
	args.addrlen_ptr = (unsigned long long)ctx->args[5];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_send_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_SEND;
	args.fd = (int)ctx->args[0];
	args.buf_ptr = (unsigned long long)ctx->args[1];
	args.arg0 = (unsigned int)ctx->args[2];
	args.arg1 = (unsigned int)ctx->args[3];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_recv_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_RECV;
	args.fd = (int)ctx->args[0];
	args.buf_ptr = (unsigned long long)ctx->args[1];
	args.arg0 = (unsigned int)ctx->args[2];
	args.arg1 = (unsigned int)ctx->args[3];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_sendmsg_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	struct nod_bpf_msghdr msg = {};
	struct nod_bpf_iovec iov0 = {};
	uint32_t key = nod_bpf_tid();
	unsigned long long msg_ptr = (unsigned long long)ctx->args[1];

	args.event_type = NODE_SOCKET_SENDMSG;
	args.fd = (int)ctx->args[0];
	args.arg1 = (unsigned int)ctx->args[2];
	if(msg_ptr != 0 &&
	   bpf_probe_read_user(&msg, sizeof(msg), (const void *)msg_ptr) >= 0 &&
	   msg.msg_iov != 0 && msg.msg_iovlen > 0 &&
	   bpf_probe_read_user(&iov0, sizeof(iov0), (const void *)msg.msg_iov) >= 0) {
		args.buf_ptr = iov0.iov_base;
		args.arg0 = (unsigned int)iov0.iov_len;
	}
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_recvmsg_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	struct nod_bpf_msghdr msg = {};
	struct nod_bpf_iovec iov0 = {};
	uint32_t key = nod_bpf_tid();
	unsigned long long msg_ptr = (unsigned long long)ctx->args[1];

	args.event_type = NODE_SOCKET_RECVMSG;
	args.fd = (int)ctx->args[0];
	args.arg1 = (unsigned int)ctx->args[2];
	if(msg_ptr != 0 &&
	   bpf_probe_read_user(&msg, sizeof(msg), (const void *)msg_ptr) >= 0 &&
	   msg.msg_iov != 0 && msg.msg_iovlen > 0 &&
	   bpf_probe_read_user(&iov0, sizeof(iov0), (const void *)msg.msg_iov) >= 0) {
		args.buf_ptr = iov0.iov_base;
		args.arg0 = (unsigned int)iov0.iov_len;
	}
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_sendmmsg_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	struct nod_bpf_mmsghdr mmsg0 = {};
	struct nod_bpf_iovec iov0 = {};
	uint32_t key = nod_bpf_tid();
	unsigned long long msgvec_ptr = (unsigned long long)ctx->args[1];

	args.event_type = NODE_SOCKET_SENDMMSG;
	args.fd = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[2];
	args.arg1 = (unsigned int)ctx->args[3];
	if(msgvec_ptr != 0 &&
	   bpf_probe_read_user(&mmsg0, sizeof(mmsg0), (const void *)msgvec_ptr) >= 0 &&
	   mmsg0.msg_hdr.msg_iov != 0 && mmsg0.msg_hdr.msg_iovlen > 0 &&
	   bpf_probe_read_user(&iov0, sizeof(iov0), (const void *)mmsg0.msg_hdr.msg_iov) >= 0) {
		args.buf_ptr = iov0.iov_base;
		args.arg2 = (unsigned int)iov0.iov_len;
	}
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_recvmmsg_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	struct nod_bpf_mmsghdr mmsg0 = {};
	struct nod_bpf_iovec iov0 = {};
	uint32_t key = nod_bpf_tid();
	unsigned long long msgvec_ptr = (unsigned long long)ctx->args[1];

	args.event_type = NODE_SOCKET_RECVMMSG;
	args.fd = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[2];
	args.arg1 = (unsigned int)ctx->args[3];
	if(msgvec_ptr != 0 &&
	   bpf_probe_read_user(&mmsg0, sizeof(mmsg0), (const void *)msgvec_ptr) >= 0 &&
	   mmsg0.msg_hdr.msg_iov != 0 && mmsg0.msg_hdr.msg_iovlen > 0 &&
	   bpf_probe_read_user(&iov0, sizeof(iov0), (const void *)mmsg0.msg_hdr.msg_iov) >= 0) {
		args.buf_ptr = iov0.iov_base;
		args.arg2 = (unsigned int)iov0.iov_len;
	}
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_listen_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_LISTEN;
	args.fd = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_shutdown_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_SHUTDOWN;
	args.fd = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_setsockopt_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_SETSOCKOPT;
	args.fd = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	args.arg1 = (unsigned int)ctx->args[2];
	args.buf_ptr = (unsigned long long)ctx->args[3];
	args.arg2 = (unsigned int)ctx->args[4];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline void nod_bpf_store_getsockopt_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_net_args args = {};
	uint32_t key = nod_bpf_tid();

	args.event_type = NODE_SOCKET_GETSOCKOPT;
	args.fd = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	args.arg1 = (unsigned int)ctx->args[2];
	args.buf_ptr = (unsigned long long)ctx->args[3];
	args.addrlen_ptr = (unsigned long long)ctx->args[4];
	bpf_map_update_elem(&inflight_net, &key, &args, BPF_ANY);
}

static __always_inline struct nod_bpf_net_sockaddr *
nod_bpf_builder_reserve_netaddr(struct nod_bpf_event_builder *builder)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return NULL;
	}

	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   builder->capacity - off < sizeof(struct nod_bpf_net_sockaddr) ||
	   NOD_BPF_BUILDER_MAX_PAYLOAD - off < sizeof(struct nod_bpf_net_sockaddr)) {
		return NULL;
	}

	builder->lengths[idx] = sizeof(struct nod_bpf_net_sockaddr);
	builder->payload_off = off + sizeof(struct nod_bpf_net_sockaddr);
	builder->curarg = idx + 1;
	return (struct nod_bpf_net_sockaddr *)(builder->payload + off);
}

static __always_inline void nod_bpf_fill_netaddr_unknown(struct nod_bpf_net_sockaddr *dst)
{
	dst->family = 0;
	dst->port_be = 0;
	dst->v4_addr_be = 0;
#pragma unroll
	for(int i = 0; i < (int)sizeof(dst->v6_addr); ++i) {
		dst->v6_addr[i] = 0;
	}
#pragma unroll
	for(int i = 0; i < (int)sizeof(dst->unix_path); ++i) {
		dst->unix_path[i] = 0;
	}
}

static __always_inline void nod_bpf_fill_netaddr_from_user(struct nod_bpf_net_sockaddr *dst,
							   unsigned long long addr_ptr,
							   int addrlen)
{
	struct nod_bpf_sockaddr_storage header = {};
	struct nod_bpf_sockaddr_in sin = {};
	struct nod_bpf_sockaddr_in6 sin6 = {};

	nod_bpf_fill_netaddr_unknown(dst);
	if(!addr_ptr || addrlen <= 0) {
		return;
	}

	if(bpf_probe_read_user(&header, sizeof(header.family), (const void *)addr_ptr) < 0) {
		return;
	}

	dst->family = header.family;
	if(header.family == NOD_BPF_AF_INET) {
		if(addrlen < (int)sizeof(sin) ||
		   bpf_probe_read_user(&sin, sizeof(sin), (const void *)addr_ptr) < 0) {
			return;
		}
		dst->port_be = sin.port_be;
		dst->v4_addr_be = sin.addr_be;
		return;
	}

	if(header.family == NOD_BPF_AF_INET6) {
		if(addrlen < (int)sizeof(sin6) ||
		   bpf_probe_read_user(&sin6, sizeof(sin6), (const void *)addr_ptr) < 0) {
			return;
		}
		dst->port_be = sin6.port_be;
#pragma unroll
		for(int i = 0; i < (int)sizeof(dst->v6_addr); ++i) {
			dst->v6_addr[i] = sin6.addr[i];
		}
	}
}

static __always_inline int nod_bpf_read_socklen_from_user(unsigned long long addrlen_ptr)
{
	unsigned int user_len = 0;

	if(!addrlen_ptr) {
		return 0;
	}

	if(bpf_probe_read_user(&user_len, sizeof(user_len), (const void *)addrlen_ptr) < 0) {
		return 0;
	}

	return (int)user_len;
}

static __always_inline int nod_bpf_emit_net_zero_arg_event(struct nod_bpf_scratch *scratch,
							   unsigned short event_type)
{
	struct nod_event_hdr *hdr;

	if(!scratch) {
		return -1;
	}
	hdr = (struct nod_event_hdr *)scratch->data;
	nod_bpf_fill_header(hdr, event_type);
	hdr->nargs = 0;
	hdr->len = sizeof(*hdr);
	return nod_bpf_emit_event_data(scratch->data, sizeof(*hdr)) == NOD_BPF_EMIT_OK ? 0 : -1;
}

static __always_inline void nod_bpf_emit_socket_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args || args->event_type != NODE_SOCKET_SOCKET) {
		nod_bpf_count_skipped();
		return;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	if(nod_bpf_builder_init(&builder, scratch, NODE_SOCKET_SOCKET) < 0) {
		goto out;
	}

	if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg2) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0) {
		goto out;
	}

	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_getname_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	struct nod_bpf_net_sockaddr *dst;
	int addrlen;
	uint32_t key = nod_bpf_tid();

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args) {
		nod_bpf_count_skipped();
		return;
	}
	if(args->event_type != NODE_SOCKET_GETSOCKNAME &&
	   args->event_type != NODE_SOCKET_GETPEERNAME) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	if(nod_bpf_event_nparams(args->event_type) == 0) {
		if(nod_bpf_emit_net_zero_arg_event(scratch, args->event_type) < 0) {
			nod_bpf_count_dropped();
		}
		goto out;
	}

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0) {
		goto out;
	}
	dst = nod_bpf_builder_reserve_netaddr(&builder);
	if(!dst) {
		goto out;
	}
	addrlen = nod_bpf_read_socklen_from_user(args->addrlen_ptr);
	nod_bpf_fill_netaddr_from_user(dst, args->addr_ptr, addrlen);

	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_socketpair_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	int fds[2] = {-1, -1};
	uint32_t key = nod_bpf_tid();

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args || args->event_type != NODE_SOCKET_SOCKETPAIR) {
		nod_bpf_count_skipped();
		return;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	if(ret >= 0 && args->addr_ptr != 0) {
		bpf_probe_read_user(&fds, sizeof(fds), (const void *)args->addr_ptr);
	}

	if(nod_bpf_builder_init(&builder, scratch, NODE_SOCKET_SOCKETPAIR) < 0) {
		goto out;
	}
	if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg2) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_s64(&builder, fds[0]) < 0 ||
	   nod_bpf_builder_push_s64(&builder, fds[1]) < 0 ||
	   nod_bpf_builder_push_u64(&builder, 0) < 0 ||
	   nod_bpf_builder_push_u64(&builder, 0) < 0) {
		goto out;
	}
	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_bind_or_connect_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	struct nod_bpf_net_sockaddr *dst;
	uint32_t key = nod_bpf_tid();

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args) {
		nod_bpf_count_skipped();
		return;
	}

	if(args->event_type != NODE_SOCKET_BIND && args->event_type != NODE_SOCKET_CONNECT) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		goto out;
	}

	if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0) {
		goto out;
	}

	dst = nod_bpf_builder_reserve_netaddr(&builder);
	if(!dst) {
		goto out;
	}
	nod_bpf_fill_netaddr_from_user(dst, args->addr_ptr, args->addrlen);

	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_accept_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	struct nod_bpf_net_sockaddr *dst;
	int addrlen;
	uint32_t key = nod_bpf_tid();

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args) {
		nod_bpf_count_skipped();
		return;
	}

	if(args->event_type != NODE_SOCKET_ACCEPT &&
	   args->event_type != NODE_SOCKET_ACCEPT_5 &&
	   args->event_type != NODE_SOCKET_ACCEPT4_5) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		goto out;
	}

	if(args->event_type == NODE_SOCKET_ACCEPT4_5 &&
	   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
		goto out;
	}

	if(nod_bpf_builder_push_s64(&builder, ret) < 0) {
		goto out;
	}

	dst = nod_bpf_builder_reserve_netaddr(&builder);
	if(!dst) {
		goto out;
	}
	addrlen = nod_bpf_read_socklen_from_user(args->addrlen_ptr);
	nod_bpf_fill_netaddr_from_user(dst, args->addr_ptr, addrlen);

	if(args->event_type == NODE_SOCKET_ACCEPT &&
	   nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}
	if(args->event_type == NODE_SOCKET_ACCEPT) {
		goto out;
	}

	if(nod_bpf_builder_push_u32(&builder, 0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, 0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, 0) < 0) {
		goto out;
	}

	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline unsigned int nod_bpf_net_snaplen(long ret,
							unsigned int requested,
							unsigned int slot_len)
{
	unsigned int len;

	if(ret <= 0) {
		return 0;
	}

	len = (unsigned int)ret;
	if(len > requested) {
		len = requested;
	}
	if(len > slot_len) {
		len = slot_len;
	}
	return len;
}

static __always_inline void nod_bpf_emit_sendto_or_recvfrom_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_net_args *args;
	struct nod_event_hdr *hdr;
	unsigned short *lengths;
	unsigned char *payload;
	struct nod_bpf_net_sockaddr *dst;
	unsigned int nargs = 5;
	unsigned int data_len;
	unsigned int slot_len;
	unsigned int fixed_data_off;
	unsigned int event_size;
	int addrlen = 0;
	uint32_t i;
	uint32_t key = nod_bpf_tid();

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args) {
		nod_bpf_count_skipped();
		return;
	}

	if(args->event_type != NODE_SOCKET_SENDTO && args->event_type != NODE_SOCKET_RECVFROM &&
	   args->event_type != NODE_SOCKET_SEND && args->event_type != NODE_SOCKET_RECV) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	slot_len = nod_bpf_data_slot_len();

	hdr = (struct nod_event_hdr *)scratch->data;
	if(args->event_type == NODE_SOCKET_SEND || args->event_type == NODE_SOCKET_RECV) {
		nargs = 4;
	}
	lengths = (unsigned short *)(scratch->data + sizeof(*hdr));
	payload = scratch->data + sizeof(*hdr) + nargs * sizeof(*lengths);

	nod_bpf_fill_header(hdr, args->event_type);
	hdr->nargs = nargs;

#pragma unroll
	for(int j = 0; j < 5; ++j) {
		lengths[j] = 0;
	}

	if(args->event_type == NODE_SOCKET_SENDTO) {
		*(long long *)(payload + 0) = args->fd;
		lengths[0] = sizeof(long long);
		*(unsigned int *)(payload + 8) = args->arg0;
		lengths[1] = sizeof(unsigned int);
		dst = (struct nod_bpf_net_sockaddr *)(payload + 12);
		nod_bpf_fill_netaddr_from_user(dst, args->addr_ptr, args->addrlen);
		lengths[2] = sizeof(struct nod_bpf_net_sockaddr);
		*(long long *)(payload + 12 + sizeof(struct nod_bpf_net_sockaddr)) = ret;
		lengths[3] = sizeof(long long);
		fixed_data_off = 12 + sizeof(struct nod_bpf_net_sockaddr) + sizeof(long long);
		data_len = nod_bpf_net_snaplen(ret, args->arg0, slot_len);
		if(nod_bpf_prefer_integrity()) {
			data_len = 0;
		}
		lengths[4] = (unsigned short)data_len;
	} else if(args->event_type == NODE_SOCKET_RECVFROM) {
		*(long long *)(payload + 0) = args->fd;
		lengths[0] = sizeof(long long);
		*(unsigned int *)(payload + 8) = args->arg0;
		lengths[1] = sizeof(unsigned int);
		*(long long *)(payload + 12) = ret;
		lengths[2] = sizeof(long long);
		fixed_data_off = 20;
		data_len = nod_bpf_net_snaplen(ret, args->arg0, slot_len);
		if(nod_bpf_prefer_integrity()) {
			data_len = 0;
		}
		lengths[3] = (unsigned short)data_len;
		dst = (struct nod_bpf_net_sockaddr *)(payload + fixed_data_off + slot_len);
		addrlen = nod_bpf_read_socklen_from_user(args->addrlen_ptr);
		nod_bpf_fill_netaddr_from_user(dst, args->addr_ptr, addrlen);
		lengths[4] = sizeof(struct nod_bpf_net_sockaddr);
	} else {
		*(long long *)(payload + 0) = args->fd;
		lengths[0] = sizeof(long long);
		*(unsigned int *)(payload + 8) = args->arg0;
		lengths[1] = sizeof(unsigned int);
		*(long long *)(payload + 12) = ret;
		lengths[2] = sizeof(long long);
		fixed_data_off = 20;
		data_len = nod_bpf_net_snaplen(ret, args->arg0, slot_len);
		if(nod_bpf_prefer_integrity()) {
			data_len = 0;
		}
		lengths[3] = (unsigned short)data_len;
	}

#pragma unroll
	for(i = 0; i < NOD_BPF_MAX_DATA_SNAPLEN; ++i) {
		unsigned char byte = 0;

		if(i < data_len &&
		   bpf_probe_read_user(&byte, sizeof(byte), (const void *)(args->buf_ptr + i)) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		if(i < slot_len) {
			payload[fixed_data_off + i] = byte;
		}
	}

	if(args->event_type == NODE_SOCKET_SENDTO) {
		event_size = sizeof(*hdr) + nargs * sizeof(*lengths) + fixed_data_off + slot_len;
	} else if(args->event_type == NODE_SOCKET_RECVFROM) {
		event_size = sizeof(*hdr) + nargs * sizeof(*lengths) + fixed_data_off +
			     slot_len + sizeof(struct nod_bpf_net_sockaddr);
	} else {
		event_size = sizeof(*hdr) + nargs * sizeof(*lengths) + fixed_data_off + slot_len;
	}
	hdr->len = event_size;
	if(nod_bpf_emit_event_data(scratch->data, event_size) != NOD_BPF_EMIT_OK) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_sendmsg_or_recvmsg_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_event_hdr *hdr;
	unsigned short *lengths;
	unsigned char *payload;
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();
	unsigned int slot_len = nod_bpf_data_slot_len();
	unsigned int req_len = 0;
	unsigned int data_len = 0;
	unsigned int fixed_data_off = 0;
	unsigned int event_size = 0;
	int i;

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args) {
		nod_bpf_count_skipped();
		return;
	}

	if(args->event_type != NODE_SOCKET_SENDMSG && args->event_type != NODE_SOCKET_RECVMSG) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	if(nod_bpf_event_nparams(args->event_type) == 0) {
		if(nod_bpf_emit_net_zero_arg_event(scratch, args->event_type) < 0) {
			nod_bpf_count_dropped();
		}
		goto out;
	}

	hdr = (struct nod_event_hdr *)scratch->data;
	lengths = (unsigned short *)(scratch->data + sizeof(*hdr));
	payload = scratch->data + sizeof(*hdr) + 4 * sizeof(*lengths);
	nod_bpf_fill_header(hdr, args->event_type);
	hdr->nargs = 4;

	if(args->event_type == NODE_SOCKET_SENDMSG) {
		req_len = args->arg0;
		if(ret > 0 && (unsigned long long)ret < req_len) {
			req_len = (unsigned int)ret;
		}
	} else {
		req_len = ret > 0 ? (unsigned int)ret : 0;
	}
	if(req_len > slot_len) {
		data_len = slot_len;
	} else {
		data_len = req_len;
	}
	if(args->event_type == NODE_SOCKET_SENDMSG) {
		*(long long *)(payload + 0) = args->fd;
		lengths[0] = sizeof(long long);
		*(unsigned int *)(payload + 8) = req_len;
		lengths[1] = sizeof(unsigned int);
		*(long long *)(payload + 12) = ret;
		lengths[2] = sizeof(long long);
		fixed_data_off = 20;
	} else {
		*(long long *)(payload + 0) = args->fd;
		lengths[0] = sizeof(long long);
		*(long long *)(payload + 8) = ret;
		lengths[1] = sizeof(long long);
		*(unsigned int *)(payload + 16) = req_len;
		lengths[2] = sizeof(unsigned int);
		fixed_data_off = 20;
	}
	if(nod_bpf_prefer_integrity()) {
		data_len = 0;
	}
	lengths[3] = (unsigned short)data_len;

#pragma unroll
	for(i = 0; i < NOD_BPF_MAX_DATA_SNAPLEN; ++i) {
		unsigned char byte = 0;

		if((unsigned int)i < data_len &&
		   bpf_probe_read_user(&byte, sizeof(byte), (const void *)(args->buf_ptr + i)) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		if(i < (int)slot_len) {
			payload[fixed_data_off + i] = byte;
		}
	}

	event_size = sizeof(*hdr) + 4 * sizeof(*lengths) + fixed_data_off + slot_len;
	hdr->len = event_size;
	if(nod_bpf_emit_event_data(scratch->data, event_size) != NOD_BPF_EMIT_OK) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_listen_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args || args->event_type != NODE_SOCKET_LISTEN) {
		nod_bpf_count_skipped();
		return;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	if(nod_bpf_builder_init(&builder, scratch, NODE_SOCKET_LISTEN) < 0) {
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0) {
		goto out;
	}
	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}
out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_shutdown_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args || args->event_type != NODE_SOCKET_SHUTDOWN) {
		nod_bpf_count_skipped();
		return;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	if(nod_bpf_builder_init(&builder, scratch, NODE_SOCKET_SHUTDOWN) < 0) {
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0) {
		goto out;
	}
	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}
out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_sockopt_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_event_hdr *hdr;
	unsigned short *lengths;
	unsigned char *payload;
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();
	unsigned int slot_len = nod_bpf_data_slot_len();
	unsigned int optlen = 0;
	unsigned int val_len = 0;
	unsigned int fixed_data_off = 0;
	unsigned int event_size = 0;
	int i;

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args) {
		nod_bpf_count_skipped();
		return;
	}
	if(args->event_type != NODE_SOCKET_SETSOCKOPT && args->event_type != NODE_SOCKET_GETSOCKOPT) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	if(args->event_type == NODE_SOCKET_SETSOCKOPT) {
		optlen = args->arg2;
	} else {
		int got_len = nod_bpf_read_socklen_from_user(args->addrlen_ptr);

		optlen = got_len > 0 ? (unsigned int)got_len : 0;
	}
	val_len = optlen;
	if(val_len > slot_len) {
		val_len = slot_len;
	}
	if(nod_bpf_prefer_integrity()) {
		val_len = 0;
	}

	hdr = (struct nod_event_hdr *)scratch->data;
	lengths = (unsigned short *)(scratch->data + sizeof(*hdr));
	payload = scratch->data + sizeof(*hdr) + 6 * sizeof(*lengths);
	nod_bpf_fill_header(hdr, args->event_type);
	hdr->nargs = 6;

	*(long long *)(payload + 0) = args->fd;
	lengths[0] = sizeof(long long);
	*(unsigned int *)(payload + 8) = args->arg0;
	lengths[1] = sizeof(unsigned int);
	*(unsigned int *)(payload + 12) = args->arg1;
	lengths[2] = sizeof(unsigned int);
	fixed_data_off = 16;
	lengths[3] = (unsigned short)val_len;

#pragma unroll
	for(i = 0; i < NOD_BPF_MAX_DATA_SNAPLEN; ++i) {
		unsigned char byte = 0;

		if(i < (int)val_len &&
		   bpf_probe_read_user(&byte, sizeof(byte), (const void *)(args->buf_ptr + i)) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		if(i < (int)slot_len) {
			payload[fixed_data_off + i] = byte;
		}
	}

	*(unsigned int *)(payload + fixed_data_off + slot_len) = optlen;
	lengths[4] = sizeof(unsigned int);
	*(long long *)(payload + fixed_data_off + slot_len + sizeof(unsigned int)) = ret;
	lengths[5] = sizeof(long long);

	event_size = sizeof(*hdr) + 6 * sizeof(*lengths) + fixed_data_off + slot_len +
		     sizeof(unsigned int) + sizeof(long long);
	hdr->len = event_size;
	if(nod_bpf_emit_event_data(scratch->data, event_size) != NOD_BPF_EMIT_OK) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_sendmmsg_or_recvmmsg_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_event_hdr *hdr;
	unsigned short *lengths;
	unsigned char *payload;
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();
	unsigned int slot_len = nod_bpf_data_slot_len();
	unsigned int data_len = 0;
	unsigned int fixed_data_off = 0;
	unsigned int event_size = 0;
	int i;

	args = bpf_map_lookup_elem(&inflight_net, &key);
	if(!scratch || !args) {
		nod_bpf_count_skipped();
		return;
	}
	if(args->event_type != NODE_SOCKET_SENDMMSG && args->event_type != NODE_SOCKET_RECVMMSG) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	hdr = (struct nod_event_hdr *)scratch->data;
	lengths = (unsigned short *)(scratch->data + sizeof(*hdr));
	payload = scratch->data + sizeof(*hdr) + 5 * sizeof(*lengths);
	nod_bpf_fill_header(hdr, args->event_type);
	hdr->nargs = 5;

	data_len = args->arg2;
	if(data_len > slot_len) {
		data_len = slot_len;
	}
	if(nod_bpf_prefer_integrity()) {
		data_len = 0;
	}

	*(long long *)(payload + 0) = args->fd;
	lengths[0] = sizeof(long long);
	*(unsigned int *)(payload + 8) = args->arg0;
	lengths[1] = sizeof(unsigned int);
	*(unsigned int *)(payload + 12) = args->arg1;
	lengths[2] = sizeof(unsigned int);
	*(long long *)(payload + 16) = ret;
	lengths[3] = sizeof(long long);
	fixed_data_off = 24;
	lengths[4] = (unsigned short)data_len;

#pragma unroll
	for(i = 0; i < NOD_BPF_MAX_DATA_SNAPLEN; ++i) {
		unsigned char byte = 0;

		if(i < (int)data_len &&
		   bpf_probe_read_user(&byte, sizeof(byte), (const void *)(args->buf_ptr + i)) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		if(i < (int)slot_len) {
			payload[fixed_data_off + i] = byte;
		}
	}

	event_size = sizeof(*hdr) + 5 * sizeof(*lengths) + fixed_data_off + slot_len;
	hdr->len = event_size;
	if(nod_bpf_emit_event_data(scratch->data, event_size) != NOD_BPF_EMIT_OK) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

#endif
