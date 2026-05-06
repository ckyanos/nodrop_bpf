#ifndef NODROP_BPF_TAIL_CALLED_POLL_LSEEK_H_
#define NODROP_BPF_TAIL_CALLED_POLL_LSEEK_H_

#include "../../filler_helpers.h"

#define NOD_BPF_POLL_PROBE_MAX 6
#define NOD_BPF_POLLIN 0x0001
#define NOD_BPF_POLLPRI 0x0002
#define NOD_BPF_POLLOUT 0x0004
#define NOD_BPF_POLLRDNORM 0x0040
#define NOD_BPF_POLLRDBAND 0x0080
#define NOD_BPF_POLLWRNORM 0x0100
#define NOD_BPF_POLLWRBAND 0x0200
#define NOD_BPF_POLLERR 0x0008
#define NOD_BPF_POLLHUP 0x0010
#define NOD_BPF_POLLNVAL 0x0020
#define NOD_BPF_POLLRDHUP 0x2000
#define NOD_BPF_POLL_LIST_MAX (2 + NOD_BPF_POLL_PROBE_MAX * 10)


struct nod_bpf_pollfd {
	int fd;
	short events;
	short revents;
};

struct nod_bpf_timespec64 {
	long long tv_sec;
	long long tv_nsec;
};


static __always_inline unsigned short nod_bpf_poll_events_to_nod(short events)
{
	unsigned short res = 0;

	if(events & NOD_BPF_POLLIN) res |= 1 << 0;
	if(events & NOD_BPF_POLLPRI) res |= 1 << 1;
	if(events & NOD_BPF_POLLOUT) res |= 1 << 2;
	if(events & NOD_BPF_POLLRDHUP) res |= 1 << 3;
	if(events & NOD_BPF_POLLERR) res |= 1 << 4;
	if(events & NOD_BPF_POLLHUP) res |= 1 << 5;
	if(events & NOD_BPF_POLLNVAL) res |= 1 << 6;
	if(events & NOD_BPF_POLLRDNORM) res |= 1 << 7;
	if(events & NOD_BPF_POLLRDBAND) res |= 1 << 8;
	if(events & NOD_BPF_POLLWRNORM) res |= 1 << 9;
	if(events & NOD_BPF_POLLWRBAND) res |= 1 << 10;
	return res;
}


static __noinline int nod_bpf_builder_push_poll_fds(struct nod_bpf_event_builder *builder,
						    unsigned long long fds_ptr,
						    unsigned int nfds,
						    bool enter_event)
{
	unsigned short fds_count = 0;
	unsigned int pos = 2;

	if(!builder || !builder->payload || nfds > NOD_BPF_POLL_PROBE_MAX) {
		return -1;
	}

#pragma unroll
	for(int i = 0; i < NOD_BPF_POLL_PROBE_MAX; ++i) {
		struct nod_bpf_pollfd pfd = {};
		long long fd64;
		short flags;

		if((unsigned int)i >= nfds) {
			continue;
		}
		if(bpf_probe_read_user(&pfd,
				       sizeof(pfd),
				       (const void *)(fds_ptr + (unsigned long long)i * sizeof(pfd))) < 0) {
			return -1;
		}
		if(!enter_event && !pfd.revents) {
			continue;
		}

		fd64 = pfd.fd;
		flags = (short)nod_bpf_poll_events_to_nod(enter_event ? pfd.events : pfd.revents);
		__builtin_memcpy(builder->payload + pos, &fd64, sizeof(fd64));
		__builtin_memcpy(builder->payload + pos + sizeof(fd64), &flags, sizeof(flags));
		pos += sizeof(fd64) + sizeof(flags);
		fds_count++;
	}

	__builtin_memcpy(builder->payload, &fds_count, sizeof(fds_count));
	return nod_bpf_builder_append(builder, builder->payload, pos);
}


static __always_inline int nod_bpf_builder_push_timespec_ns(struct nod_bpf_event_builder *builder,
							    unsigned long long ts_ptr)
{
	struct nod_bpf_timespec64 ts = {};
	unsigned long long ns;

	if(!ts_ptr) {
		return nod_bpf_builder_push_u64(builder, (unsigned long long)-1);
	}
	if(bpf_probe_read_user(&ts, sizeof(ts), (const void *)ts_ptr) < 0) {
		return -1;
	}
	ns = (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
	return nod_bpf_builder_push_u64(builder, ns);
}


static __always_inline int nod_bpf_emit_lseek_event(unsigned short event_type,
						    struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	int fd;
	unsigned long long offset;
	unsigned int whence;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	fd = (int)ctx->args[0];
	if(event_type == NODE_SYSCALL_LLSEEK) {
		unsigned long long off_hi = (unsigned long long)(unsigned int)ctx->args[1];
		unsigned long long off_lo = (unsigned long long)(unsigned int)ctx->args[2];

		offset = (off_hi << 32) | off_lo;
		whence = (unsigned int)ctx->args[4];
	} else {
		offset = (unsigned long long)ctx->args[1];
		whence = (unsigned int)ctx->args[2];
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

	if(nod_bpf_builder_push_s64(&builder, fd) < 0 ||
	   nod_bpf_builder_push_u64(&builder, offset) < 0 ||
	   nod_bpf_builder_push_u32(&builder, whence) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ctx->ret) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;
}


static __always_inline int nod_bpf_emit_epollwait_event(struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	int maxevents;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	maxevents = (int)ctx->args[2];
	if(!nod_bpf_thread_budget_allow_event(NODE_SYSCALL_EPOLLWAIT)) {
		nod_bpf_count_isolated();
		return -1;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_EPOLLWAIT) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}

	if(nod_bpf_builder_push_s64(&builder, maxevents) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ctx->ret) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;
}


static __always_inline int nod_bpf_emit_poll_event(struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	unsigned int nfds;
	int timeout;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	nfds = (unsigned int)ctx->args[1];
	timeout = (int)ctx->args[2];
	if(!nod_bpf_thread_budget_allow_event(NODE_SYSCALL_POLL)) {
		nod_bpf_count_isolated();
		return -1;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_POLL) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}

	if(nod_bpf_builder_push_poll_fds(&builder, ctx->args[0], nfds, true) < 0 ||
	   nod_bpf_builder_push_s64(&builder, timeout) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ctx->ret) < 0 ||
	   nod_bpf_builder_push_poll_fds(&builder, ctx->args[0], nfds, false) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;
}


static __always_inline int nod_bpf_emit_ppoll_event(struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	unsigned int nfds;
	unsigned long long timeout_ptr;
	unsigned long long sigmask_ptr;
	unsigned long long sigmask = 0;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	nfds = (unsigned int)ctx->args[1];
	timeout_ptr = (unsigned long long)ctx->args[2];
	sigmask_ptr = (unsigned long long)ctx->args[3];
	if(!nod_bpf_thread_budget_allow_event(NODE_SYSCALL_PPOLL)) {
		nod_bpf_count_isolated();
		return -1;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_PPOLL) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}
	if(sigmask_ptr &&
	   bpf_probe_read_user(&sigmask, sizeof(sigmask), (const void *)sigmask_ptr) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
		return -1;
	}

	if(nod_bpf_builder_push_poll_fds(&builder, ctx->args[0], nfds, true) < 0 ||
	   nod_bpf_builder_push_timespec_ns(&builder, timeout_ptr) < 0 ||
	   nod_bpf_builder_push_u64(&builder, sigmask) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ctx->ret) < 0 ||
	   nod_bpf_builder_push_poll_fds(&builder, ctx->args[0], nfds, false) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;
}


#endif
