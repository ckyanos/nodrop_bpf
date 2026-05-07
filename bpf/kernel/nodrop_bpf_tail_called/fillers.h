#ifndef NODROP_BPF_TAIL_CALLED_FILLERS_H_
#define NODROP_BPF_TAIL_CALLED_FILLERS_H_

#include "../filler_helpers.h"

/*
 * NoDrop BPF filler implementations.
 *
 * This file is the active BPF equivalent of nodrop-kmod fillers.c:
 * tail-called programs are flat like sysdig, while filler logic is kept
 * in one NoDrop-owned filler implementation unit instead of ad-hoc
 * file/process/socket categories.
 */

/* ---- autofill support ---- */
static __noinline int
nod_bpf_autofill_push_value(struct nod_bpf_event_builder *builder,
			    long long value)
{
	unsigned short type = nod_bpf_builder_current_param_type(builder);

	switch(type) {
	case PT_CHARBUF:
	case PT_FSPATH:
	case PT_FSRELPATH:
		return nod_bpf_builder_push_user_str(builder, (const char *)value);
	case PT_BYTEBUF:
	case PT_SOCKADDR:
	case PT_SOCKTUPLE:
	case PT_FDLIST:
	case PT_DYN:
	case PT_CHARBUFARRAY:
	case PT_CHARBUF_PAIR_ARRAY:
		nod_bpf_builder_abort(builder);
		return -1;
	default:
		return nod_bpf_builder_push_s64(builder, value);
	}
}

static __always_inline long long
nod_bpf_autofill_source_value(unsigned short event_type,
			      unsigned int idx,
			      const unsigned long *sys_args,
			      long ret,
			      int *ok)
{
	short id = nod_bpf_event_autofill_arg_id(event_type, idx);

	if(id == NOD_BPF_AF_ID_RETVAL) {
		*ok = 1;
		return ret;
	}
	if(id == NOD_BPF_AF_ID_USEDEFAULT) {
		*ok = 1;
		return nod_bpf_event_autofill_default(event_type, idx);
	}
	if(id >= 0 && id < NOD_BPF_MAX_ARGS && sys_args) {
		*ok = 1;
		return sys_args[id];
	}
	*ok = 0;
	return 0;
}

static __always_inline int
nod_bpf_emit_autofill_event(unsigned short event_type,
			    const unsigned long *sys_args,
			    long ret)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	unsigned int nparams = nod_bpf_event_nparams(event_type);
	unsigned int nauto = nod_bpf_event_autofill_nargs(event_type);

	if(!nod_bpf_thread_budget_allow_event(event_type)) {
		nod_bpf_count_isolated();
		return -1;
	}
	if(nparams > NOD_BPF_MAX_EVENT_PARAMS ||
	   nauto < nparams || nauto > NOD_BPF_MAX_AUTOFILL_ARGS) {
		nod_bpf_count_drop_build_fail_event(event_type);
		nod_bpf_count_dropped();
		return -1;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, event_type) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}

#pragma unroll
	for(int i = 0; i < NOD_BPF_MAX_AUTOFILL_ARGS; ++i) {
		long long value;
		int ok = 0;

		if(i >= nparams) {
			continue;
		}
		value = nod_bpf_autofill_source_value(event_type,
						      (unsigned int)i,
						      sys_args,
						      ret,
						      &ok);
		if(!ok || nod_bpf_autofill_push_value(&builder, value) < 0) {
			goto drop;
		}
	}

	if(nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;

drop:
	nod_bpf_builder_abort(&builder);
	nod_bpf_count_drop_build_fail_event(event_type);
	nod_bpf_count_dropped();
	return -1;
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

/* ---- poll and seek fillers ---- */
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

static __always_inline unsigned int nod_bpf_rlimit_resource_to_nod(unsigned long long resource)
{
	switch(resource) {
	case 0:
		return NOD_RLIMIT_CPU;
	case 1:
		return NOD_RLIMIT_FSIZE;
	case 2:
		return NOD_RLIMIT_DATA;
	case 3:
		return NOD_RLIMIT_STACK;
	case 4:
		return NOD_RLIMIT_CORE;
	case 5:
		return NOD_RLIMIT_RSS;
	case 6:
		return NOD_RLIMIT_NPROC;
	case 7:
		return NOD_RLIMIT_NOFILE;
	case 8:
		return NOD_RLIMIT_MEMLOCK;
	case 9:
		return NOD_RLIMIT_AS;
	case 10:
		return NOD_RLIMIT_LOCKS;
	case 11:
		return NOD_RLIMIT_SIGPENDING;
	case 12:
		return NOD_RLIMIT_MSGQUEUE;
	case 13:
		return NOD_RLIMIT_NICE;
	case 14:
		return NOD_RLIMIT_RTPRIO;
	case 15:
		return NOD_RLIMIT_RTTIME;
	default:
		return NOD_RLIMIT_UNKNOWN;
	}
}

static __always_inline unsigned int nod_bpf_fcntl_cmd_to_nod(unsigned long long cmd)
{
	switch(cmd) {
	case 0:
		return NOD_FCNTL_F_DUPFD;
	case 1:
		return NOD_FCNTL_F_GETFD;
	case 2:
		return NOD_FCNTL_F_SETFD;
	case 3:
		return NOD_FCNTL_F_GETFL;
	case 4:
		return NOD_FCNTL_F_SETFL;
	case 5:
		return NOD_FCNTL_F_GETLK;
	case 6:
		return NOD_FCNTL_F_SETLK;
	case 7:
		return NOD_FCNTL_F_SETLKW;
	case 8:
		return NOD_FCNTL_F_SETOWN;
	case 9:
		return NOD_FCNTL_F_GETOWN;
	case 10:
		return NOD_FCNTL_F_SETSIG;
	case 11:
		return NOD_FCNTL_F_GETSIG;
	case 15:
		return NOD_FCNTL_F_SETOWN_EX;
	case 16:
		return NOD_FCNTL_F_GETOWN_EX;
	case 36:
		return NOD_FCNTL_F_OFD_GETLK;
	case 37:
		return NOD_FCNTL_F_OFD_SETLK;
	case 38:
		return NOD_FCNTL_F_OFD_SETLKW;
	case 1024:
		return NOD_FCNTL_F_SETLEASE;
	case 1025:
		return NOD_FCNTL_F_GETLEASE;
	case 1026:
		return NOD_FCNTL_F_NOTIFY;
	case 1029:
		return NOD_FCNTL_F_CANCELLK;
	case 1030:
		return NOD_FCNTL_F_DUPFD_CLOEXEC;
	case 1031:
		return NOD_FCNTL_F_SETPIPE_SZ;
	case 1032:
		return NOD_FCNTL_F_GETPIPE_SZ;
	default:
		return NOD_FCNTL_UNKNOWN;
	}
}

static __always_inline unsigned int nod_bpf_shutdown_how_to_nod(unsigned long long how)
{
	if(how == 0) {
		return NOD_SHUT_RD;
	}
	if(how == 1) {
		return NOD_SHUT_WR;
	}
	if(how == 2) {
		return NOD_SHUT_RDWR;
	}
	return (unsigned int)how;
}

static __always_inline unsigned int nod_bpf_access_flags_to_nod(unsigned long long flags)
{
	unsigned int res = 0;

	if(flags == 0) {
		return NOD_F_OK;
	}
	if(flags & 1) {
		res |= NOD_X_OK;
	}
	if(flags & 2) {
		res |= NOD_W_OK;
	}
	if(flags & 4) {
		res |= NOD_R_OK;
	}
	return res;
}

static __always_inline unsigned int nod_bpf_semop_flags_to_nod(short flags)
{
	unsigned int res = 0;

	if(flags & 0x800) {
		res |= NOD_IPC_NOWAIT;
	}
	if(flags & 0x1000) {
		res |= NOD_SEM_UNDO;
	}
	return res;
}

static __always_inline unsigned int nod_bpf_semget_flags_to_nod(unsigned int flags)
{
	unsigned int res = 0;

	if(flags & 01000) {
		res |= NOD_IPC_CREAT;
	}
	if(flags & 02000) {
		res |= NOD_IPC_EXCL;
	}
	return res;
}

static __always_inline unsigned int nod_bpf_semctl_cmd_to_nod(unsigned int cmd)
{
	switch(cmd) {
	case 0:
		return NOD_IPC_RMID;
	case 1:
		return NOD_IPC_SET;
	case 2:
		return NOD_IPC_STAT;
	case 3:
		return NOD_IPC_INFO;
	case 11:
		return NOD_GETPID;
	case 12:
		return NOD_GETVAL;
	case 13:
		return NOD_GETALL;
	case 14:
		return NOD_GETNCNT;
	case 15:
		return NOD_GETZCNT;
	case 16:
		return NOD_SETVAL;
	case 17:
		return NOD_SETALL;
	case 18:
		return NOD_SEM_STAT;
	case 19:
		return NOD_SEM_INFO;
	default:
		return 0;
	}
}

static __always_inline unsigned int nod_bpf_renameat2_flags_to_nod(unsigned int flags)
{
	unsigned int res = 0;

	if(flags & (1U << 0)) {
		res |= NOD_RENAME_NOREPLACE;
	}
	if(flags & (1U << 1)) {
		res |= NOD_RENAME_EXCHANGE;
	}
	if(flags & (1U << 2)) {
		res |= NOD_RENAME_WHITEOUT;
	}
	return res;
}

static __always_inline unsigned int nod_bpf_mount_flags_to_nod(unsigned int flags)
{
	if((flags & 0xffff0000U) == 0xC0ED0000U) {
		flags &= ~0xffff0000U;
	}
	return flags;
}

struct nod_bpf_sembuf_user {
	unsigned short sem_num;
	short sem_op;
	short sem_flg;
};

static __always_inline unsigned long long nod_bpf_read_user_off_t_or_zero(unsigned long long off_ptr)
{
	unsigned long long off = 0;

	if(off_ptr && bpf_probe_read_user(&off, sizeof(off), (const void *)off_ptr) < 0) {
		return 0;
	}
	return off;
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

/* ---- syscall fillers ---- */
#define NOD_BPF_O_RDONLY 00000000
#define NOD_BPF_O_WRONLY 00000001
#define NOD_BPF_O_RDWR 00000002
#define NOD_BPF_O_ACCMODE 00000003
#define NOD_BPF_O_CREAT 00000100
#define NOD_BPF_O_EXCL 00000200
#define NOD_BPF_O_TRUNC 00001000
#define NOD_BPF_O_APPEND 00002000
#define NOD_BPF_O_NONBLOCK 00004000
#define NOD_BPF_O_DSYNC 00010000
#define NOD_BPF_O_DIRECT 00040000
#define NOD_BPF_O_LARGEFILE 00100000
#define NOD_BPF_O_DIRECTORY 00200000
#define NOD_BPF_O_CLOEXEC 02000000
#define NOD_BPF___O_TMPFILE 020000000
#define NOD_BPF_O_TMPFILE (NOD_BPF___O_TMPFILE | NOD_BPF_O_DIRECTORY)
#define NOD_BPF_O_SYNC 04010000
#define NOD_BPF_AT_FDCWD -100

#define NOD_BPF_S_IRUSR 00400
#define NOD_BPF_S_IWUSR 00200
#define NOD_BPF_S_IXUSR 00100
#define NOD_BPF_S_IRGRP 00040
#define NOD_BPF_S_IWGRP 00020
#define NOD_BPF_S_IXGRP 00010
#define NOD_BPF_S_IROTH 00004
#define NOD_BPF_S_IWOTH 00002
#define NOD_BPF_S_IXOTH 00001
#define NOD_BPF_S_ISUID 04000
#define NOD_BPF_S_ISGID 02000
#define NOD_BPF_S_ISVTX 01000

#define NOD_BPF_RESOLVE_NO_XDEV 0x01
#define NOD_BPF_RESOLVE_NO_MAGICLINKS 0x02
#define NOD_BPF_RESOLVE_NO_SYMLINKS 0x04
#define NOD_BPF_RESOLVE_BENEATH 0x08
#define NOD_BPF_RESOLVE_IN_ROOT 0x10
#define NOD_BPF_RESOLVE_CACHED 0x20
#define NOD_BPF_IOV_PROBE_MAX 6

struct nod_bpf_rw_iovec {
	unsigned long long iov_base;
	unsigned long long iov_len;
};


struct nod_bpf_open_how {
	unsigned long long flags;
	unsigned long long mode;
	unsigned long long resolve;
};

static __always_inline int nod_bpf_normalize_dirfd(long dirfd)
{
	return dirfd == NOD_BPF_AT_FDCWD ? NOD_AT_FDCWD : (int)dirfd;
}

static __always_inline unsigned int nod_bpf_open_flags_to_nod(unsigned long long flags)
{
	unsigned int res = 0;

	switch(flags & NOD_BPF_O_ACCMODE) {
	case NOD_BPF_O_WRONLY:
		res |= NOD_O_WRONLY;
		break;
	case NOD_BPF_O_RDWR:
		res |= NOD_O_RDWR;
		break;
	default:
		res |= NOD_O_RDONLY;
		break;
	}

	if(flags & NOD_BPF_O_CREAT) {
		res |= NOD_O_CREAT;
	}
	if(flags & NOD_BPF_O_TMPFILE) {
		res |= NOD_O_TMPFILE;
	}
	if(flags & NOD_BPF_O_APPEND) {
		res |= NOD_O_APPEND;
	}
	if(flags & NOD_BPF_O_DSYNC) {
		res |= NOD_O_DSYNC;
	}
	if(flags & NOD_BPF_O_EXCL) {
		res |= NOD_O_EXCL;
	}
	if(flags & NOD_BPF_O_NONBLOCK) {
		res |= NOD_O_NONBLOCK;
	}
	if(flags & NOD_BPF_O_SYNC) {
		res |= NOD_O_SYNC;
	}
	if(flags & NOD_BPF_O_TRUNC) {
		res |= NOD_O_TRUNC;
	}
	if(flags & NOD_BPF_O_DIRECT) {
		res |= NOD_O_DIRECT;
	}
	if(flags & NOD_BPF_O_DIRECTORY) {
		res |= NOD_O_DIRECTORY;
	}
	if(flags & NOD_BPF_O_LARGEFILE) {
		res |= NOD_O_LARGEFILE;
	}
	if(flags & NOD_BPF_O_CLOEXEC) {
		res |= NOD_O_CLOEXEC;
	}

	return res;
}

static __always_inline unsigned int nod_bpf_open_mode_to_nod(unsigned long long flags,
							     unsigned long long mode)
{
	unsigned long long flags_mask = NOD_BPF_O_CREAT | NOD_BPF_O_TMPFILE;
	unsigned int res = 0;

	if((flags & flags_mask) == 0) {
		return 0;
	}

	if(mode & NOD_BPF_S_IRUSR) {
		res |= NOD_S_IRUSR;
	}
	if(mode & NOD_BPF_S_IWUSR) {
		res |= NOD_S_IWUSR;
	}
	if(mode & NOD_BPF_S_IXUSR) {
		res |= NOD_S_IXUSR;
	}
	if(mode & NOD_BPF_S_IRGRP) {
		res |= NOD_S_IRGRP;
	}
	if(mode & NOD_BPF_S_IWGRP) {
		res |= NOD_S_IWGRP;
	}
	if(mode & NOD_BPF_S_IXGRP) {
		res |= NOD_S_IXGRP;
	}
	if(mode & NOD_BPF_S_IROTH) {
		res |= NOD_S_IROTH;
	}
	if(mode & NOD_BPF_S_IWOTH) {
		res |= NOD_S_IWOTH;
	}
	if(mode & NOD_BPF_S_IXOTH) {
		res |= NOD_S_IXOTH;
	}
	if(mode & NOD_BPF_S_ISUID) {
		res |= NOD_S_ISUID;
	}
	if(mode & NOD_BPF_S_ISGID) {
		res |= NOD_S_ISGID;
	}
	if(mode & NOD_BPF_S_ISVTX) {
		res |= NOD_S_ISVTX;
	}

	return res;
}

static __always_inline uint32_t nod_bpf_chmod_mode_to_nod(unsigned long long mode)
{
	uint32_t res = 0;

	if(mode & NOD_BPF_S_IRUSR) res |= NOD_S_IRUSR;
	if(mode & NOD_BPF_S_IWUSR) res |= NOD_S_IWUSR;
	if(mode & NOD_BPF_S_IXUSR) res |= NOD_S_IXUSR;
	if(mode & NOD_BPF_S_IRGRP) res |= NOD_S_IRGRP;
	if(mode & NOD_BPF_S_IWGRP) res |= NOD_S_IWGRP;
	if(mode & NOD_BPF_S_IXGRP) res |= NOD_S_IXGRP;
	if(mode & NOD_BPF_S_IROTH) res |= NOD_S_IROTH;
	if(mode & NOD_BPF_S_IWOTH) res |= NOD_S_IWOTH;
	if(mode & NOD_BPF_S_IXOTH) res |= NOD_S_IXOTH;
	if(mode & NOD_BPF_S_ISUID) res |= NOD_S_ISUID;
	if(mode & NOD_BPF_S_ISGID) res |= NOD_S_ISGID;
	if(mode & NOD_BPF_S_ISVTX) res |= NOD_S_ISVTX;
	return res;
}

static __always_inline unsigned int nod_bpf_openat2_resolve_to_nod(unsigned long long resolve)
{
	unsigned int res = 0;

	if(resolve & NOD_BPF_RESOLVE_BENEATH) {
		res |= NOD_RESOLVE_BENEATH;
	}
	if(resolve & NOD_BPF_RESOLVE_IN_ROOT) {
		res |= NOD_RESOLVE_IN_ROOT;
	}
	if(resolve & NOD_BPF_RESOLVE_NO_MAGICLINKS) {
		res |= NOD_RESOLVE_NO_MAGICLINKS;
	}
	if(resolve & NOD_BPF_RESOLVE_NO_SYMLINKS) {
		res |= NOD_RESOLVE_NO_SYMLINKS;
	}
	if(resolve & NOD_BPF_RESOLVE_NO_XDEV) {
		res |= NOD_RESOLVE_NO_XDEV;
	}
	if(resolve & NOD_BPF_RESOLVE_CACHED) {
		res |= NOD_RESOLVE_CACHED;
	}
	return res;
}




static __always_inline struct file *nod_bpf_fget(int fd)
{
	struct task_struct *task;
	struct files_struct *files;
	struct fdtable *fdt;
	struct file **fds;
	struct file *file = NULL;

	task = (struct task_struct *)bpf_get_current_task_btf();
	if(!task) {
		return NULL;
	}

	files = BPF_CORE_READ(task, files);
	if(!files) {
		return NULL;
	}

	fdt = BPF_CORE_READ(files, fdt);
	if(!fdt) {
		return NULL;
	}

	if(fd < 0 || fd >= BPF_CORE_READ(fdt, max_fds)) {
		return NULL;
	}

	fds = BPF_CORE_READ(fdt, fd);
	if(!fds) {
		return NULL;
	}

	bpf_probe_read_kernel(&file, sizeof(file), &fds[fd]);
	return file;
}

static __always_inline unsigned int nod_bpf_get_fd_dev(int fd)
{
	struct file *file;
	struct inode *inode;
	struct super_block *sb;
	dev_t dev;

	file = nod_bpf_fget(fd);
	if(!file) {
		return 0;
	}

	inode = BPF_CORE_READ(file, f_inode);
	if(!inode) {
		return 0;
	}

	sb = BPF_CORE_READ(inode, i_sb);
	if(!sb) {
		return 0;
	}

	dev = BPF_CORE_READ(sb, s_dev);
	return (unsigned int)dev;
}

static __always_inline int nod_bpf_store_open_args(unsigned short event_type,
						   struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_open_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.dirfd = nod_bpf_normalize_dirfd((long)ctx->args[0]);
	args.pathname_ptr = (unsigned long long)ctx->args[1];

	if(event_type == NODE_SYSCALL_OPENAT || event_type == NODE_SYSCALL_OPENAT_2) {
		args.flags = nod_bpf_open_flags_to_nod(ctx->args[2]);
		args.mode = nod_bpf_open_mode_to_nod(ctx->args[2], ctx->args[3]);
	} else if(event_type == NODE_SYSCALL_OPENAT2) {
		struct nod_bpf_open_how how = {};

		if(bpf_probe_read_user(&how, sizeof(how), (const void *)ctx->args[2]) < 0) {
			return -1;
		}

		args.flags = nod_bpf_open_flags_to_nod(how.flags);
		args.mode = nod_bpf_open_mode_to_nod(how.flags, how.mode);
		args.resolve = nod_bpf_openat2_resolve_to_nod(how.resolve);
	} else {
		return -1;
	}

	return bpf_map_update_elem(&inflight_open, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_open_args_from_exit(struct nod_bpf_open_args *args,
						       unsigned short event_type,
						       const struct nod_bpf_sys_exit_args *ctx)
{
	if(!args || !ctx) {
		return -1;
	}

	args->event_type = event_type;
	args->dirfd = nod_bpf_normalize_dirfd((long)ctx->args[0]);
	args->pathname_ptr = (unsigned long long)ctx->args[1];

	if(event_type == NODE_SYSCALL_OPENAT || event_type == NODE_SYSCALL_OPENAT_2) {
		args->flags = nod_bpf_open_flags_to_nod(ctx->args[2]);
		args->mode = nod_bpf_open_mode_to_nod(ctx->args[2], ctx->args[3]);
		return 0;
	}
	if(event_type == NODE_SYSCALL_OPENAT2) {
		struct nod_bpf_open_how how = {};

		if(bpf_probe_read_user(&how, sizeof(how), (const void *)ctx->args[2]) < 0) {
			return -1;
		}

		args->flags = nod_bpf_open_flags_to_nod(how.flags);
		args->mode = nod_bpf_open_mode_to_nod(how.flags, how.mode);
		args->resolve = nod_bpf_openat2_resolve_to_nod(how.resolve);
		return 0;
	}
	return -1;
}

static __always_inline int nod_bpf_store_open_legacy_args(unsigned short event_type,
							  struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_open_args args = {};
	uint32_t tid = nod_bpf_tid();

	if(!ctx) {
		return -1;
	}

	args.event_type = event_type;
	args.dirfd = NOD_AT_FDCWD;
	args.pathname_ptr = (unsigned long long)ctx->args[0];

	switch(event_type) {
	case NODE_SYSCALL_OPEN:
		args.flags = nod_bpf_open_flags_to_nod(ctx->args[1]);
		args.mode = nod_bpf_open_mode_to_nod(ctx->args[1], ctx->args[2]);
		break;
	case NODE_SYSCALL_CREAT:
		args.mode = nod_bpf_open_mode_to_nod(NOD_BPF_O_CREAT, ctx->args[1]);
		break;
	default:
		return -1;
	}

	return bpf_map_update_elem(&inflight_open, &tid, &args, BPF_ANY);
}

static __always_inline int
nod_bpf_open_legacy_args_from_exit(struct nod_bpf_open_args *args,
				   unsigned short event_type,
				   const struct nod_bpf_sys_exit_args *ctx)
{
	if(!args || !ctx) {
		return -1;
	}

	args->event_type = event_type;
	args->dirfd = NOD_AT_FDCWD;
	args->pathname_ptr = (unsigned long long)ctx->args[0];

	switch(event_type) {
	case NODE_SYSCALL_OPEN:
		args->flags = nod_bpf_open_flags_to_nod(ctx->args[1]);
		args->mode = nod_bpf_open_mode_to_nod(ctx->args[1], ctx->args[2]);
		return 0;
	case NODE_SYSCALL_CREAT:
		args->mode = nod_bpf_open_mode_to_nod(NOD_BPF_O_CREAT, ctx->args[1]);
		return 0;
	default:
		return -1;
	}
}

static __always_inline int nod_bpf_emit_open_legacy_event(unsigned short event_type,
							  struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_open_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	unsigned int dev = 0;
	int rc = -1;
	long ret;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	ret = ctx->ret;

	args = bpf_map_lookup_elem(&inflight_open, &tid);
	if(!args) {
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
	if(ret >= 0) {
		dev = nod_bpf_get_fd_dev((int)ret);
	}

	if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_user_str(&builder, (const char *)args->pathname_ptr) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_OPEN &&
	   nod_bpf_builder_push_u32(&builder, args->flags) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_u32(&builder, args->mode) < 0 ||
	   nod_bpf_builder_push_u32(&builder, dev) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;

out:
	bpf_map_delete_elem(&inflight_open, &tid);
	return rc;
}

static __always_inline int nod_bpf_emit_open_event(unsigned short event_type,
						   struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_open_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	unsigned int dev_or_resolve;
	int rc = -1;
	long ret;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	ret = ctx->ret;

	args = bpf_map_lookup_elem(&inflight_open, &tid);
	if(!args) {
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

	if(args->event_type == NODE_SYSCALL_OPENAT) {
		if(nod_bpf_builder_push_s64(&builder, args->dirfd) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->pathname_ptr) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->flags) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->mode) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_emit(&builder) < 0) {
			goto drop;
		}
		rc = 0;
		goto out;
	}

	if(args->event_type == NODE_SYSCALL_OPENAT_2) {
		dev_or_resolve = nod_bpf_get_fd_dev((int)ret);
	} else {
		dev_or_resolve = args->resolve;
	}
	if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_s64(&builder, args->dirfd) < 0 ||
	   nod_bpf_builder_push_user_str(&builder, (const char *)args->pathname_ptr) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->flags) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->mode) < 0 ||
	   nod_bpf_builder_push_u32(&builder, dev_or_resolve) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		goto drop;
	}
	rc = 0;
	goto out;

drop:
	nod_bpf_builder_abort(&builder);
	nod_bpf_count_dropped();

out:
	bpf_map_delete_elem(&inflight_open, &tid);
	return rc;
}





static __always_inline int nod_bpf_store_rw_args(unsigned short event_type,
						 struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_rw_args args = {};
	uint32_t tid = nod_bpf_tid();
	struct nod_bpf_rw_iovec iov = {};
	unsigned long long iov_ptr;
	unsigned int iovcnt;
	unsigned long long total = 0;

	args.event_type = event_type;
	args.fd = (int)ctx->args[0];
	args.buf_ptr = 0;
	args.size = 0;
	args.seg_size = 0;
	args.pos = 0;

	if(event_type == NODE_SYSCALL_READ || event_type == NODE_SYSCALL_WRITE ||
	   event_type == NODE_SYSCALL_PREAD || event_type == NODE_SYSCALL_PWRITE) {
		args.buf_ptr = (unsigned long long)ctx->args[1];
		args.size = (unsigned int)ctx->args[2];
		args.seg_size = args.size;
}

	if(event_type == NODE_SYSCALL_READV || event_type == NODE_SYSCALL_WRITEV ||
	   event_type == NODE_SYSCALL_PREADV || event_type == NODE_SYSCALL_PWRITEV) {
		iov_ptr = (unsigned long long)ctx->args[1];
		iovcnt = (unsigned int)ctx->args[2];

		if(iov_ptr != 0 && iovcnt > 0 &&
		   bpf_probe_read_user(&iov, sizeof(iov), (const void *)iov_ptr) >= 0) {
			args.buf_ptr = iov.iov_base;
			if(iov.iov_len > 0xffffffffULL) {
				args.seg_size = 0xffffffffU;
			} else {
				args.seg_size = (unsigned int)iov.iov_len;
			}
		}

#pragma unroll
		for(int i = 0; i < NOD_BPF_IOV_PROBE_MAX; ++i) {
			unsigned long long elem_ptr;

			if((unsigned int)i >= iovcnt) {
				break;
			}

			elem_ptr = iov_ptr + (unsigned long long)i * sizeof(struct nod_bpf_rw_iovec);
			if(bpf_probe_read_user(&iov, sizeof(iov), (const void *)elem_ptr) < 0) {
				break;
			}

			if(0xffffffffULL - total < iov.iov_len) {
				total = 0xffffffffULL;
				break;
			}
			total += iov.iov_len;
		}
		args.size = (unsigned int)total;
}

	if(event_type == NODE_SYSCALL_PREAD || event_type == NODE_SYSCALL_PWRITE ||
	   event_type == NODE_SYSCALL_PREADV || event_type == NODE_SYSCALL_PWRITEV) {
		args.pos = (unsigned long long)ctx->args[3];
	}

	return bpf_map_update_elem(&inflight_rw, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_rw_args_from_exit(struct nod_bpf_rw_args *args,
						     unsigned short event_type,
						     const struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_rw_iovec iov = {};
	unsigned long long iov_ptr;
	unsigned int iovcnt;
	unsigned long long total = 0;

	if(!args || !ctx) {
		return -1;
	}

	args->event_type = event_type;
	args->fd = (int)ctx->args[0];
	args->buf_ptr = 0;
	args->size = 0;
	args->seg_size = 0;
	args->pos = 0;

	if(event_type == NODE_SYSCALL_READ || event_type == NODE_SYSCALL_WRITE ||
	   event_type == NODE_SYSCALL_PREAD || event_type == NODE_SYSCALL_PWRITE) {
		args->buf_ptr = (unsigned long long)ctx->args[1];
		args->size = (unsigned int)ctx->args[2];
		args->seg_size = args->size;
	}

	if(event_type == NODE_SYSCALL_READV || event_type == NODE_SYSCALL_WRITEV ||
	   event_type == NODE_SYSCALL_PREADV || event_type == NODE_SYSCALL_PWRITEV) {
		iov_ptr = (unsigned long long)ctx->args[1];
		iovcnt = (unsigned int)ctx->args[2];

		if(iov_ptr != 0 && iovcnt > 0 &&
		   bpf_probe_read_user(&iov, sizeof(iov), (const void *)iov_ptr) >= 0) {
			args->buf_ptr = iov.iov_base;
			if(iov.iov_len > 0xffffffffULL) {
				args->seg_size = 0xffffffffU;
			} else {
				args->seg_size = (unsigned int)iov.iov_len;
			}
		}

	#pragma unroll
		for(int i = 0; i < NOD_BPF_IOV_PROBE_MAX; ++i) {
			unsigned long long elem_ptr;

			if((unsigned int)i >= iovcnt) {
				break;
			}

			elem_ptr = iov_ptr + (unsigned long long)i * sizeof(struct nod_bpf_rw_iovec);
			if(bpf_probe_read_user(&iov, sizeof(iov), (const void *)elem_ptr) < 0) {
				break;
			}

			if(0xffffffffULL - total < iov.iov_len) {
				total = 0xffffffffULL;
				break;
			}
			total += iov.iov_len;
		}
		args->size = (unsigned int)total;
	}

	if(event_type == NODE_SYSCALL_PREAD || event_type == NODE_SYSCALL_PWRITE ||
	   event_type == NODE_SYSCALL_PREADV || event_type == NODE_SYSCALL_PWRITEV) {
		args->pos = (unsigned long long)ctx->args[3];
	}
	return 0;
}

static __always_inline unsigned int nod_bpf_rw_copy_len(const struct nod_bpf_rw_args *args, long ret)
{
	unsigned int len = 0;
	unsigned int slot_len = nod_bpf_data_slot_len();

	switch(args->event_type) {
	case NODE_SYSCALL_READ:
	case NODE_SYSCALL_PREAD:
	case NODE_SYSCALL_READV:
	case NODE_SYSCALL_PREADV:
		if(ret > 0) {
			len = (unsigned int)ret;
		}
		break;
	case NODE_SYSCALL_WRITE:
	case NODE_SYSCALL_PWRITE:
	case NODE_SYSCALL_WRITEV:
	case NODE_SYSCALL_PWRITEV:
		len = args->size;
		if(ret > 0 && (unsigned long)ret < len) {
			len = (unsigned int)ret;
		}
		break;
	default:
		break;
	}

	if(len > slot_len) {
		len = slot_len;
	}
	return len;
}

static __always_inline int nod_bpf_emit_rw_event(unsigned short event_type,
						 struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_rw_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	unsigned int req_len = 0;
	unsigned int copy_len = 0;
	unsigned int slot_len = nod_bpf_data_slot_len();
	int rc = -1;
	long ret;
	bool builder_started = false;

	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	ret = ctx->ret;

	args = bpf_map_lookup_elem(&inflight_rw, &tid);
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

	switch(args->event_type) {
	case NODE_SYSCALL_READ:
	case NODE_SYSCALL_PREAD:
	case NODE_SYSCALL_READV:
	case NODE_SYSCALL_PREADV:
		if(ret > 0) {
			req_len = (unsigned int)ret;
		}
		break;
	case NODE_SYSCALL_WRITE:
	case NODE_SYSCALL_PWRITE:
	case NODE_SYSCALL_WRITEV:
	case NODE_SYSCALL_PWRITEV:
		req_len = args->size;
		if(ret > 0 && (unsigned long long)ret < req_len) {
			req_len = (unsigned int)ret;
		}
		break;
	default:
		req_len = 0;
		break;
	}

	if(req_len > args->seg_size) {
		copy_len = args->seg_size;
	} else {
		copy_len = req_len;
	}

	if(copy_len > slot_len) {
		copy_len = slot_len;
	}
	if(nod_bpf_prefer_integrity()) {
		copy_len = 0;
	}

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	builder_started = true;

	switch(args->event_type) {
	case NODE_SYSCALL_READ:
	case NODE_SYSCALL_WRITE:
	case NODE_SYSCALL_WRITEV:
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->size) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			goto drop;
		}
		break;
	case NODE_SYSCALL_READV:
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->size) < 0) {
			goto drop;
		}
		break;
	case NODE_SYSCALL_PREAD:
	case NODE_SYSCALL_PWRITE:
	case NODE_SYSCALL_PWRITEV:
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->size) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->pos) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			goto drop;
		}
		break;
	case NODE_SYSCALL_PREADV:
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->pos) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->size) < 0) {
			goto drop;
		}
		break;
	default:
		goto drop;
	}

	if(nod_bpf_builder_push_user_mem(&builder,
					 (const void *)args->buf_ptr,
					 copy_len) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		goto drop;
	}
	rc = 0;
	builder_started = false;
	goto out;

drop:
	if(builder_started) {
		nod_bpf_builder_abort(&builder);
	}
	nod_bpf_count_dropped();

out:
	bpf_map_delete_elem(&inflight_rw, &tid);
	return rc;
}

static __always_inline int nod_bpf_store_fstat_args(unsigned short event_type,
					    struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.sarg0 = (int)ctx->args[0];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_fstat_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || (args->event_type != NODE_SYSCALL_FSTAT && args->event_type != NODE_SYSCALL_FSTAT64)) {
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
	if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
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

static __always_inline int nod_bpf_store_getcwd_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_GETCWD;
	args.ptr0 = (unsigned long long)ctx->args[0];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_getcwd_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_GETCWD) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_GETCWD) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, ret) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(ret >= 0) {
		if(nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else {
		if(nod_bpf_builder_push_mem(&builder, "", 1) < 0) {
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

static __always_inline int nod_bpf_store_chdir_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_CHDIR;
	args.ptr0 = (unsigned long long)ctx->args[0];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_chdir_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_CHDIR) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_CHDIR) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	rc = 0;

out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return rc;
}

static __always_inline int nod_bpf_store_fchdir_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_FCHDIR;
	args.sarg0 = (int)ctx->args[0];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_fchdir_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_FCHDIR) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_FCHDIR) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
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

static __always_inline int nod_bpf_store_flock_args(struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_FLOCK;
	args.sarg0 = (int)ctx->args[0];
	args.arg0 = (unsigned int)ctx->args[1];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_flock_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || args->event_type != NODE_SYSCALL_FLOCK) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, NODE_SYSCALL_FLOCK) < 0) {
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

static __always_inline int nod_bpf_store_getdents_args(unsigned short event_type,
						       struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.sarg0 = (int)ctx->args[0];
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_getdents_fd(unsigned short event_type, int fd)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	args.sarg0 = fd;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_getdents_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args ||
	   (args->event_type != NODE_SYSCALL_GETDENTS && args->event_type != NODE_SYSCALL_GETDENTS64)) {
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
	if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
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

static __always_inline int nod_bpf_store_chmod_args(unsigned short event_type,
						    struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	if(event_type == NODE_SYSCALL_FCHMODAT) {
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
	} else if(event_type == NODE_SYSCALL_CHMOD) {
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
	} else if(event_type == NODE_SYSCALL_FCHMOD) {
		args.sarg0 = (int)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
	} else {
		return -1;
	}
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_chmod_path(unsigned long long path, unsigned int mode)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_CHMOD;
	args.ptr0 = path;
	args.arg0 = mode;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_fchmod_fd(int fd, unsigned int mode)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_FCHMOD;
	args.sarg0 = fd;
	args.arg0 = mode;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_fchmodat_args_simple(int dirfd,
							      unsigned long long path,
							      unsigned int mode)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_FCHMODAT;
	args.sarg0 = dirfd;
	args.ptr0 = path;
	args.arg0 = mode;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_chmod_event(long ret)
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
	if(args->event_type != NODE_SYSCALL_CHMOD &&
	   args->event_type != NODE_SYSCALL_FCHMOD &&
	   args->event_type != NODE_SYSCALL_FCHMODAT) {
		nod_bpf_count_skipped();
		goto out;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch ||
	   nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_CHMOD) {
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else if(args->event_type == NODE_SYSCALL_FCHMOD) {
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else {
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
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

static __always_inline int nod_bpf_store_mkdir_args(unsigned short event_type,
						    struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	if(event_type == NODE_SYSCALL_MKDIR || event_type == NODE_SYSCALL_MKDIR_2) {
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.arg0 = (unsigned int)ctx->args[1];
	} else if(event_type == NODE_SYSCALL_MKDIRAT) {
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
	} else {
		return -1;
	}
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_mkdir2_args(unsigned long long path, unsigned int mode)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_MKDIR_2;
	args.ptr0 = path;
	args.arg0 = mode;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_mkdirat_args_simple(int dirfd,
							     unsigned long long path,
							     unsigned int mode)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_MKDIRAT;
	args.sarg0 = dirfd;
	args.ptr0 = path;
	args.arg0 = mode;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_mkdir_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || (args->event_type != NODE_SYSCALL_MKDIR &&
		      args->event_type != NODE_SYSCALL_MKDIR_2 &&
		      args->event_type != NODE_SYSCALL_MKDIRAT)) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch ||
	   nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_MKDIR) {
		if(nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else if(args->event_type == NODE_SYSCALL_MKDIR_2) {
		if(nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else {
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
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

static __always_inline int nod_bpf_store_link_args(unsigned short event_type,
						   struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	if(event_type == NODE_SYSCALL_LINK || event_type == NODE_SYSCALL_LINK_2) {
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
	} else if(event_type == NODE_SYSCALL_LINKAT || event_type == NODE_SYSCALL_LINKAT_2) {
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.sarg1 = (int)ctx->args[2];
		args.ptr1 = (unsigned long long)ctx->args[3];
		args.arg0 = (unsigned int)ctx->args[4];
	} else {
		return -1;
	}
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_link2_args(unsigned long long oldpath,
						    unsigned long long newpath)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_LINK_2;
	args.ptr0 = oldpath;
	args.ptr1 = newpath;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_linkat2_args_simple(int olddirfd,
							      unsigned long long oldpath,
							      int newdirfd,
							      unsigned long long newpath,
							      unsigned int flags)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_LINKAT_2;
	args.sarg0 = olddirfd;
	args.ptr0 = oldpath;
	args.sarg1 = newdirfd;
	args.ptr1 = newpath;
	args.arg0 = flags;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_link_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args || (args->event_type != NODE_SYSCALL_LINK &&
		      args->event_type != NODE_SYSCALL_LINK_2 &&
		      args->event_type != NODE_SYSCALL_LINKAT &&
		      args->event_type != NODE_SYSCALL_LINKAT_2)) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch ||
	   nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_LINK) {
		if(nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else if(args->event_type == NODE_SYSCALL_LINK_2) {
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else if(args->event_type == NODE_SYSCALL_LINKAT) {
		if(nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else {
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg1) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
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

static __always_inline int nod_bpf_store_unlink_args(unsigned short event_type,
						     struct nod_bpf_sys_enter_args *ctx)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = event_type;
	if(event_type == NODE_SYSCALL_UNLINK_2 || event_type == NODE_SYSCALL_UNLINK) {
		args.ptr0 = (unsigned long long)ctx->args[0];
	} else if(event_type == NODE_SYSCALL_UNLINKAT_2 || event_type == NODE_SYSCALL_UNLINKAT) {
		args.sarg0 = (int)ctx->args[0];
		args.ptr0 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
	} else {
		return -1;
	}
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_unlink2_args(unsigned long long path)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_UNLINK_2;
	args.ptr0 = path;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_store_unlinkat2_args_simple(int dirfd,
								unsigned long long path,
								unsigned int flags)
{
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	args.event_type = NODE_SYSCALL_UNLINKAT_2;
	args.sarg0 = dirfd;
	args.ptr0 = path;
	args.arg0 = flags;
	return bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
}

static __always_inline int nod_bpf_emit_unlink_event(long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	int rc = -1;

	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args ||
	   (args->event_type != NODE_SYSCALL_UNLINK_2 && args->event_type != NODE_SYSCALL_UNLINKAT_2 &&
	    args->event_type != NODE_SYSCALL_UNLINK && args->event_type != NODE_SYSCALL_UNLINKAT)) {
		nod_bpf_count_skipped();
		return -1;
	}
	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch ||
	   nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_UNLINK_2 || args->event_type == NODE_SYSCALL_UNLINK) {
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
	} else {
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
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

/* ---- process fillers ---- */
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
	if(event_type == NODE_SYSCALL_EXECVE_8 ||
	   event_type == NODE_SYSCALL_EXECVE_14 ||
	   event_type == NODE_SYSCALL_EXECVE_15 ||
	   event_type == NODE_SYSCALL_EXECVE_16 ||
	   event_type == NODE_SYSCALL_EXECVE_17 ||
	   event_type == NODE_SYSCALL_EXECVE_18 ||
	   event_type == NODE_SYSCALL_EXECVE_19) {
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

static __always_inline uint64_t nod_bpf_mm_counter_pages(struct mm_struct *mm, int member)
{
	struct percpu_counter *counter;
	long long count = 0;

	if(!mm || member < 0 || member >= NR_MM_COUNTERS) {
		return 0;
	}

	counter = &mm->rss_stat[member];
	count = BPF_CORE_READ(counter, count);
	return count < 0 ? 0 : (uint64_t)count;
}

static __always_inline uint64_t nod_bpf_mm_rss_kb(struct mm_struct *mm)
{
	uint64_t pages;

	pages = nod_bpf_mm_counter_pages(mm, MM_FILEPAGES) +
		nod_bpf_mm_counter_pages(mm, MM_ANONPAGES);
	return pages << (NOD_BPF_PAGE_SHIFT - 10);
}

static __always_inline uint64_t nod_bpf_mm_swap_kb(struct mm_struct *mm)
{
	return nod_bpf_mm_counter_pages(mm, MM_SWAPENTS) << (NOD_BPF_PAGE_SHIFT - 10);
}

static __always_inline void nod_bpf_current_mm_sizes(uint32_t *vm_size,
						     uint32_t *vm_rss,
						     uint32_t *vm_swap)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm = NULL;

	if(task) {
		mm = BPF_CORE_READ(task, mm);
	}
	*vm_size = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_vm_size_kb(mm));
	*vm_rss = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_rss_kb(mm));
	*vm_swap = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_swap_kb(mm));
}

#define NOD_BPF_PROT_READ 0x1
#define NOD_BPF_PROT_WRITE 0x2
#define NOD_BPF_PROT_EXEC 0x4
#define NOD_BPF_PROT_SEM 0x8
#define NOD_BPF_PROT_GROWSDOWN 0x01000000
#define NOD_BPF_PROT_GROWSUP 0x02000000
#define NOD_BPF_MAP_SHARED 0x01
#define NOD_BPF_MAP_PRIVATE 0x02
#define NOD_BPF_MAP_FIXED 0x10
#define NOD_BPF_MAP_ANONYMOUS 0x20
#define NOD_BPF_MAP_32BIT 0x40
#define NOD_BPF_MAP_GROWSDOWN 0x0100
#define NOD_BPF_MAP_DENYWRITE 0x0800
#define NOD_BPF_MAP_EXECUTABLE 0x1000
#define NOD_BPF_MAP_LOCKED 0x2000
#define NOD_BPF_MAP_NORESERVE 0x4000
#define NOD_BPF_MAP_POPULATE 0x8000
#define NOD_BPF_MAP_NONBLOCK 0x10000

#define NOD_PROT_READ (1U << 0)
#define NOD_PROT_WRITE (1U << 1)
#define NOD_PROT_EXEC (1U << 2)
#define NOD_PROT_SEM (1U << 3)
#define NOD_PROT_GROWSDOWN (1U << 4)
#define NOD_PROT_GROWSUP (1U << 5)
#define NOD_MAP_SHARED (1U << 0)
#define NOD_MAP_PRIVATE (1U << 1)
#define NOD_MAP_FIXED (1U << 2)
#define NOD_MAP_ANONYMOUS (1U << 3)
#define NOD_MAP_32BIT (1U << 4)
#define NOD_MAP_RENAME (1U << 5)
#define NOD_MAP_NORESERVE (1U << 6)
#define NOD_MAP_POPULATE (1U << 7)
#define NOD_MAP_NONBLOCK (1U << 8)
#define NOD_MAP_GROWSDOWN (1U << 9)
#define NOD_MAP_DENYWRITE (1U << 10)
#define NOD_MAP_EXECUTABLE (1U << 11)
#define NOD_MAP_INHERIT (1U << 12)
#define NOD_MAP_FILE (1U << 13)
#define NOD_MAP_LOCKED (1U << 14)

#define NOD_PTRACE_UNKNOWN 0
#define NOD_PTRACE_TRACEME 1
#define NOD_PTRACE_PEEKTEXT 2
#define NOD_PTRACE_PEEKDATA 3
#define NOD_PTRACE_PEEKUSR 4
#define NOD_PTRACE_POKETEXT 5
#define NOD_PTRACE_POKEDATA 6
#define NOD_PTRACE_POKEUSR 7
#define NOD_PTRACE_CONT 8
#define NOD_PTRACE_KILL 9
#define NOD_PTRACE_SINGLESTEP 10
#define NOD_PTRACE_ATTACH 11
#define NOD_PTRACE_DETACH 12
#define NOD_PTRACE_SYSCALL 13
#define NOD_PTRACE_SETOPTIONS 14
#define NOD_PTRACE_GETEVENTMSG 15
#define NOD_PTRACE_GETSIGINFO 16
#define NOD_PTRACE_SETSIGINFO 17
#define NOD_PTRACE_GETREGSET 18
#define NOD_PTRACE_SETREGSET 19
#define NOD_PTRACE_SEIZE 20
#define NOD_PTRACE_INTERRUPT 21
#define NOD_PTRACE_LISTEN 22
#define NOD_PTRACE_PEEKSIGINFO 23
#define NOD_PTRACE_GETSIGMASK 24
#define NOD_PTRACE_SETSIGMASK 25
#define NOD_PTRACE_GETREGS 26
#define NOD_PTRACE_SETREGS 27
#define NOD_PTRACE_GETFPREGS 28
#define NOD_PTRACE_SETFPREGS 29
#define NOD_PTRACE_GETFPXREGS 30
#define NOD_PTRACE_SETFPXREGS 31
#define NOD_PTRACE_OLDSETOPTIONS 32
#define NOD_PTRACE_GET_THREAD_AREA 33
#define NOD_PTRACE_SET_THREAD_AREA 34
#define NOD_PTRACE_ARCH_PRCTL 35
#define NOD_PTRACE_SYSEMU 36
#define NOD_PTRACE_SYSEMU_SINGLESTEP 37
#define NOD_PTRACE_SINGLEBLOCK 38
#define NOD_PTRACE_IDX_UINT64 0
#define NOD_PTRACE_IDX_SIGTYPE 1

#define NOD_Q_QUOTAON (1U << 0)
#define NOD_Q_QUOTAOFF (1U << 1)
#define NOD_Q_GETFMT (1U << 2)
#define NOD_Q_GETINFO (1U << 3)
#define NOD_Q_SETINFO (1U << 4)
#define NOD_Q_GETQUOTA (1U << 5)
#define NOD_Q_SETQUOTA (1U << 6)
#define NOD_Q_SYNC (1U << 7)
#define NOD_Q_XQUOTAON (1U << 8)
#define NOD_Q_XQUOTAOFF (1U << 9)
#define NOD_Q_XGETQUOTA (1U << 10)
#define NOD_Q_XSETQLIM (1U << 11)
#define NOD_Q_XGETQSTAT (1U << 12)
#define NOD_Q_XQUOTARM (1U << 13)
#define NOD_Q_XQUOTASYNC (1U << 14)

#define NOD_USRQUOTA (1U << 0)
#define NOD_GRPQUOTA (1U << 1)

#define NOD_QFMT_NOT_USED (1U << 0)
#define NOD_QFMT_VFS_OLD (1U << 1)
#define NOD_QFMT_VFS_V0 (1U << 2)
#define NOD_QFMT_VFS_V1 (1U << 3)

#define NOD_BPF_USRQUOTA 0
#define NOD_BPF_GRPQUOTA 1
#define NOD_BPF_SUBCMDMASK 0x00ffU
#define NOD_BPF_SUBCMDSHIFT 8
#define NOD_BPF_Q_SYNC 0x800001U
#define NOD_BPF_Q_QUOTAON 0x800002U
#define NOD_BPF_Q_QUOTAOFF 0x800003U
#define NOD_BPF_Q_GETFMT 0x800004U
#define NOD_BPF_Q_GETINFO 0x800005U
#define NOD_BPF_Q_SETINFO 0x800006U
#define NOD_BPF_Q_GETQUOTA 0x800007U
#define NOD_BPF_Q_SETQUOTA 0x800008U
#define NOD_BPF_Q_XQUOTAON ((88U << 8) + 1U)
#define NOD_BPF_Q_XQUOTAOFF ((88U << 8) + 2U)
#define NOD_BPF_Q_XGETQUOTA ((88U << 8) + 3U)
#define NOD_BPF_Q_XSETQLIM ((88U << 8) + 4U)
#define NOD_BPF_Q_XGETQSTAT ((88U << 8) + 5U)
#define NOD_BPF_Q_XQUOTARM ((88U << 8) + 6U)
#define NOD_BPF_Q_XQUOTASYNC ((88U << 8) + 7U)

#define NOD_BPF_QFMT_VFS_OLD 1U
#define NOD_BPF_QFMT_VFS_V0 2U
#define NOD_BPF_QFMT_VFS_V1 4U

#define NOD_BPF_QIF_BLIMITS (1U << 0)
#define NOD_BPF_QIF_SPACE (1U << 1)
#define NOD_BPF_QIF_ILIMITS (1U << 2)
#define NOD_BPF_QIF_BTIME (1U << 4)
#define NOD_BPF_QIF_ITIME (1U << 5)
#define NOD_BPF_IIF_BGRACE 1U
#define NOD_BPF_IIF_IGRACE 2U
#define NOD_BPF_IIF_FLAGS 4U

#define NOD_BPF_PTRACE_TRACEME 0
#define NOD_BPF_PTRACE_PEEKTEXT 1
#define NOD_BPF_PTRACE_PEEKDATA 2
#define NOD_BPF_PTRACE_PEEKUSR 3
#define NOD_BPF_PTRACE_POKETEXT 4
#define NOD_BPF_PTRACE_POKEDATA 5
#define NOD_BPF_PTRACE_POKEUSR 6
#define NOD_BPF_PTRACE_CONT 7
#define NOD_BPF_PTRACE_KILL 8
#define NOD_BPF_PTRACE_SINGLESTEP 9
#define NOD_BPF_PTRACE_GETREGS 12
#define NOD_BPF_PTRACE_SETREGS 13
#define NOD_BPF_PTRACE_GETFPREGS 14
#define NOD_BPF_PTRACE_SETFPREGS 15
#define NOD_BPF_PTRACE_ATTACH 16
#define NOD_BPF_PTRACE_DETACH 17
#define NOD_BPF_PTRACE_GETFPXREGS 18
#define NOD_BPF_PTRACE_SETFPXREGS 19
#define NOD_BPF_PTRACE_OLDSETOPTIONS 21
#define NOD_BPF_PTRACE_SYSCALL 24
#define NOD_BPF_PTRACE_GET_THREAD_AREA 25
#define NOD_BPF_PTRACE_SET_THREAD_AREA 26
#define NOD_BPF_PTRACE_ARCH_PRCTL 30
#define NOD_BPF_PTRACE_SYSEMU 31
#define NOD_BPF_PTRACE_SYSEMU_SINGLESTEP 32
#define NOD_BPF_PTRACE_SINGLEBLOCK 33
#define NOD_BPF_PTRACE_SETOPTIONS 0x4200
#define NOD_BPF_PTRACE_GETEVENTMSG 0x4201
#define NOD_BPF_PTRACE_GETSIGINFO 0x4202
#define NOD_BPF_PTRACE_SETSIGINFO 0x4203
#define NOD_BPF_PTRACE_GETREGSET 0x4204
#define NOD_BPF_PTRACE_SETREGSET 0x4205
#define NOD_BPF_PTRACE_SEIZE 0x4206
#define NOD_BPF_PTRACE_INTERRUPT 0x4207
#define NOD_BPF_PTRACE_LISTEN 0x4208
#define NOD_BPF_PTRACE_PEEKSIGINFO 0x4209
#define NOD_BPF_PTRACE_GETSIGMASK 0x420a
#define NOD_BPF_PTRACE_SETSIGMASK 0x420b

static __always_inline uint32_t nod_bpf_prot_flags_to_nod(unsigned int prot)
{
	uint32_t res = 0;

	if(prot & NOD_BPF_PROT_READ) res |= NOD_PROT_READ;
	if(prot & NOD_BPF_PROT_WRITE) res |= NOD_PROT_WRITE;
	if(prot & NOD_BPF_PROT_EXEC) res |= NOD_PROT_EXEC;
	if(prot & NOD_BPF_PROT_SEM) res |= NOD_PROT_SEM;
	if(prot & NOD_BPF_PROT_GROWSDOWN) res |= NOD_PROT_GROWSDOWN;
	if(prot & NOD_BPF_PROT_GROWSUP) res |= NOD_PROT_GROWSUP;
	return res;
}

static __always_inline uint32_t nod_bpf_mmap_flags_to_nod(unsigned int flags)
{
	uint32_t res = 0;

	if(flags & NOD_BPF_MAP_SHARED) res |= NOD_MAP_SHARED;
	if(flags & NOD_BPF_MAP_PRIVATE) res |= NOD_MAP_PRIVATE;
	if(flags & NOD_BPF_MAP_FIXED) res |= NOD_MAP_FIXED;
	if(flags & NOD_BPF_MAP_ANONYMOUS) res |= NOD_MAP_ANONYMOUS;
	if(flags & NOD_BPF_MAP_32BIT) res |= NOD_MAP_32BIT;
	if(flags & NOD_BPF_MAP_NORESERVE) res |= NOD_MAP_NORESERVE;
	if(flags & NOD_BPF_MAP_POPULATE) res |= NOD_MAP_POPULATE;
	if(flags & NOD_BPF_MAP_NONBLOCK) res |= NOD_MAP_NONBLOCK;
	if(flags & NOD_BPF_MAP_GROWSDOWN) res |= NOD_MAP_GROWSDOWN;
	if(flags & NOD_BPF_MAP_DENYWRITE) res |= NOD_MAP_DENYWRITE;
	if(flags & NOD_BPF_MAP_EXECUTABLE) res |= NOD_MAP_EXECUTABLE;
	if(flags & NOD_BPF_MAP_LOCKED) res |= NOD_MAP_LOCKED;
	return res;
}

static __always_inline uint16_t nod_bpf_ptrace_request_to_nod(unsigned int request)
{
	switch(request) {
	case NOD_BPF_PTRACE_SINGLEBLOCK: return NOD_PTRACE_SINGLEBLOCK;
	case NOD_BPF_PTRACE_SYSEMU_SINGLESTEP: return NOD_PTRACE_SYSEMU_SINGLESTEP;
	case NOD_BPF_PTRACE_SYSEMU: return NOD_PTRACE_SYSEMU;
	case NOD_BPF_PTRACE_ARCH_PRCTL: return NOD_PTRACE_ARCH_PRCTL;
	case NOD_BPF_PTRACE_SET_THREAD_AREA: return NOD_PTRACE_SET_THREAD_AREA;
	case NOD_BPF_PTRACE_GET_THREAD_AREA: return NOD_PTRACE_GET_THREAD_AREA;
	case NOD_BPF_PTRACE_OLDSETOPTIONS: return NOD_PTRACE_OLDSETOPTIONS;
	case NOD_BPF_PTRACE_SETFPXREGS: return NOD_PTRACE_SETFPXREGS;
	case NOD_BPF_PTRACE_GETFPXREGS: return NOD_PTRACE_GETFPXREGS;
	case NOD_BPF_PTRACE_SETFPREGS: return NOD_PTRACE_SETFPREGS;
	case NOD_BPF_PTRACE_GETFPREGS: return NOD_PTRACE_GETFPREGS;
	case NOD_BPF_PTRACE_SETREGS: return NOD_PTRACE_SETREGS;
	case NOD_BPF_PTRACE_GETREGS: return NOD_PTRACE_GETREGS;
	case NOD_BPF_PTRACE_SETSIGMASK: return NOD_PTRACE_SETSIGMASK;
	case NOD_BPF_PTRACE_GETSIGMASK: return NOD_PTRACE_GETSIGMASK;
	case NOD_BPF_PTRACE_PEEKSIGINFO: return NOD_PTRACE_PEEKSIGINFO;
	case NOD_BPF_PTRACE_LISTEN: return NOD_PTRACE_LISTEN;
	case NOD_BPF_PTRACE_INTERRUPT: return NOD_PTRACE_INTERRUPT;
	case NOD_BPF_PTRACE_SEIZE: return NOD_PTRACE_SEIZE;
	case NOD_BPF_PTRACE_SETREGSET: return NOD_PTRACE_SETREGSET;
	case NOD_BPF_PTRACE_GETREGSET: return NOD_PTRACE_GETREGSET;
	case NOD_BPF_PTRACE_SETSIGINFO: return NOD_PTRACE_SETSIGINFO;
	case NOD_BPF_PTRACE_GETSIGINFO: return NOD_PTRACE_GETSIGINFO;
	case NOD_BPF_PTRACE_GETEVENTMSG: return NOD_PTRACE_GETEVENTMSG;
	case NOD_BPF_PTRACE_SETOPTIONS: return NOD_PTRACE_SETOPTIONS;
	case NOD_BPF_PTRACE_SYSCALL: return NOD_PTRACE_SYSCALL;
	case NOD_BPF_PTRACE_DETACH: return NOD_PTRACE_DETACH;
	case NOD_BPF_PTRACE_ATTACH: return NOD_PTRACE_ATTACH;
	case NOD_BPF_PTRACE_SINGLESTEP: return NOD_PTRACE_SINGLESTEP;
	case NOD_BPF_PTRACE_KILL: return NOD_PTRACE_KILL;
	case NOD_BPF_PTRACE_CONT: return NOD_PTRACE_CONT;
	case NOD_BPF_PTRACE_POKEUSR: return NOD_PTRACE_POKEUSR;
	case NOD_BPF_PTRACE_POKEDATA: return NOD_PTRACE_POKEDATA;
	case NOD_BPF_PTRACE_POKETEXT: return NOD_PTRACE_POKETEXT;
	case NOD_BPF_PTRACE_PEEKUSR: return NOD_PTRACE_PEEKUSR;
	case NOD_BPF_PTRACE_PEEKDATA: return NOD_PTRACE_PEEKDATA;
	case NOD_BPF_PTRACE_PEEKTEXT: return NOD_PTRACE_PEEKTEXT;
	case NOD_BPF_PTRACE_TRACEME: return NOD_PTRACE_TRACEME;
	default: return NOD_PTRACE_UNKNOWN;
	}
}

static __always_inline int nod_bpf_builder_push_dyn_u64(struct nod_bpf_event_builder *builder,
							unsigned char dyn_idx,
							unsigned long long value)
{
	unsigned char payload[sizeof(unsigned char) + sizeof(unsigned long long)] = {};

	payload[0] = dyn_idx;
	__builtin_memcpy(payload + sizeof(unsigned char), &value, sizeof(value));
	return nod_bpf_builder_append(builder, payload, sizeof(payload));
}

static __always_inline int nod_bpf_builder_push_dyn_u8(struct nod_bpf_event_builder *builder,
						       unsigned char dyn_idx,
						       unsigned char value)
{
	unsigned char payload[sizeof(unsigned char) + sizeof(unsigned char)] = {};

	payload[0] = dyn_idx;
	payload[1] = value;
	return nod_bpf_builder_append(builder, payload, sizeof(payload));
}

static __always_inline int nod_bpf_builder_push_ptrace_addr(struct nod_bpf_event_builder *builder,
							    unsigned long long addr)
{
	return nod_bpf_builder_push_dyn_u64(builder, NOD_PTRACE_IDX_UINT64, addr);
}

static __always_inline int nod_bpf_builder_push_ptrace_data(struct nod_bpf_event_builder *builder,
							    uint16_t request,
							    unsigned long long data_ptr,
							    long ret)
{
	unsigned long long value = data_ptr;

	if(ret < 0) {
		return nod_bpf_builder_push_dyn_u64(builder, NOD_PTRACE_IDX_UINT64, 0);
	}
	switch(request) {
	case NOD_PTRACE_PEEKTEXT:
	case NOD_PTRACE_PEEKDATA:
	case NOD_PTRACE_PEEKUSR:
		if(bpf_probe_read_user(&value, sizeof(value), (const void *)data_ptr) < 0) {
			return -1;
		}
		return nod_bpf_builder_push_dyn_u64(builder, NOD_PTRACE_IDX_UINT64, value);
	case NOD_PTRACE_CONT:
	case NOD_PTRACE_SINGLESTEP:
	case NOD_PTRACE_DETACH:
	case NOD_PTRACE_SYSCALL:
		return nod_bpf_builder_push_dyn_u8(builder, NOD_PTRACE_IDX_SIGTYPE, (unsigned char)data_ptr);
	default:
		return nod_bpf_builder_push_dyn_u64(builder, NOD_PTRACE_IDX_UINT64, value);
	}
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
	return nod_bpf_builder_push_mem(builder, src, len);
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
	unsigned int max_copy;
	unsigned int stored_len;
	long exe_len;
	long args_len;

	if(!builder || !builder->payload || !task) {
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

	max_copy = NOD_BPF_EXEC_EXE_MAX;
	if(max_copy > builder->capacity) {
		max_copy = builder->capacity;
	}
	if(max_copy <= 1) {
		return nod_bpf_seq_push_two_empty(builder);
	}
	exe_len = bpf_probe_read_user_str(builder->payload, max_copy, (const void *)arg_start);
	if(exe_len < 0) {
		return nod_bpf_seq_push_two_empty(builder);
	}
	if(exe_len <= 1) {
		stored_len = 0;
	} else {
		stored_len = (unsigned int)exe_len;
		if(stored_len > max_copy) {
			stored_len = max_copy;
		}
		stored_len--;
	}
	if(nod_bpf_builder_append(builder, builder->payload, stored_len) < 0) {
		return -1;
	}

	exe_end = arg_start + (unsigned long)exe_len;
	if(exe_end >= arg_end) {
		return nod_bpf_seq_push_empty(builder);
	}

	max_copy = NOD_BPF_EXEC_ARGS_MAX;
	if(max_copy > builder->capacity) {
		max_copy = builder->capacity;
	}
	if(max_copy <= 1) {
		return nod_bpf_seq_push_empty(builder);
	}
	args_len = bpf_probe_read_user_str(builder->payload, max_copy, (const void *)exe_end);
	if(args_len < 0) {
		return nod_bpf_seq_push_empty(builder);
	}
	if(args_len <= 1) {
		stored_len = 0;
	} else {
		stored_len = (unsigned int)args_len;
		if(stored_len > max_copy) {
			stored_len = max_copy;
		}
		stored_len--;
	}
	return nod_bpf_builder_append(builder, builder->payload, stored_len);
}

static __noinline int nod_bpf_seq_push_current_env(struct nod_bpf_event_builder *builder)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm;
	unsigned long env_start;
	unsigned long env_end;
	unsigned int max_copy;
	unsigned int stored_len;
	long env_len;

	if(!builder || !builder->payload || !task) {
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
	max_copy = NOD_BPF_EXEC_ENV_MAX;
	if(max_copy > builder->capacity) {
		max_copy = builder->capacity;
	}
	if(max_copy <= 1) {
		return nod_bpf_seq_push_empty(builder);
	}
	env_len = bpf_probe_read_user_str(builder->payload, max_copy, (const void *)env_start);
	if(env_len < 0) {
		return nod_bpf_seq_push_empty(builder);
	}
	if(env_len <= 1) {
		stored_len = 0;
	} else {
		stored_len = (unsigned int)env_len;
		if(stored_len > max_copy) {
			stored_len = max_copy;
		}
		stored_len--;
	}
	return nod_bpf_builder_append(builder, builder->payload, stored_len);
}

static __always_inline bool nod_bpf_execve_has_filename(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_EXECVE_8 ||
	       event_type == NODE_SYSCALL_EXECVE_18 ||
	       event_type == NODE_SYSCALL_EXECVE_19;
}

static __always_inline bool nod_bpf_execve_has_comm(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_EXECVE_8 ||
	       event_type == NODE_SYSCALL_EXECVE_15 ||
	       event_type == NODE_SYSCALL_EXECVE_16 ||
	       event_type == NODE_SYSCALL_EXECVE_17 ||
	       event_type == NODE_SYSCALL_EXECVE_18 ||
	       event_type == NODE_SYSCALL_EXECVE_19;
}

static __always_inline bool nod_bpf_execve_has_cgroups(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_EXECVE_16 ||
	       event_type == NODE_SYSCALL_EXECVE_17 ||
	       event_type == NODE_SYSCALL_EXECVE_18 ||
	       event_type == NODE_SYSCALL_EXECVE_19;
}

static __always_inline bool nod_bpf_execve_has_tty(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_EXECVE_8 ||
	       event_type == NODE_SYSCALL_EXECVE_17 ||
	       event_type == NODE_SYSCALL_EXECVE_18 ||
	       event_type == NODE_SYSCALL_EXECVE_19;
}

static __always_inline bool nod_bpf_execve_has_pgid_loginuid(unsigned short event_type)
{
	return event_type == NODE_SYSCALL_EXECVE_8 ||
	       event_type == NODE_SYSCALL_EXECVE_19;
}

static __always_inline int nod_bpf_emit_exec_event_legacy(struct nod_bpf_event_builder *builder,
							  struct nod_bpf_exec_args *args,
							  long ret,
							  uint32_t tid,
							  uint32_t pid,
							  uint64_t fdlimit,
							  uint64_t pgft_maj,
							  uint64_t pgft_min,
							  uint32_t vm_size,
							  uint32_t vm_rss)
{
	char comm[NOD_BPF_COMM_LEN] = {};

	if(nod_bpf_execve_has_filename(args->event_type) &&
	   nod_bpf_seq_push_kernel(builder, args->pathname, args->pathname_len) < 0) {
		return -1;
	}
	if(nod_bpf_builder_push_s64(builder, ret) < 0 ||
	   nod_bpf_seq_push_current_exe_args(builder) < 0 ||
	   nod_bpf_builder_push_u32(builder, tid) < 0 ||
	   nod_bpf_builder_push_u32(builder, pid) < 0 ||
	   nod_bpf_builder_push_u32(builder, args->ppid) < 0 ||
	   nod_bpf_seq_push_empty(builder) < 0 ||
	   nod_bpf_builder_push_u64(builder, fdlimit) < 0 ||
	   nod_bpf_builder_push_u64(builder, pgft_maj) < 0 ||
	   nod_bpf_builder_push_u64(builder, pgft_min) < 0 ||
	   nod_bpf_builder_push_u32(builder, vm_size) < 0 ||
	   nod_bpf_builder_push_u32(builder, vm_rss) < 0 ||
	   nod_bpf_builder_push_u32(builder, 0) < 0) {
		return -1;
	}
	if(nod_bpf_execve_has_comm(args->event_type)) {
		__builtin_memcpy(comm, args->comm, sizeof(comm));
		if(nod_bpf_builder_push_mem(builder, comm, sizeof(comm)) < 0) {
			return -1;
		}
	}
	if(nod_bpf_execve_has_cgroups(args->event_type) &&
	   nod_bpf_seq_push_empty(builder) < 0) {
		return -1;
	}
	if(nod_bpf_seq_push_current_env(builder) < 0) {
		return -1;
	}
	if(nod_bpf_execve_has_tty(args->event_type) &&
	   nod_bpf_builder_push_s32(builder, 0) < 0) {
		return -1;
	}
	if(nod_bpf_execve_has_pgid_loginuid(args->event_type) &&
	   (nod_bpf_builder_push_u32(builder, 0) < 0 ||
	    nod_bpf_builder_push_s32(builder, -1) < 0)) {
		return -1;
	}
	if(args->event_type == NODE_SYSCALL_EXECVE_19 &&
	   nod_bpf_builder_push_u32(builder, 0) < 0) {
		return -1;
	}
	return 0;
}

static __always_inline int nod_bpf_emit_execveat_event(struct nod_bpf_event_builder *builder,
						       struct nod_bpf_exec_args *args,
						       long ret,
						       uint32_t tid,
						       uint32_t pid,
						       uint64_t fdlimit,
						       uint64_t pgft_maj,
						       uint64_t pgft_min,
						       uint32_t vm_size,
						       uint32_t vm_rss)
{
	char comm[NOD_BPF_COMM_LEN] = {};

	if(nod_bpf_builder_push_s64(builder, args->dirfd) < 0 ||
	   nod_bpf_seq_push_kernel(builder, args->pathname, args->pathname_len) < 0 ||
	   nod_bpf_builder_push_u32(builder, args->flags) < 0 ||
	   nod_bpf_builder_push_s64(builder, ret) < 0 ||
	   nod_bpf_seq_push_current_exe_args(builder) < 0 ||
	   nod_bpf_builder_push_u32(builder, tid) < 0 ||
	   nod_bpf_builder_push_u32(builder, pid) < 0 ||
	   nod_bpf_builder_push_u32(builder, args->ppid) < 0 ||
	   nod_bpf_seq_push_empty(builder) < 0 ||
	   nod_bpf_builder_push_u64(builder, fdlimit) < 0 ||
	   nod_bpf_builder_push_u64(builder, pgft_maj) < 0 ||
	   nod_bpf_builder_push_u64(builder, pgft_min) < 0 ||
	   nod_bpf_builder_push_u32(builder, vm_size) < 0 ||
	   nod_bpf_builder_push_u32(builder, vm_rss) < 0 ||
	   nod_bpf_builder_push_u32(builder, 0) < 0) {
		return -1;
	}
	__builtin_memcpy(comm, args->comm, sizeof(comm));
	if(nod_bpf_builder_push_mem(builder, comm, sizeof(comm)) < 0 ||
	   nod_bpf_seq_push_empty(builder) < 0 ||
	   nod_bpf_seq_push_current_env(builder) < 0 ||
	   nod_bpf_builder_push_s32(builder, 0) < 0 ||
	   nod_bpf_builder_push_u32(builder, 0) < 0 ||
	   nod_bpf_builder_push_s32(builder, -1) < 0 ||
	   nod_bpf_builder_push_u32(builder, 0) < 0) {
		return -1;
	}
	return 0;
}

static __always_inline int nod_bpf_emit_exec_event(long ret)
{
	struct nod_bpf_exec_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	uint32_t pid = nod_bpf_pid();
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct mm_struct *mm = NULL;
	uint64_t fdlimit = nod_bpf_current_fdlimit();
	uint64_t pgft_maj = 0;
	uint64_t pgft_min = 0;
	uint32_t vm_size = 0;
	uint32_t vm_rss = 0;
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

	if(task) {
		mm = BPF_CORE_READ(task, mm);
		pgft_maj = (uint64_t)BPF_CORE_READ(task, maj_flt);
		pgft_min = (uint64_t)BPF_CORE_READ(task, min_flt);
		vm_size = nod_bpf_clamp_u64_to_u32(nod_bpf_mm_vm_size_kb(mm));
	}
	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_EXECVEAT) {
		if(nod_bpf_emit_execveat_event(&builder,
					       args,
					       ret,
					       tid,
					       pid,
					       fdlimit,
					       pgft_maj,
					       pgft_min,
					       vm_size,
					       vm_rss) < 0) {
			goto abort;
		}
	} else {
		if(nod_bpf_emit_exec_event_legacy(&builder,
						  args,
						  ret,
						  tid,
						  pid,
						  fdlimit,
						  pgft_maj,
						  pgft_min,
						  vm_size,
						  vm_rss) < 0) {
			goto abort;
		}
	}
	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}
	rc = 0;
	goto out;

abort:
	nod_bpf_builder_abort(&builder);
	nod_bpf_count_dropped();

out:
	bpf_map_delete_elem(&inflight_exec, &tid);
	return rc;
}

static __always_inline int nod_bpf_emit_exit_event(unsigned short event_type, long code)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	int rc = -1;

	if(!nod_bpf_thread_budget_allow_event(event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}
	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}

	if(nod_bpf_builder_push_s32(&builder, (int)code) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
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

	args->event_type = event_type;
	args->flags = flags;
	return 0;
}

static __always_inline int nod_bpf_emit_clone_event(unsigned short event_type,
						    struct nod_bpf_sys_exit_args *ctx)
{
	struct nod_bpf_clone_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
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

	if(bpf_get_current_comm(&comm, sizeof(comm)) < 0) {
		comm[0] = '\0';
	}

	flags = args->flags;
	if(ret > 0) {
		flags |= NOD_BPF_CL_CHILD_IN_PIDNS;
	}

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_seq_push_current_exe_args(&builder) < 0 ||
	   nod_bpf_builder_push_u32(&builder, tid) < 0 ||
	   nod_bpf_builder_push_u32(&builder, pid) < 0 ||
	   nod_bpf_builder_push_u32(&builder, ppid) < 0 ||
	   nod_bpf_seq_push_empty(&builder) < 0 ||
	   nod_bpf_builder_push_s64(&builder, (long long)fdlimit) < 0 ||
	   nod_bpf_builder_push_u64(&builder, pgft_maj) < 0 ||
	   nod_bpf_builder_push_u64(&builder, pgft_min) < 0 ||
	   nod_bpf_builder_push_u32(&builder, vm_size) < 0 ||
	   nod_bpf_builder_push_u32(&builder, vm_rss) < 0 ||
	   nod_bpf_builder_push_u32(&builder, 0) < 0 ||
	   nod_bpf_builder_push_mem(&builder, comm, NOD_BPF_COMM_LEN) < 0) {
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_CLONE_20 ||
	   args->event_type == NODE_SYSCALL_FORK_20 ||
	   args->event_type == NODE_SYSCALL_VFORK_20 ||
	   args->event_type == NODE_SYSCALL_CLONE3) {
		if(nod_bpf_seq_push_empty(&builder) < 0) {
			goto out;
		}
	}
	if(nod_bpf_builder_push_u64(&builder, flags) < 0 ||
	   nod_bpf_builder_push_u32(&builder, uid) < 0 ||
	   nod_bpf_builder_push_u32(&builder, gid) < 0) {
		goto out;
	}
	if(args->event_type == NODE_SYSCALL_CLONE_11 ||
	   args->event_type == NODE_SYSCALL_FORK ||
	   args->event_type == NODE_SYSCALL_VFORK ||
	   args->event_type == NODE_SYSCALL_CLONE_20 ||
	   args->event_type == NODE_SYSCALL_FORK_20 ||
	   args->event_type == NODE_SYSCALL_VFORK_20 ||
	   args->event_type == NODE_SYSCALL_CLONE3) {
		if(nod_bpf_builder_push_u32(&builder, tid) < 0 ||
		   nod_bpf_builder_push_u32(&builder, pid) < 0) {
			goto out;
		}
	}
	if(nod_bpf_builder_emit(&builder) < 0) {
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
	if(!scratch ||
	   nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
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


static __always_inline int nod_bpf_store_syscall_event_args(unsigned short event_type,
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
	case NODE_SYSCALL_MPROTECT:
		args.ptr0 = (unsigned long long)ctx->args[0];
		args.ptr1 = (unsigned long long)ctx->args[1];
		args.arg0 = (unsigned int)ctx->args[2];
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

static __noinline int nod_bpf_emit_syscall_event(long ret)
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
		     args->event_type != NODE_SYSCALL_SYMLINK &&
		     args->event_type != NODE_SYSCALL_READLINK &&
		     args->event_type != NODE_SYSCALL_FCHOWNAT &&
		     args->event_type != NODE_SYSCALL_RENAMEAT2 &&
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
		     args->event_type != NODE_SYSCALL_SYSLOG &&
		     args->event_type != NODE_SYSCALL_UMOUNT2 &&
		     args->event_type != NODE_SYSCALL_UMOUNT &&
		     args->event_type != NODE_SYSCALL_PTRACE &&
		     args->event_type != NODE_SYSCALL_LSTAT &&
		     args->event_type != NODE_SYSCALL_STAT &&
		     args->event_type != NODE_SYSCALL_STAT64 &&
		     args->event_type != NODE_SYSCALL_LSTAT64 &&
		     args->event_type != NODE_SYSCALL_MPROTECT &&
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
	if(!scratch ||
	   nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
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
		if(nod_bpf_builder_push_timespec_ns(&builder, args->ptr0) < 0 ||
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
		if(nod_bpf_builder_push_s64(&builder, nod_bpf_normalize_dirfd(args->sarg0)) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
		   nod_bpf_builder_push_s64(&builder, nod_bpf_normalize_dirfd(args->sarg1)) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	case NODE_SYSCALL_RENAMEAT2:
		if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_s64(&builder, nod_bpf_normalize_dirfd(args->sarg0)) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, nod_bpf_normalize_dirfd(args->sarg1)) < 0 ||
		   nod_bpf_builder_push_user_str(&builder, (const char *)args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0) {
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
	{
		uint16_t request = nod_bpf_ptrace_request_to_nod(args->arg0);
		unsigned long long addr = ret < 0 ? 0 : args->ptr0;

		if(nod_bpf_builder_push_u16(&builder, request) < 0 ||
		   nod_bpf_builder_push_s64(&builder, args->sarg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_ptrace_addr(&builder, addr) < 0 ||
		   nod_bpf_builder_push_ptrace_data(&builder, request, args->ptr1, ret) < 0) {
			nod_bpf_count_dropped();
			goto out;
		}
		break;
	}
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
	case NODE_SYSCALL_MPROTECT:
		if(nod_bpf_builder_push_u64(&builder, args->ptr0) < 0 ||
		   nod_bpf_builder_push_u64(&builder, args->ptr1) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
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
	args.arg0 = nod_bpf_rlimit_resource_to_nod(ctx->args[0]);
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
	args.arg0 = nod_bpf_rlimit_resource_to_nod(ctx->args[1]);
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

/* ---- socket fillers ---- */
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

static __always_inline unsigned short nod_bpf_ntohs(unsigned short value)
{
	return (unsigned short)((value >> 8) | (value << 8));
}

static __always_inline struct socket *nod_bpf_socket_from_fd(int fd)
{
	struct file *file = nod_bpf_fget(fd);

	if(!file) {
		return NULL;
	}
	return (struct socket *)BPF_CORE_READ(file, private_data);
}

static __always_inline int nod_bpf_builder_push_socktuple_from_fd(struct nod_bpf_event_builder *builder,
								  int fd,
								  bool inbound)
{
	struct socket *socket;
	struct sock *sk;
	unsigned short family;
	unsigned int len = 0;

	if(!builder || !builder->payload) {
		return -1;
	}

	socket = nod_bpf_socket_from_fd(fd);
	if(!socket) {
		return nod_bpf_builder_append(builder, builder->payload, 0);
	}
	sk = BPF_CORE_READ(socket, sk);
	if(!sk) {
		return nod_bpf_builder_append(builder, builder->payload, 0);
	}
	family = BPF_CORE_READ(sk, __sk_common.skc_family);

	if(family == NOD_BPF_AF_INET) {
		unsigned char af = NOD_BPF_AF_INET;
		unsigned int remote_addr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		unsigned int local_addr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		unsigned short remote_port =
			nod_bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		unsigned short local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
		unsigned int src_addr = inbound ? remote_addr : local_addr;
		unsigned int dst_addr = inbound ? local_addr : remote_addr;
		unsigned short src_port = inbound ? remote_port : local_port;
		unsigned short dst_port = inbound ? local_port : remote_port;

		builder->payload[0] = af;
		__builtin_memcpy(builder->payload + 1, &src_addr, sizeof(src_addr));
		__builtin_memcpy(builder->payload + 5, &src_port, sizeof(src_port));
		__builtin_memcpy(builder->payload + 7, &dst_addr, sizeof(dst_addr));
		__builtin_memcpy(builder->payload + 11, &dst_port, sizeof(dst_port));
		len = 13;
		return nod_bpf_builder_append(builder, builder->payload, len);
	}

	if(family == NOD_BPF_AF_INET6) {
		unsigned char af = NOD_BPF_AF_INET6;
		struct in6_addr remote_addr = {};
		struct in6_addr local_addr = {};
		unsigned short remote_port =
			nod_bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		unsigned short local_port = BPF_CORE_READ(sk, __sk_common.skc_num);

		BPF_CORE_READ_INTO(&remote_addr, sk, __sk_common.skc_v6_daddr);
		BPF_CORE_READ_INTO(&local_addr, sk, __sk_common.skc_v6_rcv_saddr);

		builder->payload[0] = af;
		if(inbound) {
			__builtin_memcpy(builder->payload + 1, &remote_addr, sizeof(remote_addr));
			__builtin_memcpy(builder->payload + 17, &remote_port, sizeof(remote_port));
			__builtin_memcpy(builder->payload + 19, &local_addr, sizeof(local_addr));
			__builtin_memcpy(builder->payload + 35, &local_port, sizeof(local_port));
		} else {
			__builtin_memcpy(builder->payload + 1, &local_addr, sizeof(local_addr));
			__builtin_memcpy(builder->payload + 17, &local_port, sizeof(local_port));
			__builtin_memcpy(builder->payload + 19, &remote_addr, sizeof(remote_addr));
			__builtin_memcpy(builder->payload + 35, &remote_port, sizeof(remote_port));
		}
		len = 37;
		return nod_bpf_builder_append(builder, builder->payload, len);
	}

	if(family == NOD_BPF_AF_UNIX) {
		unsigned char af = NOD_BPF_AF_UNIX;
		struct unix_sock *local = (struct unix_sock *)sk;
		struct sock *peer = BPF_CORE_READ(local, peer);
		struct unix_address *addr = BPF_CORE_READ(local, addr);
		uint64_t local_ptr = (uint64_t)local;
		uint64_t peer_ptr = (uint64_t)peer;
		long path_len = 0;

		builder->payload[0] = af;
		if(inbound) {
			__builtin_memcpy(builder->payload + 1, &local_ptr, sizeof(local_ptr));
			__builtin_memcpy(builder->payload + 9, &peer_ptr, sizeof(peer_ptr));
		} else {
			__builtin_memcpy(builder->payload + 1, &peer_ptr, sizeof(peer_ptr));
			__builtin_memcpy(builder->payload + 9, &local_ptr, sizeof(local_ptr));
		}

		if(addr) {
			path_len = bpf_probe_read_kernel_str(builder->payload + 17,
							    47,
							    BPF_CORE_READ(addr, name[0].sun_path));
		}
		if(path_len <= 0) {
			builder->payload[17] = '\0';
			path_len = 1;
		}
		if(path_len > 47) {
			path_len = 47;
		}
		len = 17 + (unsigned int)path_len;
		return nod_bpf_builder_append(builder, builder->payload, len);
	}

	return nod_bpf_builder_append(builder, builder->payload, 0);
}

static __always_inline void nod_bpf_accept_queue_from_fd(int fd,
							 unsigned int *queuepct,
							 unsigned int *queuelen,
							 unsigned int *queuemax)
{
	struct socket *socket;
	struct sock *sk;
	unsigned int ack_backlog = 0;
	unsigned int max_ack_backlog = 0;

	*queuepct = 0;
	*queuelen = 0;
	*queuemax = 0;

	socket = nod_bpf_socket_from_fd(fd);
	if(!socket) {
		return;
	}
	sk = BPF_CORE_READ(socket, sk);
	if(!sk) {
		return;
	}
	BPF_CORE_READ_INTO(&ack_backlog, sk, sk_ack_backlog);
	BPF_CORE_READ_INTO(&max_ack_backlog, sk, sk_max_ack_backlog);
	*queuelen = ack_backlog;
	*queuemax = max_ack_backlog;
	if(max_ack_backlog) {
		*queuepct = ack_backlog * 100 / max_ack_backlog;
	}
}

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
	args.arg0 = nod_bpf_shutdown_how_to_nod(ctx->args[1]);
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

static __always_inline int nod_bpf_builder_push_netaddr_from_user(struct nod_bpf_event_builder *builder,
								  unsigned long long addr_ptr,
								  int addrlen)
{
	struct nod_bpf_net_sockaddr addr = {};

	nod_bpf_fill_netaddr_from_user(&addr, addr_ptr, addrlen);
	return nod_bpf_builder_append(builder, &addr, sizeof(addr));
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
#ifdef NOD_BPF_HAVE_NODROP_BPF_KFUNC
	int rc;

	(void)scratch;
	if(!nod_bpf_event_begin || !nod_bpf_event_commit || !nod_bpf_event_abort) {
		nod_bpf_count_dropped_not_ready();
		return -1;
	}
	rc = nod_bpf_event_begin(event_type, 0);
	if(rc != 0) {
		nod_bpf_count_dropped_not_ready();
		return -1;
	}
	rc = nod_bpf_event_commit();
	if(rc == 0) {
		nod_bpf_count_emitted();
		return 0;
	}
	nod_bpf_event_abort(event_type);
	if(rc == -NOD_BPF_KFUNC_ENOSPC) {
		nod_bpf_count_dropped_submit_enospc();
	} else {
		nod_bpf_count_dropped_not_ready();
	}
	return -1;
#else
	(void)scratch;
	(void)event_type;
	nod_bpf_count_dropped_not_ready();
	return -1;
#endif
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
	addrlen = nod_bpf_read_socklen_from_user(args->addrlen_ptr);
	if(nod_bpf_builder_push_netaddr_from_user(&builder, args->addr_ptr, addrlen) < 0) {
		goto out;
	}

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

	if(nod_bpf_builder_push_netaddr_from_user(&builder, args->addr_ptr, args->addrlen) < 0) {
		goto out;
	}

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

	addrlen = nod_bpf_read_socklen_from_user(args->addrlen_ptr);
	if(nod_bpf_builder_push_netaddr_from_user(&builder, args->addr_ptr, addrlen) < 0) {
		goto out;
	}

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
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	unsigned int slot_len;
	unsigned int data_len;
	int addrlen = 0;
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

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		goto out;
	}

	if(args->event_type == NODE_SOCKET_SENDTO) {
		data_len = nod_bpf_net_snaplen(ret, args->arg0, slot_len);
		if(nod_bpf_prefer_integrity()) {
			data_len = 0;
		}
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_netaddr_from_user(&builder, args->addr_ptr, args->addrlen) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_mem(&builder, (const void *)args->buf_ptr, data_len) < 0) {
			goto out;
		}
	} else if(args->event_type == NODE_SOCKET_RECVFROM) {
		data_len = nod_bpf_net_snaplen(ret, args->arg0, slot_len);
		if(nod_bpf_prefer_integrity()) {
			data_len = 0;
		}
		addrlen = nod_bpf_read_socklen_from_user(args->addrlen_ptr);
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_mem(&builder, (const void *)args->buf_ptr, data_len) < 0 ||
		   nod_bpf_builder_push_netaddr_from_user(&builder, args->addr_ptr, addrlen) < 0) {
			goto out;
		}
	} else {
		data_len = nod_bpf_net_snaplen(ret, args->arg0, slot_len);
		if(nod_bpf_prefer_integrity()) {
			data_len = 0;
		}
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_mem(&builder, (const void *)args->buf_ptr, data_len) < 0) {
			goto out;
		}
	}

	if(nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_sendmsg_or_recvmsg_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();
	unsigned int slot_len = nod_bpf_data_slot_len();
	unsigned int req_len = 0;
	unsigned int data_len = 0;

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
	if(nod_bpf_prefer_integrity()) {
		data_len = 0;
	}

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		goto out;
	}
	if(args->event_type == NODE_SOCKET_SENDMSG) {
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_u32(&builder, req_len) < 0 ||
		   nod_bpf_builder_push_socktuple_from_fd(&builder, args->fd, false) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_user_mem(&builder, (const void *)args->buf_ptr, data_len) < 0) {
			goto out;
		}
	} else {
		if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
		   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
		   nod_bpf_builder_push_u32(&builder, req_len) < 0 ||
		   nod_bpf_builder_push_user_mem(&builder, (const void *)args->buf_ptr, data_len) < 0 ||
		   nod_bpf_builder_push_socktuple_from_fd(&builder, args->fd, true) < 0) {
			goto out;
		}
	}
	if(nod_bpf_builder_emit(&builder) < 0) {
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
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();
	unsigned int slot_len = nod_bpf_data_slot_len();
	unsigned int optlen = 0;
	unsigned int val_len = 0;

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

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
	   nod_bpf_builder_push_user_mem(&builder, (const void *)args->buf_ptr, val_len) < 0 ||
	   nod_bpf_builder_push_u32(&builder, optlen) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

static __always_inline void nod_bpf_emit_sendmmsg_or_recvmmsg_event(long ret)
{
	struct nod_bpf_scratch *scratch = nod_bpf_get_scratch();
	struct nod_bpf_event_builder builder = {};
	struct nod_bpf_net_args *args;
	uint32_t key = nod_bpf_tid();
	unsigned int slot_len = nod_bpf_data_slot_len();
	unsigned int data_len = 0;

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

	data_len = args->arg2;
	if(data_len > slot_len) {
		data_len = slot_len;
	}
	if(nod_bpf_prefer_integrity()) {
		data_len = 0;
	}

	if(nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		goto out;
	}
	if(nod_bpf_builder_push_s64(&builder, args->fd) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg0) < 0 ||
	   nod_bpf_builder_push_u32(&builder, args->arg1) < 0 ||
	   nod_bpf_builder_push_s64(&builder, ret) < 0 ||
	   nod_bpf_builder_push_user_mem(&builder, (const void *)args->buf_ptr, data_len) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		goto out;
	}

out:
	bpf_map_delete_elem(&inflight_net, &key);
}

#endif
