#ifndef NODROP_BPF_FILLERS_FS_H_
#define NODROP_BPF_FILLERS_FS_H_

#include "common.h"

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

struct nod_bpf_rw_iovec {
	unsigned long long iov_base;
	unsigned long long iov_len;
};

struct nod_bpf_pollfd {
	int fd;
	short events;
	short revents;
};

struct nod_bpf_timespec64 {
	long long tv_sec;
	long long tv_nsec;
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
	struct nod_bpf_open_args fallback_args = {};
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
		if(nod_bpf_open_legacy_args_from_exit(&fallback_args, event_type, ctx) != 0) {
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
	struct nod_bpf_open_args fallback_args = {};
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
		if(nod_bpf_open_args_from_exit(&fallback_args, event_type, ctx) != 0) {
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
	struct nod_bpf_rw_args fallback_args = {};
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();
	unsigned int req_len = 0;
	unsigned int copy_len = 0;
	unsigned int slot_len;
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
		if(nod_bpf_rw_args_from_exit(&fallback_args, event_type, ctx) != 0) {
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

#endif
