/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Bundled NoDrop BPF table snapshot. Do not edit. */
#ifndef NODROP_BPF_TABLES_EVENT_FILLER_TABLE_H_
#define NODROP_BPF_TABLES_EVENT_FILLER_TABLE_H_

#include "../../../include/nodrop_bpf/shared_defs.h"

#include "filler_ids.h"

#define NODROP_BPF_MAX_AUTOFILL_ARGS 8
#define NOD_BPF_AF_ID_RETVAL -1
#define NOD_BPF_AF_ID_USEDEFAULT -2

enum nodrop_bpf_autofill_paramtype {
	NODROP_BPF_APT_REG = 0,
	NODROP_BPF_APT_SOCK = 1,
};

struct nodrop_bpf_autofill_arg {
	short id;
	long long default_val;
};

struct nodrop_bpf_event_filler_row {
	unsigned short filler_id;
	unsigned short n_autofill_args;
	unsigned short paramtype;
	struct nodrop_bpf_autofill_arg autofill_args[NODROP_BPF_MAX_AUTOFILL_ARGS];
};

static const struct nodrop_bpf_event_filler_row nodrop_bpf_event_filler_table[NODE_EVENT_MAX] = {
	[NODE_GENERIC] = {
		.filler_id = NODROP_BPF_FILLER_sys_generic,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_OPEN] = {
		.filler_id = NODROP_BPF_FILLER_sys_open,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_CLOSE] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_READ] = {
		.filler_id = NODROP_BPF_FILLER_sys_read,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 2, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_WRITE] = {
		.filler_id = NODROP_BPF_FILLER_sys_write,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 2, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_BRK_1] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_EXIT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_EXIT_GROUP] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_8] = {
		.filler_id = NODROP_BPF_FILLER_sys_execve,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_CLONE_11] = {
		.filler_id = NODROP_BPF_FILLER_sys_procstart,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_SOCKET] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 4,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = 2, .default_val = 0 },
			[3] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SOCKET_BIND] = {
		.filler_id = NODROP_BPF_FILLER_sys_socket_bind,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SOCKET_CONNECT] = {
		.filler_id = NODROP_BPF_FILLER_sys_connect,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SOCKET_LISTEN] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SOCKET_SEND] = {
		.filler_id = NODROP_BPF_FILLER_sys_send,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_SENDTO] = {
		.filler_id = NODROP_BPF_FILLER_sys_sendto,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_RECV] = {
		.filler_id = NODROP_BPF_FILLER_sys_recv,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 2, .default_val = 0 },
		},
	},
	[NODE_SOCKET_RECVFROM] = {
		.filler_id = NODROP_BPF_FILLER_sys_recvfrom,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 2, .default_val = 0 },
		},
	},
	[NODE_SOCKET_SHUTDOWN] = {
		.filler_id = NODROP_BPF_FILLER_sys_shutdown,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SOCKET_GETSOCKNAME] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_GETPEERNAME] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_SOCKETPAIR] = {
		.filler_id = NODROP_BPF_FILLER_sys_socketpair,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = 2, .default_val = 0 },
		},
	},
	[NODE_SOCKET_SETSOCKOPT] = {
		.filler_id = NODROP_BPF_FILLER_sys_setsockopt,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_GETSOCKOPT] = {
		.filler_id = NODROP_BPF_FILLER_sys_getsockopt,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_SENDMSG] = {
		.filler_id = NODROP_BPF_FILLER_sys_sendmsg,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_SENDMMSG] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_RECVMSG] = {
		.filler_id = NODROP_BPF_FILLER_sys_recvmsg,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_SOCK,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SOCKET_RECVMMSG] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_CREAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_creat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_PIPE] = {
		.filler_id = NODROP_BPF_FILLER_sys_pipe,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_EVENTFD] = {
		.filler_id = NODROP_BPF_FILLER_sys_eventfd,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_FUTEX] = {
		.filler_id = NODROP_BPF_FILLER_sys_futex,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_STAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_LSTAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_FSTAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_STAT64] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_LSTAT64] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_FSTAT64] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_EPOLLWAIT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 2, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_POLL] = {
		.filler_id = NODROP_BPF_FILLER_sys_poll,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_SELECT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_LSEEK] = {
		.filler_id = NODROP_BPF_FILLER_sys_lseek,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_LLSEEK] = {
		.filler_id = NODROP_BPF_FILLER_sys_llseek,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_GETCWD] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_CHDIR] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_FCHDIR] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_UNLINK] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_UNLINKAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_PREAD] = {
		.filler_id = NODROP_BPF_FILLER_sys_pread,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_PWRITE] = {
		.filler_id = NODROP_BPF_FILLER_sys_pwrite,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_READV] = {
		.filler_id = NODROP_BPF_FILLER_sys_readv_preadv,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_WRITEV] = {
		.filler_id = NODROP_BPF_FILLER_sys_writev,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_PREADV] = {
		.filler_id = NODROP_BPF_FILLER_sys_preadv,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_PWRITEV] = {
		.filler_id = NODROP_BPF_FILLER_sys_pwritev,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_DUP] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SIGNALFD] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 4,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_USEDEFAULT, .default_val = 0 },
			[2] = { .id = NOD_BPF_AF_ID_USEDEFAULT, .default_val = 0 },
			[3] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_KILL] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_TKILL] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_TGKILL] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 4,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = 2, .default_val = 0 },
			[3] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_NANOSLEEP] = {
		.filler_id = NODROP_BPF_FILLER_sys_nanosleep,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_TIMERFD_CREATE] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_USEDEFAULT, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_USEDEFAULT, .default_val = 0 },
			[2] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_INOTIFY_INIT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_USEDEFAULT, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_GETRLIMIT] = {
		.filler_id = NODROP_BPF_FILLER_sys_getrlimit_setrlrimit,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_SETRLIMIT] = {
		.filler_id = NODROP_BPF_FILLER_sys_getrlimit_setrlrimit,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_PRLIMIT] = {
		.filler_id = NODROP_BPF_FILLER_sys_prlimit,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_FCNTL] = {
		.filler_id = NODROP_BPF_FILLER_sys_fcntl,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_BRK_4] = {
		.filler_id = NODROP_BPF_FILLER_sys_brk_munmap_mmap,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_MMAP] = {
		.filler_id = NODROP_BPF_FILLER_sys_brk_munmap_mmap,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_MMAP2] = {
		.filler_id = NODROP_BPF_FILLER_sys_brk_munmap_mmap,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_MUNMAP] = {
		.filler_id = NODROP_BPF_FILLER_sys_brk_munmap_mmap,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SPLICE] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 5,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 2, .default_val = 0 },
			[2] = { .id = 4, .default_val = 0 },
			[3] = { .id = 5, .default_val = 0 },
			[4] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_PTRACE] = {
		.filler_id = NODROP_BPF_FILLER_sys_ptrace,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_IOCTL_3] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 4,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = 2, .default_val = 0 },
			[3] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_RENAME] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
			[2] = { .id = 1, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_RENAMEAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_renameat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_SYMLINK] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
			[2] = { .id = 1, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SYMLINKAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_symlinkat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_SENDFILE] = {
		.filler_id = NODROP_BPF_FILLER_sys_sendfile,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_QUOTACTL] = {
		.filler_id = NODROP_BPF_FILLER_sys_quotactl,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_SETRESUID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 4,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = 2, .default_val = 0 },
			[3] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SETRESGID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 4,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = 2, .default_val = 0 },
			[3] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SETUID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SETGID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_GETUID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_GETEUID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_GETGID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_GETEGID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_GETRESUID] = {
		.filler_id = NODROP_BPF_FILLER_sys_getresuid_and_gid,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_GETRESGID] = {
		.filler_id = NODROP_BPF_FILLER_sys_getresuid_and_gid,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_CLONE_20] = {
		.filler_id = NODROP_BPF_FILLER_proc_startupdate,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_FORK_20] = {
		.filler_id = NODROP_BPF_FILLER_proc_startupdate,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_VFORK_20] = {
		.filler_id = NODROP_BPF_FILLER_proc_startupdate,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_GETDENTS] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_GETDENTS64] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SETNS] = {
		.filler_id = NODROP_BPF_FILLER_sys_setns,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_FLOCK] = {
		.filler_id = NODROP_BPF_FILLER_sys_flock,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SOCKET_ACCEPT_5] = {
		.filler_id = NODROP_BPF_FILLER_sys_accept,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SOCKET_ACCEPT4_5] = {
		.filler_id = NODROP_BPF_FILLER_sys_accept4,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_SEMOP] = {
		.filler_id = NODROP_BPF_FILLER_sys_semop,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SEMCTL] = {
		.filler_id = NODROP_BPF_FILLER_sys_semctl,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_PPOLL] = {
		.filler_id = NODROP_BPF_FILLER_sys_ppoll,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_MOUNT] = {
		.filler_id = NODROP_BPF_FILLER_sys_mount,
		.n_autofill_args = 4,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
			[2] = { .id = 1, .default_val = 0 },
			[3] = { .id = 2, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_UMOUNT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 1, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[2] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SEMGET] = {
		.filler_id = NODROP_BPF_FILLER_sys_semget,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_ACCESS] = {
		.filler_id = NODROP_BPF_FILLER_sys_access,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_CHROOT] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SETSID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_MKDIR_2] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_USEDEFAULT, .default_val = 0 },
			[1] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[2] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_RMDIR_2] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_UNSHARE] = {
		.filler_id = NODROP_BPF_FILLER_sys_unshare,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_19] = {
		.filler_id = NODROP_BPF_FILLER_sys_execve,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_SETPGID] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_BPF] = {
		.filler_id = NODROP_BPF_FILLER_sys_bpf,
		.n_autofill_args = 1,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_SECCOMP] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = 0, .default_val = 0 },
			[1] = { .id = 1, .default_val = 0 },
			[2] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_UNLINK_2] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_UNLINKAT_2] = {
		.filler_id = NODROP_BPF_FILLER_sys_unlinkat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_MKDIRAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_mkdirat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_OPENAT_2] = {
		.filler_id = NODROP_BPF_FILLER_sys_openat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_LINK_2] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 3,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
			[2] = { .id = 1, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_LINKAT_2] = {
		.filler_id = NODROP_BPF_FILLER_sys_linkat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_FCHMODAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_fchmodat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_CHMOD] = {
		.filler_id = NODROP_BPF_FILLER_sys_chmod,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_FCHMOD] = {
		.filler_id = NODROP_BPF_FILLER_sys_fchmod,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_RENAMEAT2] = {
		.filler_id = NODROP_BPF_FILLER_sys_renameat2,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_USERFAULTFD] = {
		.filler_id = NODROP_BPF_FILLER_sys_empty,
		.n_autofill_args = 2,
		.paramtype = NODROP_BPF_APT_REG,
		.autofill_args = {
			[0] = { .id = NOD_BPF_AF_ID_RETVAL, .default_val = 0 },
			[1] = { .id = 0, .default_val = 0 },
		},
	},
	[NODE_SYSCALL_OPENAT2] = {
		.filler_id = NODROP_BPF_FILLER_sys_openat2,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_MPROTECT] = {
		.filler_id = NODROP_BPF_FILLER_sys_mprotect,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_EXECVEAT] = {
		.filler_id = NODROP_BPF_FILLER_sys_execveat,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_COPY_FILE_RANGE] = {
		.filler_id = NODROP_BPF_FILLER_sys_copy_file_range,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
	[NODE_SYSCALL_CLONE3] = {
		.filler_id = NODROP_BPF_FILLER_proc_startupdate,
		.n_autofill_args = 0,
		.paramtype = NODROP_BPF_APT_REG,
	},
};

#endif
