/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Bundled NoDrop BPF table snapshot. Do not edit. */
#ifndef NODROP_BPF_TABLES_EVENT_SCHEMA_H_
#define NODROP_BPF_TABLES_EVENT_SCHEMA_H_

#include "../../../include/nodrop_bpf/shared_defs.h"

#define NODROP_BPF_MAX_EVENT_PARAMS 32

struct nodrop_bpf_param_schema {
	unsigned char type;
	unsigned char fmt;
	unsigned char ninfo;
};

struct nodrop_bpf_event_schema {
	unsigned char nparams;
	struct nodrop_bpf_param_schema params[NODROP_BPF_MAX_EVENT_PARAMS];
};

static const struct nodrop_bpf_event_schema nodrop_bpf_event_schema[NODE_EVENT_MAX] = {
	[NODE_GENERIC] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_SYSCALLID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_ACCEPT] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_SOCKTUPLE, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_UINT8, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_ACCEPT4_5] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_INT32, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_SOCKTUPLE, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_UINT8, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_ACCEPT_5] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_SOCKTUPLE, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_UINT8, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_BIND] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_SOCKADDR, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_CONNECT] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_SOCKTUPLE, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_GETPEERNAME] = {
		.nparams = 0,
	},
	[NODE_SOCKET_GETSOCKNAME] = {
		.nparams = 0,
	},
	[NODE_SOCKET_GETSOCKOPT] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_DYN, .fmt = PF_DEC, .ninfo = NOD_SOCKOPT_IDX_MAX },
			[5] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_LISTEN] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_RECV] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_RECVFROM] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[4] = { .type = PT_SOCKTUPLE, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_RECVMMSG] = {
		.nparams = 0,
	},
	[NODE_SOCKET_RECVMSG] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[4] = { .type = PT_SOCKTUPLE, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_SEND] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_SENDMMSG] = {
		.nparams = 0,
	},
	[NODE_SOCKET_SENDMSG] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_SOCKTUPLE, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_SENDTO] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_SOCKTUPLE, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_SETSOCKOPT] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_DYN, .fmt = PF_DEC, .ninfo = NOD_SOCKOPT_IDX_MAX },
			[5] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_SHUTDOWN] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FLAGS8, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_SOCKET] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FLAGS32, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SOCKET_SOCKETPAIR] = {
		.nparams = 8,
		.params = {
			[0] = { .type = PT_FLAGS32, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[7] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_ACCESS] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_BPF] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_DYN, .fmt = PF_DEC, .ninfo = NOD_BPF_IDX_MAX },
		},
	},
	[NODE_SYSCALL_BRK_1] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_BRK_4] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CHDIR] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CHMOD] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_MODE, .fmt = PF_OCT, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CHROOT] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CLONE3] = {
		.nparams = 20,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[19] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CLONE_11] = {
		.nparams = 19,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[15] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CLONE_17] = {
		.nparams = 17,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[15] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CLONE_20] = {
		.nparams = 20,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[19] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CLOSE] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_COPY_FILE_RANGE] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_CREAT] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_UINT32, .fmt = PF_OCT, .ninfo = 0 },
			[3] = { .type = PT_UINT32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_DUP] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EPOLLWAIT] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EVENTFD] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXECVEAT] = {
		.nparams = 23,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[5] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[6] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[7] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[10] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[14] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[15] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[16] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[17] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[18] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[19] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[20] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[21] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[22] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_14] = {
		.nparams = 14,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_15] = {
		.nparams = 15,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_16] = {
		.nparams = 16,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_17] = {
		.nparams = 17,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[16] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_18] = {
		.nparams = 18,
		.params = {
			[0] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[7] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[14] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[16] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[17] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_19] = {
		.nparams = 21,
		.params = {
			[0] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[7] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[14] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[16] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[17] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[19] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[20] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXECVE_8] = {
		.nparams = 19,
		.params = {
			[0] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[7] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[14] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[16] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXIT] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_EXIT_GROUP] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FCHDIR] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FCHMOD] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_MODE, .fmt = PF_OCT, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FCHMODAT] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_MODE, .fmt = PF_OCT, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FCNTL] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FLOCK] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FORK] = {
		.nparams = 19,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[15] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FORK_17] = {
		.nparams = 17,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[15] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FORK_20] = {
		.nparams = 20,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[19] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FSTAT] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FSTAT64] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_FUTEX] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_FLAGS16, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETCWD] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETDENTS] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETDENTS64] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETEGID] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETEUID] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETGID] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETRESGID] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETRESUID] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETRLIMIT] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_GETUID] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_INOTIFY_INIT] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FLAGS8, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_IOCTL_3] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_KILL] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_SIGTYPE, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_LINK] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_LINKAT] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[4] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_LINKAT_2] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[5] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_LINK_2] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_LLSEEK] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_LSEEK] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_LSTAT] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_LSTAT64] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_MKDIR] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_MKDIRAT] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_UINT32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_MKDIR_2] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_UINT32, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_MMAP] = {
		.nparams = 10,
		.params = {
			[0] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[4] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[7] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_MMAP2] = {
		.nparams = 10,
		.params = {
			[0] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[4] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[7] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_MOUNT] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[4] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_MPROTECT] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_MUNMAP] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_NANOSLEEP] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_RELTIME, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_OPEN] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_UINT32, .fmt = PF_OCT, .ninfo = 0 },
			[4] = { .type = PT_UINT32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_OPENAT] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_UINT32, .fmt = PF_OCT, .ninfo = 0 },
			[4] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_OPENAT2] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[4] = { .type = PT_UINT32, .fmt = PF_OCT, .ninfo = 0 },
			[5] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_OPENAT_2] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[4] = { .type = PT_UINT32, .fmt = PF_OCT, .ninfo = 0 },
			[5] = { .type = PT_UINT32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_PIPE] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_POLL] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FDLIST, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_FDLIST, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_PPOLL] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FDLIST, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_RELTIME, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_SIGSET, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_FDLIST, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_PREAD] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_PREADV] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_PRLIMIT] = {
		.nparams = 7,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_PTRACE] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FLAGS16, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_DYN, .fmt = PF_HEX, .ninfo = NOD_PTRACE_IDX_MAX },
			[4] = { .type = PT_DYN, .fmt = PF_HEX, .ninfo = NOD_PTRACE_IDX_MAX },
		},
	},
	[NODE_SYSCALL_PWRITE] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_PWRITEV] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_QUOTACTL] = {
		.nparams = 18,
		.params = {
			[0] = { .type = PT_FLAGS16, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_RELTIME, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_RELTIME, .fmt = PF_DEC, .ninfo = 0 },
			[14] = { .type = PT_RELTIME, .fmt = PF_DEC, .ninfo = 0 },
			[15] = { .type = PT_RELTIME, .fmt = PF_DEC, .ninfo = 0 },
			[16] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_READ] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_READV] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_RENAME] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_RENAMEAT] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_RENAMEAT2] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[5] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_RMDIR] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_RMDIR_2] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SECCOMP] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT64, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SELECT] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SEMCTL] = {
		.nparams = 5,
		.params = {
			[0] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS16, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SEMGET] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_INT32, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SEMOP] = {
		.nparams = 9,
		.params = {
			[0] = { .type = PT_INT32, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_UINT16, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_INT16, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_FLAGS16, .fmt = PF_HEX, .ninfo = 0 },
			[6] = { .type = PT_UINT16, .fmt = PF_DEC, .ninfo = 0 },
			[7] = { .type = PT_INT16, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_FLAGS16, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SENDFILE] = {
		.nparams = 6,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SETGID] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SETNS] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SETPGID] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SETRESGID] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_GID, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SETRESUID] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SETRLIMIT] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FLAGS8, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SETSID] = {
		.nparams = 1,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SETUID] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_UID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SIGNALFD] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_FLAGS8, .fmt = PF_HEX, .ninfo = 0 },
			[3] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SPLICE] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_STAT] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_STAT64] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SYMLINK] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_SYMLINKAT] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_TGKILL] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_SIGTYPE, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_TIMERFD_CREATE] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_UINT8, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FLAGS8, .fmt = PF_HEX, .ninfo = 0 },
			[2] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_TKILL] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_SIGTYPE, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_UMOUNT] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_UNLINK] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_UNLINKAT] = {
		.nparams = 3,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_UNLINKAT_2] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_FSRELPATH, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_UNLINK_2] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FSPATH, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_UNSHARE] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[1] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_USERFAULTFD] = {
		.nparams = 2,
		.params = {
			[0] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_VFORK] = {
		.nparams = 19,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[15] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_VFORK_17] = {
		.nparams = 17,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[15] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_VFORK_20] = {
		.nparams = 20,
		.params = {
			[0] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[2] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[3] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[4] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[5] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[6] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[7] = { .type = PT_INT64, .fmt = PF_DEC, .ninfo = 0 },
			[8] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[9] = { .type = PT_UINT64, .fmt = PF_DEC, .ninfo = 0 },
			[10] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[11] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[12] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[13] = { .type = PT_CHARBUF, .fmt = PF_NA, .ninfo = 0 },
			[14] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
			[15] = { .type = PT_FLAGS32, .fmt = PF_HEX, .ninfo = 0 },
			[16] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[17] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[18] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
			[19] = { .type = PT_PID, .fmt = PF_DEC, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_WRITE] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
	[NODE_SYSCALL_WRITEV] = {
		.nparams = 4,
		.params = {
			[0] = { .type = PT_FD, .fmt = PF_DEC, .ninfo = 0 },
			[1] = { .type = PT_UINT32, .fmt = PF_DEC, .ninfo = 0 },
			[2] = { .type = PT_ERRNO, .fmt = PF_DEC, .ninfo = 0 },
			[3] = { .type = PT_BYTEBUF, .fmt = PF_NA, .ninfo = 0 },
		},
	},
};

#endif
