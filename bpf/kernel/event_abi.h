#ifndef NODROP_BPF_EVENT_ABI_H_
#define NODROP_BPF_EVENT_ABI_H_

#include "../common/shared_defs.h"

static __always_inline unsigned int nod_bpf_event_nparams(unsigned short event_type)
{
			switch(event_type) {
			case NODE_GENERIC:
				return 1;
			case NODE_SYSCALL_CLOSE:
				return 2;
			case NODE_SYSCALL_EXIT:
			case NODE_SYSCALL_EXIT_GROUP:
				return 1;
		case NODE_SOCKET_SOCKET:
			return 4;
			case NODE_SOCKET_BIND:
			case NODE_SOCKET_CONNECT:
				return 3;
			case NODE_SOCKET_LISTEN:
			case NODE_SOCKET_SHUTDOWN:
				return 3;
		case NODE_SYSCALL_FCNTL:
			return 3;
		case NODE_SYSCALL_IOCTL_3:
			return 4;
		case NODE_SOCKET_ACCEPT_5:
			return 5;
		case NODE_SOCKET_ACCEPT4_5:
			return 6;
		case NODE_SOCKET_SENDTO:
		case NODE_SOCKET_RECVFROM:
			return 5;
		case NODE_SYSCALL_READ:
		case NODE_SYSCALL_WRITE:
			return 4;
		case NODE_SYSCALL_PREAD:
		case NODE_SYSCALL_PWRITE:
			return 5;
		case NODE_SYSCALL_CLONE_20:
		case NODE_SYSCALL_FORK_20:
		case NODE_SYSCALL_VFORK_20:
		case NODE_SYSCALL_CLONE3:
			return 20;
		case NODE_SYSCALL_EXECVE_19:
			return 19;
		case NODE_SYSCALL_EXECVEAT:
			return 23;
		case NODE_SYSCALL_OPENAT_2:
		case NODE_SYSCALL_OPENAT2:
			return 6;
	default:
		return 0;
	}
}

#endif
