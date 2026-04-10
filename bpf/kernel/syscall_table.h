#ifndef NODROP_BPF_SYSCALL_TABLE_H_
#define NODROP_BPF_SYSCALL_TABLE_H_

#include <asm/unistd.h>

enum nod_bpf_enter_action {
	NOD_BPF_ENTER_NONE = 0,
	NOD_BPF_ENTER_OPEN,
	NOD_BPF_ENTER_CLOSE,
	NOD_BPF_ENTER_FCNTL,
	NOD_BPF_ENTER_IOCTL,
	NOD_BPF_ENTER_RW,
	NOD_BPF_ENTER_SOCKET,
	NOD_BPF_ENTER_BIND,
	NOD_BPF_ENTER_CONNECT,
	NOD_BPF_ENTER_ACCEPT,
	NOD_BPF_ENTER_SENDTO,
	NOD_BPF_ENTER_RECVFROM,
	NOD_BPF_ENTER_LISTEN,
	NOD_BPF_ENTER_SHUTDOWN,
	NOD_BPF_ENTER_EXEC,
	NOD_BPF_ENTER_CLONE,
	NOD_BPF_ENTER_EXIT,
};

enum nod_bpf_exit_action {
	NOD_BPF_EXIT_NONE = 0,
	NOD_BPF_EXIT_OPEN,
	NOD_BPF_EXIT_CLOSE,
	NOD_BPF_EXIT_FCNTL,
	NOD_BPF_EXIT_IOCTL,
	NOD_BPF_EXIT_RW,
	NOD_BPF_EXIT_SOCKET,
	NOD_BPF_EXIT_BIND_CONNECT,
	NOD_BPF_EXIT_ACCEPT,
	NOD_BPF_EXIT_SEND_RECV,
	NOD_BPF_EXIT_LISTEN,
	NOD_BPF_EXIT_SHUTDOWN,
	NOD_BPF_EXIT_EXEC,
	NOD_BPF_EXIT_CLONE,
};

struct nod_bpf_syscall_dispatch {
	unsigned short event_type;
	unsigned char enter_action;
	unsigned char exit_action;
};

static __always_inline bool nod_bpf_lookup_syscall_dispatch(long syscall_id,
							     struct nod_bpf_syscall_dispatch *out)
{
	if(!out) {
		return false;
	}

	switch(syscall_id) {
#ifdef __NR_openat
	case __NR_openat:
		out->event_type = NODE_SYSCALL_OPENAT_2;
		out->enter_action = NOD_BPF_ENTER_OPEN;
		out->exit_action = NOD_BPF_EXIT_OPEN;
		return true;
#endif
#ifdef __NR_openat2
	case __NR_openat2:
		out->event_type = NODE_SYSCALL_OPENAT2;
		out->enter_action = NOD_BPF_ENTER_OPEN;
		out->exit_action = NOD_BPF_EXIT_OPEN;
		return true;
#endif
#ifdef __NR_read
	case __NR_read:
		out->event_type = NODE_SYSCALL_READ;
		out->enter_action = NOD_BPF_ENTER_RW;
		out->exit_action = NOD_BPF_EXIT_RW;
		return true;
#endif
#ifdef __NR_close
	case __NR_close:
		out->event_type = NODE_SYSCALL_CLOSE;
		out->enter_action = NOD_BPF_ENTER_CLOSE;
		out->exit_action = NOD_BPF_EXIT_CLOSE;
		return true;
#endif
#ifdef __NR_fcntl
	case __NR_fcntl:
		out->event_type = NODE_SYSCALL_FCNTL;
		out->enter_action = NOD_BPF_ENTER_FCNTL;
		out->exit_action = NOD_BPF_EXIT_FCNTL;
		return true;
#endif
#ifdef __NR_fcntl64
	case __NR_fcntl64:
		out->event_type = NODE_SYSCALL_FCNTL;
		out->enter_action = NOD_BPF_ENTER_FCNTL;
		out->exit_action = NOD_BPF_EXIT_FCNTL;
		return true;
#endif
#ifdef __NR_ioctl
	case __NR_ioctl:
		out->event_type = NODE_SYSCALL_IOCTL_3;
		out->enter_action = NOD_BPF_ENTER_IOCTL;
		out->exit_action = NOD_BPF_EXIT_IOCTL;
		return true;
#endif
#ifdef __NR_write
	case __NR_write:
		out->event_type = NODE_SYSCALL_WRITE;
		out->enter_action = NOD_BPF_ENTER_RW;
		out->exit_action = NOD_BPF_EXIT_RW;
		return true;
#endif
#ifdef __NR_pread64
	case __NR_pread64:
		out->event_type = NODE_SYSCALL_PREAD;
		out->enter_action = NOD_BPF_ENTER_RW;
		out->exit_action = NOD_BPF_EXIT_RW;
		return true;
#endif
#ifdef __NR_pwrite64
	case __NR_pwrite64:
		out->event_type = NODE_SYSCALL_PWRITE;
		out->enter_action = NOD_BPF_ENTER_RW;
		out->exit_action = NOD_BPF_EXIT_RW;
		return true;
#endif
#ifdef __NR_socket
	case __NR_socket:
		out->event_type = NODE_SOCKET_SOCKET;
		out->enter_action = NOD_BPF_ENTER_SOCKET;
		out->exit_action = NOD_BPF_EXIT_SOCKET;
		return true;
#endif
#ifdef __NR_bind
	case __NR_bind:
		out->event_type = NODE_SOCKET_BIND;
		out->enter_action = NOD_BPF_ENTER_BIND;
		out->exit_action = NOD_BPF_EXIT_BIND_CONNECT;
		return true;
#endif
#ifdef __NR_connect
	case __NR_connect:
		out->event_type = NODE_SOCKET_CONNECT;
		out->enter_action = NOD_BPF_ENTER_CONNECT;
		out->exit_action = NOD_BPF_EXIT_BIND_CONNECT;
		return true;
#endif
#ifdef __NR_accept
	case __NR_accept:
		out->event_type = NODE_SOCKET_ACCEPT_5;
		out->enter_action = NOD_BPF_ENTER_ACCEPT;
		out->exit_action = NOD_BPF_EXIT_ACCEPT;
		return true;
#endif
#ifdef __NR_accept4
	case __NR_accept4:
		out->event_type = NODE_SOCKET_ACCEPT4_5;
		out->enter_action = NOD_BPF_ENTER_ACCEPT;
		out->exit_action = NOD_BPF_EXIT_ACCEPT;
		return true;
#endif
#ifdef __NR_sendto
	case __NR_sendto:
		out->event_type = NODE_SOCKET_SENDTO;
		out->enter_action = NOD_BPF_ENTER_SENDTO;
		out->exit_action = NOD_BPF_EXIT_SEND_RECV;
		return true;
#endif
#ifdef __NR_listen
	case __NR_listen:
		out->event_type = NODE_SOCKET_LISTEN;
		out->enter_action = NOD_BPF_ENTER_LISTEN;
		out->exit_action = NOD_BPF_EXIT_LISTEN;
		return true;
#endif
#ifdef __NR_recvfrom
	case __NR_recvfrom:
		out->event_type = NODE_SOCKET_RECVFROM;
		out->enter_action = NOD_BPF_ENTER_RECVFROM;
		out->exit_action = NOD_BPF_EXIT_SEND_RECV;
		return true;
#endif
#ifdef __NR_shutdown
	case __NR_shutdown:
		out->event_type = NODE_SOCKET_SHUTDOWN;
		out->enter_action = NOD_BPF_ENTER_SHUTDOWN;
		out->exit_action = NOD_BPF_EXIT_SHUTDOWN;
		return true;
#endif
#ifdef __NR_execve
	case __NR_execve:
		out->event_type = NODE_SYSCALL_EXECVE_19;
		out->enter_action = NOD_BPF_ENTER_EXEC;
		out->exit_action = NOD_BPF_EXIT_EXEC;
		return true;
#endif
#ifdef __NR_execveat
	case __NR_execveat:
		out->event_type = NODE_SYSCALL_EXECVEAT;
		out->enter_action = NOD_BPF_ENTER_EXEC;
		out->exit_action = NOD_BPF_EXIT_EXEC;
		return true;
#endif
#ifdef __NR_clone
	case __NR_clone:
		out->event_type = NODE_SYSCALL_CLONE_20;
		out->enter_action = NOD_BPF_ENTER_CLONE;
		out->exit_action = NOD_BPF_EXIT_CLONE;
		return true;
#endif
#ifdef __NR_fork
	case __NR_fork:
		out->event_type = NODE_SYSCALL_FORK_20;
		out->enter_action = NOD_BPF_ENTER_CLONE;
		out->exit_action = NOD_BPF_EXIT_CLONE;
		return true;
#endif
#ifdef __NR_vfork
	case __NR_vfork:
		out->event_type = NODE_SYSCALL_VFORK_20;
		out->enter_action = NOD_BPF_ENTER_CLONE;
		out->exit_action = NOD_BPF_EXIT_CLONE;
		return true;
#endif
#ifdef __NR_clone3
	case __NR_clone3:
		out->event_type = NODE_SYSCALL_CLONE3;
		out->enter_action = NOD_BPF_ENTER_CLONE;
		out->exit_action = NOD_BPF_EXIT_CLONE;
		return true;
#endif
#ifdef __NR_exit
	case __NR_exit:
		out->event_type = NODE_SYSCALL_EXIT;
		out->enter_action = NOD_BPF_ENTER_EXIT;
		out->exit_action = NOD_BPF_EXIT_NONE;
		return true;
#endif
#ifdef __NR_exit_group
	case __NR_exit_group:
		out->event_type = NODE_SYSCALL_EXIT_GROUP;
		out->enter_action = NOD_BPF_ENTER_EXIT;
		out->exit_action = NOD_BPF_EXIT_NONE;
		return true;
#endif
	default:
		return false;
	}
}

#endif
