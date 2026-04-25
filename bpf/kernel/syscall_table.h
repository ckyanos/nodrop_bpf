#ifndef NODROP_BPF_SYSCALL_TABLE_H_
#define NODROP_BPF_SYSCALL_TABLE_H_

#ifdef __TARGET_ARCH_x86
#include <asm/unistd_64.h>
#else
#include <asm/unistd.h>
#endif

enum nod_bpf_enter_action {
	NOD_BPF_ENTER_NONE = 0,
	NOD_BPF_ENTER_OPEN,
	NOD_BPF_ENTER_CLOSE,
	NOD_BPF_ENTER_FCNTL,
	NOD_BPF_ENTER_IOCTL,
	NOD_BPF_ENTER_DUP,
	NOD_BPF_ENTER_LSEEK,
	NOD_BPF_ENTER_EPOLLWAIT,
	NOD_BPF_ENTER_POLL,
	NOD_BPF_ENTER_PPOLL,
	NOD_BPF_ENTER_RW,
	NOD_BPF_ENTER_SOCKET,
	NOD_BPF_ENTER_GETNAME,
	NOD_BPF_ENTER_SOCKETPAIR,
	NOD_BPF_ENTER_BIND,
	NOD_BPF_ENTER_CONNECT,
	NOD_BPF_ENTER_ACCEPT,
	NOD_BPF_ENTER_SENDTO,
	NOD_BPF_ENTER_RECVFROM,
	NOD_BPF_ENTER_SEND,
	NOD_BPF_ENTER_RECV,
	NOD_BPF_ENTER_SENDMSG,
	NOD_BPF_ENTER_RECVMSG,
	NOD_BPF_ENTER_SETSOCKOPT,
	NOD_BPF_ENTER_GETSOCKOPT,
	NOD_BPF_ENTER_SENDMMSG,
	NOD_BPF_ENTER_RECVMMSG,
	NOD_BPF_ENTER_LISTEN,
	NOD_BPF_ENTER_SHUTDOWN,
	NOD_BPF_ENTER_EXEC,
	NOD_BPF_ENTER_CLONE,
	NOD_BPF_ENTER_FSTAT,
	NOD_BPF_ENTER_GETCWD,
	NOD_BPF_ENTER_CHDIR,
	NOD_BPF_ENTER_FCHDIR,
	NOD_BPF_ENTER_FLOCK,
	NOD_BPF_ENTER_SIGNAL,
	NOD_BPF_ENTER_GET_IDS,
	NOD_BPF_ENTER_GETRES_IDS,
	NOD_BPF_ENTER_GETDENTS,
	NOD_BPF_ENTER_CHMOD,
	NOD_BPF_ENTER_MKDIR,
	NOD_BPF_ENTER_LINK,
	NOD_BPF_ENTER_UNLINK,
	NOD_BPF_ENTER_SET_IDS,
	NOD_BPF_ENTER_SETRES_IDS,
	NOD_BPF_ENTER_SETPGID,
	NOD_BPF_ENTER_SETNS,
	NOD_BPF_ENTER_UNSHARE,
	NOD_BPF_ENTER_PIPE,
	NOD_BPF_ENTER_EVENTFD,
	NOD_BPF_ENTER_SIGNALFD,
	NOD_BPF_ENTER_TIMERFD,
	NOD_BPF_ENTER_FUTEX,
	NOD_BPF_ENTER_RLIMIT,
	NOD_BPF_ENTER_PRLIMIT,
	NOD_BPF_ENTER_PROC_MISC,
	NOD_BPF_ENTER_EXIT,
};

enum nod_bpf_exit_action {
	NOD_BPF_EXIT_NONE = 0,
	NOD_BPF_EXIT_OPEN,
	NOD_BPF_EXIT_CLOSE,
	NOD_BPF_EXIT_FCNTL,
	NOD_BPF_EXIT_IOCTL,
	NOD_BPF_EXIT_DUP,
	NOD_BPF_EXIT_LSEEK,
	NOD_BPF_EXIT_EPOLLWAIT,
	NOD_BPF_EXIT_POLL,
	NOD_BPF_EXIT_PPOLL,
	NOD_BPF_EXIT_RW,
	NOD_BPF_EXIT_SOCKET,
	NOD_BPF_EXIT_GETNAME,
	NOD_BPF_EXIT_SOCKETPAIR,
	NOD_BPF_EXIT_BIND_CONNECT,
	NOD_BPF_EXIT_ACCEPT,
	NOD_BPF_EXIT_SEND_RECV,
	NOD_BPF_EXIT_SENDMSG_RECVMSG,
	NOD_BPF_EXIT_SOCKOPT,
	NOD_BPF_EXIT_SENDMMSG_RECVMMSG,
	NOD_BPF_EXIT_LISTEN,
	NOD_BPF_EXIT_SHUTDOWN,
	NOD_BPF_EXIT_EXEC,
	NOD_BPF_EXIT_CLONE,
	NOD_BPF_EXIT_FSTAT,
	NOD_BPF_EXIT_GETCWD,
	NOD_BPF_EXIT_CHDIR,
	NOD_BPF_EXIT_FCHDIR,
	NOD_BPF_EXIT_FLOCK,
	NOD_BPF_EXIT_SIGNAL,
	NOD_BPF_EXIT_GET_IDS,
	NOD_BPF_EXIT_GETRES_IDS,
	NOD_BPF_EXIT_GETDENTS,
	NOD_BPF_EXIT_CHMOD,
	NOD_BPF_EXIT_MKDIR,
	NOD_BPF_EXIT_LINK,
	NOD_BPF_EXIT_UNLINK,
	NOD_BPF_EXIT_SET_IDS,
	NOD_BPF_EXIT_SETRES_IDS,
	NOD_BPF_EXIT_SETPGID,
	NOD_BPF_EXIT_SETNS,
	NOD_BPF_EXIT_UNSHARE,
	NOD_BPF_EXIT_PIPE,
	NOD_BPF_EXIT_EVENTFD,
	NOD_BPF_EXIT_SIGNALFD,
	NOD_BPF_EXIT_TIMERFD,
	NOD_BPF_EXIT_FUTEX,
	NOD_BPF_EXIT_RLIMIT,
	NOD_BPF_EXIT_PRLIMIT,
	NOD_BPF_EXIT_PROC_MISC,
};

struct nod_bpf_syscall_dispatch {
	unsigned short event_type;
	unsigned char enter_action;
	unsigned char exit_action;
};

static __always_inline bool nod_bpf_lookup_syscall_dispatch(long syscall_id,
							     struct nod_bpf_syscall_dispatch *out)
{
	long sid = syscall_id;

	if(!out) {
		return false;
	}

#ifdef __X32_SYSCALL_BIT
	if(sid & __X32_SYSCALL_BIT) {
		sid &= ~__X32_SYSCALL_BIT;
	}
#endif

	switch(sid) {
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
#ifdef __NR_dup
	case __NR_dup:
		out->event_type = NODE_SYSCALL_DUP;
		out->enter_action = NOD_BPF_ENTER_DUP;
		out->exit_action = NOD_BPF_EXIT_DUP;
		return true;
#endif
#ifdef __NR_dup2
	case __NR_dup2:
		out->event_type = NODE_SYSCALL_DUP;
		out->enter_action = NOD_BPF_ENTER_DUP;
		out->exit_action = NOD_BPF_EXIT_DUP;
		return true;
#endif
#ifdef __NR_dup3
	case __NR_dup3:
		out->event_type = NODE_SYSCALL_DUP;
		out->enter_action = NOD_BPF_ENTER_DUP;
		out->exit_action = NOD_BPF_EXIT_DUP;
		return true;
#endif
#ifdef __NR_lseek
	case __NR_lseek:
		out->event_type = NODE_SYSCALL_LSEEK;
		out->enter_action = NOD_BPF_ENTER_LSEEK;
		out->exit_action = NOD_BPF_EXIT_LSEEK;
		return true;
#endif
#ifdef __NR_llseek
	case __NR_llseek:
		out->event_type = NODE_SYSCALL_LLSEEK;
		out->enter_action = NOD_BPF_ENTER_LSEEK;
		out->exit_action = NOD_BPF_EXIT_LSEEK;
		return true;
#endif
#ifdef __NR_epoll_wait
	case __NR_epoll_wait:
		out->event_type = NODE_SYSCALL_EPOLLWAIT;
		out->enter_action = NOD_BPF_ENTER_EPOLLWAIT;
		out->exit_action = NOD_BPF_EXIT_EPOLLWAIT;
		return true;
#endif
#ifdef __NR_poll
	case __NR_poll:
		out->event_type = NODE_SYSCALL_POLL;
		out->enter_action = NOD_BPF_ENTER_POLL;
		out->exit_action = NOD_BPF_EXIT_POLL;
		return true;
#endif
#ifdef __NR_ppoll
	case __NR_ppoll:
		out->event_type = NODE_SYSCALL_PPOLL;
		out->enter_action = NOD_BPF_ENTER_PPOLL;
		out->exit_action = NOD_BPF_EXIT_PPOLL;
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
#ifdef __NR_getsockname
	case __NR_getsockname:
		out->event_type = NODE_SOCKET_GETSOCKNAME;
		out->enter_action = NOD_BPF_ENTER_GETNAME;
		out->exit_action = NOD_BPF_EXIT_GETNAME;
		return true;
#endif
#ifdef __NR_getpeername
	case __NR_getpeername:
		out->event_type = NODE_SOCKET_GETPEERNAME;
		out->enter_action = NOD_BPF_ENTER_GETNAME;
		out->exit_action = NOD_BPF_EXIT_GETNAME;
		return true;
#endif
#ifdef __NR_socketpair
	case __NR_socketpair:
		out->event_type = NODE_SOCKET_SOCKETPAIR;
		out->enter_action = NOD_BPF_ENTER_SOCKETPAIR;
		out->exit_action = NOD_BPF_EXIT_SOCKETPAIR;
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
#ifdef __NR_send
	case __NR_send:
		out->event_type = NODE_SOCKET_SEND;
		out->enter_action = NOD_BPF_ENTER_SEND;
		out->exit_action = NOD_BPF_EXIT_SEND_RECV;
		return true;
#endif
#ifdef __NR_sendmsg
	case __NR_sendmsg:
		out->event_type = NODE_SOCKET_SENDMSG;
		out->enter_action = NOD_BPF_ENTER_SENDMSG;
		out->exit_action = NOD_BPF_EXIT_SENDMSG_RECVMSG;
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
#ifdef __NR_recv
	case __NR_recv:
		out->event_type = NODE_SOCKET_RECV;
		out->enter_action = NOD_BPF_ENTER_RECV;
		out->exit_action = NOD_BPF_EXIT_SEND_RECV;
		return true;
#endif
#ifdef __NR_recvmsg
	case __NR_recvmsg:
		out->event_type = NODE_SOCKET_RECVMSG;
		out->enter_action = NOD_BPF_ENTER_RECVMSG;
		out->exit_action = NOD_BPF_EXIT_SENDMSG_RECVMSG;
		return true;
#endif
#ifdef __NR_setsockopt
	case __NR_setsockopt:
		out->event_type = NODE_SOCKET_SETSOCKOPT;
		out->enter_action = NOD_BPF_ENTER_SETSOCKOPT;
		out->exit_action = NOD_BPF_EXIT_SOCKOPT;
		return true;
#endif
#ifdef __NR_getsockopt
	case __NR_getsockopt:
		out->event_type = NODE_SOCKET_GETSOCKOPT;
		out->enter_action = NOD_BPF_ENTER_GETSOCKOPT;
		out->exit_action = NOD_BPF_EXIT_SOCKOPT;
		return true;
#endif
#ifdef __NR_sendmmsg
	case __NR_sendmmsg:
		out->event_type = NODE_SOCKET_SENDMMSG;
		out->enter_action = NOD_BPF_ENTER_SENDMMSG;
		out->exit_action = NOD_BPF_EXIT_SENDMMSG_RECVMMSG;
		return true;
#endif
#ifdef __NR_recvmmsg
	case __NR_recvmmsg:
		out->event_type = NODE_SOCKET_RECVMMSG;
		out->enter_action = NOD_BPF_ENTER_RECVMMSG;
		out->exit_action = NOD_BPF_EXIT_SENDMMSG_RECVMMSG;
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
#ifdef __NR_fstat
	case __NR_fstat:
		out->event_type = NODE_SYSCALL_FSTAT;
		out->enter_action = NOD_BPF_ENTER_FSTAT;
		out->exit_action = NOD_BPF_EXIT_FSTAT;
		return true;
#endif
#ifdef __NR_fstat64
	case __NR_fstat64:
		out->event_type = NODE_SYSCALL_FSTAT64;
		out->enter_action = NOD_BPF_ENTER_FSTAT;
		out->exit_action = NOD_BPF_EXIT_FSTAT;
		return true;
#endif
#ifdef __NR_getcwd
	case __NR_getcwd:
		out->event_type = NODE_SYSCALL_GETCWD;
		out->enter_action = NOD_BPF_ENTER_GETCWD;
		out->exit_action = NOD_BPF_EXIT_GETCWD;
		return true;
#endif
#ifdef __NR_chdir
	case __NR_chdir:
		out->event_type = NODE_SYSCALL_CHDIR;
		out->enter_action = NOD_BPF_ENTER_CHDIR;
		out->exit_action = NOD_BPF_EXIT_CHDIR;
		return true;
#endif
#ifdef __NR_fchdir
	case __NR_fchdir:
		out->event_type = NODE_SYSCALL_FCHDIR;
		out->enter_action = NOD_BPF_ENTER_FCHDIR;
		out->exit_action = NOD_BPF_EXIT_FCHDIR;
		return true;
#endif
#ifdef __NR_mkdir
	case __NR_mkdir:
		out->event_type = NODE_SYSCALL_MKDIR_2;
		out->enter_action = NOD_BPF_ENTER_MKDIR;
		out->exit_action = NOD_BPF_EXIT_MKDIR;
		return true;
#endif
#ifdef __NR_mkdirat
	case __NR_mkdirat:
		out->event_type = NODE_SYSCALL_MKDIRAT;
		out->enter_action = NOD_BPF_ENTER_MKDIR;
		out->exit_action = NOD_BPF_EXIT_MKDIR;
		return true;
#endif
#ifdef __NR_link
	case __NR_link:
		out->event_type = NODE_SYSCALL_LINK_2;
		out->enter_action = NOD_BPF_ENTER_LINK;
		out->exit_action = NOD_BPF_EXIT_LINK;
		return true;
#endif
#ifdef __NR_linkat
	case __NR_linkat:
		out->event_type = NODE_SYSCALL_LINKAT_2;
		out->enter_action = NOD_BPF_ENTER_LINK;
		out->exit_action = NOD_BPF_EXIT_LINK;
		return true;
#endif
#ifdef __NR_unlink
	case __NR_unlink:
		out->event_type = NODE_SYSCALL_UNLINK_2;
		out->enter_action = NOD_BPF_ENTER_UNLINK;
		out->exit_action = NOD_BPF_EXIT_UNLINK;
		return true;
#endif
#ifdef __NR_unlinkat
	case __NR_unlinkat:
		out->event_type = NODE_SYSCALL_UNLINKAT_2;
		out->enter_action = NOD_BPF_ENTER_UNLINK;
		out->exit_action = NOD_BPF_EXIT_UNLINK;
		return true;
#endif
#ifdef __NR_flock
	case __NR_flock:
		out->event_type = NODE_SYSCALL_FLOCK;
		out->enter_action = NOD_BPF_ENTER_FLOCK;
		out->exit_action = NOD_BPF_EXIT_FLOCK;
		return true;
#endif
#ifdef __NR_fchmodat
	case __NR_fchmodat:
		out->event_type = NODE_SYSCALL_FCHMODAT;
		out->enter_action = NOD_BPF_ENTER_CHMOD;
		out->exit_action = NOD_BPF_EXIT_CHMOD;
		return true;
#endif
#ifdef __NR_chmod
	case __NR_chmod:
		out->event_type = NODE_SYSCALL_CHMOD;
		out->enter_action = NOD_BPF_ENTER_CHMOD;
		out->exit_action = NOD_BPF_EXIT_CHMOD;
		return true;
#endif
#ifdef __NR_fchmod
	case __NR_fchmod:
		out->event_type = NODE_SYSCALL_FCHMOD;
		out->enter_action = NOD_BPF_ENTER_CHMOD;
		out->exit_action = NOD_BPF_EXIT_CHMOD;
		return true;
#endif
#ifdef __NR_pipe
	case __NR_pipe:
		out->event_type = NODE_SYSCALL_PIPE;
		out->enter_action = NOD_BPF_ENTER_PIPE;
		out->exit_action = NOD_BPF_EXIT_PIPE;
		return true;
#endif
#ifdef __NR_pipe2
	case __NR_pipe2:
		out->event_type = NODE_SYSCALL_PIPE;
		out->enter_action = NOD_BPF_ENTER_PIPE;
		out->exit_action = NOD_BPF_EXIT_PIPE;
		return true;
#endif
#ifdef __NR_eventfd
	case __NR_eventfd:
		out->event_type = NODE_SYSCALL_EVENTFD;
		out->enter_action = NOD_BPF_ENTER_EVENTFD;
		out->exit_action = NOD_BPF_EXIT_EVENTFD;
		return true;
#endif
#ifdef __NR_eventfd2
	case __NR_eventfd2:
		out->event_type = NODE_SYSCALL_EVENTFD;
		out->enter_action = NOD_BPF_ENTER_EVENTFD;
		out->exit_action = NOD_BPF_EXIT_EVENTFD;
		return true;
#endif
#ifdef __NR_timerfd_create
	case __NR_timerfd_create:
		out->event_type = NODE_SYSCALL_TIMERFD_CREATE;
		out->enter_action = NOD_BPF_ENTER_TIMERFD;
		out->exit_action = NOD_BPF_EXIT_TIMERFD;
		return true;
#endif
#ifdef __NR_getrlimit
	case __NR_getrlimit:
		out->event_type = NODE_SYSCALL_GETRLIMIT;
		out->enter_action = NOD_BPF_ENTER_RLIMIT;
		out->exit_action = NOD_BPF_EXIT_RLIMIT;
		return true;
#endif
#ifdef __NR_ugetrlimit
	case __NR_ugetrlimit:
		out->event_type = NODE_SYSCALL_GETRLIMIT;
		out->enter_action = NOD_BPF_ENTER_RLIMIT;
		out->exit_action = NOD_BPF_EXIT_RLIMIT;
		return true;
#endif
#ifdef __NR_setrlimit
	case __NR_setrlimit:
		out->event_type = NODE_SYSCALL_SETRLIMIT;
		out->enter_action = NOD_BPF_ENTER_RLIMIT;
		out->exit_action = NOD_BPF_EXIT_RLIMIT;
		return true;
#endif
#ifdef __NR_prlimit64
	case __NR_prlimit64:
		out->event_type = NODE_SYSCALL_PRLIMIT;
		out->enter_action = NOD_BPF_ENTER_PRLIMIT;
		out->exit_action = NOD_BPF_EXIT_PRLIMIT;
		return true;
#endif
#ifdef __NR_futex
	case __NR_futex:
		out->event_type = NODE_SYSCALL_FUTEX;
		out->enter_action = NOD_BPF_ENTER_FUTEX;
		out->exit_action = NOD_BPF_EXIT_FUTEX;
		return true;
#endif
#ifdef __NR_signalfd
	case __NR_signalfd:
		out->event_type = NODE_SYSCALL_SIGNALFD;
		out->enter_action = NOD_BPF_ENTER_SIGNALFD;
		out->exit_action = NOD_BPF_EXIT_SIGNALFD;
		return true;
#endif
#ifdef __NR_signalfd4
	case __NR_signalfd4:
		out->event_type = NODE_SYSCALL_SIGNALFD;
		out->enter_action = NOD_BPF_ENTER_SIGNALFD;
		out->exit_action = NOD_BPF_EXIT_SIGNALFD;
		return true;
#endif
#ifdef __NR_setresuid
	case __NR_setresuid:
		out->event_type = NODE_SYSCALL_SETRESUID;
		out->enter_action = NOD_BPF_ENTER_SETRES_IDS;
		out->exit_action = NOD_BPF_EXIT_SETRES_IDS;
		return true;
#endif
#ifdef __NR_setresgid
	case __NR_setresgid:
		out->event_type = NODE_SYSCALL_SETRESGID;
		out->enter_action = NOD_BPF_ENTER_SETRES_IDS;
		out->exit_action = NOD_BPF_EXIT_SETRES_IDS;
		return true;
#endif
#ifdef __NR_setuid
	case __NR_setuid:
		out->event_type = NODE_SYSCALL_SETUID;
		out->enter_action = NOD_BPF_ENTER_SET_IDS;
		out->exit_action = NOD_BPF_EXIT_SET_IDS;
		return true;
#endif
#ifdef __NR_setgid
	case __NR_setgid:
		out->event_type = NODE_SYSCALL_SETGID;
		out->enter_action = NOD_BPF_ENTER_SET_IDS;
		out->exit_action = NOD_BPF_EXIT_SET_IDS;
		return true;
#endif
#ifdef __NR_setpgid
	case __NR_setpgid:
		out->event_type = NODE_SYSCALL_SETPGID;
		out->enter_action = NOD_BPF_ENTER_SETPGID;
		out->exit_action = NOD_BPF_EXIT_SETPGID;
		return true;
#endif
#ifdef __NR_setsid
	case __NR_setsid:
		out->event_type = NODE_SYSCALL_SETSID;
		out->enter_action = NOD_BPF_ENTER_NONE;
		out->exit_action = NOD_BPF_EXIT_SETPGID;
		return true;
#endif
#ifdef __NR_setns
	case __NR_setns:
		out->event_type = NODE_SYSCALL_SETNS;
		out->enter_action = NOD_BPF_ENTER_SETNS;
		out->exit_action = NOD_BPF_EXIT_SETNS;
		return true;
#endif
#ifdef __NR_unshare
	case __NR_unshare:
		out->event_type = NODE_SYSCALL_UNSHARE;
		out->enter_action = NOD_BPF_ENTER_UNSHARE;
		out->exit_action = NOD_BPF_EXIT_UNSHARE;
		return true;
#endif
#ifdef __NR_kill
	case __NR_kill:
		out->event_type = NODE_SYSCALL_KILL;
		out->enter_action = NOD_BPF_ENTER_SIGNAL;
		out->exit_action = NOD_BPF_EXIT_SIGNAL;
		return true;
#endif
#ifdef __NR_tkill
	case __NR_tkill:
		out->event_type = NODE_SYSCALL_TKILL;
		out->enter_action = NOD_BPF_ENTER_SIGNAL;
		out->exit_action = NOD_BPF_EXIT_SIGNAL;
		return true;
#endif
#ifdef __NR_tgkill
	case __NR_tgkill:
		out->event_type = NODE_SYSCALL_TGKILL;
		out->enter_action = NOD_BPF_ENTER_SIGNAL;
		out->exit_action = NOD_BPF_EXIT_SIGNAL;
		return true;
#endif
#ifdef __NR_getuid
	case __NR_getuid:
		out->event_type = NODE_SYSCALL_GETUID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_geteuid
	case __NR_geteuid:
		out->event_type = NODE_SYSCALL_GETEUID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_getgid
	case __NR_getgid:
		out->event_type = NODE_SYSCALL_GETGID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_getegid
	case __NR_getegid:
		out->event_type = NODE_SYSCALL_GETEGID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_getpid
	case __NR_getpid:
		out->event_type = NODE_SYSCALL_GETPID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#if !defined(__NR_getpid) || (__NR_getpid != 39)
	case 39:
		out->event_type = NODE_SYSCALL_GETPID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_getppid
	case __NR_getppid:
		out->event_type = NODE_SYSCALL_GETPPID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#if !defined(__NR_getppid) || (__NR_getppid != 110)
	case 110:
		out->event_type = NODE_SYSCALL_GETPPID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_gettid
	case __NR_gettid:
		out->event_type = NODE_SYSCALL_GETTID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#if !defined(__NR_gettid) || (__NR_gettid != 186)
	case 186:
		out->event_type = NODE_SYSCALL_GETTID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_getpgrp
	case __NR_getpgrp:
		out->event_type = NODE_SYSCALL_GETPGRP;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#if !defined(__NR_getpgrp) || (__NR_getpgrp != 111)
	case 111:
		out->event_type = NODE_SYSCALL_GETPGRP;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_getpgid
	case __NR_getpgid:
		out->event_type = NODE_SYSCALL_GETPGID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#if !defined(__NR_getpgid) || (__NR_getpgid != 121)
	case 121:
		out->event_type = NODE_SYSCALL_GETPGID;
		out->enter_action = NOD_BPF_ENTER_GET_IDS;
		out->exit_action = NOD_BPF_EXIT_GET_IDS;
		return true;
#endif
#ifdef __NR_getsid
	case __NR_getsid:
		out->event_type = NODE_SYSCALL_GETSID;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_umask
	case __NR_umask:
		out->event_type = NODE_SYSCALL_UMASK;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_personality
	case __NR_personality:
		out->event_type = NODE_SYSCALL_PERSONALITY;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_getpriority
	case __NR_getpriority:
		out->event_type = NODE_SYSCALL_GETPRIORITY;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_setpriority
	case __NR_setpriority:
		out->event_type = NODE_SYSCALL_SETPRIORITY;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_getrusage
	case __NR_getrusage:
		out->event_type = NODE_SYSCALL_GETRUSAGE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_yield
	case __NR_sched_yield:
		out->event_type = NODE_SYSCALL_SCHED_YIELD;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_times
	case __NR_times:
		out->event_type = NODE_SYSCALL_TIMES;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_uname
	case __NR_uname:
		out->event_type = NODE_SYSCALL_UNAME;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_gettimeofday
	case __NR_gettimeofday:
		out->event_type = NODE_SYSCALL_GETTIMEOFDAY;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_getrandom
	case __NR_getrandom:
		out->event_type = NODE_SYSCALL_GETRANDOM;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_nanosleep
	case __NR_nanosleep:
		out->event_type = NODE_SYSCALL_NANOSLEEP;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_clock_gettime
	case __NR_clock_gettime:
		out->event_type = NODE_SYSCALL_CLOCK_GETTIME;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_clock_getres
	case __NR_clock_getres:
		out->event_type = NODE_SYSCALL_CLOCK_GETRES;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_time
	case __NR_time:
		out->event_type = NODE_SYSCALL_TIME;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_fsync
	case __NR_fsync:
		out->event_type = NODE_SYSCALL_FSYNC;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_fdatasync
	case __NR_fdatasync:
		out->event_type = NODE_SYSCALL_FDATASYNC;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sync
	case __NR_sync:
		out->event_type = NODE_SYSCALL_SYNC;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_syncfs
	case __NR_syncfs:
		out->event_type = NODE_SYSCALL_SYNCFS;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_statfs
	case __NR_statfs:
		out->event_type = NODE_SYSCALL_STATFS;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_fstatfs
	case __NR_fstatfs:
		out->event_type = NODE_SYSCALL_FSTATFS;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_truncate
	case __NR_truncate:
		out->event_type = NODE_SYSCALL_TRUNCATE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_ftruncate
	case __NR_ftruncate:
		out->event_type = NODE_SYSCALL_FTRUNCATE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_fallocate
	case __NR_fallocate:
		out->event_type = NODE_SYSCALL_FALLOCATE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sync_file_range
	case __NR_sync_file_range:
		out->event_type = NODE_SYSCALL_SYNC_FILE_RANGE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_access
	case __NR_access:
		out->event_type = NODE_SYSCALL_ACCESS;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_faccessat
	case __NR_faccessat:
		out->event_type = NODE_SYSCALL_FACCESSAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_chown
	case __NR_chown:
		out->event_type = NODE_SYSCALL_CHOWN;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_fchown
	case __NR_fchown:
		out->event_type = NODE_SYSCALL_FCHOWN;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_lchown
	case __NR_lchown:
		out->event_type = NODE_SYSCALL_LCHOWN;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_mknod
	case __NR_mknod:
		out->event_type = NODE_SYSCALL_MKNOD;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_mknodat
	case __NR_mknodat:
		out->event_type = NODE_SYSCALL_MKNODAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_utime
	case __NR_utime:
		out->event_type = NODE_SYSCALL_UTIME;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_utimes
	case __NR_utimes:
		out->event_type = NODE_SYSCALL_UTIMES;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_utimensat
	case __NR_utimensat:
		out->event_type = NODE_SYSCALL_UTIMENSAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_rename
	case __NR_rename:
		out->event_type = NODE_SYSCALL_RENAME;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_renameat
	case __NR_renameat:
		out->event_type = NODE_SYSCALL_RENAMEAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_symlink
	case __NR_symlink:
		out->event_type = NODE_SYSCALL_SYMLINK;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_readlink
	case __NR_readlink:
		out->event_type = NODE_SYSCALL_READLINK;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_fchownat
	case __NR_fchownat:
		out->event_type = NODE_SYSCALL_FCHOWNAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_renameat2
	case __NR_renameat2:
		out->event_type = NODE_SYSCALL_RENAMEAT2;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_symlinkat
	case __NR_symlinkat:
		out->event_type = NODE_SYSCALL_SYMLINKAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_readlinkat
	case __NR_readlinkat:
		out->event_type = NODE_SYSCALL_READLINKAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_newfstatat
	case __NR_newfstatat:
		out->event_type = NODE_SYSCALL_NEWFSTATAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_statx
	case __NR_statx:
		out->event_type = NODE_SYSCALL_STATX;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_getcpu
	case __NR_getcpu:
		out->event_type = NODE_SYSCALL_GETCPU;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sysinfo
	case __NR_sysinfo:
		out->event_type = NODE_SYSCALL_SYSINFO;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_getgroups
	case __NR_getgroups:
		out->event_type = NODE_SYSCALL_GETGROUPS;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_setgroups
	case __NR_setgroups:
		out->event_type = NODE_SYSCALL_SETGROUPS;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_capget
	case __NR_capget:
		out->event_type = NODE_SYSCALL_CAPGET;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_setaffinity
	case __NR_sched_setaffinity:
		out->event_type = NODE_SYSCALL_SCHED_SETAFFINITY;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_getaffinity
	case __NR_sched_getaffinity:
		out->event_type = NODE_SYSCALL_SCHED_GETAFFINITY;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_set_tid_address
	case __NR_set_tid_address:
		out->event_type = NODE_SYSCALL_SET_TID_ADDRESS;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_set_robust_list
	case __NR_set_robust_list:
		out->event_type = NODE_SYSCALL_SET_ROBUST_LIST;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_get_robust_list
	case __NR_get_robust_list:
		out->event_type = NODE_SYSCALL_GET_ROBUST_LIST;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_readv
	case __NR_readv:
		out->event_type = NODE_SYSCALL_READV;
		out->enter_action = NOD_BPF_ENTER_RW;
		out->exit_action = NOD_BPF_EXIT_RW;
		return true;
#endif
#ifdef __NR_writev
	case __NR_writev:
		out->event_type = NODE_SYSCALL_WRITEV;
		out->enter_action = NOD_BPF_ENTER_RW;
		out->exit_action = NOD_BPF_EXIT_RW;
		return true;
#endif
#ifdef __NR_preadv
	case __NR_preadv:
		out->event_type = NODE_SYSCALL_PREADV;
		out->enter_action = NOD_BPF_ENTER_RW;
		out->exit_action = NOD_BPF_EXIT_RW;
		return true;
#endif
#ifdef __NR_pwritev
	case __NR_pwritev:
		out->event_type = NODE_SYSCALL_PWRITEV;
		out->enter_action = NOD_BPF_ENTER_RW;
		out->exit_action = NOD_BPF_EXIT_RW;
		return true;
#endif
#ifdef __NR_splice
	case __NR_splice:
		out->event_type = NODE_SYSCALL_SPLICE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_open
	case __NR_open:
		out->event_type = NODE_SYSCALL_OPEN;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_creat
	case __NR_creat:
		out->event_type = NODE_SYSCALL_CREAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_rmdir
	case __NR_rmdir:
		out->event_type = NODE_SYSCALL_RMDIR_2;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_chroot
	case __NR_chroot:
		out->event_type = NODE_SYSCALL_CHROOT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_brk
	case __NR_brk:
		out->event_type = NODE_SYSCALL_BRK_4;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_semget
	case __NR_semget:
		out->event_type = NODE_SYSCALL_SEMGET;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_semop
	case __NR_semop:
		out->event_type = NODE_SYSCALL_SEMOP;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_semctl
	case __NR_semctl:
		out->event_type = NODE_SYSCALL_SEMCTL;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_seccomp
	case __NR_seccomp:
		out->event_type = NODE_SYSCALL_SECCOMP;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_userfaultfd
	case __NR_userfaultfd:
		out->event_type = NODE_SYSCALL_USERFAULTFD;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_copy_file_range
	case __NR_copy_file_range:
		out->event_type = NODE_SYSCALL_COPY_FILE_RANGE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_bpf
	case __NR_bpf:
		out->event_type = NODE_SYSCALL_BPF;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_epoll_create
	case __NR_epoll_create:
		out->event_type = NODE_SYSCALL_EPOLL_CREATE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_epoll_ctl
	case __NR_epoll_ctl:
		out->event_type = NODE_SYSCALL_EPOLL_CTL;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_inotify_init1
	case __NR_inotify_init1:
		out->event_type = NODE_SYSCALL_INOTIFY_INIT1;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_inotify_init
	case __NR_inotify_init:
		out->event_type = NODE_SYSCALL_INOTIFY_INIT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sendfile
	case __NR_sendfile:
		out->event_type = NODE_SYSCALL_SENDFILE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_syslog
	case __NR_syslog:
		out->event_type = NODE_SYSCALL_SYSLOG;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_umount2
	case __NR_umount2:
		out->event_type = NODE_SYSCALL_UMOUNT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_umount
	case __NR_umount:
		out->event_type = NODE_SYSCALL_UMOUNT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_ptrace
	case __NR_ptrace:
		out->event_type = NODE_SYSCALL_PTRACE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_lstat
	case __NR_lstat:
		out->event_type = NODE_SYSCALL_LSTAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_stat
	case __NR_stat:
		out->event_type = NODE_SYSCALL_STAT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_stat64
	case __NR_stat64:
		out->event_type = NODE_SYSCALL_STAT64;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_lstat64
	case __NR_lstat64:
		out->event_type = NODE_SYSCALL_LSTAT64;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_mmap
	case __NR_mmap:
		out->event_type = NODE_SYSCALL_MMAP;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_mmap2
	case __NR_mmap2:
		out->event_type = NODE_SYSCALL_MMAP2;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_mprotect
	case __NR_mprotect:
		out->event_type = NODE_SYSCALL_MPROTECT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_munmap
	case __NR_munmap:
		out->event_type = NODE_SYSCALL_MUNMAP;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_mount
	case __NR_mount:
		out->event_type = NODE_SYSCALL_MOUNT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_select
	case __NR_select:
		out->event_type = NODE_SYSCALL_SELECT;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_process_vm_readv
	case __NR_process_vm_readv:
		out->event_type = NODE_SYSCALL_PROCESS_VM_READV;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_process_vm_writev
	case __NR_process_vm_writev:
		out->event_type = NODE_SYSCALL_PROCESS_VM_WRITEV;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_quotactl
	case __NR_quotactl:
		out->event_type = NODE_SYSCALL_QUOTACTL;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_pause
	case __NR_pause:
		out->event_type = NODE_SYSCALL_PAUSE;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_setparam
	case __NR_sched_setparam:
		out->event_type = NODE_SYSCALL_SCHED_SETPARAM;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_getparam
	case __NR_sched_getparam:
		out->event_type = NODE_SYSCALL_SCHED_GETPARAM;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_setscheduler
	case __NR_sched_setscheduler:
		out->event_type = NODE_SYSCALL_SCHED_SETSCHEDULER;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_getscheduler
	case __NR_sched_getscheduler:
		out->event_type = NODE_SYSCALL_SCHED_GETSCHEDULER;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_get_priority_max
	case __NR_sched_get_priority_max:
		out->event_type = NODE_SYSCALL_SCHED_GET_PRIORITY_MAX;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_getitimer
	case __NR_getitimer:
		out->event_type = NODE_SYSCALL_GETITIMER;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_setitimer
	case __NR_setitimer:
		out->event_type = NODE_SYSCALL_SETITIMER;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_alarm
	case __NR_alarm:
		out->event_type = NODE_SYSCALL_ALARM;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_get_priority_min
	case __NR_sched_get_priority_min:
		out->event_type = NODE_SYSCALL_SCHED_GET_PRIORITY_MIN;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_sched_rr_get_interval
	case __NR_sched_rr_get_interval:
		out->event_type = NODE_SYSCALL_SCHED_RR_GET_INTERVAL;
		out->enter_action = NOD_BPF_ENTER_PROC_MISC;
		out->exit_action = NOD_BPF_EXIT_PROC_MISC;
		return true;
#endif
#ifdef __NR_getresuid
	case __NR_getresuid:
		out->event_type = NODE_SYSCALL_GETRESUID;
		out->enter_action = NOD_BPF_ENTER_GETRES_IDS;
		out->exit_action = NOD_BPF_EXIT_GETRES_IDS;
		return true;
#endif
#ifdef __NR_getresgid
	case __NR_getresgid:
		out->event_type = NODE_SYSCALL_GETRESGID;
		out->enter_action = NOD_BPF_ENTER_GETRES_IDS;
		out->exit_action = NOD_BPF_EXIT_GETRES_IDS;
		return true;
#endif
#ifdef __NR_getdents
	case __NR_getdents:
		out->event_type = NODE_SYSCALL_GETDENTS;
		out->enter_action = NOD_BPF_ENTER_GETDENTS;
		out->exit_action = NOD_BPF_EXIT_GETDENTS;
		return true;
#endif
#ifdef __NR_getdents64
	case __NR_getdents64:
		out->event_type = NODE_SYSCALL_GETDENTS64;
		out->enter_action = NOD_BPF_ENTER_GETDENTS;
		out->exit_action = NOD_BPF_EXIT_GETDENTS;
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
