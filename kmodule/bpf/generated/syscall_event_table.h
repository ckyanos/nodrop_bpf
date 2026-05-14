/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Bundled NoDrop BPF table snapshot. Do not edit. */
#ifndef NODROP_BPF_TABLES_SYSCALL_EVENT_TABLE_H_
#define NODROP_BPF_TABLES_SYSCALL_EVENT_TABLE_H_

#include "../../../include/nodrop_bpf/shared_defs.h"

#ifdef __TARGET_ARCH_x86
#include <asm/unistd_64.h>
#else
#include <asm/unistd.h>
#endif

#define UF_USED (1U << 0)
#define UF_NEVER_DROP (1U << 1)
#define UF_ALWAYS_DROP (1U << 2)
#define UF_SIMPLEDRIVER_KEEP (1U << 3)
#define NODROP_BPF_SYSCALL_TABLE_SIZE 512

struct nodrop_bpf_syscall_event_row {
	unsigned int flags;
	unsigned short event_type;
};

static const struct nodrop_bpf_syscall_event_row nodrop_bpf_syscall_event_table[NODROP_BPF_SYSCALL_TABLE_SIZE] = {
#ifdef __NR_open
	[__NR_open] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_OPEN },
#endif
#ifdef __NR_creat
	[__NR_creat] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_CREAT },
#endif
#ifdef __NR_close
	[__NR_close] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_CLOSE },
#endif
#ifdef __NR_brk
	[__NR_brk] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_BRK_4 },
#endif
#ifdef __NR_read
	[__NR_read] = { .flags = UF_USED, .event_type = NODE_SYSCALL_READ },
#endif
#ifdef __NR_write
	[__NR_write] = { .flags = UF_USED, .event_type = NODE_SYSCALL_WRITE },
#endif
#ifdef __NR_execve
	[__NR_execve] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_EXECVE_19 },
#endif
#ifdef __NR_clone
	[__NR_clone] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_CLONE_20 },
#endif
#ifdef __NR_fork
	[__NR_fork] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_FORK_20 },
#endif
#ifdef __NR_vfork
	[__NR_vfork] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_VFORK_20 },
#endif
#ifdef __NR_pipe
	[__NR_pipe] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_PIPE },
#endif
#ifdef __NR_pipe2
	[__NR_pipe2] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_PIPE },
#endif
#ifdef __NR_eventfd
	[__NR_eventfd] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_EVENTFD },
#endif
#ifdef __NR_eventfd2
	[__NR_eventfd2] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_EVENTFD },
#endif
#ifdef __NR_futex
	[__NR_futex] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_FUTEX },
#endif
#ifdef __NR_stat
	[__NR_stat] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_STAT },
#endif
#ifdef __NR_lstat
	[__NR_lstat] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_LSTAT },
#endif
#ifdef __NR_fstat
	[__NR_fstat] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_FSTAT },
#endif
#ifdef __NR_epoll_wait
	[__NR_epoll_wait] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_EPOLLWAIT },
#endif
#ifdef __NR_poll
	[__NR_poll] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_POLL },
#endif
#ifdef __NR_select
	[__NR_select] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_SELECT },
#endif
#ifdef __NR_lseek
	[__NR_lseek] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_LSEEK },
#endif
#ifdef __NR_ioctl
	[__NR_ioctl] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_IOCTL_3 },
#endif
#ifdef __NR_getcwd
	[__NR_getcwd] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_GETCWD },
#endif
#ifdef __NR_chdir
	[__NR_chdir] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_CHDIR },
#endif
#ifdef __NR_fchdir
	[__NR_fchdir] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_FCHDIR },
#endif
#ifdef __NR_mkdir
	[__NR_mkdir] = { .flags = UF_USED, .event_type = NODE_SYSCALL_MKDIR_2 },
#endif
#ifdef __NR_rmdir
	[__NR_rmdir] = { .flags = UF_USED, .event_type = NODE_SYSCALL_RMDIR_2 },
#endif
#ifdef __NR_openat
	[__NR_openat] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_OPENAT_2 },
#endif
#ifdef __NR_mkdirat
	[__NR_mkdirat] = { .flags = UF_USED, .event_type = NODE_SYSCALL_MKDIRAT },
#endif
#ifdef __NR_link
	[__NR_link] = { .flags = UF_USED, .event_type = NODE_SYSCALL_LINK_2 },
#endif
#ifdef __NR_linkat
	[__NR_linkat] = { .flags = UF_USED, .event_type = NODE_SYSCALL_LINKAT_2 },
#endif
#ifdef __NR_unlink
	[__NR_unlink] = { .flags = UF_USED, .event_type = NODE_SYSCALL_UNLINK_2 },
#endif
#ifdef __NR_unlinkat
	[__NR_unlinkat] = { .flags = UF_USED, .event_type = NODE_SYSCALL_UNLINKAT_2 },
#endif
#ifdef __NR_pread64
	[__NR_pread64] = { .flags = UF_USED, .event_type = NODE_SYSCALL_PREAD },
#endif
#ifdef __NR_pwrite64
	[__NR_pwrite64] = { .flags = UF_USED, .event_type = NODE_SYSCALL_PWRITE },
#endif
#ifdef __NR_readv
	[__NR_readv] = { .flags = UF_USED, .event_type = NODE_SYSCALL_READV },
#endif
#ifdef __NR_writev
	[__NR_writev] = { .flags = UF_USED, .event_type = NODE_SYSCALL_WRITEV },
#endif
#ifdef __NR_preadv
	[__NR_preadv] = { .flags = UF_USED, .event_type = NODE_SYSCALL_PREADV },
#endif
#ifdef __NR_pwritev
	[__NR_pwritev] = { .flags = UF_USED, .event_type = NODE_SYSCALL_PWRITEV },
#endif
#ifdef __NR_dup
	[__NR_dup] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_DUP },
#endif
#ifdef __NR_dup2
	[__NR_dup2] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_DUP },
#endif
#ifdef __NR_dup3
	[__NR_dup3] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_DUP },
#endif
#ifdef __NR_signalfd
	[__NR_signalfd] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_SIGNALFD },
#endif
#ifdef __NR_signalfd4
	[__NR_signalfd4] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_SIGNALFD },
#endif
#ifdef __NR_kill
	[__NR_kill] = { .flags = UF_USED, .event_type = NODE_SYSCALL_KILL },
#endif
#ifdef __NR_tkill
	[__NR_tkill] = { .flags = UF_USED, .event_type = NODE_SYSCALL_TKILL },
#endif
#ifdef __NR_tgkill
	[__NR_tgkill] = { .flags = UF_USED, .event_type = NODE_SYSCALL_TGKILL },
#endif
#ifdef __NR_nanosleep
	[__NR_nanosleep] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_NANOSLEEP },
#endif
#ifdef __NR_timerfd_create
	[__NR_timerfd_create] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_TIMERFD_CREATE },
#endif
#ifdef __NR_inotify_init
	[__NR_inotify_init] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_INOTIFY_INIT },
#endif
#ifdef __NR_inotify_init1
	[__NR_inotify_init1] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_INOTIFY_INIT },
#endif
#ifdef __NR_fchmodat
	[__NR_fchmodat] = { .flags = UF_USED, .event_type = NODE_SYSCALL_FCHMODAT },
#endif
#ifdef __NR_fchmod
	[__NR_fchmod] = { .flags = UF_USED, .event_type = NODE_SYSCALL_FCHMOD },
#endif
#ifdef __NR_getrlimit
	[__NR_getrlimit] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_GETRLIMIT },
#endif
#ifdef __NR_setrlimit
	[__NR_setrlimit] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_SETRLIMIT },
#endif
#ifdef __NR_prlimit64
	[__NR_prlimit64] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_PRLIMIT },
#endif
#ifdef __NR_ugetrlimit
	[__NR_ugetrlimit] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_GETRLIMIT },
#endif
#ifdef __NR_fcntl
	[__NR_fcntl] = { .flags = UF_USED, .event_type = NODE_SYSCALL_FCNTL },
#endif
#ifdef __NR_fcntl64
	[__NR_fcntl64] = { .flags = UF_USED, .event_type = NODE_SYSCALL_FCNTL },
#endif
#ifdef __NR_pselect6
	[__NR_pselect6] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_epoll_create
	[__NR_epoll_create] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_epoll_ctl
	[__NR_epoll_ctl] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_uselib
	[__NR_uselib] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_sched_setparam
	[__NR_sched_setparam] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_sched_getparam
	[__NR_sched_getparam] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_syslog
	[__NR_syslog] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_chmod
	[__NR_chmod] = { .flags = UF_USED, .event_type = NODE_SYSCALL_CHMOD },
#endif
#ifdef __NR_lchown
	[__NR_lchown] = { .flags = UF_USED, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_utime
	[__NR_utime] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_mount
	[__NR_mount] = { .flags = UF_USED, .event_type = NODE_SYSCALL_MOUNT },
#endif
#ifdef __NR_umount2
	[__NR_umount2] = { .flags = UF_USED, .event_type = NODE_SYSCALL_UMOUNT },
#endif
#ifdef __NR_ptrace
	[__NR_ptrace] = { .flags = UF_USED, .event_type = NODE_SYSCALL_PTRACE },
#endif
#ifdef __NR_alarm
	[__NR_alarm] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_pause
	[__NR_pause] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_socket
	[__NR_socket] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SOCKET_SOCKET },
#endif
#ifdef __NR_bind
	[__NR_bind] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SOCKET_BIND },
#endif
#ifdef __NR_connect
	[__NR_connect] = { .flags = UF_USED | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SOCKET_CONNECT },
#endif
#ifdef __NR_listen
	[__NR_listen] = { .flags = UF_USED, .event_type = NODE_SOCKET_LISTEN },
#endif
#ifdef __NR_accept
	[__NR_accept] = { .flags = UF_USED | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SOCKET_ACCEPT_5 },
#endif
#ifdef __NR_getsockname
	[__NR_getsockname] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SOCKET_GETSOCKNAME },
#endif
#ifdef __NR_getpeername
	[__NR_getpeername] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SOCKET_GETPEERNAME },
#endif
#ifdef __NR_socketpair
	[__NR_socketpair] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SOCKET_SOCKETPAIR },
#endif
#ifdef __NR_sendto
	[__NR_sendto] = { .flags = UF_USED, .event_type = NODE_SOCKET_SENDTO },
#endif
#ifdef __NR_recvfrom
	[__NR_recvfrom] = { .flags = UF_USED, .event_type = NODE_SOCKET_RECVFROM },
#endif
#ifdef __NR_shutdown
	[__NR_shutdown] = { .flags = UF_USED, .event_type = NODE_SOCKET_SHUTDOWN },
#endif
#ifdef __NR_setsockopt
	[__NR_setsockopt] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SOCKET_SETSOCKOPT },
#endif
#ifdef __NR_getsockopt
	[__NR_getsockopt] = { .flags = UF_USED, .event_type = NODE_SOCKET_GETSOCKOPT },
#endif
#ifdef __NR_sendmsg
	[__NR_sendmsg] = { .flags = UF_USED, .event_type = NODE_SOCKET_SENDMSG },
#endif
#ifdef __NR_accept4
	[__NR_accept4] = { .flags = UF_USED | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SOCKET_ACCEPT4_5 },
#endif
#ifdef __NR_sendmmsg
	[__NR_sendmmsg] = { .flags = UF_USED, .event_type = NODE_SOCKET_SENDMMSG },
#endif
#ifdef __NR_recvmsg
	[__NR_recvmsg] = { .flags = UF_USED, .event_type = NODE_SOCKET_RECVMSG },
#endif
#ifdef __NR_recvmmsg
	[__NR_recvmmsg] = { .flags = UF_USED, .event_type = NODE_SOCKET_RECVMMSG },
#endif
#ifdef __NR_stat64
	[__NR_stat64] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_STAT64 },
#endif
#ifdef __NR_fstat64
	[__NR_fstat64] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_FSTAT64 },
#endif
#ifdef __NR__llseek
	[__NR__llseek] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_LLSEEK },
#endif
#ifdef __NR_mmap
	[__NR_mmap] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_MMAP },
#endif
#ifdef __NR_mmap2
	[__NR_mmap2] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_MMAP2 },
#endif
#ifdef __NR_munmap
	[__NR_munmap] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_MUNMAP },
#endif
#ifdef __NR_splice
	[__NR_splice] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SPLICE },
#endif
#ifdef __NR_process_vm_readv
	[__NR_process_vm_readv] = { .flags = UF_USED, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_process_vm_writev
	[__NR_process_vm_writev] = { .flags = UF_USED, .event_type = NODE_GENERIC },
#endif
#ifdef __NR_rename
	[__NR_rename] = { .flags = UF_USED, .event_type = NODE_SYSCALL_RENAME },
#endif
#ifdef __NR_renameat
	[__NR_renameat] = { .flags = UF_USED, .event_type = NODE_SYSCALL_RENAMEAT },
#endif
#ifdef __NR_symlink
	[__NR_symlink] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SYMLINK },
#endif
#ifdef __NR_symlinkat
	[__NR_symlinkat] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SYMLINKAT },
#endif
#ifdef __NR_sendfile
	[__NR_sendfile] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SENDFILE },
#endif
#ifdef __NR_sendfile64
	[__NR_sendfile64] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SENDFILE },
#endif
#ifdef __NR_quotactl
	[__NR_quotactl] = { .flags = UF_USED, .event_type = NODE_SYSCALL_QUOTACTL },
#endif
#ifdef __NR_setresuid
	[__NR_setresuid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETRESUID },
#endif
#ifdef __NR_setresuid32
	[__NR_setresuid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETRESUID },
#endif
#ifdef __NR_setresgid
	[__NR_setresgid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETRESGID },
#endif
#ifdef __NR_setresgid32
	[__NR_setresgid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETRESGID },
#endif
#ifdef __NR_setuid
	[__NR_setuid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETUID },
#endif
#ifdef __NR_setuid32
	[__NR_setuid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETUID },
#endif
#ifdef __NR_setgid
	[__NR_setgid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETGID },
#endif
#ifdef __NR_setgid32
	[__NR_setgid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETGID },
#endif
#ifdef __NR_getuid
	[__NR_getuid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETUID },
#endif
#ifdef __NR_getuid32
	[__NR_getuid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETUID },
#endif
#ifdef __NR_geteuid
	[__NR_geteuid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETEUID },
#endif
#ifdef __NR_geteuid32
	[__NR_geteuid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETEUID },
#endif
#ifdef __NR_getgid
	[__NR_getgid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETGID },
#endif
#ifdef __NR_getgid32
	[__NR_getgid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETGID },
#endif
#ifdef __NR_getegid
	[__NR_getegid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETEGID },
#endif
#ifdef __NR_getegid32
	[__NR_getegid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETEGID },
#endif
#ifdef __NR_getresuid
	[__NR_getresuid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETRESUID },
#endif
#ifdef __NR_getresuid32
	[__NR_getresuid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETRESUID },
#endif
#ifdef __NR_getresgid
	[__NR_getresgid] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETRESGID },
#endif
#ifdef __NR_getresgid32
	[__NR_getresgid32] = { .flags = UF_USED, .event_type = NODE_SYSCALL_GETRESGID },
#endif
#ifdef __NR_getdents
	[__NR_getdents] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_GETDENTS },
#endif
#ifdef __NR_getdents64
	[__NR_getdents64] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_GETDENTS64 },
#endif
#ifdef __NR_setns
	[__NR_setns] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SETNS },
#endif
#ifdef __NR_unshare
	[__NR_unshare] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_UNSHARE },
#endif
#ifdef __NR_flock
	[__NR_flock] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_FLOCK },
#endif
#ifdef __NR_semop
	[__NR_semop] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_SEMOP },
#endif
#ifdef __NR_semget
	[__NR_semget] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_SEMGET },
#endif
#ifdef __NR_semctl
	[__NR_semctl] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_SEMCTL },
#endif
#ifdef __NR_ppoll
	[__NR_ppoll] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_PPOLL },
#endif
#ifdef __NR_access
	[__NR_access] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_ACCESS },
#endif
#ifdef __NR_chroot
	[__NR_chroot] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_CHROOT },
#endif
#ifdef __NR_setsid
	[__NR_setsid] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_SETSID },
#endif
#ifdef __NR_setpgid
	[__NR_setpgid] = { .flags = UF_USED | UF_ALWAYS_DROP, .event_type = NODE_SYSCALL_SETPGID },
#endif
#ifdef __NR_bpf
	[__NR_bpf] = { .flags = UF_USED, .event_type = NODE_SYSCALL_BPF },
#endif
#ifdef __NR_seccomp
	[__NR_seccomp] = { .flags = UF_USED, .event_type = NODE_SYSCALL_SECCOMP },
#endif
#ifdef __NR_renameat2
	[__NR_renameat2] = { .flags = UF_USED, .event_type = NODE_SYSCALL_RENAMEAT2 },
#endif
#ifdef __NR_userfaultfd
	[__NR_userfaultfd] = { .flags = UF_USED | UF_NEVER_DROP, .event_type = NODE_SYSCALL_USERFAULTFD },
#endif
#ifdef __NR_openat2
	[__NR_openat2] = { .flags = UF_USED, .event_type = NODE_SYSCALL_OPENAT2 },
#endif
#ifdef __NR_clone3
	[__NR_clone3] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_CLONE3 },
#endif
#ifdef __NR_mprotect
	[__NR_mprotect] = { .flags = UF_USED, .event_type = NODE_SYSCALL_MPROTECT },
#endif
#ifdef __NR_execveat
	[__NR_execveat] = { .flags = UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, .event_type = NODE_SYSCALL_EXECVEAT },
#endif
#ifdef __NR_copy_file_range
	[__NR_copy_file_range] = { .flags = UF_USED, .event_type = NODE_SYSCALL_COPY_FILE_RANGE },
#endif
};

#endif
