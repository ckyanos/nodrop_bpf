#ifndef NODROP_BPF_SYSCALL_TABLE_ENTRIES_H_
#define NODROP_BPF_SYSCALL_TABLE_ENTRIES_H_

/* Direct NoDrop/sysdig-style syscall dispatch table initializers. */

#ifdef __NR_openat
	[__NR_openat] = {UF_USED, NODE_SYSCALL_OPENAT_2},
#endif
#ifdef __NR_openat2
	[__NR_openat2] = {UF_USED, NODE_SYSCALL_OPENAT2},
#endif
#ifdef __NR_read
	[__NR_read] = {UF_USED, NODE_SYSCALL_READ},
#endif
#ifdef __NR_close
	[__NR_close] = {UF_USED, NODE_SYSCALL_CLOSE},
#endif
#ifdef __NR_fcntl
	[__NR_fcntl] = {UF_USED, NODE_SYSCALL_FCNTL},
#endif
#ifdef __NR_fcntl64
	[__NR_fcntl64] = {UF_USED, NODE_SYSCALL_FCNTL},
#endif
#ifdef __NR_ioctl
	[__NR_ioctl] = {UF_USED, NODE_SYSCALL_IOCTL_3},
#endif
#ifdef __NR_dup
	[__NR_dup] = {UF_USED, NODE_SYSCALL_DUP},
#endif
#ifdef __NR_dup2
	[__NR_dup2] = {UF_USED, NODE_SYSCALL_DUP},
#endif
#ifdef __NR_dup3
	[__NR_dup3] = {UF_USED, NODE_SYSCALL_DUP},
#endif
#ifdef __NR_lseek
	[__NR_lseek] = {UF_USED, NODE_SYSCALL_LSEEK},
#endif
#ifdef __NR_llseek
	[__NR_llseek] = {UF_USED, NODE_SYSCALL_LLSEEK},
#endif
#ifdef __NR_epoll_wait
	[__NR_epoll_wait] = {UF_USED, NODE_SYSCALL_EPOLLWAIT},
#endif
#ifdef __NR_poll
	[__NR_poll] = {UF_USED, NODE_SYSCALL_POLL},
#endif
#ifdef __NR_ppoll
	[__NR_ppoll] = {UF_USED, NODE_SYSCALL_PPOLL},
#endif
#ifdef __NR_write
	[__NR_write] = {UF_USED, NODE_SYSCALL_WRITE},
#endif
#ifdef __NR_pread64
	[__NR_pread64] = {UF_USED, NODE_SYSCALL_PREAD},
#endif
#ifdef __NR_pwrite64
	[__NR_pwrite64] = {UF_USED, NODE_SYSCALL_PWRITE},
#endif
#ifdef __NR_socket
	[__NR_socket] = {UF_USED, NODE_SOCKET_SOCKET},
#endif
#ifdef __NR_getsockname
	[__NR_getsockname] = {UF_USED, NODE_SOCKET_GETSOCKNAME},
#endif
#ifdef __NR_getpeername
	[__NR_getpeername] = {UF_USED, NODE_SOCKET_GETPEERNAME},
#endif
#ifdef __NR_socketpair
	[__NR_socketpair] = {UF_USED, NODE_SOCKET_SOCKETPAIR},
#endif
#ifdef __NR_bind
	[__NR_bind] = {UF_USED, NODE_SOCKET_BIND},
#endif
#ifdef __NR_connect
	[__NR_connect] = {UF_USED, NODE_SOCKET_CONNECT},
#endif
#ifdef __NR_accept
	[__NR_accept] = {UF_USED, NODE_SOCKET_ACCEPT_5},
#endif
#ifdef __NR_accept4
	[__NR_accept4] = {UF_USED, NODE_SOCKET_ACCEPT4_5},
#endif
#ifdef __NR_sendto
	[__NR_sendto] = {UF_USED, NODE_SOCKET_SENDTO},
#endif
#ifdef __NR_send
	[__NR_send] = {UF_USED, NODE_SOCKET_SEND},
#endif
#ifdef __NR_sendmsg
	[__NR_sendmsg] = {UF_USED, NODE_SOCKET_SENDMSG},
#endif
#ifdef __NR_listen
	[__NR_listen] = {UF_USED, NODE_SOCKET_LISTEN},
#endif
#ifdef __NR_recvfrom
	[__NR_recvfrom] = {UF_USED, NODE_SOCKET_RECVFROM},
#endif
#ifdef __NR_recv
	[__NR_recv] = {UF_USED, NODE_SOCKET_RECV},
#endif
#ifdef __NR_recvmsg
	[__NR_recvmsg] = {UF_USED, NODE_SOCKET_RECVMSG},
#endif
#ifdef __NR_setsockopt
	[__NR_setsockopt] = {UF_USED, NODE_SOCKET_SETSOCKOPT},
#endif
#ifdef __NR_getsockopt
	[__NR_getsockopt] = {UF_USED, NODE_SOCKET_GETSOCKOPT},
#endif
#ifdef __NR_sendmmsg
	[__NR_sendmmsg] = {UF_USED, NODE_SOCKET_SENDMMSG},
#endif
#ifdef __NR_recvmmsg
	[__NR_recvmmsg] = {UF_USED, NODE_SOCKET_RECVMMSG},
#endif
#ifdef __NR_shutdown
	[__NR_shutdown] = {UF_USED, NODE_SOCKET_SHUTDOWN},
#endif
#ifdef __NR_execve
	[__NR_execve] = {UF_USED, NODE_SYSCALL_EXECVE_19},
#endif
#ifdef __NR_execveat
	[__NR_execveat] = {UF_USED, NODE_SYSCALL_EXECVEAT},
#endif
#ifdef __NR_clone
	[__NR_clone] = {UF_USED, NODE_SYSCALL_CLONE_20},
#endif
#ifdef __NR_fork
	[__NR_fork] = {UF_USED, NODE_SYSCALL_FORK_20},
#endif
#ifdef __NR_vfork
	[__NR_vfork] = {UF_USED, NODE_SYSCALL_VFORK_20},
#endif
#ifdef __NR_clone3
	[__NR_clone3] = {UF_USED, NODE_SYSCALL_CLONE3},
#endif
#ifdef __NR_fstat
	[__NR_fstat] = {UF_USED, NODE_SYSCALL_FSTAT},
#endif
#ifdef __NR_fstat64
	[__NR_fstat64] = {UF_USED, NODE_SYSCALL_FSTAT64},
#endif
#ifdef __NR_getcwd
	[__NR_getcwd] = {UF_USED, NODE_SYSCALL_GETCWD},
#endif
#ifdef __NR_chdir
	[__NR_chdir] = {UF_USED, NODE_SYSCALL_CHDIR},
#endif
#ifdef __NR_fchdir
	[__NR_fchdir] = {UF_USED, NODE_SYSCALL_FCHDIR},
#endif
#ifdef __NR_mkdir
	[__NR_mkdir] = {UF_USED, NODE_SYSCALL_MKDIR_2},
#endif
#ifdef __NR_mkdirat
	[__NR_mkdirat] = {UF_USED, NODE_SYSCALL_MKDIRAT},
#endif
#ifdef __NR_link
	[__NR_link] = {UF_USED, NODE_SYSCALL_LINK_2},
#endif
#ifdef __NR_linkat
	[__NR_linkat] = {UF_USED, NODE_SYSCALL_LINKAT_2},
#endif
#ifdef __NR_unlink
	[__NR_unlink] = {UF_USED, NODE_SYSCALL_UNLINK_2},
#endif
#ifdef __NR_unlinkat
	[__NR_unlinkat] = {UF_USED, NODE_SYSCALL_UNLINKAT_2},
#endif
#ifdef __NR_flock
	[__NR_flock] = {UF_USED, NODE_SYSCALL_FLOCK},
#endif
#ifdef __NR_fchmodat
	[__NR_fchmodat] = {UF_USED, NODE_SYSCALL_FCHMODAT},
#endif
#ifdef __NR_chmod
	[__NR_chmod] = {UF_USED, NODE_SYSCALL_CHMOD},
#endif
#ifdef __NR_fchmod
	[__NR_fchmod] = {UF_USED, NODE_SYSCALL_FCHMOD},
#endif
#ifdef __NR_pipe
	[__NR_pipe] = {UF_USED, NODE_SYSCALL_PIPE},
#endif
#ifdef __NR_pipe2
	[__NR_pipe2] = {UF_USED, NODE_SYSCALL_PIPE},
#endif
#ifdef __NR_eventfd
	[__NR_eventfd] = {UF_USED, NODE_SYSCALL_EVENTFD},
#endif
#ifdef __NR_eventfd2
	[__NR_eventfd2] = {UF_USED, NODE_SYSCALL_EVENTFD},
#endif
#ifdef __NR_timerfd_create
	[__NR_timerfd_create] = {UF_USED, NODE_SYSCALL_TIMERFD_CREATE},
#endif
#ifdef __NR_getrlimit
	[__NR_getrlimit] = {UF_USED, NODE_SYSCALL_GETRLIMIT},
#endif
#ifdef __NR_ugetrlimit
	[__NR_ugetrlimit] = {UF_USED, NODE_SYSCALL_GETRLIMIT},
#endif
#ifdef __NR_setrlimit
	[__NR_setrlimit] = {UF_USED, NODE_SYSCALL_SETRLIMIT},
#endif
#ifdef __NR_prlimit64
	[__NR_prlimit64] = {UF_USED, NODE_SYSCALL_PRLIMIT},
#endif
#ifdef __NR_futex
	[__NR_futex] = {UF_USED, NODE_SYSCALL_FUTEX},
#endif
#ifdef __NR_signalfd
	[__NR_signalfd] = {UF_USED, NODE_SYSCALL_SIGNALFD},
#endif
#ifdef __NR_signalfd4
	[__NR_signalfd4] = {UF_USED, NODE_SYSCALL_SIGNALFD},
#endif
#ifdef __NR_setresuid
	[__NR_setresuid] = {UF_USED, NODE_SYSCALL_SETRESUID},
#endif
#ifdef __NR_setresgid
	[__NR_setresgid] = {UF_USED, NODE_SYSCALL_SETRESGID},
#endif
#ifdef __NR_setuid
	[__NR_setuid] = {UF_USED, NODE_SYSCALL_SETUID},
#endif
#ifdef __NR_setgid
	[__NR_setgid] = {UF_USED, NODE_SYSCALL_SETGID},
#endif
#ifdef __NR_setpgid
	[__NR_setpgid] = {UF_USED, NODE_SYSCALL_SETPGID},
#endif
#ifdef __NR_setsid
	[__NR_setsid] = {UF_USED, NODE_SYSCALL_SETSID},
#endif
#ifdef __NR_setns
	[__NR_setns] = {UF_USED, NODE_SYSCALL_SETNS},
#endif
#ifdef __NR_unshare
	[__NR_unshare] = {UF_USED, NODE_SYSCALL_UNSHARE},
#endif
#ifdef __NR_kill
	[__NR_kill] = {UF_USED, NODE_SYSCALL_KILL},
#endif
#ifdef __NR_tkill
	[__NR_tkill] = {UF_USED, NODE_SYSCALL_TKILL},
#endif
#ifdef __NR_tgkill
	[__NR_tgkill] = {UF_USED, NODE_SYSCALL_TGKILL},
#endif
#ifdef __NR_getuid
	[__NR_getuid] = {UF_USED, NODE_SYSCALL_GETUID},
#endif
#ifdef __NR_geteuid
	[__NR_geteuid] = {UF_USED, NODE_SYSCALL_GETEUID},
#endif
#ifdef __NR_getgid
	[__NR_getgid] = {UF_USED, NODE_SYSCALL_GETGID},
#endif
#ifdef __NR_getegid
	[__NR_getegid] = {UF_USED, NODE_SYSCALL_GETEGID},
#endif
#ifdef __NR_getpid
	[__NR_getpid] = {UF_USED, NODE_SYSCALL_GETPID},
#endif
#if !defined(__NR_getpid) || (__NR_getpid != 39)
	[39] = {UF_USED, NODE_SYSCALL_GETPID},
#endif
#ifdef __NR_getppid
	[__NR_getppid] = {UF_USED, NODE_SYSCALL_GETPPID},
#endif
#if !defined(__NR_getppid) || (__NR_getppid != 110)
	[110] = {UF_USED, NODE_SYSCALL_GETPPID},
#endif
#ifdef __NR_gettid
	[__NR_gettid] = {UF_USED, NODE_SYSCALL_GETTID},
#endif
#if !defined(__NR_gettid) || (__NR_gettid != 186)
	[186] = {UF_USED, NODE_SYSCALL_GETTID},
#endif
#ifdef __NR_getpgrp
	[__NR_getpgrp] = {UF_USED, NODE_SYSCALL_GETPGRP},
#endif
#if !defined(__NR_getpgrp) || (__NR_getpgrp != 111)
	[111] = {UF_USED, NODE_SYSCALL_GETPGRP},
#endif
#ifdef __NR_getpgid
	[__NR_getpgid] = {UF_USED, NODE_SYSCALL_GETPGID},
#endif
#if !defined(__NR_getpgid) || (__NR_getpgid != 121)
	[121] = {UF_USED, NODE_SYSCALL_GETPGID},
#endif
#ifdef __NR_getsid
	[__NR_getsid] = {UF_USED, NODE_SYSCALL_GETSID},
#endif
#ifdef __NR_umask
	[__NR_umask] = {UF_USED, NODE_SYSCALL_UMASK},
#endif
#ifdef __NR_personality
	[__NR_personality] = {UF_USED, NODE_SYSCALL_PERSONALITY},
#endif
#ifdef __NR_getpriority
	[__NR_getpriority] = {UF_USED, NODE_SYSCALL_GETPRIORITY},
#endif
#ifdef __NR_setpriority
	[__NR_setpriority] = {UF_USED, NODE_SYSCALL_SETPRIORITY},
#endif
#ifdef __NR_getrusage
	[__NR_getrusage] = {UF_USED, NODE_SYSCALL_GETRUSAGE},
#endif
#ifdef __NR_sched_yield
	[__NR_sched_yield] = {UF_USED, NODE_SYSCALL_SCHED_YIELD},
#endif
#ifdef __NR_times
	[__NR_times] = {UF_USED, NODE_SYSCALL_TIMES},
#endif
#ifdef __NR_uname
	[__NR_uname] = {UF_USED, NODE_SYSCALL_UNAME},
#endif
#ifdef __NR_gettimeofday
	[__NR_gettimeofday] = {UF_USED, NODE_SYSCALL_GETTIMEOFDAY},
#endif
#ifdef __NR_getrandom
	[__NR_getrandom] = {UF_USED, NODE_SYSCALL_GETRANDOM},
#endif
#ifdef __NR_nanosleep
	[__NR_nanosleep] = {UF_USED, NODE_SYSCALL_NANOSLEEP},
#endif
#ifdef __NR_clock_gettime
	[__NR_clock_gettime] = {UF_USED, NODE_SYSCALL_CLOCK_GETTIME},
#endif
#ifdef __NR_clock_getres
	[__NR_clock_getres] = {UF_USED, NODE_SYSCALL_CLOCK_GETRES},
#endif
#ifdef __NR_time
	[__NR_time] = {UF_USED, NODE_SYSCALL_TIME},
#endif
#ifdef __NR_fsync
	[__NR_fsync] = {UF_USED, NODE_SYSCALL_FSYNC},
#endif
#ifdef __NR_fdatasync
	[__NR_fdatasync] = {UF_USED, NODE_SYSCALL_FDATASYNC},
#endif
#ifdef __NR_sync
	[__NR_sync] = {UF_USED, NODE_SYSCALL_SYNC},
#endif
#ifdef __NR_syncfs
	[__NR_syncfs] = {UF_USED, NODE_SYSCALL_SYNCFS},
#endif
#ifdef __NR_statfs
	[__NR_statfs] = {UF_USED, NODE_SYSCALL_STATFS},
#endif
#ifdef __NR_fstatfs
	[__NR_fstatfs] = {UF_USED, NODE_SYSCALL_FSTATFS},
#endif
#ifdef __NR_truncate
	[__NR_truncate] = {UF_USED, NODE_SYSCALL_TRUNCATE},
#endif
#ifdef __NR_ftruncate
	[__NR_ftruncate] = {UF_USED, NODE_SYSCALL_FTRUNCATE},
#endif
#ifdef __NR_fallocate
	[__NR_fallocate] = {UF_USED, NODE_SYSCALL_FALLOCATE},
#endif
#ifdef __NR_sync_file_range
	[__NR_sync_file_range] = {UF_USED, NODE_SYSCALL_SYNC_FILE_RANGE},
#endif
#ifdef __NR_access
	[__NR_access] = {UF_USED, NODE_SYSCALL_ACCESS},
#endif
#ifdef __NR_faccessat
	[__NR_faccessat] = {UF_USED, NODE_SYSCALL_FACCESSAT},
#endif
#ifdef __NR_chown
	[__NR_chown] = {UF_USED, NODE_SYSCALL_CHOWN},
#endif
#ifdef __NR_fchown
	[__NR_fchown] = {UF_USED, NODE_SYSCALL_FCHOWN},
#endif
#ifdef __NR_lchown
	[__NR_lchown] = {UF_USED, NODE_SYSCALL_LCHOWN},
#endif
#ifdef __NR_mknod
	[__NR_mknod] = {UF_USED, NODE_SYSCALL_MKNOD},
#endif
#ifdef __NR_mknodat
	[__NR_mknodat] = {UF_USED, NODE_SYSCALL_MKNODAT},
#endif
#ifdef __NR_utime
	[__NR_utime] = {UF_USED, NODE_SYSCALL_UTIME},
#endif
#ifdef __NR_utimes
	[__NR_utimes] = {UF_USED, NODE_SYSCALL_UTIMES},
#endif
#ifdef __NR_utimensat
	[__NR_utimensat] = {UF_USED, NODE_SYSCALL_UTIMENSAT},
#endif
#ifdef __NR_rename
	[__NR_rename] = {UF_USED, NODE_SYSCALL_RENAME},
#endif
#ifdef __NR_renameat
	[__NR_renameat] = {UF_USED, NODE_SYSCALL_RENAMEAT},
#endif
#ifdef __NR_symlink
	[__NR_symlink] = {UF_USED, NODE_SYSCALL_SYMLINK},
#endif
#ifdef __NR_readlink
	[__NR_readlink] = {UF_USED, NODE_SYSCALL_READLINK},
#endif
#ifdef __NR_fchownat
	[__NR_fchownat] = {UF_USED, NODE_SYSCALL_FCHOWNAT},
#endif
#ifdef __NR_renameat2
	[__NR_renameat2] = {UF_USED, NODE_SYSCALL_RENAMEAT2},
#endif
#ifdef __NR_symlinkat
	[__NR_symlinkat] = {UF_USED, NODE_SYSCALL_SYMLINKAT},
#endif
#ifdef __NR_readlinkat
	[__NR_readlinkat] = {UF_USED, NODE_SYSCALL_READLINKAT},
#endif
#ifdef __NR_newfstatat
	[__NR_newfstatat] = {UF_USED, NODE_SYSCALL_NEWFSTATAT},
#endif
#ifdef __NR_statx
	[__NR_statx] = {UF_USED, NODE_SYSCALL_STATX},
#endif
#ifdef __NR_getcpu
	[__NR_getcpu] = {UF_USED, NODE_SYSCALL_GETCPU},
#endif
#ifdef __NR_sysinfo
	[__NR_sysinfo] = {UF_USED, NODE_SYSCALL_SYSINFO},
#endif
#ifdef __NR_getgroups
	[__NR_getgroups] = {UF_USED, NODE_SYSCALL_GETGROUPS},
#endif
#ifdef __NR_setgroups
	[__NR_setgroups] = {UF_USED, NODE_SYSCALL_SETGROUPS},
#endif
#ifdef __NR_capget
	[__NR_capget] = {UF_USED, NODE_SYSCALL_CAPGET},
#endif
#ifdef __NR_sched_setaffinity
	[__NR_sched_setaffinity] = {UF_USED, NODE_SYSCALL_SCHED_SETAFFINITY},
#endif
#ifdef __NR_sched_getaffinity
	[__NR_sched_getaffinity] = {UF_USED, NODE_SYSCALL_SCHED_GETAFFINITY},
#endif
#ifdef __NR_set_tid_address
	[__NR_set_tid_address] = {UF_USED, NODE_SYSCALL_SET_TID_ADDRESS},
#endif
#ifdef __NR_set_robust_list
	[__NR_set_robust_list] = {UF_USED, NODE_SYSCALL_SET_ROBUST_LIST},
#endif
#ifdef __NR_get_robust_list
	[__NR_get_robust_list] = {UF_USED, NODE_SYSCALL_GET_ROBUST_LIST},
#endif
#ifdef __NR_readv
	[__NR_readv] = {UF_USED, NODE_SYSCALL_READV},
#endif
#ifdef __NR_writev
	[__NR_writev] = {UF_USED, NODE_SYSCALL_WRITEV},
#endif
#ifdef __NR_preadv
	[__NR_preadv] = {UF_USED, NODE_SYSCALL_PREADV},
#endif
#ifdef __NR_pwritev
	[__NR_pwritev] = {UF_USED, NODE_SYSCALL_PWRITEV},
#endif
#ifdef __NR_splice
	[__NR_splice] = {UF_USED, NODE_SYSCALL_SPLICE},
#endif
#ifdef __NR_open
	[__NR_open] = {UF_USED, NODE_SYSCALL_OPEN},
#endif
#ifdef __NR_creat
	[__NR_creat] = {UF_USED, NODE_SYSCALL_CREAT},
#endif
#ifdef __NR_rmdir
	[__NR_rmdir] = {UF_USED, NODE_SYSCALL_RMDIR_2},
#endif
#ifdef __NR_chroot
	[__NR_chroot] = {UF_USED, NODE_SYSCALL_CHROOT},
#endif
#ifdef __NR_brk
	[__NR_brk] = {UF_USED, NODE_SYSCALL_BRK_4},
#endif
#ifdef __NR_semget
	[__NR_semget] = {UF_USED, NODE_SYSCALL_SEMGET},
#endif
#ifdef __NR_semop
	[__NR_semop] = {UF_USED, NODE_SYSCALL_SEMOP},
#endif
#ifdef __NR_semctl
	[__NR_semctl] = {UF_USED, NODE_SYSCALL_SEMCTL},
#endif
#ifdef __NR_seccomp
	[__NR_seccomp] = {UF_USED, NODE_SYSCALL_SECCOMP},
#endif
#ifdef __NR_userfaultfd
	[__NR_userfaultfd] = {UF_USED, NODE_SYSCALL_USERFAULTFD},
#endif
#ifdef __NR_copy_file_range
	[__NR_copy_file_range] = {UF_USED, NODE_SYSCALL_COPY_FILE_RANGE},
#endif
#ifdef __NR_bpf
	[__NR_bpf] = {UF_USED, NODE_SYSCALL_BPF},
#endif
#ifdef __NR_epoll_create
	[__NR_epoll_create] = {UF_USED, NODE_SYSCALL_EPOLL_CREATE},
#endif
#ifdef __NR_epoll_ctl
	[__NR_epoll_ctl] = {UF_USED, NODE_SYSCALL_EPOLL_CTL},
#endif
#ifdef __NR_inotify_init1
	[__NR_inotify_init1] = {UF_USED, NODE_SYSCALL_INOTIFY_INIT1},
#endif
#ifdef __NR_inotify_init
	[__NR_inotify_init] = {UF_USED, NODE_SYSCALL_INOTIFY_INIT},
#endif
#ifdef __NR_sendfile
	[__NR_sendfile] = {UF_USED, NODE_SYSCALL_SENDFILE},
#endif
#ifdef __NR_syslog
	[__NR_syslog] = {UF_USED, NODE_SYSCALL_SYSLOG},
#endif
#ifdef __NR_umount2
	[__NR_umount2] = {UF_USED, NODE_SYSCALL_UMOUNT},
#endif
#ifdef __NR_umount
	[__NR_umount] = {UF_USED, NODE_SYSCALL_UMOUNT},
#endif
#ifdef __NR_ptrace
	[__NR_ptrace] = {UF_USED, NODE_SYSCALL_PTRACE},
#endif
#ifdef __NR_lstat
	[__NR_lstat] = {UF_USED, NODE_SYSCALL_LSTAT},
#endif
#ifdef __NR_stat
	[__NR_stat] = {UF_USED, NODE_SYSCALL_STAT},
#endif
#ifdef __NR_stat64
	[__NR_stat64] = {UF_USED, NODE_SYSCALL_STAT64},
#endif
#ifdef __NR_lstat64
	[__NR_lstat64] = {UF_USED, NODE_SYSCALL_LSTAT64},
#endif
#ifdef __NR_mmap
	[__NR_mmap] = {UF_USED, NODE_SYSCALL_MMAP},
#endif
#ifdef __NR_mmap2
	[__NR_mmap2] = {UF_USED, NODE_SYSCALL_MMAP2},
#endif
#ifdef __NR_mprotect
	[__NR_mprotect] = {UF_USED, NODE_SYSCALL_MPROTECT},
#endif
#ifdef __NR_munmap
	[__NR_munmap] = {UF_USED, NODE_SYSCALL_MUNMAP},
#endif
#ifdef __NR_mount
	[__NR_mount] = {UF_USED, NODE_SYSCALL_MOUNT},
#endif
#ifdef __NR_select
	[__NR_select] = {UF_USED, NODE_SYSCALL_SELECT},
#endif
#ifdef __NR_process_vm_readv
	[__NR_process_vm_readv] = {UF_USED, NODE_SYSCALL_PROCESS_VM_READV},
#endif
#ifdef __NR_process_vm_writev
	[__NR_process_vm_writev] = {UF_USED, NODE_SYSCALL_PROCESS_VM_WRITEV},
#endif
#ifdef __NR_quotactl
	[__NR_quotactl] = {UF_USED, NODE_SYSCALL_QUOTACTL},
#endif
#ifdef __NR_pause
	[__NR_pause] = {UF_USED, NODE_SYSCALL_PAUSE},
#endif
#ifdef __NR_sched_setparam
	[__NR_sched_setparam] = {UF_USED, NODE_SYSCALL_SCHED_SETPARAM},
#endif
#ifdef __NR_sched_getparam
	[__NR_sched_getparam] = {UF_USED, NODE_SYSCALL_SCHED_GETPARAM},
#endif
#ifdef __NR_sched_setscheduler
	[__NR_sched_setscheduler] = {UF_USED, NODE_SYSCALL_SCHED_SETSCHEDULER},
#endif
#ifdef __NR_sched_getscheduler
	[__NR_sched_getscheduler] = {UF_USED, NODE_SYSCALL_SCHED_GETSCHEDULER},
#endif
#ifdef __NR_sched_get_priority_max
	[__NR_sched_get_priority_max] = {UF_USED, NODE_SYSCALL_SCHED_GET_PRIORITY_MAX},
#endif
#ifdef __NR_getitimer
	[__NR_getitimer] = {UF_USED, NODE_SYSCALL_GETITIMER},
#endif
#ifdef __NR_setitimer
	[__NR_setitimer] = {UF_USED, NODE_SYSCALL_SETITIMER},
#endif
#ifdef __NR_alarm
	[__NR_alarm] = {UF_USED, NODE_SYSCALL_ALARM},
#endif
#ifdef __NR_sched_get_priority_min
	[__NR_sched_get_priority_min] = {UF_USED, NODE_SYSCALL_SCHED_GET_PRIORITY_MIN},
#endif
#ifdef __NR_sched_rr_get_interval
	[__NR_sched_rr_get_interval] = {UF_USED, NODE_SYSCALL_SCHED_RR_GET_INTERVAL},
#endif
#ifdef __NR_getresuid
	[__NR_getresuid] = {UF_USED, NODE_SYSCALL_GETRESUID},
#endif
#ifdef __NR_getresgid
	[__NR_getresgid] = {UF_USED, NODE_SYSCALL_GETRESGID},
#endif
#ifdef __NR_getdents
	[__NR_getdents] = {UF_USED, NODE_SYSCALL_GETDENTS},
#endif
#ifdef __NR_getdents64
	[__NR_getdents64] = {UF_USED, NODE_SYSCALL_GETDENTS64},
#endif
#ifdef __NR_exit
	[__NR_exit] = {UF_USED, NODE_SYSCALL_EXIT},
#endif
#ifdef __NR_exit_group
	[__NR_exit_group] = {UF_USED, NODE_SYSCALL_EXIT_GROUP},
#endif

#endif
