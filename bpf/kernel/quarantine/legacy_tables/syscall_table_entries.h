#ifdef __NR_open
	[__NR_open] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_OPEN},
#endif
#ifdef __NR_creat
	[__NR_creat] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_CREAT},
#endif
	[__NR_close] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_CLOSE},
	[__NR_brk] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_BRK_4},
	[__NR_read] = {UF_USED, NODE_SYSCALL_READ},
	[__NR_write] = {UF_USED, NODE_SYSCALL_WRITE},
	[__NR_execve] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_EXECVE_19},
	[__NR_clone] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_CLONE_20},
#ifdef __NR_fork
	[__NR_fork] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_FORK_20},
#endif
#ifdef __NR_vfork
	[__NR_vfork] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_VFORK_20},
#endif
#ifdef __NR_pipe
	[__NR_pipe] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_PIPE},
#endif
	[__NR_pipe2] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_PIPE},
#ifdef __NR_eventfd
	[__NR_eventfd] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_EVENTFD},
#endif
	[__NR_eventfd2] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_EVENTFD},
	[__NR_futex] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_FUTEX},
#ifdef __NR_stat
	[__NR_stat] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_STAT},
#endif
#ifdef __NR_lstat
	[__NR_lstat] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_LSTAT},
#endif
	[__NR_fstat] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_FSTAT},
#ifdef __NR_epoll_wait
	[__NR_epoll_wait] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_EPOLLWAIT},
#endif
#ifdef __NR_poll
	[__NR_poll] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_POLL},
#endif
#ifdef __NR_select
	[__NR_select] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_SELECT},
#endif
	[__NR_lseek] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_LSEEK},
	[__NR_ioctl] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_IOCTL_3},
	[__NR_getcwd] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_GETCWD},
	[__NR_chdir] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_CHDIR},
	[__NR_fchdir] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_FCHDIR},
#ifdef __NR_mkdir
	[__NR_mkdir] = {UF_USED, NODE_SYSCALL_MKDIR_2},
#endif
#ifdef __NR_rmdir
	[__NR_rmdir] = {UF_USED, NODE_SYSCALL_RMDIR_2},
#endif
	[__NR_openat] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_OPENAT_2},
	[__NR_mkdirat] = {UF_USED, NODE_SYSCALL_MKDIRAT},
#ifdef __NR_link
	[__NR_link] = {UF_USED, NODE_SYSCALL_LINK_2},
#endif
	[__NR_linkat] = {UF_USED, NODE_SYSCALL_LINKAT_2},
#ifdef __NR_unlink
	[__NR_unlink] = {UF_USED, NODE_SYSCALL_UNLINK_2},
#endif
	[__NR_unlinkat] = {UF_USED, NODE_SYSCALL_UNLINKAT_2},
	[__NR_pread64] = {UF_USED, NODE_SYSCALL_PREAD},
	[__NR_pwrite64] = {UF_USED, NODE_SYSCALL_PWRITE},
	[__NR_readv] = {UF_USED, NODE_SYSCALL_READV},
	[__NR_writev] = {UF_USED, NODE_SYSCALL_WRITEV},
	[__NR_preadv] = {UF_USED, NODE_SYSCALL_PREADV},
	[__NR_pwritev] = {UF_USED, NODE_SYSCALL_PWRITEV},
	[__NR_dup] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_DUP},
#ifdef __NR_dup2
	[__NR_dup2] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_DUP},
#endif
	[__NR_dup3] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_DUP},
#ifdef __NR_signalfd
	[__NR_signalfd] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_SIGNALFD},
#endif
	[__NR_signalfd4] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_SIGNALFD},
	[__NR_kill] = {UF_USED, NODE_SYSCALL_KILL},
	[__NR_tkill] = {UF_USED, NODE_SYSCALL_TKILL},
	[__NR_tgkill] = {UF_USED, NODE_SYSCALL_TGKILL},
	[__NR_nanosleep] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_NANOSLEEP},
	[__NR_timerfd_create] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_TIMERFD_CREATE},
#ifdef __NR_inotify_init
	[__NR_inotify_init] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_INOTIFY_INIT},
#endif
	[__NR_inotify_init1] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_INOTIFY_INIT},
	[__NR_fchmodat] = {UF_USED, NODE_SYSCALL_FCHMODAT},
	[__NR_fchmod] = {UF_USED, NODE_SYSCALL_FCHMOD},
#ifdef __NR_getrlimit
	[__NR_getrlimit] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_GETRLIMIT},
#endif
	[__NR_setrlimit] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_SETRLIMIT},
#ifdef __NR_prlimit64
	[__NR_prlimit64] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_PRLIMIT},
#endif
#ifdef __NR_ugetrlimit
	[__NR_ugetrlimit] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_GETRLIMIT},
#endif
	[__NR_fcntl] = {UF_USED, NODE_SYSCALL_FCNTL},
#ifdef __NR_fcntl64
	[__NR_fcntl64] = {UF_USED, NODE_SYSCALL_FCNTL},
#endif
	[__NR_pselect6] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
#ifdef __NR_epoll_create
	[__NR_epoll_create] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
#endif
	[__NR_epoll_ctl] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
#ifdef __NR_uselib
	[__NR_uselib] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
#endif
	[__NR_sched_setparam] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
	[__NR_sched_getparam] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
	[__NR_syslog] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
#ifdef __NR_chmod
	[__NR_chmod] = {UF_USED, NODE_SYSCALL_CHMOD},
#endif
#ifdef __NR_lchown
	[__NR_lchown] = {UF_USED, NODE_GENERIC},
#endif
#ifdef __NR_utime
	[__NR_utime] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
#endif
	[__NR_mount] = {UF_USED, NODE_SYSCALL_MOUNT},
	[__NR_umount2] = {UF_USED, NODE_SYSCALL_UMOUNT},
	[__NR_ptrace] = {UF_USED, NODE_SYSCALL_PTRACE},
#ifdef __NR_alarm
	[__NR_alarm] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
#endif
#ifdef __NR_pause
	[__NR_pause] = {UF_USED | UF_ALWAYS_DROP, NODE_GENERIC},
#endif
#ifndef __NR_socketcall
	[__NR_socket] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SOCKET_SOCKET},
	[__NR_bind] = {UF_USED | UF_NEVER_DROP, NODE_SOCKET_BIND},
	[__NR_connect] = {UF_USED | UF_SIMPLEDRIVER_KEEP, NODE_SOCKET_CONNECT},
	[__NR_listen] = {UF_USED, NODE_SOCKET_LISTEN},
	[__NR_accept] = {UF_USED | UF_SIMPLEDRIVER_KEEP, NODE_SOCKET_ACCEPT_5},
	[__NR_getsockname] = {UF_USED | UF_ALWAYS_DROP, NODE_SOCKET_GETSOCKNAME},
	[__NR_getpeername] = {UF_USED | UF_ALWAYS_DROP, NODE_SOCKET_GETPEERNAME},
	[__NR_socketpair] = {UF_USED | UF_NEVER_DROP, NODE_SOCKET_SOCKETPAIR},
	[__NR_sendto] = {UF_USED, NODE_SOCKET_SENDTO},
	[__NR_recvfrom] = {UF_USED, NODE_SOCKET_RECVFROM},
	[__NR_shutdown] = {UF_USED, NODE_SOCKET_SHUTDOWN},
	[__NR_setsockopt] = {UF_USED | UF_ALWAYS_DROP, NODE_SOCKET_SETSOCKOPT},
	[__NR_getsockopt] = {UF_USED, NODE_SOCKET_GETSOCKOPT},
	[__NR_sendmsg] = {UF_USED, NODE_SOCKET_SENDMSG},
	[__NR_accept4] = {UF_USED | UF_SIMPLEDRIVER_KEEP, NODE_SOCKET_ACCEPT4_5},
#endif
#ifdef __NR_sendmmsg
	[__NR_sendmmsg] = {UF_USED, NODE_SOCKET_SENDMMSG},
#endif
#ifdef __NR_recvmsg
	[__NR_recvmsg] = {UF_USED, NODE_SOCKET_RECVMSG},
#endif
#ifdef __NR_recvmmsg
	[__NR_recvmmsg] = {UF_USED, NODE_SOCKET_RECVMMSG},
#endif
#ifdef __NR_stat64
	[__NR_stat64] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_STAT64},
#endif
#ifdef __NR_fstat64
	[__NR_fstat64] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_FSTAT64},
#endif
#ifdef __NR__llseek
	[__NR__llseek] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_LLSEEK},
#endif
#ifdef __NR_mmap
	[__NR_mmap] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_MMAP},
#endif
#ifdef __NR_mmap2
	[__NR_mmap2] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_MMAP2},
#endif
	[__NR_munmap] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_MUNMAP},
	[__NR_splice] = {UF_USED, NODE_SYSCALL_SPLICE},
#ifdef __NR_process_vm_readv
	[__NR_process_vm_readv] = {UF_USED, NODE_GENERIC},
#endif
#ifdef __NR_process_vm_writev
	[__NR_process_vm_writev] = {UF_USED, NODE_GENERIC},
#endif
#ifdef __NR_rename
	[__NR_rename] = {UF_USED, NODE_SYSCALL_RENAME},
#endif
	[__NR_renameat] = {UF_USED, NODE_SYSCALL_RENAMEAT},
#ifdef __NR_symlink
	[__NR_symlink] = {UF_USED, NODE_SYSCALL_SYMLINK},
#endif
	[__NR_symlinkat] = {UF_USED, NODE_SYSCALL_SYMLINKAT},
	[__NR_sendfile] = {UF_USED, NODE_SYSCALL_SENDFILE},
#ifdef __NR_sendfile64
	[__NR_sendfile64] = {UF_USED, NODE_SYSCALL_SENDFILE},
#endif
#ifdef __NR_quotactl
	[__NR_quotactl] = {UF_USED, NODE_SYSCALL_QUOTACTL},
#endif
#ifdef __NR_setresuid
	[__NR_setresuid] = {UF_USED, NODE_SYSCALL_SETRESUID},
#endif
#ifdef __NR_setresuid32
	[__NR_setresuid32] = {UF_USED, NODE_SYSCALL_SETRESUID},
#endif
#ifdef __NR_setresgid
	[__NR_setresgid] = {UF_USED, NODE_SYSCALL_SETRESGID},
#endif
#ifdef __NR_setresgid32
	[__NR_setresgid32] = {UF_USED, NODE_SYSCALL_SETRESGID},
#endif
#ifdef __NR_setuid
	[__NR_setuid] = {UF_USED, NODE_SYSCALL_SETUID},
#endif
#ifdef __NR_setuid32
	[__NR_setuid32] = {UF_USED, NODE_SYSCALL_SETUID},
#endif
#ifdef __NR_setgid
	[__NR_setgid] = {UF_USED, NODE_SYSCALL_SETGID},
#endif
#ifdef __NR_setgid32
	[__NR_setgid32] = {UF_USED, NODE_SYSCALL_SETGID},
#endif
#ifdef __NR_getuid
	[__NR_getuid] = {UF_USED, NODE_SYSCALL_GETUID},
#endif
#ifdef __NR_getuid32
	[__NR_getuid32] = {UF_USED, NODE_SYSCALL_GETUID},
#endif
#ifdef __NR_geteuid
	[__NR_geteuid] = {UF_USED, NODE_SYSCALL_GETEUID},
#endif
#ifdef __NR_geteuid32
	[__NR_geteuid32] = {UF_USED, NODE_SYSCALL_GETEUID},
#endif
#ifdef __NR_getgid
	[__NR_getgid] = {UF_USED, NODE_SYSCALL_GETGID},
#endif
#ifdef __NR_getgid32
	[__NR_getgid32] = {UF_USED, NODE_SYSCALL_GETGID},
#endif
#ifdef __NR_getegid
	[__NR_getegid] = {UF_USED, NODE_SYSCALL_GETEGID},
#endif
#ifdef __NR_getegid32
	[__NR_getegid32] = {UF_USED, NODE_SYSCALL_GETEGID},
#endif
#ifdef __NR_getresuid
	[__NR_getresuid] = {UF_USED, NODE_SYSCALL_GETRESUID},
#endif
#ifdef __NR_getresuid32
	[__NR_getresuid32] = {UF_USED, NODE_SYSCALL_GETRESUID},
#endif
#ifdef __NR_getresgid
	[__NR_getresgid] = {UF_USED, NODE_SYSCALL_GETRESGID},
#endif
#ifdef __NR_getresgid32
	[__NR_getresgid32] = {UF_USED, NODE_SYSCALL_GETRESGID},
#endif
#ifdef __NR_getdents
	[__NR_getdents] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_GETDENTS},
#endif
	[__NR_getdents64] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_GETDENTS64},
#ifdef __NR_setns
	[__NR_setns] = {UF_USED, NODE_SYSCALL_SETNS},
#endif
#ifdef __NR_unshare
	[__NR_unshare] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_UNSHARE},
#endif
	[__NR_flock] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_FLOCK},
#ifdef __NR_semop
	[__NR_semop] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_SEMOP},
#endif
#ifdef __NR_semget
	[__NR_semget] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_SEMGET},
#endif
#ifdef __NR_semctl
	[__NR_semctl] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_SEMCTL},
#endif
	[__NR_ppoll] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_PPOLL},
#ifdef __NR_access
	[__NR_access] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_ACCESS},
#endif
#ifdef __NR_chroot
	[__NR_chroot] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_CHROOT},
#endif
	[__NR_setsid] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_SETSID},
	[__NR_setpgid] = {UF_USED | UF_ALWAYS_DROP, NODE_SYSCALL_SETPGID},
#ifdef __NR_bpf
	[__NR_bpf] = {UF_USED, NODE_SYSCALL_BPF},
#endif
#ifdef __NR_seccomp
	[__NR_seccomp] = {UF_USED, NODE_SYSCALL_SECCOMP},
#endif
#ifdef __NR_renameat2
	[__NR_renameat2] = {UF_USED, NODE_SYSCALL_RENAMEAT2},
#endif
#ifdef __NR_userfaultfd
	[__NR_userfaultfd] = {UF_USED | UF_NEVER_DROP, NODE_SYSCALL_USERFAULTFD},
#endif
#ifdef __NR_openat2
	[__NR_openat2] = {UF_USED, NODE_SYSCALL_OPENAT2},
#endif
#ifdef __NR_clone3
	[__NR_clone3] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_CLONE3},
#endif
#ifdef __NR_mprotect
	[__NR_mprotect] = {UF_USED, NODE_SYSCALL_MPROTECT},
#endif
#ifdef __NR_execveat
	[__NR_execveat] = {UF_USED | UF_NEVER_DROP | UF_SIMPLEDRIVER_KEEP, NODE_SYSCALL_EXECVEAT},
#endif
#ifdef __NR_copy_file_range
	[__NR_copy_file_range] = {UF_USED, NODE_SYSCALL_COPY_FILE_RANGE},
#endif
