#ifndef NODROP_BPF_NOD_EVENT_FILLERS_LIST_H_
#define NODROP_BPF_NOD_EVENT_FILLERS_LIST_H_

/*
 * Active NoDrop eBPF filler ids.
 *
 * This list is intentionally limited to fillers that are implemented in the
 * NoDrop BPF path and are used by event dispatch or userspace tail binding.
 * The copied sysdig filler list remains in sysdig_ppm_fillers.h as reference.
 */
#define NOD_BPF_FILLER_LIST_MAPPER(FN)   \
	FN(sys_autofill)                     \
	FN(sys_empty)                        \
	FN(sys_getcwd_x)                     \
	FN(sys_getdents_x)                   \
	FN(sys_getdents64_x)                 \
	FN(sys_single_x)                     \
	FN(sys_fstat_x)                      \
	FN(sys_open_x)                       \
	FN(sys_read_x)                       \
	FN(sys_write_x)                      \
	FN(proc_startupdate)                 \
	FN(sys_socketpair_x)                 \
	FN(sys_setsockopt_x)                 \
	FN(sys_getsockopt_x)                 \
	FN(sys_connect_x)                    \
	FN(sys_accept4_x)                    \
	FN(sys_accept_x)                     \
	FN(sys_send_x)                       \
	FN(sys_sendto_x)                     \
	FN(sys_sendmsg_x)                    \
	FN(sys_sendmmsg_x)                   \
	FN(sys_recv_x)                       \
	FN(sys_recvfrom_x)                   \
	FN(sys_recvmsg_x)                    \
	FN(sys_recvmmsg_x)                   \
	FN(sys_shutdown_x)                   \
	FN(sys_creat_x)                      \
	FN(sys_pipe_x)                       \
	FN(sys_eventfd_x)                    \
	FN(sys_futex_x)                      \
	FN(sys_lseek_x)                      \
	FN(sys_llseek_x)                     \
	FN(sys_socket_bind_x)                \
	FN(sys_poll_x)                       \
	FN(sys_writev_x)                     \
	FN(sys_readv_x)                      \
	FN(sys_preadv_x)                     \
	FN(sys_pwritev_x)                    \
	FN(sys_nanosleep_x)                  \
	FN(sys_getrlimit_x)                  \
	FN(sys_setrlimit_x)                  \
	FN(sys_prlimit_x)                    \
	FN(sys_fcntl_x)                      \
	FN(sys_ptrace_x)                     \
	FN(sys_mmap_x)                       \
	FN(sys_mmap2_x)                      \
	FN(sys_brk_x)                        \
	FN(sys_munmap_x)                     \
	FN(sys_renameat_x)                   \
	FN(sys_renameat2_x)                  \
	FN(sys_symlinkat_x)                  \
	FN(sys_sendfile_x)                   \
	FN(sys_quotactl_x)                   \
	FN(sys_getresuid_and_gid_x)          \
	FN(sys_setns_x)                      \
	FN(sys_unshare_x)                    \
	FN(sys_flock_x)                      \
	FN(sys_semop_x)                      \
	FN(sys_semget_x)                     \
	FN(sys_semctl_x)                     \
	FN(sys_ppoll_x)                      \
	FN(sys_mount_x)                      \
	FN(sys_access_x)                     \
	FN(sys_socket_x)                     \
	FN(sys_bpf_x)                        \
	FN(sys_seccomp_x)                    \
	FN(sys_unlinkat_x)                   \
	FN(sys_fchmodat_x)                   \
	FN(sys_chmod_x)                      \
	FN(sys_fchmod_x)                     \
	FN(sys_chown_x)                      \
	FN(sys_lchown_x)                     \
	FN(sys_fchown_x)                     \
	FN(sys_fchownat_x)                   \
	FN(sys_mkdirat_x)                    \
	FN(sys_openat_x)                     \
	FN(sys_openat2_x)                    \
	FN(sys_linkat_x)                     \
	FN(sys_mprotect_x)                   \
	FN(sys_copy_file_range_x)            \
	FN(sys_dup_x)                        \
	FN(sys_epoll_create_x)               \
	FN(sys_epoll_wait_x)                 \
	FN(sys_close_x)                      \
	FN(sys_fchdir_x)                     \
	FN(sys_ioctl_x)                      \
	FN(sys_mkdir_x)                      \
	FN(sys_setgid_x)                     \
	FN(sys_setpgid_x)                    \
	FN(sys_setresgid_x)                  \
	FN(sys_listen_x)                     \
	FN(sys_signalfd_x)                   \
	FN(sys_splice_x)                     \
	FN(sys_umount_x)                     \
	FN(sys_umount2_x)                    \
	FN(sys_timerfd_create_x)             \
	FN(sys_inotify_init_x)               \
	FN(sys_inotify_init1_x)              \
	FN(sys_kill_x)                       \
	FN(sys_tkill_x)                      \
	FN(sys_tgkill_x)                     \
	FN(sys_mknod_x)                      \
	FN(sys_mknodat_x)                    \
	FN(sys_newfstatat_x)                 \
	FN(sys_process_vm_readv_x)           \
	FN(sys_process_vm_writev_x)          \
	FN(sys_pread64_x)                    \
	FN(sys_pwrite64_x)                   \
	FN(sys_setuid_x)                     \
	FN(sys_setresuid_x)

#endif
