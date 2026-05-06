#ifndef NODROP_BPF_ACTIVE_FILLERS_H_
#define NODROP_BPF_ACTIVE_FILLERS_H_

#include "nodrop_bpf_tables/filler_ids.h"

/*
 * Active NoDrop BPF filler manifest.
 *
 * The first column is the NoDrop kmod FILLER_LIST_MAPPER name. The second
 * column is the active BPF tail program stem. Both columns must match the
 * NoDrop kmod FILLER_LIST_MAPPER name for active code.
 */
#define NODROP_BPF_ACTIVE_FILLERS(FN) \
	FN(sys_generic, sys_generic, "tail_enter_sys_generic", "tail_exit_sys_generic") \
	FN(sys_open, sys_open, "tail_enter_sys_open", "tail_exit_sys_open") \
	FN(sys_empty, sys_empty, "tail_enter_sys_empty", "tail_exit_sys_empty") \
	FN(sys_read, sys_read, "tail_enter_sys_read", "tail_exit_sys_read") \
	FN(sys_write, sys_write, "tail_enter_sys_write", "tail_exit_sys_write") \
	FN(sys_execve, sys_execve, "tail_enter_sys_execve", "tail_exit_sys_execve") \
	FN(sys_execveat, sys_execveat, "tail_enter_sys_execveat", "tail_exit_sys_execveat") \
	FN(sys_socket_bind, sys_socket_bind, "tail_enter_sys_socket_bind", "tail_exit_sys_socket_bind") \
	FN(sys_connect, sys_connect, "tail_enter_sys_connect", "tail_exit_sys_connect") \
	FN(sys_send, sys_send, "tail_enter_sys_send", "tail_exit_sys_send") \
	FN(sys_sendto, sys_sendto, "tail_enter_sys_sendto", "tail_exit_sys_sendto") \
	FN(sys_recv, sys_recv, "tail_enter_sys_recv", "tail_exit_sys_recv") \
	FN(sys_recvfrom, sys_recvfrom, "tail_enter_sys_recvfrom", "tail_exit_sys_recvfrom") \
	FN(sys_shutdown, sys_shutdown, "tail_enter_sys_shutdown", "tail_exit_sys_shutdown") \
	FN(sys_socketpair, sys_socketpair, "tail_enter_sys_socketpair", "tail_exit_sys_socketpair") \
	FN(sys_setsockopt, sys_setsockopt, "tail_enter_sys_setsockopt", "tail_exit_sys_setsockopt") \
	FN(sys_getsockopt, sys_getsockopt, "tail_enter_sys_getsockopt", "tail_exit_sys_getsockopt") \
	FN(sys_sendmsg, sys_sendmsg, "tail_enter_sys_sendmsg", "tail_exit_sys_sendmsg") \
	FN(sys_recvmsg, sys_recvmsg, "tail_enter_sys_recvmsg", "tail_exit_sys_recvmsg") \
	FN(sys_creat, sys_creat, "tail_enter_sys_creat", "tail_exit_sys_creat") \
	FN(sys_pipe, sys_pipe, "tail_enter_sys_pipe", "tail_exit_sys_pipe") \
	FN(sys_eventfd, sys_eventfd, "tail_enter_sys_eventfd", "tail_exit_sys_eventfd") \
	FN(sys_futex, sys_futex, "tail_enter_sys_futex", "tail_exit_sys_futex") \
	FN(sys_poll, sys_poll, "tail_enter_sys_poll", "tail_exit_sys_poll") \
	FN(sys_lseek, sys_lseek, "tail_enter_sys_lseek", "tail_exit_sys_lseek") \
	FN(sys_llseek, sys_llseek, "tail_enter_sys_llseek", "tail_exit_sys_llseek") \
	FN(sys_pread, sys_pread, "tail_enter_sys_pread", "tail_exit_sys_pread") \
	FN(sys_pwrite, sys_pwrite, "tail_enter_sys_pwrite", "tail_exit_sys_pwrite") \
	FN(sys_readv_preadv, sys_readv_preadv, "tail_enter_sys_readv_preadv", "tail_exit_sys_readv_preadv") \
	FN(sys_writev, sys_writev, "tail_enter_sys_writev", "tail_exit_sys_writev") \
	FN(sys_preadv, sys_preadv, "tail_enter_sys_preadv", "tail_exit_sys_preadv") \
	FN(sys_pwritev, sys_pwritev, "tail_enter_sys_pwritev", "tail_exit_sys_pwritev") \
	FN(sys_nanosleep, sys_nanosleep, "tail_enter_sys_nanosleep", "tail_exit_sys_nanosleep") \
	FN(sys_getrlimit_setrlrimit, sys_getrlimit_setrlrimit, "tail_enter_sys_getrlimit_setrlrimit", "tail_exit_sys_getrlimit_setrlrimit") \
	FN(sys_prlimit, sys_prlimit, "tail_enter_sys_prlimit", "tail_exit_sys_prlimit") \
	FN(sys_fcntl, sys_fcntl, "tail_enter_sys_fcntl", "tail_exit_sys_fcntl") \
	FN(sys_brk_munmap_mmap, sys_brk_munmap_mmap, "tail_enter_sys_brk_munmap_mmap", "tail_exit_sys_brk_munmap_mmap") \
	FN(sys_ptrace, sys_ptrace, "tail_enter_sys_ptrace", "tail_exit_sys_ptrace") \
	FN(sys_renameat, sys_renameat, "tail_enter_sys_renameat", "tail_exit_sys_renameat") \
	FN(sys_symlinkat, sys_symlinkat, "tail_enter_sys_symlinkat", "tail_exit_sys_symlinkat") \
	FN(sys_sendfile, sys_sendfile, "tail_enter_sys_sendfile", "tail_exit_sys_sendfile") \
	FN(sys_quotactl, sys_quotactl, "tail_enter_sys_quotactl", "tail_exit_sys_quotactl") \
	FN(sys_getresuid_and_gid, sys_getresuid_and_gid, "tail_enter_sys_getresuid_and_gid", "tail_exit_sys_getresuid_and_gid") \
	FN(proc_startupdate, proc_startupdate, "tail_enter_proc_startupdate", "tail_exit_proc_startupdate") \
	FN(sys_setns, sys_setns, "tail_enter_sys_setns", "tail_exit_sys_setns") \
	FN(sys_flock, sys_flock, "tail_enter_sys_flock", "tail_exit_sys_flock") \
	FN(sys_accept, sys_accept, "tail_enter_sys_accept", "tail_exit_sys_accept") \
	FN(sys_accept4, sys_accept4, "tail_enter_sys_accept4", "tail_exit_sys_accept4") \
	FN(sys_semop, sys_semop, "tail_enter_sys_semop", "tail_exit_sys_semop") \
	FN(sys_semctl, sys_semctl, "tail_enter_sys_semctl", "tail_exit_sys_semctl") \
	FN(sys_ppoll, sys_ppoll, "tail_enter_sys_ppoll", "tail_exit_sys_ppoll") \
	FN(sys_mount, sys_mount, "tail_enter_sys_mount", "tail_exit_sys_mount") \
	FN(sys_semget, sys_semget, "tail_enter_sys_semget", "tail_exit_sys_semget") \
	FN(sys_access, sys_access, "tail_enter_sys_access", "tail_exit_sys_access") \
	FN(sys_unshare, sys_unshare, "tail_enter_sys_unshare", "tail_exit_sys_unshare") \
	FN(sys_bpf, sys_bpf, "tail_enter_sys_bpf", "tail_exit_sys_bpf") \
	FN(sys_unlinkat, sys_unlinkat, "tail_enter_sys_unlinkat", "tail_exit_sys_unlinkat") \
	FN(sys_mkdirat, sys_mkdirat, "tail_enter_sys_mkdirat", "tail_exit_sys_mkdirat") \
	FN(sys_openat, sys_openat, "tail_enter_sys_openat", "tail_exit_sys_openat") \
	FN(sys_linkat, sys_linkat, "tail_enter_sys_linkat", "tail_exit_sys_linkat") \
	FN(sys_fchmodat, sys_fchmodat, "tail_enter_sys_fchmodat", "tail_exit_sys_fchmodat") \
	FN(sys_chmod, sys_chmod, "tail_enter_sys_chmod", "tail_exit_sys_chmod") \
	FN(sys_fchmod, sys_fchmod, "tail_enter_sys_fchmod", "tail_exit_sys_fchmod") \
	FN(sys_renameat2, sys_renameat2, "tail_enter_sys_renameat2", "tail_exit_sys_renameat2") \
	FN(sys_openat2, sys_openat2, "tail_enter_sys_openat2", "tail_exit_sys_openat2") \
	FN(sys_mprotect, sys_mprotect, "tail_enter_sys_mprotect", "tail_exit_sys_mprotect") \
	FN(sys_copy_file_range, sys_copy_file_range, "tail_enter_sys_copy_file_range", "tail_exit_sys_copy_file_range")

#endif

#ifdef NODROP_BPF_ACTIVE_EMIT_PROGRAM_INCLUDES
#include "nodrop_bpf_tail_called/sys_generic.bpf.c"
#include "nodrop_bpf_tail_called/proc_startupdate.bpf.c"
#include "nodrop_bpf_tail_called/sys_accept.bpf.c"
#include "nodrop_bpf_tail_called/sys_accept4.bpf.c"
#include "nodrop_bpf_tail_called/sys_access.bpf.c"
#include "nodrop_bpf_tail_called/sys_bpf.bpf.c"
#include "nodrop_bpf_tail_called/sys_brk_munmap_mmap.bpf.c"
#include "nodrop_bpf_tail_called/sys_chmod.bpf.c"
#include "nodrop_bpf_tail_called/sys_connect.bpf.c"
#include "nodrop_bpf_tail_called/sys_copy_file_range.bpf.c"
#include "nodrop_bpf_tail_called/sys_creat.bpf.c"
#include "nodrop_bpf_tail_called/sys_empty.bpf.c"
#include "nodrop_bpf_tail_called/sys_eventfd.bpf.c"
#include "nodrop_bpf_tail_called/sys_execve.bpf.c"
#include "nodrop_bpf_tail_called/sys_execveat.bpf.c"
#include "nodrop_bpf_tail_called/sys_fchmod.bpf.c"
#include "nodrop_bpf_tail_called/sys_fchmodat.bpf.c"
#include "nodrop_bpf_tail_called/sys_fcntl.bpf.c"
#include "nodrop_bpf_tail_called/sys_flock.bpf.c"
#include "nodrop_bpf_tail_called/sys_futex.bpf.c"
#include "nodrop_bpf_tail_called/sys_getresuid_and_gid.bpf.c"
#include "nodrop_bpf_tail_called/sys_getrlimit_setrlrimit.bpf.c"
#include "nodrop_bpf_tail_called/sys_getsockopt.bpf.c"
#include "nodrop_bpf_tail_called/sys_linkat.bpf.c"
#include "nodrop_bpf_tail_called/sys_llseek.bpf.c"
#include "nodrop_bpf_tail_called/sys_lseek.bpf.c"
#include "nodrop_bpf_tail_called/sys_mkdirat.bpf.c"
#include "nodrop_bpf_tail_called/sys_mount.bpf.c"
#include "nodrop_bpf_tail_called/sys_mprotect.bpf.c"
#include "nodrop_bpf_tail_called/sys_nanosleep.bpf.c"
#include "nodrop_bpf_tail_called/sys_open.bpf.c"
#include "nodrop_bpf_tail_called/sys_openat.bpf.c"
#include "nodrop_bpf_tail_called/sys_openat2.bpf.c"
#include "nodrop_bpf_tail_called/sys_pipe.bpf.c"
#include "nodrop_bpf_tail_called/sys_poll.bpf.c"
#include "nodrop_bpf_tail_called/sys_ppoll.bpf.c"
#include "nodrop_bpf_tail_called/sys_pread.bpf.c"
#include "nodrop_bpf_tail_called/sys_preadv.bpf.c"
#include "nodrop_bpf_tail_called/sys_prlimit.bpf.c"
#include "nodrop_bpf_tail_called/sys_ptrace.bpf.c"
#include "nodrop_bpf_tail_called/sys_pwrite.bpf.c"
#include "nodrop_bpf_tail_called/sys_pwritev.bpf.c"
#include "nodrop_bpf_tail_called/sys_quotactl.bpf.c"
#include "nodrop_bpf_tail_called/sys_read.bpf.c"
#include "nodrop_bpf_tail_called/sys_readv_preadv.bpf.c"
#include "nodrop_bpf_tail_called/sys_recv.bpf.c"
#include "nodrop_bpf_tail_called/sys_recvfrom.bpf.c"
#include "nodrop_bpf_tail_called/sys_recvmsg.bpf.c"
#include "nodrop_bpf_tail_called/sys_renameat.bpf.c"
#include "nodrop_bpf_tail_called/sys_renameat2.bpf.c"
#include "nodrop_bpf_tail_called/sys_send.bpf.c"
#include "nodrop_bpf_tail_called/sys_sendfile.bpf.c"
#include "nodrop_bpf_tail_called/sys_sendmsg.bpf.c"
#include "nodrop_bpf_tail_called/sys_sendto.bpf.c"
#include "nodrop_bpf_tail_called/sys_semctl.bpf.c"
#include "nodrop_bpf_tail_called/sys_semget.bpf.c"
#include "nodrop_bpf_tail_called/sys_semop.bpf.c"
#include "nodrop_bpf_tail_called/sys_setns.bpf.c"
#include "nodrop_bpf_tail_called/sys_setsockopt.bpf.c"
#include "nodrop_bpf_tail_called/sys_shutdown.bpf.c"
#include "nodrop_bpf_tail_called/sys_socket_bind.bpf.c"
#include "nodrop_bpf_tail_called/sys_socketpair.bpf.c"
#include "nodrop_bpf_tail_called/sys_symlinkat.bpf.c"
#include "nodrop_bpf_tail_called/sys_unlinkat.bpf.c"
#include "nodrop_bpf_tail_called/sys_unshare.bpf.c"
#include "nodrop_bpf_tail_called/sys_write.bpf.c"
#include "nodrop_bpf_tail_called/sys_writev.bpf.c"
#endif
