#ifndef NODROP_BPF_SHARED_DEFS_H_
#define NODROP_BPF_SHARED_DEFS_H_

#define NOD_BPF_COMM_LEN 16
#define NOD_BPF_MAX_PATH 256
#define NOD_BPF_MAX_ARGS 6
#define NOD_BPF_MAX_EVENT_PARAMS 32
#define NOD_BPF_MAX_EVENT_SIZE 1024
#define NOD_BPF_MAX_DATA_SNAPLEN 80
#define NOD_BPF_DEFAULT_DATA_SNAPLEN NOD_BPF_MAX_DATA_SNAPLEN
#define NOD_BPF_DEFAULT_THREAD_ISOLATION_ENABLE 0
#define NOD_BPF_DEFAULT_THREAD_BUDGET_EVENTS 1000
#define NOD_BPF_DEFAULT_THREAD_RESERVED_EVENTS 200
#define NOD_BPF_DEFAULT_THREAD_WINDOW_NS 1000000000ULL
#define NOD_BPF_DEFAULT_THREAD_BUCKET_COUNT 64
#define NOD_BPF_DEFAULT_THREAD_BUCKET_BUDGET_EVENTS 4000
#define NOD_BPF_MAX_THREAD_BUCKETS 1024
#define NOD_BPF_MAX_ISOLATION_CHANNELS 8
#define NOD_BPF_DEFAULT_ISOLATION_CHANNELS 1
#define NOD_BPF_MAX_THREAD_RING_MAPS 16384
#define NOD_BPF_THREAD_RINGBUF_BYTES (1 << 18)
#define NOD_BPF_PROTECTED_SET_MAX 1024
#define NOD_BPF_NET_ADDR_MAX 64
#define NOD_BPF_BOOTSTRAP_PID_UNSET 0
#define NOD_BPF_BOOTSTRAP_UID_UNSET ((unsigned int)-1)
#define NOD_EVENT_HDR_MAGIC 0xCAFEBABE
#define NOD_AT_FDCWD (-100)
#define NOD_BPF_DROP_POLICY_PREFER_DETAIL 0
#define NOD_BPF_DROP_POLICY_PREFER_INTEGRITY 1

#define NOD_O_NONE 0
#define NOD_O_RDONLY (1U << 0)
#define NOD_O_WRONLY (1U << 1)
#define NOD_O_RDWR (NOD_O_RDONLY | NOD_O_WRONLY)
#define NOD_O_CREAT (1U << 2)
#define NOD_O_APPEND (1U << 3)
#define NOD_O_DSYNC (1U << 4)
#define NOD_O_EXCL (1U << 5)
#define NOD_O_NONBLOCK (1U << 6)
#define NOD_O_SYNC (1U << 7)
#define NOD_O_TRUNC (1U << 8)
#define NOD_O_DIRECT (1U << 9)
#define NOD_O_DIRECTORY (1U << 10)
#define NOD_O_LARGEFILE (1U << 11)
#define NOD_O_CLOEXEC (1U << 12)
#define NOD_O_TMPFILE (1U << 13)

#define NOD_S_IXOTH (1U << 0)
#define NOD_S_IWOTH (1U << 1)
#define NOD_S_IROTH (1U << 2)
#define NOD_S_IXGRP (1U << 3)
#define NOD_S_IWGRP (1U << 4)
#define NOD_S_IRGRP (1U << 5)
#define NOD_S_IXUSR (1U << 6)
#define NOD_S_IWUSR (1U << 7)
#define NOD_S_IRUSR (1U << 8)
#define NOD_S_ISVTX (1U << 9)
#define NOD_S_ISGID (1U << 10)
#define NOD_S_ISUID (1U << 11)

#define NOD_RESOLVE_BENEATH (1U << 0)
#define NOD_RESOLVE_IN_ROOT (1U << 1)
#define NOD_RESOLVE_NO_MAGICLINKS (1U << 2)
#define NOD_RESOLVE_NO_SYMLINKS (1U << 3)
#define NOD_RESOLVE_NO_XDEV (1U << 4)
#define NOD_RESOLVE_CACHED (1U << 5)

enum nod_bpf_event_type {
	NODE_GENERIC = 0,
	NODE_SYSCALL_CLOSE = 2,
	NODE_SYSCALL_READ = 3,
	NODE_SYSCALL_WRITE = 4,
	NODE_SYSCALL_EXIT = 6,
	NODE_SYSCALL_EXIT_GROUP = 7,
	NODE_SOCKET_SOCKET = 10,
	NODE_SOCKET_BIND = 11,
	NODE_SOCKET_CONNECT = 12,
	NODE_SOCKET_LISTEN = 13,
	NODE_SOCKET_SENDTO = 16,
	NODE_SOCKET_RECVFROM = 18,
	NODE_SOCKET_SHUTDOWN = 19,
	NODE_SYSCALL_PREAD = 56,
	NODE_SYSCALL_PWRITE = 57,
	NODE_SYSCALL_DUP = 62,
	NODE_SYSCALL_FCNTL = 73,
	NODE_SYSCALL_IOCTL_3 = 82,
	NODE_SYSCALL_CLONE_20 = 106,
	NODE_SYSCALL_FORK_20 = 107,
	NODE_SYSCALL_VFORK_20 = 108,
	NODE_SOCKET_ACCEPT_5 = 114,
	NODE_SOCKET_ACCEPT4_5 = 115,
	NODE_SYSCALL_EXECVE_19 = 130,
	NODE_SYSCALL_OPENAT_2 = 137,
	NODE_SYSCALL_OPENAT2 = 145,
	NODE_SYSCALL_EXECVEAT = 147,
	NODE_SYSCALL_CLONE3 = 149,
};

enum nod_bpf_param_type {
	PT_NONE = 0,
	PT_INT8 = 1,
	PT_INT16 = 2,
	PT_INT32 = 3,
	PT_INT64 = 4,
	PT_UINT8 = 5,
	PT_UINT16 = 6,
	PT_UINT32 = 7,
	PT_UINT64 = 8,
	PT_CHARBUF = 9,
	PT_BYTEBUF = 10,
	PT_ERRNO = 11,
	PT_FD = 14,
	PT_PID = 15,
	PT_FSPATH = 17,
	PT_SYSCALLID = 18,
	PT_SOCKADDR = 20,
	PT_SOCKTUPLE = 21,
	PT_FLAGS32 = 30,
	PT_MODE = 42,
	PT_FSRELPATH = 43,
};

struct nod_event_hdr {
	unsigned long long ts;
	unsigned int pid;
	unsigned short cpuid;
	unsigned short type;
	unsigned int len;
	unsigned int nargs;
	unsigned int magic;
};

struct nod_bpf_rodata {
	unsigned int target_pid;
	unsigned int target_tid;
	unsigned int target_uid;
	unsigned int protected_pid;
	unsigned int protected_tid;
	unsigned int data_snaplen;
	unsigned int drop_policy;
	unsigned int thread_isolation_enable;
	unsigned int thread_budget_events;
	unsigned int thread_reserved_events;
	unsigned int thread_bucket_count;
	unsigned int thread_bucket_budget_events;
	unsigned int isolation_channels;
	unsigned int strict_thread_isolation_enable;
	unsigned long long thread_window_ns;
};

#endif
