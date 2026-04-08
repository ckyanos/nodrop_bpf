// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include "monitor_compat.h"

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include "shared_defs.h"

#define NOD_USER_EXECVE_RES_OFF NOD_BPF_MAX_PATH
#define NOD_USER_EXEC_EXE_MAX 128
#define NOD_USER_EXEC_ARGS_MAX 192
#define NOD_USER_EXEC_ENV_MAX 192
#define NOD_USER_EXEC_CWD_MAX 1
#define NOD_USER_EXECVE_EXE_OFF (NOD_USER_EXECVE_RES_OFF + sizeof(long long))
#define NOD_USER_EXECVE_ARGS_OFF (NOD_USER_EXECVE_EXE_OFF + NOD_USER_EXEC_EXE_MAX)
#define NOD_USER_EXECVE_TID_OFF (NOD_USER_EXECVE_ARGS_OFF + NOD_USER_EXEC_ARGS_MAX)
#define NOD_USER_EXECVE_PID_OFF (NOD_USER_EXECVE_TID_OFF + sizeof(uint32_t))
#define NOD_USER_EXECVE_PTID_OFF (NOD_USER_EXECVE_PID_OFF + sizeof(uint32_t))
#define NOD_USER_EXECVE_CWD_OFF (NOD_USER_EXECVE_PTID_OFF + sizeof(uint32_t))
#define NOD_USER_EXECVE_FDLIMIT_OFF (NOD_USER_EXECVE_CWD_OFF + NOD_USER_EXEC_CWD_MAX)
#define NOD_USER_EXECVE_PGFT_MAJ_OFF (NOD_USER_EXECVE_FDLIMIT_OFF + sizeof(unsigned long long))
#define NOD_USER_EXECVE_PGFT_MIN_OFF (NOD_USER_EXECVE_PGFT_MAJ_OFF + sizeof(unsigned long long))
#define NOD_USER_EXECVE_VM_SIZE_OFF (NOD_USER_EXECVE_PGFT_MIN_OFF + sizeof(unsigned long long))
#define NOD_USER_EXECVE_VM_RSS_OFF (NOD_USER_EXECVE_VM_SIZE_OFF + sizeof(unsigned int))
#define NOD_USER_EXECVE_VM_SWAP_OFF (NOD_USER_EXECVE_VM_RSS_OFF + sizeof(unsigned int))
#define NOD_USER_EXECVE_COMM_OFF (NOD_USER_EXECVE_VM_SWAP_OFF + sizeof(unsigned int))
#define NOD_USER_EXECVE_ENV_OFF (NOD_USER_EXECVE_COMM_OFF + NOD_BPF_COMM_LEN)
#define NOD_USER_EXECVE_TTY_OFF (NOD_USER_EXECVE_ENV_OFF + NOD_USER_EXEC_ENV_MAX)
#define NOD_USER_EXECVE_PGID_OFF (NOD_USER_EXECVE_TTY_OFF + sizeof(int32_t))
#define NOD_USER_EXECVE_LOGINUID_OFF (NOD_USER_EXECVE_PGID_OFF + sizeof(uint32_t))
#define NOD_USER_EXECVEAT_PATH_OFF sizeof(long long)
#define NOD_USER_EXECVEAT_FLAGS1_OFF (NOD_USER_EXECVEAT_PATH_OFF + NOD_BPF_MAX_PATH)
#define NOD_USER_EXECVEAT_RES_OFF (NOD_USER_EXECVEAT_FLAGS1_OFF + sizeof(unsigned int))
#define NOD_USER_EXECVEAT_EXE_OFF (NOD_USER_EXECVEAT_RES_OFF + sizeof(long long))
#define NOD_USER_EXECVEAT_ARGS_OFF (NOD_USER_EXECVEAT_EXE_OFF + NOD_USER_EXEC_EXE_MAX)
#define NOD_USER_EXECVEAT_TID_OFF (NOD_USER_EXECVEAT_ARGS_OFF + NOD_USER_EXEC_ARGS_MAX)
#define NOD_USER_EXECVEAT_PID_OFF (NOD_USER_EXECVEAT_TID_OFF + sizeof(uint32_t))
#define NOD_USER_EXECVEAT_PTID_OFF (NOD_USER_EXECVEAT_PID_OFF + sizeof(uint32_t))
#define NOD_USER_EXECVEAT_CWD_OFF (NOD_USER_EXECVEAT_PTID_OFF + sizeof(uint32_t))
#define NOD_USER_EXECVEAT_FDLIMIT_OFF (NOD_USER_EXECVEAT_CWD_OFF + NOD_USER_EXEC_CWD_MAX)
#define NOD_USER_EXECVEAT_PGFT_MAJ_OFF (NOD_USER_EXECVEAT_FDLIMIT_OFF + sizeof(unsigned long long))
#define NOD_USER_EXECVEAT_PGFT_MIN_OFF (NOD_USER_EXECVEAT_PGFT_MAJ_OFF + sizeof(unsigned long long))
#define NOD_USER_EXECVEAT_VM_SIZE_OFF (NOD_USER_EXECVEAT_PGFT_MIN_OFF + sizeof(unsigned long long))
#define NOD_USER_EXECVEAT_VM_RSS_OFF (NOD_USER_EXECVEAT_VM_SIZE_OFF + sizeof(unsigned int))
#define NOD_USER_EXECVEAT_VM_SWAP_OFF (NOD_USER_EXECVEAT_VM_RSS_OFF + sizeof(unsigned int))
#define NOD_USER_EXECVEAT_COMM_OFF (NOD_USER_EXECVEAT_VM_SWAP_OFF + sizeof(unsigned int))
#define NOD_USER_EXECVEAT_CGROUPS_OFF (NOD_USER_EXECVEAT_COMM_OFF + NOD_BPF_COMM_LEN)
#define NOD_USER_EXECVEAT_ENV_OFF (NOD_USER_EXECVEAT_CGROUPS_OFF + 1)
#define NOD_USER_EXECVEAT_TTY_OFF (NOD_USER_EXECVEAT_ENV_OFF + NOD_USER_EXEC_ENV_MAX)
#define NOD_USER_EXECVEAT_PGID_OFF (NOD_USER_EXECVEAT_TTY_OFF + sizeof(int32_t))
#define NOD_USER_EXECVEAT_LOGINUID_OFF (NOD_USER_EXECVEAT_PGID_OFF + sizeof(uint32_t))
#define NOD_USER_EXECVEAT_FLAGS2_OFF (NOD_USER_EXECVEAT_LOGINUID_OFF + sizeof(int32_t))
#define NOD_USER_CLONE_EXE_MAX 128
#define NOD_USER_CLONE_ARGS_MAX 192
#define NOD_USER_CLONE_CWD_MAX 1
#define NOD_USER_CLONE_CGROUPS_MAX 1
#define NOD_USER_CLONE_RES_OFF 0
#define NOD_USER_CLONE_EXE_OFF (NOD_USER_CLONE_RES_OFF + sizeof(long long))
#define NOD_USER_CLONE_ARGS_OFF (NOD_USER_CLONE_EXE_OFF + NOD_USER_CLONE_EXE_MAX)
#define NOD_USER_CLONE_TID_OFF (NOD_USER_CLONE_ARGS_OFF + NOD_USER_CLONE_ARGS_MAX)
#define NOD_USER_CLONE_PID_OFF (NOD_USER_CLONE_TID_OFF + sizeof(uint32_t))
#define NOD_USER_CLONE_PTID_OFF (NOD_USER_CLONE_PID_OFF + sizeof(uint32_t))
#define NOD_USER_CLONE_CWD_OFF (NOD_USER_CLONE_PTID_OFF + sizeof(uint32_t))
#define NOD_USER_CLONE_FDLIMIT_OFF (NOD_USER_CLONE_CWD_OFF + NOD_USER_CLONE_CWD_MAX)
#define NOD_USER_CLONE_PGFT_MAJ_OFF (NOD_USER_CLONE_FDLIMIT_OFF + sizeof(long long))
#define NOD_USER_CLONE_PGFT_MIN_OFF (NOD_USER_CLONE_PGFT_MAJ_OFF + sizeof(unsigned long long))
#define NOD_USER_CLONE_VM_SIZE_OFF (NOD_USER_CLONE_PGFT_MIN_OFF + sizeof(unsigned long long))
#define NOD_USER_CLONE_VM_RSS_OFF (NOD_USER_CLONE_VM_SIZE_OFF + sizeof(unsigned int))
#define NOD_USER_CLONE_COMM_OFF (NOD_USER_CLONE_VM_RSS_OFF + sizeof(unsigned int) + sizeof(unsigned int))
#define NOD_USER_CLONE_FLAGS_OFF (NOD_USER_CLONE_COMM_OFF + NOD_BPF_COMM_LEN + NOD_USER_CLONE_CGROUPS_MAX)
#define NOD_USER_CLONE_UID_OFF (NOD_USER_CLONE_FLAGS_OFF + sizeof(unsigned long long))
#define NOD_USER_CLONE_GID_OFF (NOD_USER_CLONE_UID_OFF + sizeof(unsigned int))
#define NOD_USER_CLONE_VTID_OFF (NOD_USER_CLONE_GID_OFF + sizeof(unsigned int))
#define NOD_USER_CLONE_VPID_OFF (NOD_USER_CLONE_VTID_OFF + sizeof(unsigned int))

struct nod_user_net_sockaddr {
	uint16_t family;
	uint16_t port_be;
	uint32_t v4_addr_be;
	unsigned char v6_addr[16];
	char unix_path[48];
};

static const char *format_net_addr(const struct nod_user_net_sockaddr *addr,
				   char *buf,
				   size_t buf_len)
{
	if(addr->family == AF_INET) {
		char ip[INET_ADDRSTRLEN];
		struct in_addr in = {.s_addr = addr->v4_addr_be};

		if(!inet_ntop(AF_INET, &in, ip, sizeof(ip))) {
			snprintf(buf, buf_len, "inet4(?)");
			return buf;
		}

		snprintf(buf, buf_len, "%s:%u", ip, ntohs(addr->port_be));
		return buf;
	}

	if(addr->family == AF_INET6) {
		char ip[INET6_ADDRSTRLEN];

		if(!inet_ntop(AF_INET6, addr->v6_addr, ip, sizeof(ip))) {
			snprintf(buf, buf_len, "inet6(?)");
			return buf;
		}

		snprintf(buf, buf_len, "[%s]:%u", ip, ntohs(addr->port_be));
		return buf;
	}

	if(addr->family == AF_UNIX) {
		if(addr->unix_path[0] == '\0') {
			snprintf(buf, buf_len, "unix:@%s", addr->unix_path + 1);
		} else {
			snprintf(buf, buf_len, "unix:%s", addr->unix_path);
		}
		return buf;
	}

	snprintf(buf, buf_len, "family=%u", addr->family);
	return buf;
}

int nod_monitor_compat_print_event(FILE *out, const void *data, size_t data_sz)
{
	const struct nod_event_hdr *hdr = data;
	const unsigned short *lengths;
	const unsigned char *payload;

	if(data_sz < sizeof(*hdr)) {
		return 0;
	}

	lengths = (const unsigned short *)((const unsigned char *)data + sizeof(*hdr));
	payload = (const unsigned char *)data + sizeof(*hdr) + hdr->nargs * sizeof(*lengths);

	fprintf(out,
		"nodrop-event type=%u pid=%u cpu=%u nargs=%u len=%u",
		hdr->type,
		hdr->pid,
		hdr->cpuid,
		hdr->nargs,
		hdr->len);

	if(hdr->type == NODE_SYSCALL_OPENAT_2 && hdr->nargs == 6) {
		long long fd;
		long long dirfd;
		unsigned int flags;
		unsigned int mode;
		unsigned int dev;
		const char *name = (const char *)(payload + lengths[0] + lengths[1]);

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		__builtin_memcpy(&mode,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3],
				 sizeof(mode));
		__builtin_memcpy(&dev,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] +
					 lengths[4],
				 sizeof(dev));
		fprintf(out,
			" openat fd=%lld dirfd=%lld name=%s flags=0x%x mode=0%o dev=0x%x",
			fd,
			dirfd,
			name,
			flags,
			mode,
			dev);
	} else if(hdr->type == NODE_SYSCALL_OPENAT2 && hdr->nargs == 6) {
		long long fd;
		long long dirfd;
		unsigned int flags;
		unsigned int mode;
		unsigned int resolve;
		const char *name = (const char *)(payload + lengths[0] + lengths[1]);

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		__builtin_memcpy(&mode,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3],
				 sizeof(mode));
		__builtin_memcpy(&resolve,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] +
					 lengths[4],
				 sizeof(resolve));
		fprintf(out,
			" openat2 fd=%lld dirfd=%lld name=%s flags=0x%x mode=0%o resolve=0x%x",
			fd,
			dirfd,
			name,
			flags,
			mode,
			resolve);
	} else if((hdr->type == NODE_SYSCALL_READ || hdr->type == NODE_SYSCALL_WRITE) &&
		  hdr->nargs == 4) {
		long long fd;
		long long res;
		unsigned int size;
		const unsigned char *data_ptr;
		unsigned int data_len;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
		data_len = lengths[3];
		fprintf(out,
			" %s fd=%lld size=%u res=%lld data_len=%u",
			hdr->type == NODE_SYSCALL_READ ? "read" : "write",
			fd,
			size,
			res,
			data_len);
		if(data_len) {
			fprintf(out, " data=\"%.*s\"", (int)data_len, (const char *)data_ptr);
		}
	} else if(hdr->type == NODE_SOCKET_SOCKET && hdr->nargs == 4) {
		unsigned int domain;
		unsigned int type;
		unsigned int proto;
		long long fd;

		__builtin_memcpy(&domain, payload, sizeof(domain));
		__builtin_memcpy(&type, payload + lengths[0], sizeof(type));
		__builtin_memcpy(&proto, payload + lengths[0] + lengths[1], sizeof(proto));
		__builtin_memcpy(&fd, payload + lengths[0] + lengths[1] + lengths[2], sizeof(fd));
		fprintf(out, " socket domain=%u type=0x%x proto=%u fd=%lld", domain, type, proto, fd);
	} else if((hdr->type == NODE_SOCKET_BIND || hdr->type == NODE_SOCKET_CONNECT) &&
		  hdr->nargs == 3) {
		long long fd;
		long long res;
		struct nod_user_net_sockaddr addr = {};
		char addr_buf[128];

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		if(lengths[2] >= sizeof(addr)) {
			__builtin_memcpy(&addr, payload + lengths[0] + lengths[1], sizeof(addr));
		}
		fprintf(out,
			" %s fd=%lld res=%lld addr=%s",
			hdr->type == NODE_SOCKET_BIND ? "bind" : "connect",
			fd,
			res,
			format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
	} else if(hdr->type == NODE_SOCKET_ACCEPT_5 && hdr->nargs == 5) {
		long long fd;
		struct nod_user_net_sockaddr addr = {};
		char addr_buf[128];
		unsigned int queuepct;
		unsigned int queuelen;
		unsigned int queuemax;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		if(lengths[1] >= sizeof(addr)) {
			__builtin_memcpy(&addr, payload + lengths[0], sizeof(addr));
		}
		__builtin_memcpy(&queuepct, payload + lengths[0] + lengths[1], sizeof(queuepct));
		__builtin_memcpy(&queuelen,
				 payload + lengths[0] + lengths[1] + lengths[2],
				 sizeof(queuelen));
		__builtin_memcpy(&queuemax,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3],
				 sizeof(queuemax));
		fprintf(out,
			" accept fd=%lld addr=%s queuepct=%u queuelen=%u queuemax=%u",
			fd,
			format_net_addr(&addr, addr_buf, sizeof(addr_buf)),
			queuepct,
			queuelen,
			queuemax);
	} else if(hdr->type == NODE_SOCKET_ACCEPT4_5 && hdr->nargs == 6) {
		unsigned int flags;
		long long fd;
		struct nod_user_net_sockaddr addr = {};
		char addr_buf[128];
		unsigned int queuepct;
		unsigned int queuelen;
		unsigned int queuemax;

		__builtin_memcpy(&flags, payload, sizeof(flags));
		__builtin_memcpy(&fd, payload + lengths[0], sizeof(fd));
		if(lengths[2] >= sizeof(addr)) {
			__builtin_memcpy(&addr, payload + lengths[0] + lengths[1], sizeof(addr));
		}
		__builtin_memcpy(&queuepct,
				 payload + lengths[0] + lengths[1] + lengths[2],
				 sizeof(queuepct));
		__builtin_memcpy(&queuelen,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3],
				 sizeof(queuelen));
		__builtin_memcpy(&queuemax,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] +
					 lengths[4],
				 sizeof(queuemax));
		fprintf(out,
			" accept4 flags=0x%x fd=%lld addr=%s queuepct=%u queuelen=%u queuemax=%u",
			flags,
			fd,
			format_net_addr(&addr, addr_buf, sizeof(addr_buf)),
			queuepct,
			queuelen,
			queuemax);
	} else if(hdr->type == NODE_SOCKET_SENDTO && hdr->nargs == 5) {
		long long fd;
		unsigned int size;
		struct nod_user_net_sockaddr addr = {};
		char addr_buf[128];
		long long res;
		const unsigned char *data_ptr;
		unsigned int data_len;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
		if(lengths[2] >= sizeof(addr)) {
			__builtin_memcpy(&addr, payload + lengths[0] + lengths[1], sizeof(addr));
		}
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
		data_len = lengths[4];
		fprintf(out,
			" sendto fd=%lld size=%u addr=%s res=%lld data_len=%u",
			fd,
			size,
			format_net_addr(&addr, addr_buf, sizeof(addr_buf)),
			res,
			data_len);
		if(data_len) {
			fprintf(out, " data=\"%.*s\"", (int)data_len, (const char *)data_ptr);
		}
	} else if(hdr->type == NODE_SOCKET_RECVFROM && hdr->nargs == 5) {
		long long fd;
		unsigned int size;
		long long res;
		const unsigned char *data_ptr;
		unsigned int data_len;
		struct nod_user_net_sockaddr addr = {};
		char addr_buf[128];
		const unsigned char *addr_ptr;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
		data_len = lengths[3];
		addr_ptr = payload + lengths[0] + lengths[1] + lengths[2] + NOD_BPF_MAX_DATA_SNAPLEN;
		if(lengths[4] >= sizeof(addr)) {
			__builtin_memcpy(&addr, addr_ptr, sizeof(addr));
		}
		fprintf(out,
			" recvfrom fd=%lld size=%u res=%lld data_len=%u addr=%s",
			fd,
			size,
			res,
			data_len,
			format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
		if(data_len) {
			fprintf(out, " data=\"%.*s\"", (int)data_len, (const char *)data_ptr);
		}
	} else if((hdr->type == NODE_SYSCALL_PREAD || hdr->type == NODE_SYSCALL_PWRITE) &&
		  hdr->nargs == 5) {
		long long fd;
		long long res;
		unsigned int size;
		unsigned long long pos;
		const unsigned char *data_ptr;
		unsigned int data_len;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
		__builtin_memcpy(&pos, payload + lengths[0] + lengths[1], sizeof(pos));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
		data_len = lengths[4];
		fprintf(out,
			" %s fd=%lld size=%u pos=%llu res=%lld data_len=%u",
			hdr->type == NODE_SYSCALL_PREAD ? "pread64" : "pwrite64",
			fd,
			size,
			pos,
			res,
			data_len);
		if(data_len) {
			fprintf(out, " data=\"%.*s\"", (int)data_len, (const char *)data_ptr);
		}
	} else if((hdr->type == NODE_SYSCALL_EXIT || hdr->type == NODE_SYSCALL_EXIT_GROUP) &&
		  hdr->nargs == 1) {
		int code;

		__builtin_memcpy(&code, payload, sizeof(code));
		fprintf(out,
			" %s code=%d",
			hdr->type == NODE_SYSCALL_EXIT ? "exit" : "exit_group",
			code);
	} else if(hdr->type == NODE_SYSCALL_EXECVE_19 && hdr->nargs == 19) {
		const char *filename = (const char *)(payload + 0);
		long long res;
		const char *exe = (const char *)(payload + NOD_USER_EXECVE_EXE_OFF);
		const char *args_buf = (const char *)(payload + NOD_USER_EXECVE_ARGS_OFF);
		unsigned int tid;
		unsigned int pid;
		unsigned int ptid;
		unsigned long long fdlimit;
		unsigned long long maj;
		unsigned long long min;
		unsigned int vm_size;
		unsigned int vm_rss;
		const char *comm = (const char *)(payload + NOD_USER_EXECVE_COMM_OFF);
		const char *env_buf = (const char *)(payload + NOD_USER_EXECVE_ENV_OFF);
		int tty;
		unsigned int pgid;
		int loginuid;

		__builtin_memcpy(&res, payload + NOD_USER_EXECVE_RES_OFF, sizeof(res));
		__builtin_memcpy(&tid, payload + NOD_USER_EXECVE_TID_OFF, sizeof(tid));
		__builtin_memcpy(&pid, payload + NOD_USER_EXECVE_PID_OFF, sizeof(pid));
		__builtin_memcpy(&ptid, payload + NOD_USER_EXECVE_PTID_OFF, sizeof(ptid));
		__builtin_memcpy(&fdlimit, payload + NOD_USER_EXECVE_FDLIMIT_OFF, sizeof(fdlimit));
		__builtin_memcpy(&maj, payload + NOD_USER_EXECVE_PGFT_MAJ_OFF, sizeof(maj));
		__builtin_memcpy(&min, payload + NOD_USER_EXECVE_PGFT_MIN_OFF, sizeof(min));
		__builtin_memcpy(&vm_size, payload + NOD_USER_EXECVE_VM_SIZE_OFF, sizeof(vm_size));
		__builtin_memcpy(&vm_rss, payload + NOD_USER_EXECVE_VM_RSS_OFF, sizeof(vm_rss));
		__builtin_memcpy(&tty, payload + NOD_USER_EXECVE_TTY_OFF, sizeof(tty));
		__builtin_memcpy(&pgid, payload + NOD_USER_EXECVE_PGID_OFF, sizeof(pgid));
		__builtin_memcpy(&loginuid, payload + NOD_USER_EXECVE_LOGINUID_OFF, sizeof(loginuid));
		fprintf(out,
			" execve file=%s res=%lld exe=%s args=%s tid=%u pid=%u ptid=%u fdlimit=%llu maj=%llu min=%llu vm=%u rss=%u env=%s tty=%d pgid=%u loginuid=%d comm=%.*s",
			filename,
			res,
			exe,
			args_buf,
			tid,
			pid,
			ptid,
			fdlimit,
			maj,
			min,
			vm_size,
			vm_rss,
			env_buf,
			tty,
			pgid,
			loginuid,
			NOD_BPF_COMM_LEN,
			comm);
	} else if(hdr->type == NODE_SYSCALL_EXECVEAT && hdr->nargs == 23) {
		long long dirfd;
		const char *filename = (const char *)(payload + NOD_USER_EXECVEAT_PATH_OFF);
		long long res;
		const char *exe = (const char *)(payload + NOD_USER_EXECVEAT_EXE_OFF);
		const char *args_buf = (const char *)(payload + NOD_USER_EXECVEAT_ARGS_OFF);
		unsigned int tid;
		unsigned int pid;
		unsigned int ptid;
		unsigned long long fdlimit;
		unsigned long long maj;
		unsigned long long min;
		unsigned int vm_size;
		unsigned int vm_rss;
		const char *comm = (const char *)(payload + NOD_USER_EXECVEAT_COMM_OFF);
		const char *env_buf = (const char *)(payload + NOD_USER_EXECVEAT_ENV_OFF);
		int tty;
		unsigned int pgid;
		int loginuid;
		unsigned int flags1;
		unsigned int flags2;

		__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
		__builtin_memcpy(&flags1, payload + NOD_USER_EXECVEAT_FLAGS1_OFF, sizeof(flags1));
		__builtin_memcpy(&res, payload + NOD_USER_EXECVEAT_RES_OFF, sizeof(res));
		__builtin_memcpy(&tid, payload + NOD_USER_EXECVEAT_TID_OFF, sizeof(tid));
		__builtin_memcpy(&pid, payload + NOD_USER_EXECVEAT_PID_OFF, sizeof(pid));
		__builtin_memcpy(&ptid, payload + NOD_USER_EXECVEAT_PTID_OFF, sizeof(ptid));
		__builtin_memcpy(&fdlimit, payload + NOD_USER_EXECVEAT_FDLIMIT_OFF, sizeof(fdlimit));
		__builtin_memcpy(&maj, payload + NOD_USER_EXECVEAT_PGFT_MAJ_OFF, sizeof(maj));
		__builtin_memcpy(&min, payload + NOD_USER_EXECVEAT_PGFT_MIN_OFF, sizeof(min));
		__builtin_memcpy(&vm_size, payload + NOD_USER_EXECVEAT_VM_SIZE_OFF, sizeof(vm_size));
		__builtin_memcpy(&vm_rss, payload + NOD_USER_EXECVEAT_VM_RSS_OFF, sizeof(vm_rss));
		__builtin_memcpy(&tty, payload + NOD_USER_EXECVEAT_TTY_OFF, sizeof(tty));
		__builtin_memcpy(&pgid, payload + NOD_USER_EXECVEAT_PGID_OFF, sizeof(pgid));
		__builtin_memcpy(&loginuid, payload + NOD_USER_EXECVEAT_LOGINUID_OFF, sizeof(loginuid));
		__builtin_memcpy(&flags2, payload + NOD_USER_EXECVEAT_FLAGS2_OFF, sizeof(flags2));
		fprintf(out,
			" execveat dirfd=%lld file=%s flags1=0x%x res=%lld exe=%s args=%s tid=%u pid=%u ptid=%u fdlimit=%llu maj=%llu min=%llu vm=%u rss=%u env=%s tty=%d pgid=%u loginuid=%d flags2=0x%x comm=%.*s",
			dirfd,
			filename,
			flags1,
			res,
			exe,
			args_buf,
			tid,
			pid,
			ptid,
			fdlimit,
			maj,
			min,
			vm_size,
			vm_rss,
			env_buf,
			tty,
			pgid,
			loginuid,
			flags2,
			NOD_BPF_COMM_LEN,
			comm);
	} else if((hdr->type == NODE_SYSCALL_CLONE_20 ||
		   hdr->type == NODE_SYSCALL_FORK_20 ||
		   hdr->type == NODE_SYSCALL_VFORK_20 ||
		   hdr->type == NODE_SYSCALL_CLONE3) &&
		  hdr->nargs == 20) {
		long long res;
		const char *exe = (const char *)(payload + NOD_USER_CLONE_EXE_OFF);
		const char *args_buf = (const char *)(payload + NOD_USER_CLONE_ARGS_OFF);
		unsigned int tid;
		unsigned int pid;
		unsigned int ptid;
		long long fdlimit;
		unsigned long long maj;
		unsigned long long min;
		unsigned int vm_size;
		unsigned int vm_rss;
		const char *comm = (const char *)(payload + NOD_USER_CLONE_COMM_OFF);
		unsigned long long flags;
		unsigned int uid;
		unsigned int gid;

		__builtin_memcpy(&res, payload + NOD_USER_CLONE_RES_OFF, sizeof(res));
		__builtin_memcpy(&tid, payload + NOD_USER_CLONE_TID_OFF, sizeof(tid));
		__builtin_memcpy(&pid, payload + NOD_USER_CLONE_PID_OFF, sizeof(pid));
		__builtin_memcpy(&ptid, payload + NOD_USER_CLONE_PTID_OFF, sizeof(ptid));
		__builtin_memcpy(&fdlimit, payload + NOD_USER_CLONE_FDLIMIT_OFF, sizeof(fdlimit));
		__builtin_memcpy(&maj, payload + NOD_USER_CLONE_PGFT_MAJ_OFF, sizeof(maj));
		__builtin_memcpy(&min, payload + NOD_USER_CLONE_PGFT_MIN_OFF, sizeof(min));
		__builtin_memcpy(&vm_size, payload + NOD_USER_CLONE_VM_SIZE_OFF, sizeof(vm_size));
		__builtin_memcpy(&vm_rss, payload + NOD_USER_CLONE_VM_RSS_OFF, sizeof(vm_rss));
		__builtin_memcpy(&flags, payload + NOD_USER_CLONE_FLAGS_OFF, sizeof(flags));
		__builtin_memcpy(&uid, payload + NOD_USER_CLONE_UID_OFF, sizeof(uid));
		__builtin_memcpy(&gid, payload + NOD_USER_CLONE_GID_OFF, sizeof(gid));
		fprintf(out,
			" %s res=%lld exe=%s args=%s tid=%u pid=%u ptid=%u fdlimit=%lld maj=%llu min=%llu vm=%u rss=%u flags=0x%llx uid=%u gid=%u comm=%.*s",
			hdr->type == NODE_SYSCALL_CLONE_20   ? "clone"
			: hdr->type == NODE_SYSCALL_FORK_20  ? "fork"
			: hdr->type == NODE_SYSCALL_VFORK_20 ? "vfork"
							     : "clone3",
			res,
			exe,
			args_buf,
			tid,
			pid,
			ptid,
			fdlimit,
			maj,
			min,
			vm_size,
			vm_rss,
			flags,
			uid,
			gid,
			NOD_BPF_COMM_LEN,
			comm);
	}

	fputc('\n', out);
	return 0;
}
