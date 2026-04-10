#define _GNU_SOURCE
// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include "monitor_compat.h"

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "../common/shared_defs.h"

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

static void nod_json_escape_write(FILE *out, const char *s);
static void nod_json_escape_write_n(FILE *out, const unsigned char *s, size_t len);

static enum nod_monitor_data_format g_nod_data_format = NOD_MONITOR_DATA_TEXT_PLAIN;

void nod_monitor_compat_set_data_format(enum nod_monitor_data_format format)
{
	switch(format) {
	case NOD_MONITOR_DATA_TEXT_PLAIN:
	case NOD_MONITOR_DATA_RAW:
		g_nod_data_format = format;
		break;
	default:
		g_nod_data_format = NOD_MONITOR_DATA_TEXT_PLAIN;
		break;
	}
}

static int nod_data_enabled(void)
{
	return 1;
}

static int nod_is_printable_byte(unsigned char ch)
{
	return ch >= 0x20 && ch <= 0x7e;
}

static size_t nod_encode_data_text_plain(const unsigned char *in, size_t len, char *out, size_t out_sz)
{
	size_t wi = 0;
	size_t printable = 0;

	if(out_sz == 0) {
		return 0;
	}
	for(size_t i = 0; i < len; ++i) {
		unsigned char ch = in[i];

		if(nod_is_printable_byte(ch)) {
			if(wi + 1 >= out_sz) {
				break;
			}
			out[wi++] = (char)ch;
			printable += 1;
			continue;
		}
		/* Keep one-line logs readable: map control bytes to a single space. */
		if(wi + 1 >= out_sz) {
			break;
		}
		out[wi++] = ' ';
	}
	/* If mostly binary, treat as binary payload and hide in text-plain mode. */
	if(len > 0 && printable * 100 < len * 70) {
		out[0] = '\0';
		return 0;
	}
	out[wi] = '\0';
	return wi;
}

static size_t nod_write_data_encoded(FILE *out, const unsigned char *data, size_t len, int json_escape)
{
	char encoded[NOD_BPF_MAX_DATA_SNAPLEN * 4 + 8];
	size_t out_len = 0;

	if(!data || len == 0) {
		return 0;
	}
	if(g_nod_data_format == NOD_MONITOR_DATA_RAW) {
		if(json_escape) {
			nod_json_escape_write_n(out, data, len);
			return len;
		}
		fprintf(out, "%.*s", (int)len, (const char *)data);
		return len;
	}
	out_len = nod_encode_data_text_plain(data, len, encoded, sizeof(encoded));
	if(out_len == 0) {
		return 0;
	}
	if(json_escape) {
		nod_json_escape_write(out, encoded);
	} else {
		fputs(encoded, out);
	}
	return out_len;
}

static int nod_payload_bounds_ok(size_t off, size_t need, size_t payload_sz)
{
	if(off > payload_sz) {
		return 0;
	}

	return need <= payload_sz - off;
}

static void nod_json_escape_write(FILE *out, const char *s)
{
	const unsigned char *p = (const unsigned char *)s;

	for(; *p; ++p) {
		switch(*p) {
		case '\"':
			fputs("\\\"", out);
			break;
		case '\\':
			fputs("\\\\", out);
			break;
		case '\n':
			fputs("\\n", out);
			break;
		case '\r':
			fputs("\\r", out);
			break;
		case '\t':
			fputs("\\t", out);
			break;
		default:
			if(*p < 0x20) {
				fprintf(out, "\\u%04x", (unsigned int)*p);
			} else {
				fputc(*p, out);
			}
			break;
		}
	}
}

static void nod_json_escape_write_n(FILE *out, const unsigned char *s, size_t len)
{
	for(size_t i = 0; i < len; ++i) {
		unsigned char ch = s[i];

		if(ch == '\0') {
			break;
		}

		switch(ch) {
		case '\"':
			fputs("\\\"", out);
			break;
		case '\\':
			fputs("\\\\", out);
			break;
		case '\n':
			fputs("\\n", out);
			break;
		case '\r':
			fputs("\\r", out);
			break;
		case '\t':
			fputs("\\t", out);
			break;
		default:
			if(ch < 0x20) {
				fprintf(out, "\\u%04x", (unsigned int)ch);
			} else {
				fputc(ch, out);
			}
			break;
		}
	}
}

static const char *format_net_addr(const struct nod_user_net_sockaddr *addr,
				   char *buf,
				   size_t buf_len);

static int nod_emit_event_jsonl(FILE *out, const void *data, size_t data_sz)
{
	const struct nod_event_hdr *hdr = data;
	const unsigned short *lengths;
	const unsigned char *payload;
	size_t lengths_bytes;
	size_t header_bytes;
	size_t payload_sz;
	size_t sum_lengths = 0;
	char *text_line = NULL;
	size_t text_len = 0;
	FILE *mem = NULL;
	int handled = 0;

	if(data_sz < sizeof(*hdr)) {
		return 0;
	}
	if(hdr->nargs == 0 || hdr->nargs > NOD_BPF_MAX_EVENT_PARAMS) {
		return 0;
	}

	lengths_bytes = (size_t)hdr->nargs * sizeof(unsigned short);
	header_bytes = sizeof(*hdr) + lengths_bytes;
	if(header_bytes > data_sz || hdr->len < header_bytes || hdr->len > data_sz) {
		return 0;
	}

	lengths = (const unsigned short *)((const unsigned char *)data + sizeof(*hdr));
	payload = (const unsigned char *)data + header_bytes;
	payload_sz = data_sz - header_bytes;
	for(unsigned int i = 0; i < hdr->nargs; ++i) {
		sum_lengths += lengths[i];
		if(sum_lengths > payload_sz) {
			return 0;
		}
	}

	fprintf(out,
		"{\"type\":%u,\"pid\":%u,\"cpu\":%u,\"nargs\":%u,\"len\":%u,\"magic\":%u",
		hdr->type,
		hdr->pid,
		hdr->cpuid,
		hdr->nargs,
		hdr->len,
		hdr->magic);

	if((hdr->type == NODE_SYSCALL_OPENAT_2 || hdr->type == 137) && hdr->nargs == 6) {
		long long fd;
		long long dirfd;
		unsigned int flags;
		unsigned int mode;
		unsigned int dev;
		const unsigned char *name = payload + lengths[0] + lengths[1];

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
			",\"name\":\"openat\",\"fd\":%lld,\"dirfd\":%lld,\"path\":\"",
			fd,
			dirfd);
		nod_json_escape_write_n(out, name, lengths[2]);
		fprintf(out, "\",\"flags\":%u,\"mode\":%u,\"dev\":%u", flags, mode, dev);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_OPENAT2 || hdr->type == 145) && hdr->nargs == 6) {
		long long fd;
		long long dirfd;
		unsigned int flags;
		unsigned int mode;
		unsigned int resolve;
		const unsigned char *name = payload + lengths[0] + lengths[1];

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
			",\"name\":\"openat2\",\"fd\":%lld,\"dirfd\":%lld,\"path\":\"",
			fd,
			dirfd);
		nod_json_escape_write_n(out, name, lengths[2]);
			fprintf(out, "\",\"flags\":%u,\"mode\":%u,\"resolve\":%u", flags, mode, resolve);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_CLOSE || hdr->type == 2) && hdr->nargs == 2) {
			long long fd;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, ",\"name\":\"close\",\"fd\":%lld,\"res\":%lld", fd, res);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_FCNTL || hdr->type == 73) && hdr->nargs == 3) {
			long long fd;
			unsigned int cmd;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&cmd, payload + lengths[0], sizeof(cmd));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, ",\"name\":\"fcntl\",\"fd\":%lld,\"cmd\":%u,\"res\":%lld", fd, cmd, res);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_IOCTL_3 || hdr->type == 82) && hdr->nargs == 4) {
			long long fd;
			unsigned long long request;
			unsigned long long argument;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&request, payload + lengths[0], sizeof(request));
			__builtin_memcpy(&argument, payload + lengths[0] + lengths[1], sizeof(argument));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				",\"name\":\"ioctl\",\"fd\":%lld,\"request\":%llu,\"argument\":%llu,\"res\":%lld",
				fd,
				request,
				argument,
				res);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_DUP || hdr->type == 62) && hdr->nargs == 2) {
			long long fd;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, ",\"name\":\"dup\",\"fd\":%lld,\"res\":%lld", fd, res);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_LSEEK || hdr->type == 43) && hdr->nargs == 4) {
			long long fd;
			unsigned long long offset;
			unsigned int whence;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&offset, payload + lengths[0], sizeof(offset));
			__builtin_memcpy(&whence, payload + lengths[0] + lengths[1], sizeof(whence));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				",\"name\":\"lseek\",\"fd\":%lld,\"offset\":%llu,\"whence\":%u,\"res\":%lld",
				fd,
				offset,
				whence,
				res);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_EPOLLWAIT || hdr->type == 40) && hdr->nargs == 2) {
			long long maxevents;
			long long res;

			__builtin_memcpy(&maxevents, payload, sizeof(maxevents));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, ",\"name\":\"epoll_wait\",\"maxevents\":%lld,\"res\":%lld", maxevents, res);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_POLL || hdr->type == 41) && hdr->nargs == 3) {
			unsigned int nfds;
			long long timeout;
			long long res;

			__builtin_memcpy(&nfds, payload, sizeof(nfds));
			__builtin_memcpy(&timeout, payload + lengths[0], sizeof(timeout));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, ",\"name\":\"poll\",\"nfds\":%u,\"timeout\":%lld,\"res\":%lld", nfds, timeout, res);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_PPOLL || hdr->type == 118) && hdr->nargs == 4) {
			unsigned int nfds;
			unsigned long long timeout_ptr;
			unsigned long long sigmask_ptr;
			long long res;

			__builtin_memcpy(&nfds, payload, sizeof(nfds));
			__builtin_memcpy(&timeout_ptr, payload + lengths[0], sizeof(timeout_ptr));
			__builtin_memcpy(&sigmask_ptr, payload + lengths[0] + lengths[1], sizeof(sigmask_ptr));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				",\"name\":\"ppoll\",\"nfds\":%u,\"timeout_ptr\":%llu,\"sigmask_ptr\":%llu,\"res\":%lld",
				nfds,
				timeout_ptr,
				sigmask_ptr,
				res);
			handled = 1;
		} else if((hdr->type == NODE_SYSCALL_READ || hdr->type == NODE_SYSCALL_WRITE ||
			   hdr->type == 3 || hdr->type == 4) &&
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
				",\"name\":\"%s\",\"fd\":%lld,\"size\":%u,\"res\":%lld",
				hdr->type == NODE_SYSCALL_READ ? "read" : "write",
				fd,
				size,
				res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
			handled = 1;
		} else if((hdr->type == NODE_SOCKET_LISTEN || hdr->type == 13) && hdr->nargs == 3) {
			long long fd;
			unsigned int backlog;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&backlog, payload + lengths[0], sizeof(backlog));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out,
				",\"name\":\"listen\",\"fd\":%lld,\"backlog\":%u,\"res\":%lld",
				fd,
				backlog,
				res);
			handled = 1;
		} else if((hdr->type == NODE_SOCKET_SHUTDOWN || hdr->type == 19) && hdr->nargs == 3) {
			long long fd;
			unsigned int how;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&how, payload + lengths[0], sizeof(how));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, ",\"name\":\"shutdown\",\"fd\":%lld,\"how\":%u,\"res\":%lld", fd, how, res);
			handled = 1;
		} else if((hdr->type == NODE_SOCKET_SENDTO || hdr->type == 16) && hdr->nargs == 5) {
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
			",\"name\":\"sendto\",\"fd\":%lld,\"size\":%u,\"addr\":\"",
			fd,
			size);
		nod_json_escape_write(out, format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
			fprintf(out, "\",\"res\":%lld", res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
			handled = 1;
		} else if((hdr->type == NODE_SOCKET_RECVFROM || hdr->type == 18) && hdr->nargs == 5) {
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
		if(lengths[4] >= sizeof(addr) &&
		   nod_payload_bounds_ok((size_t)(addr_ptr - payload), sizeof(addr), payload_sz)) {
			__builtin_memcpy(&addr, addr_ptr, sizeof(addr));
		}
			fprintf(out,
				",\"name\":\"recvfrom\",\"fd\":%lld,\"size\":%u,\"res\":%lld",
				fd,
				size,
				res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
			fputs(",\"addr\":\"", out);
			nod_json_escape_write(out, format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
			fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_SENDMSG || hdr->type == 25) && hdr->nargs == 4) {
		long long fd;
		unsigned int size;
		long long res;
		const unsigned char *data_ptr;
		unsigned int data_len;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
		data_len = lengths[3];

		fprintf(out, ",\"name\":\"sendmsg\",\"fd\":%lld,\"size\":%u,\"res\":%lld", fd, size, res);
		if(nod_data_enabled()) {
			fputs(",\"data\":\"", out);
			nod_write_data_encoded(out, data_ptr, data_len, 1);
			fputs("\"", out);
		}
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_RECVMSG || hdr->type == 27) && hdr->nargs == 4) {
		long long fd;
		long long res;
		unsigned int size;
		const unsigned char *data_ptr;
		unsigned int data_len;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		__builtin_memcpy(&size, payload + lengths[0] + lengths[1], sizeof(size));
		data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
		data_len = lengths[3];

		fprintf(out, ",\"name\":\"recvmsg\",\"fd\":%lld,\"size\":%u,\"res\":%lld", fd, size, res);
		if(nod_data_enabled()) {
			fputs(",\"data\":\"", out);
			nod_write_data_encoded(out, data_ptr, data_len, 1);
			fputs("\"", out);
		}
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_SETSOCKOPT || hdr->type == 23) && hdr->nargs == 6) {
		long long fd;
		unsigned int level;
		unsigned int optname;
		const unsigned char *val_ptr;
		unsigned int val_len;
		unsigned int optlen;
		long long res;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&level, payload + lengths[0], sizeof(level));
		__builtin_memcpy(&optname, payload + lengths[0] + lengths[1], sizeof(optname));
		val_ptr = payload + lengths[0] + lengths[1] + lengths[2];
		val_len = lengths[3];
		__builtin_memcpy(&optlen, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(optlen));
		__builtin_memcpy(&res,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] +
					 lengths[4],
				 sizeof(res));
		fprintf(out,
			",\"name\":\"setsockopt\",\"fd\":%lld,\"level\":%u,\"optname\":%u,\"optlen\":%u,\"res\":%lld",
			fd,
			level,
			optname,
			optlen,
			res);
		if(nod_data_enabled()) {
			fputs(",\"data\":\"", out);
			nod_write_data_encoded(out, val_ptr, val_len, 1);
			fputs("\"", out);
		}
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_GETSOCKOPT || hdr->type == 24) && hdr->nargs == 6) {
		long long fd;
		unsigned int level;
		unsigned int optname;
		const unsigned char *val_ptr;
		unsigned int val_len;
		unsigned int optlen;
		long long res;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&level, payload + lengths[0], sizeof(level));
		__builtin_memcpy(&optname, payload + lengths[0] + lengths[1], sizeof(optname));
		val_ptr = payload + lengths[0] + lengths[1] + lengths[2];
		val_len = lengths[3];
		__builtin_memcpy(&optlen, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(optlen));
		__builtin_memcpy(&res,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] +
					 lengths[4],
				 sizeof(res));
		fprintf(out,
			",\"name\":\"getsockopt\",\"fd\":%lld,\"level\":%u,\"optname\":%u,\"optlen\":%u,\"res\":%lld",
			fd,
			level,
			optname,
			optlen,
			res);
		if(nod_data_enabled()) {
			fputs(",\"data\":\"", out);
			nod_write_data_encoded(out, val_ptr, val_len, 1);
			fputs("\"", out);
		}
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_SENDMMSG || hdr->type == 26) && hdr->nargs == 5) {
		long long fd;
		unsigned int vlen;
		unsigned int flags;
		long long res;
		const unsigned char *data_ptr;
		unsigned int data_len;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&vlen, payload + lengths[0], sizeof(vlen));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
		data_len = lengths[4];

		fprintf(out,
			",\"name\":\"sendmmsg\",\"fd\":%lld,\"vlen\":%u,\"flags\":%u,\"res\":%lld",
			fd,
			vlen,
			flags,
			res);
		if(nod_data_enabled()) {
			fputs(",\"data\":\"", out);
			nod_write_data_encoded(out, data_ptr, data_len, 1);
			fputs("\"", out);
		}
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_RECVMMSG || hdr->type == 28) && hdr->nargs == 5) {
		long long fd;
		unsigned int vlen;
		unsigned int flags;
		long long res;
		const unsigned char *data_ptr;
		unsigned int data_len;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&vlen, payload + lengths[0], sizeof(vlen));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
		data_len = lengths[4];

		fprintf(out,
			",\"name\":\"recvmmsg\",\"fd\":%lld,\"vlen\":%u,\"flags\":%u,\"res\":%lld",
			fd,
			vlen,
			flags,
			res);
		if(nod_data_enabled()) {
			fputs(",\"data\":\"", out);
			nod_write_data_encoded(out, data_ptr, data_len, 1);
			fputs("\"", out);
		}
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_GETSOCKNAME || hdr->type == 20) && hdr->nargs == 3) {
		long long fd;
		long long res;
		struct nod_user_net_sockaddr addr = {};
		char addr_buf[128];

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		if(lengths[2] >= sizeof(addr)) {
			__builtin_memcpy(&addr, payload + lengths[0] + lengths[1], sizeof(addr));
		}
		fprintf(out, ",\"name\":\"getsockname\",\"fd\":%lld,\"res\":%lld,\"addr\":\"", fd, res);
		nod_json_escape_write(out, format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
		fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_GETPEERNAME || hdr->type == 21) && hdr->nargs == 3) {
		long long fd;
		long long res;
		struct nod_user_net_sockaddr addr = {};
		char addr_buf[128];

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		if(lengths[2] >= sizeof(addr)) {
			__builtin_memcpy(&addr, payload + lengths[0] + lengths[1], sizeof(addr));
		}
		fprintf(out, ",\"name\":\"getpeername\",\"fd\":%lld,\"res\":%lld,\"addr\":\"", fd, res);
		nod_json_escape_write(out, format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
		fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SOCKET_SOCKETPAIR || hdr->type == 22) && hdr->nargs == 8) {
		unsigned int domain;
		unsigned int type;
		unsigned int proto;
		long long res;
		long long fd1;
		long long fd2;

		__builtin_memcpy(&domain, payload, sizeof(domain));
		__builtin_memcpy(&type, payload + lengths[0], sizeof(type));
		__builtin_memcpy(&proto, payload + lengths[0] + lengths[1], sizeof(proto));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		__builtin_memcpy(&fd1, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(fd1));
		__builtin_memcpy(&fd2,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4],
				 sizeof(fd2));
		fprintf(out,
			",\"name\":\"socketpair\",\"domain\":%u,\"type\":%u,\"proto\":%u,\"res\":%lld,\"fd1\":%lld,\"fd2\":%lld",
			domain,
			type,
			proto,
			res,
			fd1,
			fd2);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FSTAT || hdr->type == 36) && hdr->nargs == 2) {
		long long fd;
		long long res;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"fstat\",\"fd\":%lld,\"res\":%lld", fd, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETCWD || hdr->type == 46) && hdr->nargs == 2) {
		long long res;
		const unsigned char *path = payload + lengths[0];

		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"getcwd\",\"res\":%lld,\"path\":\"", res);
		nod_json_escape_write_n(out, path, lengths[1]);
		fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_CHDIR || hdr->type == 47) && hdr->nargs == 2) {
		long long res;
		const unsigned char *path = payload + lengths[0];

		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"chdir\",\"res\":%lld,\"path\":\"", res);
		nod_json_escape_write_n(out, path, lengths[1]);
		fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FCHDIR || hdr->type == 48) && hdr->nargs == 2) {
		long long fd;
		long long res;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"fchdir\",\"fd\":%lld,\"res\":%lld", fd, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_KILL || hdr->type == 64) && hdr->nargs == 3) {
		long long pid;
		unsigned int sig;
		long long res;

		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&sig, payload + lengths[0], sizeof(sig));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"kill\",\"pid\":%lld,\"sig\":%u,\"res\":%lld", pid, sig, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_TKILL || hdr->type == 65) && hdr->nargs == 3) {
		long long tid;
		unsigned int sig;
		long long res;

		__builtin_memcpy(&tid, payload, sizeof(tid));
		__builtin_memcpy(&sig, payload + lengths[0], sizeof(sig));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"tkill\",\"tid\":%lld,\"sig\":%u,\"res\":%lld", tid, sig, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_TGKILL || hdr->type == 66) && hdr->nargs == 4) {
		long long tgid;
		long long tid;
		unsigned int sig;
		long long res;

		__builtin_memcpy(&tgid, payload, sizeof(tgid));
		__builtin_memcpy(&tid, payload + lengths[0], sizeof(tid));
		__builtin_memcpy(&sig, payload + lengths[0] + lengths[1], sizeof(sig));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"tgkill\",\"tgid\":%lld,\"tid\":%lld,\"sig\":%u,\"res\":%lld",
			tgid,
			tid,
			sig,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FLOCK || hdr->type == 113) && hdr->nargs == 3) {
		long long fd;
		unsigned int operation;
		long long res;

		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&operation, payload + lengths[0], sizeof(operation));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out,
			",\"name\":\"flock\",\"fd\":%lld,\"operation\":%u,\"res\":%lld",
			fd,
			operation,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETUID || hdr->type == 96) && hdr->nargs == 1) {
		long long uid;
		__builtin_memcpy(&uid, payload, sizeof(uid));
		fprintf(out, ",\"name\":\"getuid\",\"uid\":%lld", uid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETEUID || hdr->type == 97) && hdr->nargs == 1) {
		long long euid;
		__builtin_memcpy(&euid, payload, sizeof(euid));
		fprintf(out, ",\"name\":\"geteuid\",\"euid\":%lld", euid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETGID || hdr->type == 98) && hdr->nargs == 1) {
		long long gid;
		__builtin_memcpy(&gid, payload, sizeof(gid));
		fprintf(out, ",\"name\":\"getgid\",\"gid\":%lld", gid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETEGID || hdr->type == 99) && hdr->nargs == 1) {
		long long egid;
		__builtin_memcpy(&egid, payload, sizeof(egid));
		fprintf(out, ",\"name\":\"getegid\",\"egid\":%lld", egid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETPID || hdr->type == 102) && hdr->nargs == 1) {
		long long pid;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		fprintf(out, ",\"name\":\"getpid\",\"pid\":%lld", pid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETPPID || hdr->type == 103) && hdr->nargs == 1) {
		long long ppid;
		__builtin_memcpy(&ppid, payload, sizeof(ppid));
		fprintf(out, ",\"name\":\"getppid\",\"ppid\":%lld", ppid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETTID || hdr->type == 104) && hdr->nargs == 1) {
		long long tid;
		__builtin_memcpy(&tid, payload, sizeof(tid));
		fprintf(out, ",\"name\":\"gettid\",\"tid\":%lld", tid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETPGRP || hdr->type == 105) && hdr->nargs == 1) {
		long long pgrp;
		__builtin_memcpy(&pgrp, payload, sizeof(pgrp));
		fprintf(out, ",\"name\":\"getpgrp\",\"pgrp\":%lld", pgrp);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETPGID || hdr->type == 109) && hdr->nargs == 1) {
		long long pgid;
		__builtin_memcpy(&pgid, payload, sizeof(pgid));
		fprintf(out, ",\"name\":\"getpgid\",\"pgid\":%lld", pgid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETSID || hdr->type == 150) && hdr->nargs == 2) {
		long long pid, sid;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&sid, payload + lengths[0], sizeof(sid));
		fprintf(out, ",\"name\":\"getsid\",\"pid\":%lld,\"sid\":%lld", pid, sid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UMASK || hdr->type == 151) && hdr->nargs == 2) {
		unsigned int mask;
		long long oldmask;
		__builtin_memcpy(&mask, payload, sizeof(mask));
		__builtin_memcpy(&oldmask, payload + lengths[0], sizeof(oldmask));
		fprintf(out, ",\"name\":\"umask\",\"mask\":%u,\"oldmask\":%lld", mask, oldmask);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PERSONALITY || hdr->type == 152) && hdr->nargs == 2) {
		unsigned int persona;
		long long oldpersona;
		__builtin_memcpy(&persona, payload, sizeof(persona));
		__builtin_memcpy(&oldpersona, payload + lengths[0], sizeof(oldpersona));
		fprintf(out,
			",\"name\":\"personality\",\"persona\":%u,\"oldpersona\":%lld",
			persona,
			oldpersona);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETPRIORITY || hdr->type == 153) && hdr->nargs == 3) {
		unsigned int which, who;
		long long prio;
		__builtin_memcpy(&which, payload, sizeof(which));
		__builtin_memcpy(&who, payload + lengths[0], sizeof(who));
		__builtin_memcpy(&prio, payload + lengths[0] + lengths[1], sizeof(prio));
		fprintf(out,
			",\"name\":\"getpriority\",\"which\":%u,\"who\":%u,\"prio\":%lld",
			which,
			who,
			prio);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETPRIORITY || hdr->type == 154) && hdr->nargs == 4) {
		unsigned int which, who;
		long long prio, res;
		__builtin_memcpy(&which, payload, sizeof(which));
		__builtin_memcpy(&who, payload + lengths[0], sizeof(who));
		__builtin_memcpy(&prio, payload + lengths[0] + lengths[1], sizeof(prio));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"setpriority\",\"which\":%u,\"who\":%u,\"prio\":%lld,\"res\":%lld",
			which,
			who,
			prio,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETRUSAGE || hdr->type == 155) && hdr->nargs == 3) {
		unsigned int who;
		unsigned long long usage;
		long long res;
		__builtin_memcpy(&who, payload, sizeof(who));
		__builtin_memcpy(&usage, payload + lengths[0], sizeof(usage));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out,
			",\"name\":\"getrusage\",\"who\":%u,\"usage\":%llu,\"res\":%lld",
			who,
			usage,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_YIELD || hdr->type == 156) && hdr->nargs == 1) {
		long long res;
		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"sched_yield\",\"res\":%lld", res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_TIMES || hdr->type == 157) && hdr->nargs == 2) {
		unsigned long long buf;
		long long ticks;
		__builtin_memcpy(&buf, payload, sizeof(buf));
		__builtin_memcpy(&ticks, payload + lengths[0], sizeof(ticks));
		fprintf(out, ",\"name\":\"times\",\"buf\":%llu,\"ticks\":%lld", buf, ticks);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UNAME || hdr->type == 158) && hdr->nargs == 2) {
		unsigned long long buf;
		long long res;
		__builtin_memcpy(&buf, payload, sizeof(buf));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"uname\",\"buf\":%llu,\"res\":%lld", buf, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETTIMEOFDAY || hdr->type == 159) && hdr->nargs == 3) {
		unsigned long long tv, tz;
		long long res;
		__builtin_memcpy(&tv, payload, sizeof(tv));
		__builtin_memcpy(&tz, payload + lengths[0], sizeof(tz));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out,
			",\"name\":\"gettimeofday\",\"tv\":%llu,\"tz\":%llu,\"res\":%lld",
			tv,
			tz,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETRANDOM || hdr->type == 160) && hdr->nargs == 4) {
		unsigned long long buf, size;
		unsigned int flags;
		long long res;
		__builtin_memcpy(&buf, payload, sizeof(buf));
		__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"getrandom\",\"buf\":%llu,\"size\":%llu,\"flags\":%u,\"res\":%lld",
			buf,
			size,
			flags,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_NANOSLEEP || hdr->type == 161) && hdr->nargs == 3) {
		unsigned long long req, rem;
		long long res;
		__builtin_memcpy(&req, payload, sizeof(req));
		__builtin_memcpy(&rem, payload + lengths[0], sizeof(rem));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"nanosleep\",\"req\":%llu,\"rem\":%llu,\"res\":%lld", req, rem, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_CLOCK_GETTIME || hdr->type == 162) && hdr->nargs == 3) {
		unsigned int clockid;
		unsigned long long tp;
		long long res;
		__builtin_memcpy(&clockid, payload, sizeof(clockid));
		__builtin_memcpy(&tp, payload + lengths[0], sizeof(tp));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out,
			",\"name\":\"clock_gettime\",\"clockid\":%u,\"tp\":%llu,\"res\":%lld",
			clockid,
			tp,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_CLOCK_GETRES || hdr->type == 163) && hdr->nargs == 3) {
		unsigned int clockid;
		unsigned long long tp;
		long long res;
		__builtin_memcpy(&clockid, payload, sizeof(clockid));
		__builtin_memcpy(&tp, payload + lengths[0], sizeof(tp));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out,
			",\"name\":\"clock_getres\",\"clockid\":%u,\"tp\":%llu,\"res\":%lld",
			clockid,
			tp,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_TIME || hdr->type == 164) && hdr->nargs == 2) {
		unsigned long long tloc;
		long long sec;
		__builtin_memcpy(&tloc, payload, sizeof(tloc));
		__builtin_memcpy(&sec, payload + lengths[0], sizeof(sec));
		fprintf(out, ",\"name\":\"time\",\"tloc\":%llu,\"sec\":%lld", tloc, sec);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FSYNC || hdr->type == 165) && hdr->nargs == 2) {
		long long fd, res;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"fsync\",\"fd\":%lld,\"res\":%lld", fd, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FDATASYNC || hdr->type == 166) && hdr->nargs == 2) {
		long long fd, res;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"fdatasync\",\"fd\":%lld,\"res\":%lld", fd, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SYNC || hdr->type == 167) && hdr->nargs == 1) {
		long long res;
		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"sync\",\"res\":%lld", res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SYNCFS || hdr->type == 168) && hdr->nargs == 2) {
		long long fd, res;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"syncfs\",\"fd\":%lld,\"res\":%lld", fd, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_STATFS || hdr->type == 169) && hdr->nargs == 3) {
		unsigned long long path, buf;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&buf, payload + lengths[0], sizeof(buf));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"statfs\",\"path\":%llu,\"buf\":%llu,\"res\":%lld", path, buf, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETRESUID || hdr->type == 100) && hdr->nargs == 4) {
		long long res;
		unsigned int ruid, euid, suid;
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&ruid, payload + lengths[0], sizeof(ruid));
		__builtin_memcpy(&euid, payload + lengths[0] + lengths[1], sizeof(euid));
		__builtin_memcpy(&suid, payload + lengths[0] + lengths[1] + lengths[2], sizeof(suid));
		fprintf(out,
			",\"name\":\"getresuid\",\"res\":%lld,\"ruid\":%u,\"euid\":%u,\"suid\":%u",
			res,
			ruid,
			euid,
			suid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETRESGID || hdr->type == 101) && hdr->nargs == 4) {
		long long res;
		unsigned int rgid, egid, sgid;
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&rgid, payload + lengths[0], sizeof(rgid));
		__builtin_memcpy(&egid, payload + lengths[0] + lengths[1], sizeof(egid));
		__builtin_memcpy(&sgid, payload + lengths[0] + lengths[1] + lengths[2], sizeof(sgid));
		fprintf(out,
			",\"name\":\"getresgid\",\"res\":%lld,\"rgid\":%u,\"egid\":%u,\"sgid\":%u",
			res,
			rgid,
			egid,
			sgid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETDENTS || hdr->type == 110) && hdr->nargs == 2) {
		long long fd, res;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"getdents\",\"fd\":%lld,\"res\":%lld", fd, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETDENTS64 || hdr->type == 111) && hdr->nargs == 2) {
		long long fd, res;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"getdents64\",\"fd\":%lld,\"res\":%lld", fd, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_CHMOD || hdr->type == 141) && hdr->nargs == 3) {
		long long res;
		unsigned int mode;
		const unsigned char *filename = payload + lengths[0];
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
		fprintf(out, ",\"name\":\"chmod\",\"res\":%lld,\"filename\":\"", res);
		nod_json_escape_write_n(out, filename, lengths[1]);
		fprintf(out, "\",\"mode\":%u", mode);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FCHMOD || hdr->type == 142) && hdr->nargs == 3) {
		long long res, fd;
		unsigned int mode;
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&fd, payload + lengths[0], sizeof(fd));
		__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
		fprintf(out, ",\"name\":\"fchmod\",\"res\":%lld,\"fd\":%lld,\"mode\":%u", res, fd, mode);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FCHMODAT || hdr->type == 140) && hdr->nargs == 4) {
		long long res, dirfd;
		unsigned int mode;
		const unsigned char *filename = payload + lengths[0] + lengths[1];
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
		__builtin_memcpy(&mode,
				 payload + lengths[0] + lengths[1] + lengths[2],
				 sizeof(mode));
		fprintf(out, ",\"name\":\"fchmodat\",\"res\":%lld,\"dirfd\":%lld,\"filename\":\"", res, dirfd);
		nod_json_escape_write_n(out, filename, lengths[2]);
		fprintf(out, "\",\"mode\":%u", mode);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_MKDIR_2 || hdr->type == 125) && hdr->nargs == 3) {
		unsigned int mode;
		long long res;
		const unsigned char *path = payload + lengths[0] + lengths[1];
		__builtin_memcpy(&mode, payload, sizeof(mode));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"mkdir\",\"mode\":%u,\"res\":%lld,\"path\":\"", mode, res);
		nod_json_escape_write_n(out, path, lengths[2]);
		fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_MKDIRAT || hdr->type == 136) && hdr->nargs == 4) {
		long long res, dirfd;
		unsigned int mode;
		const unsigned char *path = payload + lengths[0] + lengths[1];
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
		__builtin_memcpy(&mode, payload + lengths[0] + lengths[1] + lengths[2], sizeof(mode));
		fprintf(out, ",\"name\":\"mkdirat\",\"res\":%lld,\"dirfd\":%lld,\"path\":\"", res, dirfd);
		nod_json_escape_write_n(out, path, lengths[2]);
		fprintf(out, "\",\"mode\":%u", mode);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_LINK_2 || hdr->type == 138) && hdr->nargs == 3) {
		long long res;
		const unsigned char *oldpath = payload + lengths[0];
		const unsigned char *newpath = payload + lengths[0] + lengths[1];
		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"link\",\"res\":%lld,\"oldpath\":\"", res);
		nod_json_escape_write_n(out, oldpath, lengths[1]);
		fputs("\",\"newpath\":\"", out);
		nod_json_escape_write_n(out, newpath, lengths[2]);
		fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_LINKAT_2 || hdr->type == 139) && hdr->nargs == 6) {
		long long res, olddir, newdir;
		unsigned int flags;
		const unsigned char *oldpath = payload + lengths[0] + lengths[1];
		const unsigned char *newpath = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&olddir, payload + lengths[0], sizeof(olddir));
		__builtin_memcpy(&newdir, payload + lengths[0] + lengths[1] + lengths[2], sizeof(newdir));
		__builtin_memcpy(&flags,
				 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4],
				 sizeof(flags));
		fprintf(out, ",\"name\":\"linkat\",\"res\":%lld,\"olddir\":%lld,\"oldpath\":\"", res, olddir);
		nod_json_escape_write_n(out, oldpath, lengths[2]);
		fprintf(out, "\",\"newdir\":%lld,\"newpath\":\"", newdir);
		nod_json_escape_write_n(out, newpath, lengths[4]);
		fprintf(out, "\",\"flags\":%u", flags);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UNLINK_2 || hdr->type == 134) && hdr->nargs == 2) {
		long long res;
		const unsigned char *path = payload + lengths[0];
		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"unlink\",\"res\":%lld,\"path\":\"", res);
		nod_json_escape_write_n(out, path, lengths[1]);
		fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UNLINKAT_2 || hdr->type == 135) && hdr->nargs == 4) {
		long long res, dirfd;
		unsigned int flags;
		const unsigned char *name = payload + lengths[0] + lengths[1];
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		fprintf(out, ",\"name\":\"unlinkat\",\"res\":%lld,\"dirfd\":%lld,\"name\":\"", res, dirfd);
		nod_json_escape_write_n(out, name, lengths[2]);
		fprintf(out, "\",\"flags\":%u", flags);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETUID || hdr->type == 94) && hdr->nargs == 2) {
		unsigned int uid;
		long long res;
		__builtin_memcpy(&uid, payload, sizeof(uid));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"setuid\",\"uid\":%u,\"res\":%lld", uid, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETGID || hdr->type == 95) && hdr->nargs == 2) {
		unsigned int gid;
		long long res;
		__builtin_memcpy(&gid, payload, sizeof(gid));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"setgid\",\"gid\":%u,\"res\":%lld", gid, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETRESUID || hdr->type == 92) && hdr->nargs == 4) {
		unsigned int ruid, euid, suid;
		long long res;
		__builtin_memcpy(&ruid, payload, sizeof(ruid));
		__builtin_memcpy(&euid, payload + lengths[0], sizeof(euid));
		__builtin_memcpy(&suid, payload + lengths[0] + lengths[1], sizeof(suid));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"setresuid\",\"ruid\":%u,\"euid\":%u,\"suid\":%u,\"res\":%lld",
			ruid,
			euid,
			suid,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETRESGID || hdr->type == 93) && hdr->nargs == 4) {
		unsigned int rgid, egid, sgid;
		long long res;
		__builtin_memcpy(&rgid, payload, sizeof(rgid));
		__builtin_memcpy(&egid, payload + lengths[0], sizeof(egid));
		__builtin_memcpy(&sgid, payload + lengths[0] + lengths[1], sizeof(sgid));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"setresgid\",\"rgid\":%u,\"egid\":%u,\"sgid\":%u,\"res\":%lld",
			rgid,
			egid,
			sgid,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETPGID || hdr->type == 131) && hdr->nargs == 3) {
		long long pid, pgid, res;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&pgid, payload + lengths[0], sizeof(pgid));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"setpgid\",\"pid\":%lld,\"pgid\":%lld,\"res\":%lld", pid, pgid, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETSID || hdr->type == 124) && hdr->nargs == 1) {
		long long res;
		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"setsid\",\"res\":%lld", res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETNS || hdr->type == 112) && hdr->nargs == 3) {
		long long fd, res;
		unsigned int nstype;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&nstype, payload + lengths[0], sizeof(nstype));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"setns\",\"fd\":%lld,\"nstype\":%u,\"res\":%lld", fd, nstype, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UNSHARE || hdr->type == 128) && hdr->nargs == 2) {
		unsigned int flags;
		long long res;
		__builtin_memcpy(&flags, payload, sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"unshare\",\"flags\":%u,\"res\":%lld", flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PIPE || hdr->type == 31) && hdr->nargs == 4) {
		long long res, fd1, fd2;
		unsigned long long ino;
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&fd1, payload + lengths[0], sizeof(fd1));
		__builtin_memcpy(&fd2, payload + lengths[0] + lengths[1], sizeof(fd2));
		__builtin_memcpy(&ino, payload + lengths[0] + lengths[1] + lengths[2], sizeof(ino));
		fprintf(out, ",\"name\":\"pipe\",\"res\":%lld,\"fd1\":%lld,\"fd2\":%lld,\"ino\":%llu", res, fd1, fd2, ino);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_EVENTFD || hdr->type == 32) && hdr->nargs == 3) {
		unsigned long long initval;
		unsigned int flags;
		long long res;
		__builtin_memcpy(&initval, payload, sizeof(initval));
		__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"eventfd\",\"initval\":%llu,\"flags\":%u,\"res\":%lld", initval, flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SIGNALFD || hdr->type == 63) && hdr->nargs == 4) {
		long long fd, res;
		unsigned int mask, flags;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&mask, payload + lengths[0], sizeof(mask));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"signalfd\",\"fd\":%lld,\"mask\":%u,\"flags\":%u,\"res\":%lld", fd, mask, flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_TIMERFD_CREATE || hdr->type == 68) && hdr->nargs == 3) {
		unsigned int clockid, flags;
		long long res;
		__builtin_memcpy(&clockid, payload, sizeof(clockid));
		__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"timerfd_create\",\"clockid\":%u,\"flags\":%u,\"res\":%lld", clockid, flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FUTEX || hdr->type == 33) && hdr->nargs == 4) {
		unsigned long long addr, val;
		unsigned int op;
		long long res;
		__builtin_memcpy(&addr, payload, sizeof(addr));
		__builtin_memcpy(&op, payload + lengths[0], sizeof(op));
		__builtin_memcpy(&val, payload + lengths[0] + lengths[1], sizeof(val));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"futex\",\"addr\":%llu,\"op\":%u,\"val\":%llu,\"res\":%lld", addr, op, val, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETRLIMIT || hdr->type == 70) && hdr->nargs == 4) {
		unsigned int resource;
		long long res, cur, max;
		__builtin_memcpy(&resource, payload, sizeof(resource));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		__builtin_memcpy(&cur, payload + lengths[0] + lengths[1], sizeof(cur));
		__builtin_memcpy(&max, payload + lengths[0] + lengths[1] + lengths[2], sizeof(max));
		fprintf(out, ",\"name\":\"getrlimit\",\"resource\":%u,\"res\":%lld,\"cur\":%lld,\"max\":%lld", resource, res, cur, max);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETRLIMIT || hdr->type == 71) && hdr->nargs == 4) {
		unsigned int resource;
		long long res, cur, max;
		__builtin_memcpy(&resource, payload, sizeof(resource));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		__builtin_memcpy(&cur, payload + lengths[0] + lengths[1], sizeof(cur));
		__builtin_memcpy(&max, payload + lengths[0] + lengths[1] + lengths[2], sizeof(max));
		fprintf(out, ",\"name\":\"setrlimit\",\"resource\":%u,\"res\":%lld,\"cur\":%lld,\"max\":%lld", resource, res, cur, max);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PRLIMIT || hdr->type == 72) && hdr->nargs == 7) {
		long long pid, res, newcur, newmax, oldcur, oldmax;
		unsigned int resource;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&resource, payload + lengths[0], sizeof(resource));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		__builtin_memcpy(&newcur, payload + lengths[0] + lengths[1] + lengths[2], sizeof(newcur));
		__builtin_memcpy(&newmax, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(newmax));
		__builtin_memcpy(&oldcur, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(oldcur));
		__builtin_memcpy(&oldmax, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(oldmax));
		fprintf(out,
			",\"name\":\"prlimit64\",\"pid\":%lld,\"resource\":%u,\"res\":%lld,\"newcur\":%lld,\"newmax\":%lld,\"oldcur\":%lld,\"oldmax\":%lld",
			pid, resource, res, newcur, newmax, oldcur, oldmax);
		handled = 1;
	}

	if(!handled) {
		mem = open_memstream(&text_line, &text_len);
		if(!mem) {
			return -1;
		}
		if(nod_monitor_compat_print_event(mem, data, data_sz) != 0) {
			fclose(mem);
			free(text_line);
			return -1;
		}
		fclose(mem);
		while(text_len > 0 &&
		      (text_line[text_len - 1] == '\n' || text_line[text_len - 1] == '\r')) {
			text_line[--text_len] = '\0';
		}
		fputs(",\"event\":\"", out);
		nod_json_escape_write(out, text_line ? text_line : "");
		fputs("\"", out);
		free(text_line);
	}

	fputs("}\n", out);
	return 0;
}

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
	size_t payload_sz;
	size_t lengths_bytes;
	size_t header_bytes;
	size_t sum_lengths = 0;

	if(data_sz < sizeof(*hdr)) {
		return 0;
	}

	if(hdr->nargs == 0 || hdr->nargs > NOD_BPF_MAX_EVENT_PARAMS) {
		return 0;
	}

	lengths_bytes = (size_t)hdr->nargs * sizeof(unsigned short);
	header_bytes = sizeof(*hdr) + lengths_bytes;
	if(header_bytes > data_sz) {
		return 0;
	}

	if(hdr->len < header_bytes || hdr->len > data_sz) {
		return 0;
	}

	lengths = (const unsigned short *)((const unsigned char *)data + sizeof(*hdr));
	payload = (const unsigned char *)data + sizeof(*hdr) + hdr->nargs * sizeof(*lengths);
	payload_sz = data_sz - header_bytes;

	for(unsigned int i = 0; i < hdr->nargs; ++i) {
		sum_lengths += lengths[i];
		if(sum_lengths > payload_sz) {
			return 0;
		}
	}

	fprintf(out, "%llu %u (%u): ", hdr->ts, hdr->pid, hdr->cpuid);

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
			"openat(fd=%lld, dirfd=%lld, name=%s, flags=0x%x, mode=0%o, dev=0x%x)",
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
				"openat2(fd=%lld, dirfd=%lld, name=%s, flags=0x%x, mode=0%o, resolve=0x%x)",
				fd,
				dirfd,
				name,
				flags,
				mode,
				resolve);
		} else if(hdr->type == NODE_SYSCALL_CLOSE && hdr->nargs == 2) {
			long long fd;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "close(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_FCNTL && hdr->nargs == 3) {
			long long fd;
			unsigned int cmd;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&cmd, payload + lengths[0], sizeof(cmd));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "fcntl(fd=%lld, cmd=%u, res=%lld)", fd, cmd, res);
		} else if(hdr->type == NODE_SYSCALL_IOCTL_3 && hdr->nargs == 4) {
			long long fd;
			unsigned long long request;
			unsigned long long argument;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&request, payload + lengths[0], sizeof(request));
			__builtin_memcpy(&argument, payload + lengths[0] + lengths[1], sizeof(argument));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				"ioctl(fd=%lld, request=0x%llx, argument=0x%llx, res=%lld)",
				fd,
				request,
				argument,
				res);
		} else if(hdr->type == NODE_SYSCALL_DUP && hdr->nargs == 2) {
			long long fd;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "dup(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_LSEEK && hdr->nargs == 4) {
			long long fd;
			unsigned long long offset;
			unsigned int whence;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&offset, payload + lengths[0], sizeof(offset));
			__builtin_memcpy(&whence, payload + lengths[0] + lengths[1], sizeof(whence));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "lseek(fd=%lld, offset=%llu, whence=%u, res=%lld)", fd, offset, whence, res);
		} else if(hdr->type == NODE_SYSCALL_EPOLLWAIT && hdr->nargs == 2) {
			long long maxevents;
			long long res;

			__builtin_memcpy(&maxevents, payload, sizeof(maxevents));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "epoll_wait(maxevents=%lld, res=%lld)", maxevents, res);
		} else if(hdr->type == NODE_SYSCALL_POLL && hdr->nargs == 3) {
			unsigned int nfds;
			long long timeout;
			long long res;

			__builtin_memcpy(&nfds, payload, sizeof(nfds));
			__builtin_memcpy(&timeout, payload + lengths[0], sizeof(timeout));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "poll(nfds=%u, timeout=%lld, res=%lld)", nfds, timeout, res);
		} else if(hdr->type == NODE_SYSCALL_PPOLL && hdr->nargs == 4) {
			unsigned int nfds;
			unsigned long long timeout_ptr;
			unsigned long long sigmask_ptr;
			long long res;

			__builtin_memcpy(&nfds, payload, sizeof(nfds));
			__builtin_memcpy(&timeout_ptr, payload + lengths[0], sizeof(timeout_ptr));
			__builtin_memcpy(&sigmask_ptr, payload + lengths[0] + lengths[1], sizeof(sigmask_ptr));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				"ppoll(nfds=%u, timeout_ptr=0x%llx, sigmask_ptr=0x%llx, res=%lld)",
				nfds,
				timeout_ptr,
				sigmask_ptr,
				res);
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
				"%s(fd=%lld, size=%u, res=%lld",
				hdr->type == NODE_SYSCALL_READ ? "read" : "write",
				fd,
				size,
				res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, data_ptr, data_len, 0);
			}
			fputc(')', out);
	} else if(hdr->type == NODE_SOCKET_SOCKET && hdr->nargs == 4) {
		unsigned int domain;
		unsigned int type;
		unsigned int proto;
		long long fd;

		__builtin_memcpy(&domain, payload, sizeof(domain));
		__builtin_memcpy(&type, payload + lengths[0], sizeof(type));
		__builtin_memcpy(&proto, payload + lengths[0] + lengths[1], sizeof(proto));
		__builtin_memcpy(&fd, payload + lengths[0] + lengths[1] + lengths[2], sizeof(fd));
		fprintf(out, "socket(domain=%u, type=0x%x, proto=%u, fd=%lld)", domain, type, proto, fd);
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
			"%s(fd=%lld, res=%lld, addr=%s)",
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
			"accept(fd=%lld, addr=%s, queuepct=%u, queuelen=%u, queuemax=%u)",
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
			"accept4(flags=0x%x, fd=%lld, addr=%s, queuepct=%u, queuelen=%u, queuemax=%u)",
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
				"sendto(fd=%lld, size=%u, addr=%s, res=%lld",
				fd,
				size,
				format_net_addr(&addr, addr_buf, sizeof(addr_buf)),
				res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, data_ptr, data_len, 0);
			}
			fputc(')', out);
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
		if(lengths[4] >= sizeof(addr) &&
		   nod_payload_bounds_ok((size_t)(addr_ptr - payload), sizeof(addr), payload_sz)) {
			__builtin_memcpy(&addr, addr_ptr, sizeof(addr));
		}
			fprintf(out,
				"recvfrom(fd=%lld, size=%u, res=%lld",
				fd,
				size,
				res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, data_ptr, data_len, 0);
			}
			fprintf(out, ", addr=%s)", format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
		} else if(hdr->type == NODE_SOCKET_SENDMSG && hdr->nargs == 4) {
			long long fd;
			unsigned int size;
			long long res;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
			data_len = lengths[3];
			fprintf(out, "sendmsg(fd=%lld, size=%u, res=%lld", fd, size, res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, data_ptr, data_len, 0);
			}
			fputc(')', out);
		} else if(hdr->type == NODE_SOCKET_RECVMSG && hdr->nargs == 4) {
			long long fd;
			long long res;
			unsigned int size;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			__builtin_memcpy(&size, payload + lengths[0] + lengths[1], sizeof(size));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
			data_len = lengths[3];
			fprintf(out, "recvmsg(fd=%lld, size=%u, res=%lld", fd, size, res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, data_ptr, data_len, 0);
			}
			fputc(')', out);
		} else if(hdr->type == NODE_SOCKET_SETSOCKOPT && hdr->nargs == 6) {
			long long fd;
			unsigned int level;
			unsigned int optname;
			const unsigned char *val_ptr;
			unsigned int val_len;
			unsigned int optlen;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&level, payload + lengths[0], sizeof(level));
			__builtin_memcpy(&optname, payload + lengths[0] + lengths[1], sizeof(optname));
			val_ptr = payload + lengths[0] + lengths[1] + lengths[2];
			val_len = lengths[3];
			__builtin_memcpy(&optlen, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(optlen));
			__builtin_memcpy(&res,
					 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] +
						 lengths[4],
					 sizeof(res));
			fprintf(out,
				"setsockopt(fd=%lld, level=%u, optname=%u, optlen=%u, res=%lld",
				fd,
				level,
				optname,
				optlen,
				res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, val_ptr, val_len, 0);
			}
			fputc(')', out);
		} else if(hdr->type == NODE_SOCKET_GETSOCKOPT && hdr->nargs == 6) {
			long long fd;
			unsigned int level;
			unsigned int optname;
			const unsigned char *val_ptr;
			unsigned int val_len;
			unsigned int optlen;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&level, payload + lengths[0], sizeof(level));
			__builtin_memcpy(&optname, payload + lengths[0] + lengths[1], sizeof(optname));
			val_ptr = payload + lengths[0] + lengths[1] + lengths[2];
			val_len = lengths[3];
			__builtin_memcpy(&optlen, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(optlen));
			__builtin_memcpy(&res,
					 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] +
						 lengths[4],
					 sizeof(res));
			fprintf(out,
				"getsockopt(fd=%lld, level=%u, optname=%u, optlen=%u, res=%lld",
				fd,
				level,
				optname,
				optlen,
				res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, val_ptr, val_len, 0);
			}
			fputc(')', out);
		} else if(hdr->type == NODE_SOCKET_SENDMMSG && hdr->nargs == 5) {
			long long fd;
			unsigned int vlen;
			unsigned int flags;
			long long res;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&vlen, payload + lengths[0], sizeof(vlen));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
			data_len = lengths[4];
			fprintf(out, "sendmmsg(fd=%lld, vlen=%u, flags=0x%x, res=%lld", fd, vlen, flags, res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, data_ptr, data_len, 0);
			}
			fputc(')', out);
		} else if(hdr->type == NODE_SOCKET_RECVMMSG && hdr->nargs == 5) {
			long long fd;
			unsigned int vlen;
			unsigned int flags;
			long long res;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&vlen, payload + lengths[0], sizeof(vlen));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
			data_len = lengths[4];
			fprintf(out, "recvmmsg(fd=%lld, vlen=%u, flags=0x%x, res=%lld", fd, vlen, flags, res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, data_ptr, data_len, 0);
			}
			fputc(')', out);
		} else if(hdr->type == NODE_SOCKET_GETSOCKNAME && hdr->nargs == 3) {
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
				"getsockname(fd=%lld, res=%lld, addr=%s)",
				fd,
				res,
				format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
		} else if(hdr->type == NODE_SOCKET_GETPEERNAME && hdr->nargs == 3) {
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
				"getpeername(fd=%lld, res=%lld, addr=%s)",
				fd,
				res,
				format_net_addr(&addr, addr_buf, sizeof(addr_buf)));
		} else if(hdr->type == NODE_SOCKET_SOCKETPAIR && hdr->nargs == 8) {
			unsigned int domain;
			unsigned int type;
			unsigned int proto;
			long long res;
			long long fd1;
			long long fd2;

			__builtin_memcpy(&domain, payload, sizeof(domain));
			__builtin_memcpy(&type, payload + lengths[0], sizeof(type));
			__builtin_memcpy(&proto, payload + lengths[0] + lengths[1], sizeof(proto));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			__builtin_memcpy(&fd1,
					 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3],
					 sizeof(fd1));
			__builtin_memcpy(&fd2,
					 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] +
						 lengths[4],
					 sizeof(fd2));
			fprintf(out,
				"socketpair(domain=%u, type=%u, proto=%u, res=%lld, fd1=%lld, fd2=%lld)",
				domain,
				type,
				proto,
				res,
				fd1,
				fd2);
		} else if(hdr->type == NODE_SOCKET_LISTEN && hdr->nargs == 3) {
			long long fd;
			unsigned int backlog;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&backlog, payload + lengths[0], sizeof(backlog));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "listen(fd=%lld, backlog=%u, res=%lld)", fd, backlog, res);
		} else if(hdr->type == NODE_SOCKET_SHUTDOWN && hdr->nargs == 3) {
			long long fd;
			unsigned int how;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&how, payload + lengths[0], sizeof(how));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "shutdown(fd=%lld, how=%u, res=%lld)", fd, how, res);
		} else if(hdr->type == NODE_SYSCALL_FSTAT && hdr->nargs == 2) {
			long long fd;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "fstat(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_GETCWD && hdr->nargs == 2) {
			long long res;
			const unsigned char *path_ptr;
			unsigned int path_len;

			__builtin_memcpy(&res, payload, sizeof(res));
			path_ptr = payload + lengths[0];
			path_len = lengths[1];
			fprintf(out, "getcwd(res=%lld, path=", res);
			nod_write_data_encoded(out, path_ptr, path_len, 0);
			fputc(')', out);
		} else if(hdr->type == NODE_SYSCALL_CHDIR && hdr->nargs == 2) {
			long long res;
			const unsigned char *path_ptr;
			unsigned int path_len;

			__builtin_memcpy(&res, payload, sizeof(res));
			path_ptr = payload + lengths[0];
			path_len = lengths[1];
			fprintf(out, "chdir(res=%lld, path=", res);
			nod_write_data_encoded(out, path_ptr, path_len, 0);
			fputc(')', out);
		} else if(hdr->type == NODE_SYSCALL_FCHDIR && hdr->nargs == 2) {
			long long fd;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "fchdir(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_KILL && hdr->nargs == 3) {
			long long pid;
			unsigned int sig;
			long long res;

			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&sig, payload + lengths[0], sizeof(sig));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "kill(pid=%lld, sig=%u, res=%lld)", pid, sig, res);
		} else if(hdr->type == NODE_SYSCALL_TKILL && hdr->nargs == 3) {
			long long tid;
			unsigned int sig;
			long long res;

			__builtin_memcpy(&tid, payload, sizeof(tid));
			__builtin_memcpy(&sig, payload + lengths[0], sizeof(sig));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "tkill(tid=%lld, sig=%u, res=%lld)", tid, sig, res);
		} else if(hdr->type == NODE_SYSCALL_TGKILL && hdr->nargs == 4) {
			long long tgid;
			long long tid;
			unsigned int sig;
			long long res;

			__builtin_memcpy(&tgid, payload, sizeof(tgid));
			__builtin_memcpy(&tid, payload + lengths[0], sizeof(tid));
			__builtin_memcpy(&sig, payload + lengths[0] + lengths[1], sizeof(sig));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "tgkill(tgid=%lld, tid=%lld, sig=%u, res=%lld)", tgid, tid, sig, res);
		} else if(hdr->type == NODE_SYSCALL_FLOCK && hdr->nargs == 3) {
			long long fd;
			unsigned int operation;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&operation, payload + lengths[0], sizeof(operation));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "flock(fd=%lld, operation=0x%x, res=%lld)", fd, operation, res);
		} else if(hdr->type == NODE_SYSCALL_GETUID && hdr->nargs == 1) {
			long long uid;
			__builtin_memcpy(&uid, payload, sizeof(uid));
			fprintf(out, "getuid(uid=%lld)", uid);
		} else if(hdr->type == NODE_SYSCALL_GETEUID && hdr->nargs == 1) {
			long long euid;
			__builtin_memcpy(&euid, payload, sizeof(euid));
			fprintf(out, "geteuid(euid=%lld)", euid);
		} else if(hdr->type == NODE_SYSCALL_GETGID && hdr->nargs == 1) {
			long long gid;
			__builtin_memcpy(&gid, payload, sizeof(gid));
			fprintf(out, "getgid(gid=%lld)", gid);
		} else if(hdr->type == NODE_SYSCALL_GETEGID && hdr->nargs == 1) {
			long long egid;
			__builtin_memcpy(&egid, payload, sizeof(egid));
			fprintf(out, "getegid(egid=%lld)", egid);
		} else if(hdr->type == NODE_SYSCALL_GETPID && hdr->nargs == 1) {
			long long pid;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			fprintf(out, "getpid(pid=%lld)", pid);
		} else if(hdr->type == NODE_SYSCALL_GETPPID && hdr->nargs == 1) {
			long long ppid;
			__builtin_memcpy(&ppid, payload, sizeof(ppid));
			fprintf(out, "getppid(ppid=%lld)", ppid);
		} else if(hdr->type == NODE_SYSCALL_GETTID && hdr->nargs == 1) {
			long long tid;
			__builtin_memcpy(&tid, payload, sizeof(tid));
			fprintf(out, "gettid(tid=%lld)", tid);
		} else if(hdr->type == NODE_SYSCALL_GETPGRP && hdr->nargs == 1) {
			long long pgrp;
			__builtin_memcpy(&pgrp, payload, sizeof(pgrp));
			fprintf(out, "getpgrp(pgrp=%lld)", pgrp);
		} else if(hdr->type == NODE_SYSCALL_GETPGID && hdr->nargs == 1) {
			long long pgid;
			__builtin_memcpy(&pgid, payload, sizeof(pgid));
			fprintf(out, "getpgid(pgid=%lld)", pgid);
		} else if(hdr->type == NODE_SYSCALL_GETSID && hdr->nargs == 2) {
			long long pid, sid;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&sid, payload + lengths[0], sizeof(sid));
			fprintf(out, "getsid(pid=%lld, sid=%lld)", pid, sid);
		} else if(hdr->type == NODE_SYSCALL_UMASK && hdr->nargs == 2) {
			unsigned int mask;
			long long oldmask;
			__builtin_memcpy(&mask, payload, sizeof(mask));
			__builtin_memcpy(&oldmask, payload + lengths[0], sizeof(oldmask));
			fprintf(out, "umask(mask=%u, oldmask=%lld)", mask, oldmask);
		} else if(hdr->type == NODE_SYSCALL_PERSONALITY && hdr->nargs == 2) {
			unsigned int persona;
			long long oldpersona;
			__builtin_memcpy(&persona, payload, sizeof(persona));
			__builtin_memcpy(&oldpersona, payload + lengths[0], sizeof(oldpersona));
			fprintf(out, "personality(persona=%u, oldpersona=%lld)", persona, oldpersona);
		} else if(hdr->type == NODE_SYSCALL_GETPRIORITY && hdr->nargs == 3) {
			unsigned int which, who;
			long long prio;
			__builtin_memcpy(&which, payload, sizeof(which));
			__builtin_memcpy(&who, payload + lengths[0], sizeof(who));
			__builtin_memcpy(&prio, payload + lengths[0] + lengths[1], sizeof(prio));
			fprintf(out, "getpriority(which=%u, who=%u, prio=%lld)", which, who, prio);
		} else if(hdr->type == NODE_SYSCALL_SETPRIORITY && hdr->nargs == 4) {
			unsigned int which, who;
			long long prio, res;
			__builtin_memcpy(&which, payload, sizeof(which));
			__builtin_memcpy(&who, payload + lengths[0], sizeof(who));
			__builtin_memcpy(&prio, payload + lengths[0] + lengths[1], sizeof(prio));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "setpriority(which=%u, who=%u, prio=%lld, res=%lld)", which, who, prio, res);
		} else if(hdr->type == NODE_SYSCALL_GETRUSAGE && hdr->nargs == 3) {
			unsigned int who;
			unsigned long long usage;
			long long res;
			__builtin_memcpy(&who, payload, sizeof(who));
			__builtin_memcpy(&usage, payload + lengths[0], sizeof(usage));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "getrusage(who=%u, usage=0x%llx, res=%lld)", who, usage, res);
		} else if(hdr->type == NODE_SYSCALL_SCHED_YIELD && hdr->nargs == 1) {
			long long res;
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, "sched_yield(res=%lld)", res);
		} else if(hdr->type == NODE_SYSCALL_TIMES && hdr->nargs == 2) {
			unsigned long long buf;
			long long ticks;
			__builtin_memcpy(&buf, payload, sizeof(buf));
			__builtin_memcpy(&ticks, payload + lengths[0], sizeof(ticks));
			fprintf(out, "times(buf=0x%llx, ticks=%lld)", buf, ticks);
		} else if(hdr->type == NODE_SYSCALL_UNAME && hdr->nargs == 2) {
			unsigned long long buf;
			long long res;
			__builtin_memcpy(&buf, payload, sizeof(buf));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "uname(buf=0x%llx, res=%lld)", buf, res);
		} else if(hdr->type == NODE_SYSCALL_GETTIMEOFDAY && hdr->nargs == 3) {
			unsigned long long tv, tz;
			long long res;
			__builtin_memcpy(&tv, payload, sizeof(tv));
			__builtin_memcpy(&tz, payload + lengths[0], sizeof(tz));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "gettimeofday(tv=0x%llx, tz=0x%llx, res=%lld)", tv, tz, res);
		} else if(hdr->type == NODE_SYSCALL_GETRANDOM && hdr->nargs == 4) {
			unsigned long long buf, size;
			unsigned int flags;
			long long res;
			__builtin_memcpy(&buf, payload, sizeof(buf));
			__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "getrandom(buf=0x%llx, size=%llu, flags=%u, res=%lld)", buf, size, flags, res);
		} else if(hdr->type == NODE_SYSCALL_NANOSLEEP && hdr->nargs == 3) {
			unsigned long long req, rem;
			long long res;
			__builtin_memcpy(&req, payload, sizeof(req));
			__builtin_memcpy(&rem, payload + lengths[0], sizeof(rem));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "nanosleep(req=0x%llx, rem=0x%llx, res=%lld)", req, rem, res);
		} else if(hdr->type == NODE_SYSCALL_CLOCK_GETTIME && hdr->nargs == 3) {
			unsigned int clockid;
			unsigned long long tp;
			long long res;
			__builtin_memcpy(&clockid, payload, sizeof(clockid));
			__builtin_memcpy(&tp, payload + lengths[0], sizeof(tp));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "clock_gettime(clockid=%u, tp=0x%llx, res=%lld)", clockid, tp, res);
		} else if(hdr->type == NODE_SYSCALL_CLOCK_GETRES && hdr->nargs == 3) {
			unsigned int clockid;
			unsigned long long tp;
			long long res;
			__builtin_memcpy(&clockid, payload, sizeof(clockid));
			__builtin_memcpy(&tp, payload + lengths[0], sizeof(tp));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "clock_getres(clockid=%u, tp=0x%llx, res=%lld)", clockid, tp, res);
		} else if(hdr->type == NODE_SYSCALL_TIME && hdr->nargs == 2) {
			unsigned long long tloc;
			long long sec;
			__builtin_memcpy(&tloc, payload, sizeof(tloc));
			__builtin_memcpy(&sec, payload + lengths[0], sizeof(sec));
			fprintf(out, "time(tloc=0x%llx, sec=%lld)", tloc, sec);
		} else if(hdr->type == NODE_SYSCALL_FSYNC && hdr->nargs == 2) {
			long long fd, res;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "fsync(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_FDATASYNC && hdr->nargs == 2) {
			long long fd, res;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "fdatasync(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_SYNC && hdr->nargs == 1) {
			long long res;
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, "sync(res=%lld)", res);
		} else if(hdr->type == NODE_SYSCALL_SYNCFS && hdr->nargs == 2) {
			long long fd, res;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "syncfs(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_STATFS && hdr->nargs == 3) {
			unsigned long long path, buf;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&buf, payload + lengths[0], sizeof(buf));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "statfs(path=0x%llx, buf=0x%llx, res=%lld)", path, buf, res);
		} else if(hdr->type == NODE_SYSCALL_GETRESUID && hdr->nargs == 4) {
			long long res;
			unsigned int ruid, euid, suid;
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&ruid, payload + lengths[0], sizeof(ruid));
			__builtin_memcpy(&euid, payload + lengths[0] + lengths[1], sizeof(euid));
			__builtin_memcpy(&suid, payload + lengths[0] + lengths[1] + lengths[2], sizeof(suid));
			fprintf(out, "getresuid(res=%lld, ruid=%u, euid=%u, suid=%u)", res, ruid, euid, suid);
		} else if(hdr->type == NODE_SYSCALL_GETRESGID && hdr->nargs == 4) {
			long long res;
			unsigned int rgid, egid, sgid;
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&rgid, payload + lengths[0], sizeof(rgid));
			__builtin_memcpy(&egid, payload + lengths[0] + lengths[1], sizeof(egid));
			__builtin_memcpy(&sgid, payload + lengths[0] + lengths[1] + lengths[2], sizeof(sgid));
			fprintf(out, "getresgid(res=%lld, rgid=%u, egid=%u, sgid=%u)", res, rgid, egid, sgid);
		} else if(hdr->type == NODE_SYSCALL_GETDENTS && hdr->nargs == 2) {
			long long fd;
			long long res;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "getdents(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_GETDENTS64 && hdr->nargs == 2) {
			long long fd;
			long long res;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "getdents64(fd=%lld, res=%lld)", fd, res);
		} else if(hdr->type == NODE_SYSCALL_CHMOD && hdr->nargs == 3) {
			long long res;
			unsigned int mode;
			const unsigned char *filename = payload + lengths[0];
			unsigned int filename_len = lengths[1];
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
			fprintf(out, "chmod(res=%lld, filename=", res);
			nod_write_data_encoded(out, filename, filename_len, 0);
			fprintf(out, ", mode=%u)", mode);
		} else if(hdr->type == NODE_SYSCALL_FCHMOD && hdr->nargs == 3) {
			long long res;
			long long fd;
			unsigned int mode;
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&fd, payload + lengths[0], sizeof(fd));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
			fprintf(out, "fchmod(res=%lld, fd=%lld, mode=%u)", res, fd, mode);
		} else if(hdr->type == NODE_SYSCALL_FCHMODAT && hdr->nargs == 4) {
			long long res;
			long long dirfd;
			unsigned int mode;
			const unsigned char *filename = payload + lengths[0] + lengths[1];
			unsigned int filename_len = lengths[2];
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1] + lengths[2], sizeof(mode));
			fprintf(out, "fchmodat(res=%lld, dirfd=%lld, filename=", res, dirfd);
			nod_write_data_encoded(out, filename, filename_len, 0);
			fprintf(out, ", mode=%u)", mode);
		} else if(hdr->type == NODE_SYSCALL_MKDIR_2 && hdr->nargs == 3) {
			unsigned int mode;
			long long res;
			const unsigned char *path = payload + lengths[0] + lengths[1];
			unsigned int path_len = lengths[2];
			__builtin_memcpy(&mode, payload, sizeof(mode));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "mkdir(mode=%u, res=%lld, path=", mode, res);
			nod_write_data_encoded(out, path, path_len, 0);
			fputc(')', out);
		} else if(hdr->type == NODE_SYSCALL_MKDIRAT && hdr->nargs == 4) {
			long long res;
			long long dirfd;
			unsigned int mode;
			const unsigned char *path = payload + lengths[0] + lengths[1];
			unsigned int path_len = lengths[2];
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1] + lengths[2], sizeof(mode));
			fprintf(out, "mkdirat(res=%lld, dirfd=%lld, path=", res, dirfd);
			nod_write_data_encoded(out, path, path_len, 0);
			fprintf(out, ", mode=%u)", mode);
		} else if(hdr->type == NODE_SYSCALL_LINK_2 && hdr->nargs == 3) {
			long long res;
			const unsigned char *oldpath = payload + lengths[0];
			const unsigned char *newpath = payload + lengths[0] + lengths[1];
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, "link(res=%lld, oldpath=", res);
			nod_write_data_encoded(out, oldpath, lengths[1], 0);
			fputs(", newpath=", out);
			nod_write_data_encoded(out, newpath, lengths[2], 0);
			fputc(')', out);
		} else if(hdr->type == NODE_SYSCALL_LINKAT_2 && hdr->nargs == 6) {
			long long res;
			long long olddir;
			long long newdir;
			unsigned int flags;
			const unsigned char *oldpath = payload + lengths[0] + lengths[1];
			const unsigned char *newpath = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&olddir, payload + lengths[0], sizeof(olddir));
			__builtin_memcpy(&newdir, payload + lengths[0] + lengths[1] + lengths[2], sizeof(newdir));
			__builtin_memcpy(&flags,
					 payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4],
					 sizeof(flags));
			fprintf(out, "linkat(res=%lld, olddir=%lld, oldpath=", res, olddir);
			nod_write_data_encoded(out, oldpath, lengths[2], 0);
			fprintf(out, ", newdir=%lld, newpath=", newdir);
			nod_write_data_encoded(out, newpath, lengths[4], 0);
			fprintf(out, ", flags=0x%x)", flags);
		} else if(hdr->type == NODE_SYSCALL_UNLINK_2 && hdr->nargs == 2) {
			long long res;
			const unsigned char *path = payload + lengths[0];
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, "unlink(res=%lld, path=", res);
			nod_write_data_encoded(out, path, lengths[1], 0);
			fputc(')', out);
		} else if(hdr->type == NODE_SYSCALL_UNLINKAT_2 && hdr->nargs == 4) {
			long long res;
			long long dirfd;
			unsigned int flags;
			const unsigned char *name = payload + lengths[0] + lengths[1];
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
			fprintf(out, "unlinkat(res=%lld, dirfd=%lld, name=", res, dirfd);
			nod_write_data_encoded(out, name, lengths[2], 0);
			fprintf(out, ", flags=0x%x)", flags);
		} else if(hdr->type == NODE_SYSCALL_SETUID && hdr->nargs == 2) {
			unsigned int uid;
			long long res;
			__builtin_memcpy(&uid, payload, sizeof(uid));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "setuid(uid=%u, res=%lld)", uid, res);
		} else if(hdr->type == NODE_SYSCALL_SETGID && hdr->nargs == 2) {
			unsigned int gid;
			long long res;
			__builtin_memcpy(&gid, payload, sizeof(gid));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "setgid(gid=%u, res=%lld)", gid, res);
		} else if(hdr->type == NODE_SYSCALL_SETRESUID && hdr->nargs == 4) {
			unsigned int ruid, euid, suid;
			long long res;
			__builtin_memcpy(&ruid, payload, sizeof(ruid));
			__builtin_memcpy(&euid, payload + lengths[0], sizeof(euid));
			__builtin_memcpy(&suid, payload + lengths[0] + lengths[1], sizeof(suid));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "setresuid(ruid=%u, euid=%u, suid=%u, res=%lld)", ruid, euid, suid, res);
		} else if(hdr->type == NODE_SYSCALL_SETRESGID && hdr->nargs == 4) {
			unsigned int rgid, egid, sgid;
			long long res;
			__builtin_memcpy(&rgid, payload, sizeof(rgid));
			__builtin_memcpy(&egid, payload + lengths[0], sizeof(egid));
			__builtin_memcpy(&sgid, payload + lengths[0] + lengths[1], sizeof(sgid));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "setresgid(rgid=%u, egid=%u, sgid=%u, res=%lld)", rgid, egid, sgid, res);
		} else if(hdr->type == NODE_SYSCALL_SETPGID && hdr->nargs == 3) {
			long long pid, pgid, res;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&pgid, payload + lengths[0], sizeof(pgid));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "setpgid(pid=%lld, pgid=%lld, res=%lld)", pid, pgid, res);
		} else if(hdr->type == NODE_SYSCALL_SETSID && hdr->nargs == 1) {
			long long res;
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, "setsid(res=%lld)", res);
		} else if(hdr->type == NODE_SYSCALL_SETNS && hdr->nargs == 3) {
			long long fd, res;
			unsigned int nstype;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&nstype, payload + lengths[0], sizeof(nstype));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "setns(fd=%lld, nstype=%u, res=%lld)", fd, nstype, res);
		} else if(hdr->type == NODE_SYSCALL_UNSHARE && hdr->nargs == 2) {
			unsigned int flags;
			long long res;
			__builtin_memcpy(&flags, payload, sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "unshare(flags=0x%x, res=%lld)", flags, res);
		} else if(hdr->type == NODE_SYSCALL_PIPE && hdr->nargs == 4) {
			long long res, fd1, fd2;
			unsigned long long ino;
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&fd1, payload + lengths[0], sizeof(fd1));
			__builtin_memcpy(&fd2, payload + lengths[0] + lengths[1], sizeof(fd2));
			__builtin_memcpy(&ino, payload + lengths[0] + lengths[1] + lengths[2], sizeof(ino));
			fprintf(out, "pipe(res=%lld, fd1=%lld, fd2=%lld, ino=%llu)", res, fd1, fd2, ino);
		} else if(hdr->type == NODE_SYSCALL_EVENTFD && hdr->nargs == 3) {
			unsigned long long initval;
			unsigned int flags;
			long long res;
			__builtin_memcpy(&initval, payload, sizeof(initval));
			__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "eventfd(initval=%llu, flags=0x%x, res=%lld)", initval, flags, res);
		} else if(hdr->type == NODE_SYSCALL_SIGNALFD && hdr->nargs == 4) {
			long long fd, res;
			unsigned int mask, flags;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&mask, payload + lengths[0], sizeof(mask));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "signalfd(fd=%lld, mask=0x%x, flags=0x%x, res=%lld)", fd, mask, flags, res);
		} else if(hdr->type == NODE_SYSCALL_TIMERFD_CREATE && hdr->nargs == 3) {
			unsigned int clockid, flags;
			long long res;
			__builtin_memcpy(&clockid, payload, sizeof(clockid));
			__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "timerfd_create(clockid=%u, flags=0x%x, res=%lld)", clockid, flags, res);
		} else if(hdr->type == NODE_SYSCALL_FUTEX && hdr->nargs == 4) {
			unsigned long long addr, val;
			unsigned int op;
			long long res;
			__builtin_memcpy(&addr, payload, sizeof(addr));
			__builtin_memcpy(&op, payload + lengths[0], sizeof(op));
			__builtin_memcpy(&val, payload + lengths[0] + lengths[1], sizeof(val));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "futex(addr=0x%llx, op=0x%x, val=%llu, res=%lld)", addr, op, val, res);
		} else if(hdr->type == NODE_SYSCALL_GETRLIMIT && hdr->nargs == 4) {
			unsigned int resource;
			long long res, cur, max;
			__builtin_memcpy(&resource, payload, sizeof(resource));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			__builtin_memcpy(&cur, payload + lengths[0] + lengths[1], sizeof(cur));
			__builtin_memcpy(&max, payload + lengths[0] + lengths[1] + lengths[2], sizeof(max));
			fprintf(out, "getrlimit(resource=%u, res=%lld, cur=%lld, max=%lld)", resource, res, cur, max);
		} else if(hdr->type == NODE_SYSCALL_SETRLIMIT && hdr->nargs == 4) {
			unsigned int resource;
			long long res, cur, max;
			__builtin_memcpy(&resource, payload, sizeof(resource));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			__builtin_memcpy(&cur, payload + lengths[0] + lengths[1], sizeof(cur));
			__builtin_memcpy(&max, payload + lengths[0] + lengths[1] + lengths[2], sizeof(max));
			fprintf(out, "setrlimit(resource=%u, res=%lld, cur=%lld, max=%lld)", resource, res, cur, max);
		} else if(hdr->type == NODE_SYSCALL_PRLIMIT && hdr->nargs == 7) {
			long long pid, res, newcur, newmax, oldcur, oldmax;
			unsigned int resource;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&resource, payload + lengths[0], sizeof(resource));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			__builtin_memcpy(&newcur, payload + lengths[0] + lengths[1] + lengths[2], sizeof(newcur));
			__builtin_memcpy(&newmax, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(newmax));
			__builtin_memcpy(&oldcur, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(oldcur));
			__builtin_memcpy(&oldmax, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(oldmax));
			fprintf(out,
				"prlimit64(pid=%lld, resource=%u, res=%lld, newcur=%lld, newmax=%lld, oldcur=%lld, oldmax=%lld)",
				pid, resource, res, newcur, newmax, oldcur, oldmax);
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
				"%s(fd=%lld, size=%u, pos=%llu, res=%lld",
				hdr->type == NODE_SYSCALL_PREAD ? "pread64" : "pwrite64",
				fd,
				size,
				pos,
				res);
			if(nod_data_enabled()) {
				fputs(", data=", out);
				nod_write_data_encoded(out, data_ptr, data_len, 0);
			}
			fputc(')', out);
	} else if((hdr->type == NODE_SYSCALL_EXIT || hdr->type == NODE_SYSCALL_EXIT_GROUP) &&
		  hdr->nargs == 1) {
		int code;

		__builtin_memcpy(&code, payload, sizeof(code));
		fprintf(out,
			"%s(code=%d)",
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
			"execve(file=%s, res=%lld, exe=%s, args=%s, tid=%u, pid=%u, ptid=%u, fdlimit=%llu, maj=%llu, min=%llu, vm=%u, rss=%u, env=%s, tty=%d, pgid=%u, loginuid=%d, comm=%.*s)",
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
			"execveat(dirfd=%lld, file=%s, flags1=0x%x, res=%lld, exe=%s, args=%s, tid=%u, pid=%u, ptid=%u, fdlimit=%llu, maj=%llu, min=%llu, vm=%u, rss=%u, env=%s, tty=%d, pgid=%u, loginuid=%d, flags2=0x%x, comm=%.*s)",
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
			"%s(res=%lld, exe=%s, args=%s, tid=%u, pid=%u, ptid=%u, fdlimit=%lld, maj=%llu, min=%llu, vm=%u, rss=%u, flags=0x%llx, uid=%u, gid=%u, comm=%.*s)",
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
	} else {
		fprintf(out, "syscall(ID=%u)", hdr->type);
	}

	fputc('\n', out);
	return 0;
}

int nod_monitor_compat_print_event_ex(FILE *out,
				      const void *data,
				      size_t data_sz,
				      enum nod_monitor_output_format format)
{
	if(format == NOD_MONITOR_FMT_JSONL) {
		return nod_emit_event_jsonl(out, data, data_sz);
	}

	return nod_monitor_compat_print_event(out, data, data_sz);
}
