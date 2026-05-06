#define _GNU_SOURCE
// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include "monitor_compat.h"
#include "event_table.h"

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

static int nod_dynamic_max_from_token(const char *token)
{
	if(!token) {
		return 0;
	}
	if(strcmp(token, "NOD_SOCKOPT_IDX_MAX") == 0) {
		return 5;
	}
	if(strcmp(token, "NOD_PTRACE_IDX_MAX") == 0) {
		return 2;
	}
	if(strcmp(token, "NOD_BPF_IDX_MAX") == 0) {
		return 2;
	}
	return 0;
}

static int nod_emit_event_jsonl(FILE *out, const void *data, size_t data_sz)
{
	const struct nod_event_hdr *hdr = data;
	const unsigned short *lengths;
	const unsigned char *payload;
	const char *event_name;
	unsigned int expected_nargs;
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

	event_name = nod_user_event_name(hdr->type);
	expected_nargs = nod_user_event_expected_nparams(hdr->type);

	fprintf(out,
		"{\"type\":%u,\"event\":\"%s\",\"expected_nargs\":%u,\"pid\":%u,\"cpu\":%u,\"nargs\":%u,\"len\":%u,\"magic\":%u",
		hdr->type,
		event_name,
		expected_nargs,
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
		} else if((hdr->type == NODE_SYSCALL_LSEEK || hdr->type == 43 ||
			  hdr->type == NODE_SYSCALL_LLSEEK || hdr->type == 44) && hdr->nargs == 4) {
			long long fd;
			unsigned long long offset;
			unsigned int whence;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&offset, payload + lengths[0], sizeof(offset));
			__builtin_memcpy(&whence, payload + lengths[0] + lengths[1], sizeof(whence));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				",\"name\":\"%s\",\"fd\":%lld,\"offset\":%llu,\"whence\":%u,\"res\":%lld",
				hdr->type == NODE_SYSCALL_LLSEEK || hdr->type == 44 ? "llseek" : "lseek",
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
		} else if((hdr->type == NODE_SOCKET_SEND || hdr->type == 15 ||
			  hdr->type == NODE_SOCKET_RECV || hdr->type == 17) &&
			 hdr->nargs == 4) {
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
			fprintf(out,
				",\"name\":\"%s\",\"fd\":%lld,\"size\":%u,\"res\":%lld",
				hdr->type == NODE_SOCKET_SEND || hdr->type == 15 ? "send" : "recv",
				fd,
				size,
				res);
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
	} else if((hdr->type == NODE_SYSCALL_FSTAT || hdr->type == 36 ||
		  hdr->type == NODE_SYSCALL_FSTAT64 || hdr->type == 39) && hdr->nargs == 2) {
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
	} else if((hdr->type == NODE_SYSCALL_FSTATFS || hdr->type == 180) && hdr->nargs == 3) {
		long long fd, res;
		unsigned long long buf;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&buf, payload + lengths[0], sizeof(buf));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"fstatfs\",\"fd\":%lld,\"buf\":%llu,\"res\":%lld", fd, buf, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_TRUNCATE || hdr->type == 181) && hdr->nargs == 3) {
		unsigned long long path, len;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"truncate\",\"path\":%llu,\"len\":%llu,\"res\":%lld", path, len, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FTRUNCATE || hdr->type == 182) && hdr->nargs == 3) {
		long long fd, res;
		unsigned long long len;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"ftruncate\",\"fd\":%lld,\"len\":%llu,\"res\":%lld", fd, len, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FALLOCATE || hdr->type == 183) && hdr->nargs == 5) {
		long long fd, res;
		unsigned int mode;
		unsigned long long offset, len;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&mode, payload + lengths[0], sizeof(mode));
		__builtin_memcpy(&offset, payload + lengths[0] + lengths[1], sizeof(offset));
		__builtin_memcpy(&len, payload + lengths[0] + lengths[1] + lengths[2], sizeof(len));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out,
			",\"name\":\"fallocate\",\"fd\":%lld,\"mode\":%u,\"offset\":%llu,\"len\":%llu,\"res\":%lld",
			fd,
			mode,
			offset,
			len,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SYNC_FILE_RANGE || hdr->type == 184) && hdr->nargs == 5) {
		long long fd, res;
		unsigned int flags;
		unsigned long long offset, nbytes;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&offset, payload + lengths[0], sizeof(offset));
		__builtin_memcpy(&nbytes, payload + lengths[0] + lengths[1], sizeof(nbytes));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out,
			",\"name\":\"sync_file_range\",\"fd\":%lld,\"offset\":%llu,\"nbytes\":%llu,\"flags\":%u,\"res\":%lld",
			fd,
			offset,
			nbytes,
			flags,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_ACCESS || hdr->type == 185) && hdr->nargs == 3) {
		unsigned long long path;
		unsigned int mode;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&mode, payload + lengths[0], sizeof(mode));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"access\",\"path\":%llu,\"mode\":%u,\"res\":%lld", path, mode, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FACCESSAT || hdr->type == 186) && hdr->nargs == 4) {
		long long dirfd, res;
		unsigned long long path;
		unsigned int mode;
		__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
		__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
		__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"faccessat\",\"dirfd\":%lld,\"path\":%llu,\"mode\":%u,\"res\":%lld",
			dirfd,
			path,
			mode,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_CHOWN || hdr->type == 187) && hdr->nargs == 4) {
		unsigned long long path;
		unsigned int uid, gid;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&uid, payload + lengths[0], sizeof(uid));
		__builtin_memcpy(&gid, payload + lengths[0] + lengths[1], sizeof(gid));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"chown\",\"path\":%llu,\"uid\":%u,\"gid\":%u,\"res\":%lld", path, uid, gid, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FCHOWN || hdr->type == 188) && hdr->nargs == 4) {
		long long fd, res;
		unsigned int uid, gid;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		__builtin_memcpy(&uid, payload + lengths[0], sizeof(uid));
		__builtin_memcpy(&gid, payload + lengths[0] + lengths[1], sizeof(gid));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"fchown\",\"fd\":%lld,\"uid\":%u,\"gid\":%u,\"res\":%lld", fd, uid, gid, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_LCHOWN || hdr->type == 189) && hdr->nargs == 4) {
		unsigned long long path;
		unsigned int uid, gid;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&uid, payload + lengths[0], sizeof(uid));
		__builtin_memcpy(&gid, payload + lengths[0] + lengths[1], sizeof(gid));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"lchown\",\"path\":%llu,\"uid\":%u,\"gid\":%u,\"res\":%lld", path, uid, gid, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_MKNOD || hdr->type == 190) && hdr->nargs == 4) {
		unsigned long long path, dev;
		unsigned int mode;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&mode, payload + lengths[0], sizeof(mode));
		__builtin_memcpy(&dev, payload + lengths[0] + lengths[1], sizeof(dev));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"mknod\",\"path\":%llu,\"mode\":%u,\"dev\":%llu,\"res\":%lld", path, mode, dev, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_MKNODAT || hdr->type == 191) && hdr->nargs == 5) {
		long long dirfd, res;
		unsigned long long path, dev;
		unsigned int mode;
		__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
		__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
		__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
		__builtin_memcpy(&dev, payload + lengths[0] + lengths[1] + lengths[2], sizeof(dev));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out,
			",\"name\":\"mknodat\",\"dirfd\":%lld,\"path\":%llu,\"mode\":%u,\"dev\":%llu,\"res\":%lld",
			dirfd,
			path,
			mode,
			dev,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UTIME || hdr->type == 192) && hdr->nargs == 3) {
		unsigned long long path, times;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&times, payload + lengths[0], sizeof(times));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"utime\",\"path\":%llu,\"times\":%llu,\"res\":%lld", path, times, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UTIMES || hdr->type == 193) && hdr->nargs == 3) {
		unsigned long long path, times;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&times, payload + lengths[0], sizeof(times));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"utimes\",\"path\":%llu,\"times\":%llu,\"res\":%lld", path, times, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UTIMENSAT || hdr->type == 194) && hdr->nargs == 5) {
		long long dirfd, res;
		unsigned long long path, times;
		unsigned int flags;
		__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
		__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
		__builtin_memcpy(&times, payload + lengths[0] + lengths[1], sizeof(times));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out,
			",\"name\":\"utimensat\",\"dirfd\":%lld,\"path\":%llu,\"times\":%llu,\"flags\":%u,\"res\":%lld",
			dirfd,
			path,
			times,
			flags,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_RENAME || hdr->type == 195) && hdr->nargs == 3) {
		unsigned long long oldp, newp;
		long long res;
		__builtin_memcpy(&oldp, payload, sizeof(oldp));
		__builtin_memcpy(&newp, payload + lengths[0], sizeof(newp));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"rename\",\"oldpath\":%llu,\"newpath\":%llu,\"res\":%lld", oldp, newp, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_RENAMEAT || hdr->type == 196) && hdr->nargs == 5) {
		long long olddirfd, newdirfd, res;
		unsigned long long oldp, newp;
		__builtin_memcpy(&olddirfd, payload, sizeof(olddirfd));
		__builtin_memcpy(&oldp, payload + lengths[0], sizeof(oldp));
		__builtin_memcpy(&newdirfd, payload + lengths[0] + lengths[1], sizeof(newdirfd));
		__builtin_memcpy(&newp, payload + lengths[0] + lengths[1] + lengths[2], sizeof(newp));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out,
			",\"name\":\"renameat\",\"olddirfd\":%lld,\"oldpath\":%llu,\"newdirfd\":%lld,\"newpath\":%llu,\"res\":%lld",
			olddirfd,
			oldp,
			newdirfd,
			newp,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SYMLINK || hdr->type == 197) && hdr->nargs == 3) {
		unsigned long long target, linkpath;
		long long res;
		__builtin_memcpy(&target, payload, sizeof(target));
		__builtin_memcpy(&linkpath, payload + lengths[0], sizeof(linkpath));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"symlink\",\"target\":%llu,\"linkpath\":%llu,\"res\":%lld", target, linkpath, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_READLINK || hdr->type == 198) && hdr->nargs == 4) {
		unsigned long long path, buf, bufsz;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&buf, payload + lengths[0], sizeof(buf));
		__builtin_memcpy(&bufsz, payload + lengths[0] + lengths[1], sizeof(bufsz));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"readlink\",\"path\":%llu,\"buf\":%llu,\"bufsz\":%llu,\"res\":%lld", path, buf, bufsz, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_FCHOWNAT || hdr->type == 199) && hdr->nargs == 6) {
		long long dirfd, flags, res;
		unsigned long long path;
		unsigned int uid, gid;
		__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
		__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
		__builtin_memcpy(&uid, payload + lengths[0] + lengths[1], sizeof(uid));
		__builtin_memcpy(&gid, payload + lengths[0] + lengths[1] + lengths[2], sizeof(gid));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
		fprintf(out,
			",\"name\":\"fchownat\",\"dirfd\":%lld,\"path\":%llu,\"uid\":%u,\"gid\":%u,\"flags\":%lld,\"res\":%lld",
			dirfd,
			path,
			uid,
			gid,
			flags,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_RENAMEAT2 || hdr->type == 200) && hdr->nargs == 6) {
		long long olddirfd, newdirfd, res;
		unsigned long long oldp, newp;
		unsigned int flags;
		__builtin_memcpy(&olddirfd, payload, sizeof(olddirfd));
		__builtin_memcpy(&oldp, payload + lengths[0], sizeof(oldp));
		__builtin_memcpy(&newdirfd, payload + lengths[0] + lengths[1], sizeof(newdirfd));
		__builtin_memcpy(&newp, payload + lengths[0] + lengths[1] + lengths[2], sizeof(newp));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
		fprintf(out,
			",\"name\":\"renameat2\",\"olddirfd\":%lld,\"oldpath\":%llu,\"newdirfd\":%lld,\"newpath\":%llu,\"flags\":%u,\"res\":%lld",
			olddirfd,
			oldp,
			newdirfd,
			newp,
			flags,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SYMLINKAT || hdr->type == 201) && hdr->nargs == 4) {
		long long newdirfd, res;
		unsigned long long target, linkpath;
		__builtin_memcpy(&target, payload, sizeof(target));
		__builtin_memcpy(&newdirfd, payload + lengths[0], sizeof(newdirfd));
		__builtin_memcpy(&linkpath, payload + lengths[0] + lengths[1], sizeof(linkpath));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"symlinkat\",\"target\":%llu,\"newdirfd\":%lld,\"linkpath\":%llu,\"res\":%lld",
			target,
			newdirfd,
			linkpath,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_READLINKAT || hdr->type == 202) && hdr->nargs == 5) {
		long long dirfd, res;
		unsigned long long path, buf, bufsz;
		__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
		__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
		__builtin_memcpy(&buf, payload + lengths[0] + lengths[1], sizeof(buf));
		__builtin_memcpy(&bufsz, payload + lengths[0] + lengths[1] + lengths[2], sizeof(bufsz));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out,
			",\"name\":\"readlinkat\",\"dirfd\":%lld,\"path\":%llu,\"buf\":%llu,\"bufsz\":%llu,\"res\":%lld",
			dirfd,
			path,
			buf,
			bufsz,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_NEWFSTATAT || hdr->type == 203) && hdr->nargs == 5) {
		long long dirfd, res;
		unsigned int flags;
		unsigned long long path, st;
		__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
		__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
		__builtin_memcpy(&st, payload + lengths[0] + lengths[1], sizeof(st));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out,
			",\"name\":\"newfstatat\",\"dirfd\":%lld,\"path\":%llu,\"stat\":%llu,\"flags\":%u,\"res\":%lld",
			dirfd,
			path,
			st,
			flags,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_STATX || hdr->type == 204) && hdr->nargs == 6) {
		long long dirfd, res;
		unsigned int flags, mask;
		unsigned long long path, stx;
		__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
		__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
		__builtin_memcpy(&mask, payload + lengths[0] + lengths[1] + lengths[2], sizeof(mask));
		__builtin_memcpy(&stx, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(stx));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
		fprintf(out,
			",\"name\":\"statx\",\"dirfd\":%lld,\"path\":%llu,\"flags\":%u,\"mask\":%u,\"statx\":%llu,\"res\":%lld",
			dirfd,
			path,
			flags,
			mask,
			stx,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETCPU || hdr->type == 205) && hdr->nargs == 4) {
		unsigned long long cpu, node, tcache;
		long long res;
		__builtin_memcpy(&cpu, payload, sizeof(cpu));
		__builtin_memcpy(&node, payload + lengths[0], sizeof(node));
		__builtin_memcpy(&tcache, payload + lengths[0] + lengths[1], sizeof(tcache));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"getcpu\",\"cpu\":%llu,\"node\":%llu,\"tcache\":%llu,\"res\":%lld", cpu, node, tcache, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SYSINFO || hdr->type == 206) && hdr->nargs == 2) {
		unsigned long long info;
		long long res;
		__builtin_memcpy(&info, payload, sizeof(info));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"sysinfo\",\"info\":%llu,\"res\":%lld", info, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETGROUPS || hdr->type == 207) && hdr->nargs == 3) {
		unsigned int size;
		unsigned long long list;
		long long res;
		__builtin_memcpy(&size, payload, sizeof(size));
		__builtin_memcpy(&list, payload + lengths[0], sizeof(list));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"getgroups\",\"size\":%u,\"list\":%llu,\"res\":%lld", size, list, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETGROUPS || hdr->type == 208) && hdr->nargs == 3) {
		unsigned int size;
		unsigned long long list;
		long long res;
		__builtin_memcpy(&size, payload, sizeof(size));
		__builtin_memcpy(&list, payload + lengths[0], sizeof(list));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"setgroups\",\"size\":%u,\"list\":%llu,\"res\":%lld", size, list, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_CAPGET || hdr->type == 209) && hdr->nargs == 3) {
		unsigned long long hdrp, datap;
		long long res;
		__builtin_memcpy(&hdrp, payload, sizeof(hdrp));
		__builtin_memcpy(&datap, payload + lengths[0], sizeof(datap));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"capget\",\"hdr\":%llu,\"data\":%llu,\"res\":%lld", hdrp, datap, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_SETAFFINITY || hdr->type == 210) && hdr->nargs == 4) {
		long long pid, res;
		unsigned long long cpusetsize, mask;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&cpusetsize, payload + lengths[0], sizeof(cpusetsize));
		__builtin_memcpy(&mask, payload + lengths[0] + lengths[1], sizeof(mask));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"sched_setaffinity\",\"pid\":%lld,\"cpusetsize\":%llu,\"mask\":%llu,\"res\":%lld", pid, cpusetsize, mask, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_GETAFFINITY || hdr->type == 211) && hdr->nargs == 4) {
		long long pid, res;
		unsigned long long cpusetsize, mask;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&cpusetsize, payload + lengths[0], sizeof(cpusetsize));
		__builtin_memcpy(&mask, payload + lengths[0] + lengths[1], sizeof(mask));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"sched_getaffinity\",\"pid\":%lld,\"cpusetsize\":%llu,\"mask\":%llu,\"res\":%lld", pid, cpusetsize, mask, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SET_TID_ADDRESS || hdr->type == 212) && hdr->nargs == 2) {
		unsigned long long tidptr;
		long long tid;
		__builtin_memcpy(&tidptr, payload, sizeof(tidptr));
		__builtin_memcpy(&tid, payload + lengths[0], sizeof(tid));
		fprintf(out, ",\"name\":\"set_tid_address\",\"tidptr\":%llu,\"tid\":%lld", tidptr, tid);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SET_ROBUST_LIST || hdr->type == 213) && hdr->nargs == 3) {
		unsigned long long head, len;
		long long res;
		__builtin_memcpy(&head, payload, sizeof(head));
		__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"set_robust_list\",\"head\":%llu,\"len\":%llu,\"res\":%lld", head, len, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GET_ROBUST_LIST || hdr->type == 214) && hdr->nargs == 4) {
		long long pid, res;
		unsigned long long head_ptr, len_ptr;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&head_ptr, payload + lengths[0], sizeof(head_ptr));
		__builtin_memcpy(&len_ptr, payload + lengths[0] + lengths[1], sizeof(len_ptr));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"get_robust_list\",\"pid\":%lld,\"head_ptr\":%llu,\"len_ptr\":%llu,\"res\":%lld", pid, head_ptr, len_ptr, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_READV || hdr->type == 215) && hdr->nargs == 4) {
		long long fd, res;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		if(lengths[1] == sizeof(long long) && lengths[2] == sizeof(unsigned int)) {
			unsigned int size;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			__builtin_memcpy(&size, payload + lengths[0] + lengths[1], sizeof(size));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
			data_len = lengths[3];
			fprintf(out, ",\"name\":\"readv\",\"fd\":%lld,\"size\":%u,\"res\":%lld", fd, size, res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
		} else if(lengths[1] == sizeof(unsigned int) && lengths[2] == sizeof(long long)) {
			unsigned int size;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
			data_len = lengths[3];
			fprintf(out, ",\"name\":\"readv\",\"fd\":%lld,\"size\":%u,\"res\":%lld", fd, size, res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
		} else {
			unsigned long long iov, iovcnt;
			__builtin_memcpy(&iov, payload + lengths[0], sizeof(iov));
			__builtin_memcpy(&iovcnt, payload + lengths[0] + lengths[1], sizeof(iovcnt));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, ",\"name\":\"readv\",\"fd\":%lld,\"iov\":%llu,\"iovcnt\":%llu,\"res\":%lld", fd, iov, iovcnt, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_WRITEV || hdr->type == 216) && hdr->nargs == 4) {
		long long fd, res;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		if(lengths[1] == sizeof(unsigned int) && lengths[2] == sizeof(long long)) {
			unsigned int size;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
			data_len = lengths[3];
			fprintf(out, ",\"name\":\"writev\",\"fd\":%lld,\"size\":%u,\"res\":%lld", fd, size, res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
		} else {
			unsigned long long iov, iovcnt;
			__builtin_memcpy(&iov, payload + lengths[0], sizeof(iov));
			__builtin_memcpy(&iovcnt, payload + lengths[0] + lengths[1], sizeof(iovcnt));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, ",\"name\":\"writev\",\"fd\":%lld,\"iov\":%llu,\"iovcnt\":%llu,\"res\":%lld", fd, iov, iovcnt, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PREADV || hdr->type == 217) && hdr->nargs == 5) {
		long long fd, res;
		unsigned long long pos;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		if(lengths[1] == sizeof(unsigned long long) && lengths[2] == sizeof(long long) &&
		   lengths[3] == sizeof(unsigned int)) {
			unsigned int size;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&pos, payload + lengths[0], sizeof(pos));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			__builtin_memcpy(&size, payload + lengths[0] + lengths[1] + lengths[2], sizeof(size));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
			data_len = lengths[4];
			fprintf(out, ",\"name\":\"preadv\",\"fd\":%lld,\"size\":%u,\"pos\":%llu,\"res\":%lld", fd, size, pos, res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
		} else if(lengths[1] == sizeof(unsigned int) && lengths[2] == sizeof(unsigned long long) &&
		   lengths[3] == sizeof(long long)) {
			unsigned int size;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
			__builtin_memcpy(&pos, payload + lengths[0] + lengths[1], sizeof(pos));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
			data_len = lengths[4];
			fprintf(out, ",\"name\":\"preadv\",\"fd\":%lld,\"size\":%u,\"pos\":%llu,\"res\":%lld", fd, size, pos, res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
		} else {
			unsigned long long iov, iovcnt;
			__builtin_memcpy(&iov, payload + lengths[0], sizeof(iov));
			__builtin_memcpy(&iovcnt, payload + lengths[0] + lengths[1], sizeof(iovcnt));
			__builtin_memcpy(&pos, payload + lengths[0] + lengths[1] + lengths[2], sizeof(pos));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out, ",\"name\":\"preadv\",\"fd\":%lld,\"iov\":%llu,\"iovcnt\":%llu,\"pos\":%llu,\"res\":%lld", fd, iov, iovcnt, pos, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PWRITEV || hdr->type == 218) && hdr->nargs == 5) {
		long long fd, res;
		unsigned long long pos;
		__builtin_memcpy(&fd, payload, sizeof(fd));
		if(lengths[1] == sizeof(unsigned int) && lengths[2] == sizeof(unsigned long long) &&
		   lengths[3] == sizeof(long long)) {
			unsigned int size;
			const unsigned char *data_ptr;
			unsigned int data_len;

			__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
			__builtin_memcpy(&pos, payload + lengths[0] + lengths[1], sizeof(pos));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
			data_len = lengths[4];
			fprintf(out, ",\"name\":\"pwritev\",\"fd\":%lld,\"size\":%u,\"pos\":%llu,\"res\":%lld", fd, size, pos, res);
			if(nod_data_enabled()) {
				fputs(",\"data\":\"", out);
				nod_write_data_encoded(out, data_ptr, data_len, 1);
				fputs("\"", out);
			}
		} else {
			unsigned long long iov, iovcnt;
			__builtin_memcpy(&iov, payload + lengths[0], sizeof(iov));
			__builtin_memcpy(&iovcnt, payload + lengths[0] + lengths[1], sizeof(iovcnt));
			__builtin_memcpy(&pos, payload + lengths[0] + lengths[1] + lengths[2], sizeof(pos));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out, ",\"name\":\"pwritev\",\"fd\":%lld,\"iov\":%llu,\"iovcnt\":%llu,\"pos\":%llu,\"res\":%lld", fd, iov, iovcnt, pos, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SPLICE || hdr->type == 219) && hdr->nargs == 7) {
		long long fd_in, fd_out, res;
		unsigned int flags;
		unsigned long long off_in, off_out, len;
		__builtin_memcpy(&fd_in, payload, sizeof(fd_in));
		__builtin_memcpy(&off_in, payload + lengths[0], sizeof(off_in));
		__builtin_memcpy(&fd_out, payload + lengths[0] + lengths[1], sizeof(fd_out));
		__builtin_memcpy(&off_out, payload + lengths[0] + lengths[1] + lengths[2], sizeof(off_out));
		__builtin_memcpy(&len, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(len));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
		fprintf(out,
			",\"name\":\"splice\",\"fd_in\":%lld,\"off_in\":%llu,\"fd_out\":%lld,\"off_out\":%llu,\"len\":%llu,\"flags\":%u,\"res\":%lld",
			fd_in,
			off_in,
			fd_out,
			off_out,
			len,
			flags,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_OPEN || hdr->type == 220) &&
		  (hdr->nargs == 4 || hdr->nargs == 5)) {
		if(hdr->nargs == 5) {
			long long fd;
			unsigned int flags, mode, dev;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1] + lengths[2], sizeof(mode));
			__builtin_memcpy(&dev, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(dev));
			fprintf(out, ",\"name\":\"open\",\"fd\":%lld,\"path\":\"", fd);
			nod_json_escape_write_n(out, payload + lengths[0], lengths[1]);
			fprintf(out, "\",\"flags\":%u,\"mode\":%u,\"dev\":%u", flags, mode, dev);
		} else {
			unsigned long long path;
			unsigned int flags, mode;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, ",\"name\":\"open\",\"path\":%llu,\"flags\":%u,\"mode\":%u,\"res\":%lld", path, flags, mode, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_CREAT || hdr->type == 221) &&
		  (hdr->nargs == 3 || hdr->nargs == 4)) {
		if(hdr->nargs == 4) {
			long long fd;
			unsigned int mode, dev;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
			__builtin_memcpy(&dev, payload + lengths[0] + lengths[1] + lengths[2], sizeof(dev));
			fprintf(out, ",\"name\":\"creat\",\"fd\":%lld,\"path\":\"", fd);
			nod_json_escape_write_n(out, payload + lengths[0], lengths[1]);
			fprintf(out, "\",\"mode\":%u,\"dev\":%u", mode, dev);
		} else {
			unsigned long long path;
			unsigned int mode;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&mode, payload + lengths[0], sizeof(mode));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, ",\"name\":\"creat\",\"path\":%llu,\"mode\":%u,\"res\":%lld", path, mode, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_RMDIR_2 || hdr->type == 222) && hdr->nargs == 2) {
		unsigned long long path;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"rmdir\",\"path\":%llu,\"res\":%lld", path, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_CHROOT || hdr->type == 223) && hdr->nargs == 2) {
		unsigned long long path;
		long long res;
		__builtin_memcpy(&path, payload, sizeof(path));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"chroot\",\"path\":%llu,\"res\":%lld", path, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_BRK_4 || hdr->type == 224) && hdr->nargs == 2) {
		unsigned long long addr;
		long long res;
		__builtin_memcpy(&addr, payload, sizeof(addr));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"brk\",\"addr\":%llu,\"res\":%lld", addr, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SEMGET || hdr->type == 225) && hdr->nargs == 4) {
		long long key, res;
		unsigned int nsems, semflg;
		__builtin_memcpy(&key, payload, sizeof(key));
		__builtin_memcpy(&nsems, payload + lengths[0], sizeof(nsems));
		__builtin_memcpy(&semflg, payload + lengths[0] + lengths[1], sizeof(semflg));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"semget\",\"key\":%lld,\"nsems\":%u,\"semflg\":%u,\"res\":%lld", key, nsems, semflg, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SEMOP || hdr->type == 226) && hdr->nargs == 4) {
		long long semid, res;
		unsigned long long sops, nsops;
		__builtin_memcpy(&semid, payload, sizeof(semid));
		__builtin_memcpy(&sops, payload + lengths[0], sizeof(sops));
		__builtin_memcpy(&nsops, payload + lengths[0] + lengths[1], sizeof(nsops));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"semop\",\"semid\":%lld,\"sops\":%llu,\"nsops\":%llu,\"res\":%lld", semid, sops, nsops, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SEMCTL || hdr->type == 227) && hdr->nargs == 5) {
		long long semid, res;
		unsigned int semnum, cmd;
		unsigned long long arg;
		__builtin_memcpy(&semid, payload, sizeof(semid));
		__builtin_memcpy(&semnum, payload + lengths[0], sizeof(semnum));
		__builtin_memcpy(&cmd, payload + lengths[0] + lengths[1], sizeof(cmd));
		__builtin_memcpy(&arg, payload + lengths[0] + lengths[1] + lengths[2], sizeof(arg));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out, ",\"name\":\"semctl\",\"semid\":%lld,\"semnum\":%u,\"cmd\":%u,\"arg\":%llu,\"res\":%lld", semid, semnum, cmd, arg, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SECCOMP || hdr->type == 228) && hdr->nargs == 4) {
		unsigned int op, flags;
		unsigned long long args_ptr;
		long long res;
		__builtin_memcpy(&op, payload, sizeof(op));
		__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
		__builtin_memcpy(&args_ptr, payload + lengths[0] + lengths[1], sizeof(args_ptr));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"seccomp\",\"op\":%u,\"flags\":%u,\"args\":%llu,\"res\":%lld", op, flags, args_ptr, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_USERFAULTFD || hdr->type == 229) && hdr->nargs == 2) {
		unsigned int flags;
		long long res;
		__builtin_memcpy(&flags, payload, sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"userfaultfd\",\"flags\":%u,\"res\":%lld", flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_COPY_FILE_RANGE || hdr->type == 230) && hdr->nargs == 7) {
		long long fd_in, fd_out, res;
		unsigned long long off_in, off_out, len;
		unsigned int flags;
		__builtin_memcpy(&fd_in, payload, sizeof(fd_in));
		__builtin_memcpy(&off_in, payload + lengths[0], sizeof(off_in));
		__builtin_memcpy(&fd_out, payload + lengths[0] + lengths[1], sizeof(fd_out));
		__builtin_memcpy(&off_out, payload + lengths[0] + lengths[1] + lengths[2], sizeof(off_out));
		__builtin_memcpy(&len, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(len));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
		fprintf(out, ",\"name\":\"copy_file_range\",\"fd_in\":%lld,\"off_in\":%llu,\"fd_out\":%lld,\"off_out\":%llu,\"len\":%llu,\"flags\":%u,\"res\":%lld", fd_in, off_in, fd_out, off_out, len, flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_BPF || hdr->type == 231) && hdr->nargs == 4) {
		unsigned int cmd, size;
		unsigned long long attr;
		long long res;
		__builtin_memcpy(&cmd, payload, sizeof(cmd));
		__builtin_memcpy(&attr, payload + lengths[0], sizeof(attr));
		__builtin_memcpy(&size, payload + lengths[0] + lengths[1], sizeof(size));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"bpf\",\"cmd\":%u,\"attr\":%llu,\"size\":%u,\"res\":%lld", cmd, attr, size, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_EPOLL_CREATE || hdr->type == 232) && hdr->nargs == 2) {
		unsigned int size;
		long long res;
		__builtin_memcpy(&size, payload, sizeof(size));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"epoll_create\",\"size\":%u,\"res\":%lld", size, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_EPOLL_CTL || hdr->type == 233) && hdr->nargs == 5) {
		long long epfd, fd, res;
		unsigned int op;
		unsigned long long event;
		__builtin_memcpy(&epfd, payload, sizeof(epfd));
		__builtin_memcpy(&op, payload + lengths[0], sizeof(op));
		__builtin_memcpy(&fd, payload + lengths[0] + lengths[1], sizeof(fd));
		__builtin_memcpy(&event, payload + lengths[0] + lengths[1] + lengths[2], sizeof(event));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out, ",\"name\":\"epoll_ctl\",\"epfd\":%lld,\"op\":%u,\"fd\":%lld,\"event\":%llu,\"res\":%lld", epfd, op, fd, event, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_INOTIFY_INIT1 || hdr->type == 234) && hdr->nargs == 2) {
		unsigned int flags;
		long long res;
		__builtin_memcpy(&flags, payload, sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
		fprintf(out, ",\"name\":\"inotify_init1\",\"flags\":%u,\"res\":%lld", flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_INOTIFY_INIT || hdr->type == 235) &&
		  (hdr->nargs == 1 || hdr->nargs == 2)) {
		if(hdr->nargs == 2) {
			unsigned int flags;
			long long res;
			__builtin_memcpy(&flags, payload, sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, ",\"name\":\"inotify_init\",\"flags\":%u,\"res\":%lld", flags, res);
		} else {
			long long res;
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, ",\"name\":\"inotify_init\",\"res\":%lld", res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SENDFILE || hdr->type == 236) && hdr->nargs == 5) {
		long long out_fd, in_fd, res;
		unsigned long long offset, count;
		__builtin_memcpy(&out_fd, payload, sizeof(out_fd));
		__builtin_memcpy(&in_fd, payload + lengths[0], sizeof(in_fd));
		__builtin_memcpy(&offset, payload + lengths[0] + lengths[1], sizeof(offset));
		__builtin_memcpy(&count, payload + lengths[0] + lengths[1] + lengths[2], sizeof(count));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out, ",\"name\":\"sendfile\",\"out_fd\":%lld,\"in_fd\":%lld,\"offset\":%llu,\"count\":%llu,\"res\":%lld", out_fd, in_fd, offset, count, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SYSLOG || hdr->type == 237) && hdr->nargs == 4) {
		unsigned int type, len;
		unsigned long long bufp;
		long long res;
		__builtin_memcpy(&type, payload, sizeof(type));
		__builtin_memcpy(&bufp, payload + lengths[0], sizeof(bufp));
		__builtin_memcpy(&len, payload + lengths[0] + lengths[1], sizeof(len));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"syslog\",\"type\":%u,\"bufp\":%llu,\"len\":%u,\"res\":%lld", type, bufp, len, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UMOUNT2 || hdr->type == 238 ||
		  hdr->type == NODE_SYSCALL_UMOUNT || hdr->type == 120) && hdr->nargs == 3) {
		if(hdr->type == NODE_SYSCALL_UMOUNT || hdr->type == 120) {
			unsigned int flags;
			long long res;
			unsigned long long name;
			__builtin_memcpy(&flags, payload, sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			__builtin_memcpy(&name, payload + lengths[0] + lengths[1], sizeof(name));
			fprintf(out, ",\"name\":\"umount\",\"flags\":%u,\"res\":%lld,\"path\":%llu", flags, res, name);
		} else {
			unsigned long long target;
			unsigned int flags;
			long long res;
			__builtin_memcpy(&target, payload, sizeof(target));
			__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, ",\"name\":\"umount2\",\"target\":%llu,\"flags\":%u,\"res\":%lld", target, flags, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PTRACE || hdr->type == 239) && hdr->nargs == 5) {
		unsigned int request;
		long long pid, res;
		unsigned long long addr, data;
		__builtin_memcpy(&request, payload, sizeof(request));
		__builtin_memcpy(&pid, payload + lengths[0], sizeof(pid));
		__builtin_memcpy(&addr, payload + lengths[0] + lengths[1], sizeof(addr));
		__builtin_memcpy(&data, payload + lengths[0] + lengths[1] + lengths[2], sizeof(data));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out, ",\"name\":\"ptrace\",\"request\":%u,\"pid\":%lld,\"addr\":%llu,\"data\":%llu,\"res\":%lld", request, pid, addr, data, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_LSTAT || hdr->type == 240 ||
		  hdr->type == NODE_SYSCALL_STAT || hdr->type == 34 ||
		  hdr->type == NODE_SYSCALL_STAT64 || hdr->type == 37 ||
		  hdr->type == NODE_SYSCALL_LSTAT64 || hdr->type == 38) &&
		 (hdr->nargs == 2 || hdr->nargs == 3)) {
		const char *name =
			hdr->type == NODE_SYSCALL_STAT || hdr->type == 34 ? "stat" :
			(hdr->type == NODE_SYSCALL_STAT64 || hdr->type == 37 ? "stat64" :
			 (hdr->type == NODE_SYSCALL_LSTAT64 || hdr->type == 38 ? "lstat64" : "lstat"));
		if(hdr->nargs == 2) {
			long long res;
			unsigned long long path;
			__builtin_memcpy(&res, payload, sizeof(res));
			__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
			fprintf(out, ",\"name\":\"%s\",\"res\":%lld,\"path\":%llu", name, res, path);
		} else {
			/* backward compatibility for older local layout */
			unsigned long long path, statbuf;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&statbuf, payload + lengths[0], sizeof(statbuf));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, ",\"name\":\"%s\",\"path\":%llu,\"statbuf\":%llu,\"res\":%lld", name, path, statbuf, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_MMAP || hdr->type == 241 ||
		  hdr->type == NODE_SYSCALL_MMAP2 || hdr->type == 78) && hdr->nargs == 7) {
		unsigned long long addr, len, offset;
		unsigned int prot, flags;
		long long fd, res;
		__builtin_memcpy(&addr, payload, sizeof(addr));
		__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
		__builtin_memcpy(&prot, payload + lengths[0] + lengths[1], sizeof(prot));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		__builtin_memcpy(&fd, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(fd));
		__builtin_memcpy(&offset, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(offset));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
		fprintf(out,
			",\"name\":\"%s\",\"addr\":%llu,\"len\":%llu,\"prot\":%u,\"flags\":%u,\"fd\":%lld,\"offset\":%llu,\"res\":%lld",
			hdr->type == NODE_SYSCALL_MMAP2 || hdr->type == 78 ? "mmap2" : "mmap",
			addr,
			len,
			prot,
			flags,
			fd,
			offset,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_MPROTECT || hdr->type == 242) && hdr->nargs == 4) {
		unsigned long long addr, len;
		unsigned int prot;
		long long res;
		__builtin_memcpy(&addr, payload, sizeof(addr));
		__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
		__builtin_memcpy(&prot, payload + lengths[0] + lengths[1], sizeof(prot));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out, ",\"name\":\"mprotect\",\"addr\":%llu,\"len\":%llu,\"prot\":%u,\"res\":%lld", addr, len, prot, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_MUNMAP || hdr->type == 243) && hdr->nargs == 3) {
		unsigned long long addr, len;
		long long res;
		__builtin_memcpy(&addr, payload, sizeof(addr));
		__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"munmap\",\"addr\":%llu,\"len\":%llu,\"res\":%lld", addr, len, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_MOUNT || hdr->type == 244) && hdr->nargs == 6) {
		unsigned long long source, target, fstype, data;
		unsigned int flags;
		long long res;
		__builtin_memcpy(&source, payload, sizeof(source));
		__builtin_memcpy(&target, payload + lengths[0], sizeof(target));
		__builtin_memcpy(&fstype, payload + lengths[0] + lengths[1], sizeof(fstype));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		__builtin_memcpy(&data, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(data));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
		fprintf(out, ",\"name\":\"mount\",\"source\":%llu,\"target\":%llu,\"fstype\":%llu,\"flags\":%u,\"data\":%llu,\"res\":%lld", source, target, fstype, flags, data, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SELECT || hdr->type == 245) &&
		 (hdr->nargs == 1 || hdr->nargs == 6)) {
		if(hdr->nargs == 1) {
			long long res;
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, ",\"name\":\"select\",\"res\":%lld", res);
		} else {
			/* backward compatibility for older local layout */
			long long nfds, res;
			unsigned long long rfds, wfds, efds, tv;
			__builtin_memcpy(&nfds, payload, sizeof(nfds));
			__builtin_memcpy(&rfds, payload + lengths[0], sizeof(rfds));
			__builtin_memcpy(&wfds, payload + lengths[0] + lengths[1], sizeof(wfds));
			__builtin_memcpy(&efds, payload + lengths[0] + lengths[1] + lengths[2], sizeof(efds));
			__builtin_memcpy(&tv, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(tv));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
			fprintf(out, ",\"name\":\"select\",\"nfds\":%lld,\"rfds\":%llu,\"wfds\":%llu,\"efds\":%llu,\"timeout\":%llu,\"res\":%lld", nfds, rfds, wfds, efds, tv, res);
		}
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PROCESS_VM_READV || hdr->type == 246) && hdr->nargs == 7) {
		long long pid, res;
		unsigned long long lvec, liovcnt, rvec;
		unsigned int riovcnt, flags;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&lvec, payload + lengths[0], sizeof(lvec));
		__builtin_memcpy(&liovcnt, payload + lengths[0] + lengths[1], sizeof(liovcnt));
		__builtin_memcpy(&rvec, payload + lengths[0] + lengths[1] + lengths[2], sizeof(rvec));
		__builtin_memcpy(&riovcnt, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(riovcnt));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
		fprintf(out, ",\"name\":\"process_vm_readv\",\"pid\":%lld,\"lvec\":%llu,\"liovcnt\":%llu,\"rvec\":%llu,\"riovcnt\":%u,\"flags\":%u,\"res\":%lld", pid, lvec, liovcnt, rvec, riovcnt, flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PROCESS_VM_WRITEV || hdr->type == 247) && hdr->nargs == 7) {
		long long pid, res;
		unsigned long long lvec, liovcnt, rvec;
		unsigned int riovcnt, flags;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&lvec, payload + lengths[0], sizeof(lvec));
		__builtin_memcpy(&liovcnt, payload + lengths[0] + lengths[1], sizeof(liovcnt));
		__builtin_memcpy(&rvec, payload + lengths[0] + lengths[1] + lengths[2], sizeof(rvec));
		__builtin_memcpy(&riovcnt, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(riovcnt));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(flags));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
		fprintf(out, ",\"name\":\"process_vm_writev\",\"pid\":%lld,\"lvec\":%llu,\"liovcnt\":%llu,\"rvec\":%llu,\"riovcnt\":%u,\"flags\":%u,\"res\":%lld", pid, lvec, liovcnt, rvec, riovcnt, flags, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_QUOTACTL || hdr->type == 248) && hdr->nargs == 5) {
		unsigned int cmd, id;
		unsigned long long special, addr;
		long long res;
		__builtin_memcpy(&cmd, payload, sizeof(cmd));
		__builtin_memcpy(&special, payload + lengths[0], sizeof(special));
		__builtin_memcpy(&id, payload + lengths[0] + lengths[1], sizeof(id));
		__builtin_memcpy(&addr, payload + lengths[0] + lengths[1] + lengths[2], sizeof(addr));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
		fprintf(out, ",\"name\":\"quotactl\",\"cmd\":%u,\"special\":%llu,\"id\":%u,\"addr\":%llu,\"res\":%lld", cmd, special, id, addr, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_PAUSE || hdr->type == 249) && hdr->nargs == 1) {
		long long res;
		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"pause\",\"res\":%lld", res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_SETPARAM || hdr->type == 170) && hdr->nargs == 3) {
		long long pid;
		unsigned long long param;
		long long res;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&param, payload + lengths[0], sizeof(param));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"sched_setparam\",\"pid\":%lld,\"param\":%llu,\"res\":%lld", pid, param, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_GETPARAM || hdr->type == 171) && hdr->nargs == 3) {
		long long pid;
		unsigned long long param;
		long long res;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&param, payload + lengths[0], sizeof(param));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out, ",\"name\":\"sched_getparam\",\"pid\":%lld,\"param\":%llu,\"res\":%lld", pid, param, res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_SETSCHEDULER || hdr->type == 172) && hdr->nargs == 4) {
		long long pid;
		unsigned int policy;
		unsigned long long param;
		long long res;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&policy, payload + lengths[0], sizeof(policy));
		__builtin_memcpy(&param, payload + lengths[0] + lengths[1], sizeof(param));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"sched_setscheduler\",\"pid\":%lld,\"policy\":%u,\"param\":%llu,\"res\":%lld",
			pid,
			policy,
			param,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_GETSCHEDULER || hdr->type == 173) && hdr->nargs == 2) {
		long long pid, policy;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&policy, payload + lengths[0], sizeof(policy));
		fprintf(out, ",\"name\":\"sched_getscheduler\",\"pid\":%lld,\"policy\":%lld", pid, policy);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_GET_PRIORITY_MAX || hdr->type == 174) && hdr->nargs == 2) {
		unsigned int policy;
		long long max_prio;
		__builtin_memcpy(&policy, payload, sizeof(policy));
		__builtin_memcpy(&max_prio, payload + lengths[0], sizeof(max_prio));
		fprintf(out,
			",\"name\":\"sched_get_priority_max\",\"policy\":%u,\"max_prio\":%lld",
			policy,
			max_prio);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_GETITIMER || hdr->type == 175) && hdr->nargs == 3) {
		unsigned int which;
		unsigned long long curr;
		long long res;
		__builtin_memcpy(&which, payload, sizeof(which));
		__builtin_memcpy(&curr, payload + lengths[0], sizeof(curr));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out,
			",\"name\":\"getitimer\",\"which\":%u,\"curr\":%llu,\"res\":%lld",
			which,
			curr,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SETITIMER || hdr->type == 176) && hdr->nargs == 4) {
		unsigned int which;
		unsigned long long next, prev;
		long long res;
		__builtin_memcpy(&which, payload, sizeof(which));
		__builtin_memcpy(&next, payload + lengths[0], sizeof(next));
		__builtin_memcpy(&prev, payload + lengths[0] + lengths[1], sizeof(prev));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
		fprintf(out,
			",\"name\":\"setitimer\",\"which\":%u,\"next\":%llu,\"prev\":%llu,\"res\":%lld",
			which,
			next,
			prev,
			res);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_ALARM || hdr->type == 177) && hdr->nargs == 2) {
		unsigned int sec;
		long long remain;
		__builtin_memcpy(&sec, payload, sizeof(sec));
		__builtin_memcpy(&remain, payload + lengths[0], sizeof(remain));
		fprintf(out, ",\"name\":\"alarm\",\"sec\":%u,\"remain\":%lld", sec, remain);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_GET_PRIORITY_MIN || hdr->type == 178) && hdr->nargs == 2) {
		unsigned int policy;
		long long min_prio;
		__builtin_memcpy(&policy, payload, sizeof(policy));
		__builtin_memcpy(&min_prio, payload + lengths[0], sizeof(min_prio));
		fprintf(out,
			",\"name\":\"sched_get_priority_min\",\"policy\":%u,\"min_prio\":%lld",
			policy,
			min_prio);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_SCHED_RR_GET_INTERVAL || hdr->type == 179) && hdr->nargs == 3) {
		long long pid, res;
		unsigned long long tp;
		__builtin_memcpy(&pid, payload, sizeof(pid));
		__builtin_memcpy(&tp, payload + lengths[0], sizeof(tp));
		__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
		fprintf(out,
			",\"name\":\"sched_rr_get_interval\",\"pid\":%lld,\"tp\":%llu,\"res\":%lld",
			pid,
			tp,
			res);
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
	} else if((hdr->type == NODE_SYSCALL_UNLINK_2 || hdr->type == 134 ||
		  hdr->type == NODE_SYSCALL_UNLINK || hdr->type == 54) && hdr->nargs == 2) {
		long long res;
		const unsigned char *path = payload + lengths[0];
		__builtin_memcpy(&res, payload, sizeof(res));
		fprintf(out, ",\"name\":\"unlink\",\"res\":%lld,\"path\":\"", res);
		nod_json_escape_write_n(out, path, lengths[1]);
		fputs("\"", out);
		handled = 1;
	} else if((hdr->type == NODE_SYSCALL_UNLINKAT_2 || hdr->type == 135 ||
		  hdr->type == NODE_SYSCALL_UNLINKAT || hdr->type == 55) && hdr->nargs == 4) {
		long long res, dirfd;
		unsigned int flags;
		const unsigned char *path = payload + lengths[0] + lengths[1];
		__builtin_memcpy(&res, payload, sizeof(res));
		__builtin_memcpy(&dirfd, payload + lengths[0], sizeof(dirfd));
		__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
		fprintf(out, ",\"name\":\"unlinkat\",\"res\":%lld,\"dirfd\":%lld,\"path\":\"", res, dirfd);
		nod_json_escape_write_n(out, path, lengths[2]);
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
		fputs(",\"params\":[", out);
		for(unsigned int i = 0; i < hdr->nargs; ++i) {
			const struct nod_user_event_param_desc *pdesc =
				nod_user_event_param_desc(hdr->type, i);
			const char *pname = pdesc && pdesc->name ? pdesc->name : "p";
			const char *ptype = pdesc && pdesc->type_token ? pdesc->type_token :
							    "PT_UNKNOWN";
			const char *pfmt = pdesc && pdesc->print_token ? pdesc->print_token :
							   "PF_UNKNOWN";
			const char *pdyn_tok = pdesc && pdesc->dynamic_token ? pdesc->dynamic_token :
								 "NONE";
			int pdyn = pdesc ? (int)pdesc->dynamic_idx : -1;
			int pdyn_max = nod_dynamic_max_from_token(pdyn_tok);

			if(i != 0) {
				fputc(',', out);
			}
			fprintf(out,
				"{\"name\":\"%s\",\"type\":\"%s\",\"fmt\":\"%s\",\"dynamic_idx\":%d,\"dynamic_token\":\"%s\",\"dynamic_max\":%d,\"len\":%u}",
				pname,
				ptype,
				pfmt,
				pdyn,
				pdyn_tok,
				pdyn_max,
				(unsigned int)lengths[i]);
		}
		fputc(']', out);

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
		} else if((hdr->type == NODE_SYSCALL_LSEEK || hdr->type == NODE_SYSCALL_LLSEEK) && hdr->nargs == 4) {
			long long fd;
			unsigned long long offset;
			unsigned int whence;
			long long res;

			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&offset, payload + lengths[0], sizeof(offset));
			__builtin_memcpy(&whence, payload + lengths[0] + lengths[1], sizeof(whence));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				"%s(fd=%lld, offset=%llu, whence=%u, res=%lld)",
				hdr->type == NODE_SYSCALL_LLSEEK ? "llseek" : "lseek",
				fd,
				offset,
				whence,
				res);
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
	} else if((hdr->type == NODE_SOCKET_SEND || hdr->type == 15 ||
		  hdr->type == NODE_SOCKET_RECV || hdr->type == 17) &&
		 hdr->nargs == 4) {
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
		fprintf(out,
			"%s(fd=%lld, size=%u, res=%lld",
			hdr->type == NODE_SOCKET_SEND || hdr->type == 15 ? "send" : "recv",
			fd,
			size,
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
		} else if((hdr->type == NODE_SYSCALL_FSTAT || hdr->type == NODE_SYSCALL_FSTAT64) && hdr->nargs == 2) {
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
		} else if(hdr->type == NODE_SYSCALL_FSTATFS && hdr->nargs == 3) {
			long long fd, res;
			unsigned long long buf;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&buf, payload + lengths[0], sizeof(buf));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "fstatfs(fd=%lld, buf=0x%llx, res=%lld)", fd, buf, res);
		} else if(hdr->type == NODE_SYSCALL_TRUNCATE && hdr->nargs == 3) {
			unsigned long long path, len;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "truncate(path=0x%llx, len=%llu, res=%lld)", path, len, res);
		} else if(hdr->type == NODE_SYSCALL_FTRUNCATE && hdr->nargs == 3) {
			long long fd, res;
			unsigned long long len;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "ftruncate(fd=%lld, len=%llu, res=%lld)", fd, len, res);
		} else if(hdr->type == NODE_SYSCALL_FALLOCATE && hdr->nargs == 5) {
			long long fd, res;
			unsigned int mode;
			unsigned long long offset, len;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&mode, payload + lengths[0], sizeof(mode));
			__builtin_memcpy(&offset, payload + lengths[0] + lengths[1], sizeof(offset));
			__builtin_memcpy(&len, payload + lengths[0] + lengths[1] + lengths[2], sizeof(len));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out,
				"fallocate(fd=%lld, mode=%u, offset=%llu, len=%llu, res=%lld)",
				fd,
				mode,
				offset,
				len,
				res);
		} else if(hdr->type == NODE_SYSCALL_SYNC_FILE_RANGE && hdr->nargs == 5) {
			long long fd, res;
			unsigned int flags;
			unsigned long long offset, nbytes;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&offset, payload + lengths[0], sizeof(offset));
			__builtin_memcpy(&nbytes, payload + lengths[0] + lengths[1], sizeof(nbytes));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out,
				"sync_file_range(fd=%lld, offset=%llu, nbytes=%llu, flags=%u, res=%lld)",
				fd,
				offset,
				nbytes,
				flags,
				res);
		} else if(hdr->type == NODE_SYSCALL_ACCESS && hdr->nargs == 3) {
			unsigned long long path;
			unsigned int mode;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&mode, payload + lengths[0], sizeof(mode));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "access(path=0x%llx, mode=%u, res=%lld)", path, mode, res);
		} else if(hdr->type == NODE_SYSCALL_FACCESSAT && hdr->nargs == 4) {
			long long dirfd, res;
			unsigned long long path;
			unsigned int mode;
			__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
			__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "faccessat(dirfd=%lld, path=0x%llx, mode=%u, res=%lld)", dirfd, path, mode, res);
		} else if(hdr->type == NODE_SYSCALL_CHOWN && hdr->nargs == 4) {
			unsigned long long path;
			unsigned int uid, gid;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&uid, payload + lengths[0], sizeof(uid));
			__builtin_memcpy(&gid, payload + lengths[0] + lengths[1], sizeof(gid));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "chown(path=0x%llx, uid=%u, gid=%u, res=%lld)", path, uid, gid, res);
		} else if(hdr->type == NODE_SYSCALL_FCHOWN && hdr->nargs == 4) {
			long long fd, res;
			unsigned int uid, gid;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			__builtin_memcpy(&uid, payload + lengths[0], sizeof(uid));
			__builtin_memcpy(&gid, payload + lengths[0] + lengths[1], sizeof(gid));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "fchown(fd=%lld, uid=%u, gid=%u, res=%lld)", fd, uid, gid, res);
		} else if(hdr->type == NODE_SYSCALL_LCHOWN && hdr->nargs == 4) {
			unsigned long long path;
			unsigned int uid, gid;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&uid, payload + lengths[0], sizeof(uid));
			__builtin_memcpy(&gid, payload + lengths[0] + lengths[1], sizeof(gid));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "lchown(path=0x%llx, uid=%u, gid=%u, res=%lld)", path, uid, gid, res);
		} else if(hdr->type == NODE_SYSCALL_MKNOD && hdr->nargs == 4) {
			unsigned long long path, dev;
			unsigned int mode;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&mode, payload + lengths[0], sizeof(mode));
			__builtin_memcpy(&dev, payload + lengths[0] + lengths[1], sizeof(dev));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "mknod(path=0x%llx, mode=%u, dev=%llu, res=%lld)", path, mode, dev, res);
		} else if(hdr->type == NODE_SYSCALL_MKNODAT && hdr->nargs == 5) {
			long long dirfd, res;
			unsigned long long path, dev;
			unsigned int mode;
			__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
			__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
			__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
			__builtin_memcpy(&dev, payload + lengths[0] + lengths[1] + lengths[2], sizeof(dev));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out,
				"mknodat(dirfd=%lld, path=0x%llx, mode=%u, dev=%llu, res=%lld)",
				dirfd,
				path,
				mode,
				dev,
				res);
		} else if(hdr->type == NODE_SYSCALL_UTIME && hdr->nargs == 3) {
			unsigned long long path, times;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&times, payload + lengths[0], sizeof(times));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "utime(path=0x%llx, times=0x%llx, res=%lld)", path, times, res);
		} else if(hdr->type == NODE_SYSCALL_UTIMES && hdr->nargs == 3) {
			unsigned long long path, times;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&times, payload + lengths[0], sizeof(times));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "utimes(path=0x%llx, times=0x%llx, res=%lld)", path, times, res);
		} else if(hdr->type == NODE_SYSCALL_UTIMENSAT && hdr->nargs == 5) {
			long long dirfd, res;
			unsigned long long path, times;
			unsigned int flags;
			__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
			__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
			__builtin_memcpy(&times, payload + lengths[0] + lengths[1], sizeof(times));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out,
				"utimensat(dirfd=%lld, path=0x%llx, times=0x%llx, flags=%u, res=%lld)",
				dirfd,
				path,
				times,
				flags,
				res);
		} else if(hdr->type == NODE_SYSCALL_RENAME && hdr->nargs == 3) {
			unsigned long long oldp, newp;
			long long res;
			__builtin_memcpy(&oldp, payload, sizeof(oldp));
			__builtin_memcpy(&newp, payload + lengths[0], sizeof(newp));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "rename(oldpath=0x%llx, newpath=0x%llx, res=%lld)", oldp, newp, res);
		} else if(hdr->type == NODE_SYSCALL_RENAMEAT && hdr->nargs == 5) {
			long long olddirfd, newdirfd, res;
			unsigned long long oldp, newp;
			__builtin_memcpy(&olddirfd, payload, sizeof(olddirfd));
			__builtin_memcpy(&oldp, payload + lengths[0], sizeof(oldp));
			__builtin_memcpy(&newdirfd, payload + lengths[0] + lengths[1], sizeof(newdirfd));
			__builtin_memcpy(&newp, payload + lengths[0] + lengths[1] + lengths[2], sizeof(newp));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out,
				"renameat(olddirfd=%lld, oldpath=0x%llx, newdirfd=%lld, newpath=0x%llx, res=%lld)",
				olddirfd,
				oldp,
				newdirfd,
				newp,
				res);
		} else if(hdr->type == NODE_SYSCALL_SYMLINK && hdr->nargs == 3) {
			unsigned long long target, linkpath;
			long long res;
			__builtin_memcpy(&target, payload, sizeof(target));
			__builtin_memcpy(&linkpath, payload + lengths[0], sizeof(linkpath));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "symlink(target=0x%llx, linkpath=0x%llx, res=%lld)", target, linkpath, res);
		} else if(hdr->type == NODE_SYSCALL_READLINK && hdr->nargs == 4) {
			unsigned long long path, buf, bufsz;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&buf, payload + lengths[0], sizeof(buf));
			__builtin_memcpy(&bufsz, payload + lengths[0] + lengths[1], sizeof(bufsz));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "readlink(path=0x%llx, buf=0x%llx, bufsz=%llu, res=%lld)", path, buf, bufsz, res);
		} else if(hdr->type == NODE_SYSCALL_FCHOWNAT && hdr->nargs == 6) {
			long long dirfd, flags, res;
			unsigned long long path;
			unsigned int uid, gid;
			__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
			__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
			__builtin_memcpy(&uid, payload + lengths[0] + lengths[1], sizeof(uid));
			__builtin_memcpy(&gid, payload + lengths[0] + lengths[1] + lengths[2], sizeof(gid));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
			fprintf(out,
				"fchownat(dirfd=%lld, path=0x%llx, uid=%u, gid=%u, flags=%lld, res=%lld)",
				dirfd,
				path,
				uid,
				gid,
				flags,
				res);
		} else if(hdr->type == NODE_SYSCALL_RENAMEAT2 && hdr->nargs == 6) {
			long long olddirfd, newdirfd, res;
			unsigned long long oldp, newp;
			unsigned int flags;
			__builtin_memcpy(&olddirfd, payload, sizeof(olddirfd));
			__builtin_memcpy(&oldp, payload + lengths[0], sizeof(oldp));
			__builtin_memcpy(&newdirfd, payload + lengths[0] + lengths[1], sizeof(newdirfd));
			__builtin_memcpy(&newp, payload + lengths[0] + lengths[1] + lengths[2], sizeof(newp));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
			fprintf(out,
				"renameat2(olddirfd=%lld, oldpath=0x%llx, newdirfd=%lld, newpath=0x%llx, flags=%u, res=%lld)",
				olddirfd,
				oldp,
				newdirfd,
				newp,
				flags,
				res);
		} else if(hdr->type == NODE_SYSCALL_SYMLINKAT && hdr->nargs == 4) {
			long long newdirfd, res;
			unsigned long long target, linkpath;
			__builtin_memcpy(&target, payload, sizeof(target));
			__builtin_memcpy(&newdirfd, payload + lengths[0], sizeof(newdirfd));
			__builtin_memcpy(&linkpath, payload + lengths[0] + lengths[1], sizeof(linkpath));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				"symlinkat(target=0x%llx, newdirfd=%lld, linkpath=0x%llx, res=%lld)",
				target,
				newdirfd,
				linkpath,
				res);
		} else if(hdr->type == NODE_SYSCALL_READLINKAT && hdr->nargs == 5) {
			long long dirfd, res;
			unsigned long long path, buf, bufsz;
			__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
			__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
			__builtin_memcpy(&buf, payload + lengths[0] + lengths[1], sizeof(buf));
			__builtin_memcpy(&bufsz, payload + lengths[0] + lengths[1] + lengths[2], sizeof(bufsz));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out,
				"readlinkat(dirfd=%lld, path=0x%llx, buf=0x%llx, bufsz=%llu, res=%lld)",
				dirfd,
				path,
				buf,
				bufsz,
				res);
		} else if(hdr->type == NODE_SYSCALL_NEWFSTATAT && hdr->nargs == 5) {
			long long dirfd, res;
			unsigned int flags;
			unsigned long long path, st;
			__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
			__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
			__builtin_memcpy(&st, payload + lengths[0] + lengths[1], sizeof(st));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out,
				"newfstatat(dirfd=%lld, path=0x%llx, stat=0x%llx, flags=%u, res=%lld)",
				dirfd,
				path,
				st,
				flags,
				res);
		} else if(hdr->type == NODE_SYSCALL_STATX && hdr->nargs == 6) {
			long long dirfd, res;
			unsigned int flags, mask;
			unsigned long long path, stx;
			__builtin_memcpy(&dirfd, payload, sizeof(dirfd));
			__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
			__builtin_memcpy(&mask, payload + lengths[0] + lengths[1] + lengths[2], sizeof(mask));
			__builtin_memcpy(&stx, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(stx));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
			fprintf(out,
				"statx(dirfd=%lld, path=0x%llx, flags=%u, mask=%u, statx=0x%llx, res=%lld)",
				dirfd,
				path,
				flags,
				mask,
				stx,
				res);
		} else if(hdr->type == NODE_SYSCALL_GETCPU && hdr->nargs == 4) {
			unsigned long long cpu, node, tcache;
			long long res;
			__builtin_memcpy(&cpu, payload, sizeof(cpu));
			__builtin_memcpy(&node, payload + lengths[0], sizeof(node));
			__builtin_memcpy(&tcache, payload + lengths[0] + lengths[1], sizeof(tcache));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "getcpu(cpu=0x%llx, node=0x%llx, tcache=0x%llx, res=%lld)", cpu, node, tcache, res);
		} else if(hdr->type == NODE_SYSCALL_SYSINFO && hdr->nargs == 2) {
			unsigned long long info;
			long long res;
			__builtin_memcpy(&info, payload, sizeof(info));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "sysinfo(info=0x%llx, res=%lld)", info, res);
		} else if(hdr->type == NODE_SYSCALL_GETGROUPS && hdr->nargs == 3) {
			unsigned int size;
			unsigned long long list;
			long long res;
			__builtin_memcpy(&size, payload, sizeof(size));
			__builtin_memcpy(&list, payload + lengths[0], sizeof(list));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "getgroups(size=%u, list=0x%llx, res=%lld)", size, list, res);
		} else if(hdr->type == NODE_SYSCALL_SETGROUPS && hdr->nargs == 3) {
			unsigned int size;
			unsigned long long list;
			long long res;
			__builtin_memcpy(&size, payload, sizeof(size));
			__builtin_memcpy(&list, payload + lengths[0], sizeof(list));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "setgroups(size=%u, list=0x%llx, res=%lld)", size, list, res);
		} else if(hdr->type == NODE_SYSCALL_CAPGET && hdr->nargs == 3) {
			unsigned long long hdrp, datap;
			long long res;
			__builtin_memcpy(&hdrp, payload, sizeof(hdrp));
			__builtin_memcpy(&datap, payload + lengths[0], sizeof(datap));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "capget(hdr=0x%llx, data=0x%llx, res=%lld)", hdrp, datap, res);
		} else if(hdr->type == NODE_SYSCALL_SCHED_SETAFFINITY && hdr->nargs == 4) {
			long long pid, res;
			unsigned long long cpusetsize, mask;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&cpusetsize, payload + lengths[0], sizeof(cpusetsize));
			__builtin_memcpy(&mask, payload + lengths[0] + lengths[1], sizeof(mask));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "sched_setaffinity(pid=%lld, cpusetsize=%llu, mask=0x%llx, res=%lld)", pid, cpusetsize, mask, res);
		} else if(hdr->type == NODE_SYSCALL_SCHED_GETAFFINITY && hdr->nargs == 4) {
			long long pid, res;
			unsigned long long cpusetsize, mask;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&cpusetsize, payload + lengths[0], sizeof(cpusetsize));
			__builtin_memcpy(&mask, payload + lengths[0] + lengths[1], sizeof(mask));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "sched_getaffinity(pid=%lld, cpusetsize=%llu, mask=0x%llx, res=%lld)", pid, cpusetsize, mask, res);
		} else if(hdr->type == NODE_SYSCALL_SET_TID_ADDRESS && hdr->nargs == 2) {
			unsigned long long tidptr;
			long long tid;
			__builtin_memcpy(&tidptr, payload, sizeof(tidptr));
			__builtin_memcpy(&tid, payload + lengths[0], sizeof(tid));
			fprintf(out, "set_tid_address(tidptr=0x%llx, tid=%lld)", tidptr, tid);
		} else if(hdr->type == NODE_SYSCALL_SET_ROBUST_LIST && hdr->nargs == 3) {
			unsigned long long head, len;
			long long res;
			__builtin_memcpy(&head, payload, sizeof(head));
			__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "set_robust_list(head=0x%llx, len=%llu, res=%lld)", head, len, res);
		} else if(hdr->type == NODE_SYSCALL_GET_ROBUST_LIST && hdr->nargs == 4) {
			long long pid, res;
			unsigned long long head_ptr, len_ptr;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&head_ptr, payload + lengths[0], sizeof(head_ptr));
			__builtin_memcpy(&len_ptr, payload + lengths[0] + lengths[1], sizeof(len_ptr));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "get_robust_list(pid=%lld, head_ptr=0x%llx, len_ptr=0x%llx, res=%lld)", pid, head_ptr, len_ptr, res);
		} else if(hdr->type == NODE_SYSCALL_READV && hdr->nargs == 4) {
			long long fd, res;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			if(lengths[1] == sizeof(long long) && lengths[2] == sizeof(unsigned int)) {
				unsigned int size;
				const unsigned char *data_ptr;
				unsigned int data_len;

				__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
				__builtin_memcpy(&size, payload + lengths[0] + lengths[1], sizeof(size));
				data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
				data_len = lengths[3];
				fprintf(out, "readv(fd=%lld, size=%u, res=%lld", fd, size, res);
				if(nod_data_enabled()) {
					fputs(", data=", out);
					nod_write_data_encoded(out, data_ptr, data_len, 0);
				}
				fputc(')', out);
			} else if(lengths[1] == sizeof(unsigned int) && lengths[2] == sizeof(long long)) {
				unsigned int size;
				const unsigned char *data_ptr;
				unsigned int data_len;

				__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
				data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
				data_len = lengths[3];
				fprintf(out, "readv(fd=%lld, size=%u, res=%lld", fd, size, res);
				if(nod_data_enabled()) {
					fputs(", data=", out);
					nod_write_data_encoded(out, data_ptr, data_len, 0);
				}
				fputc(')', out);
			} else {
				unsigned long long iov, iovcnt;
				__builtin_memcpy(&iov, payload + lengths[0], sizeof(iov));
				__builtin_memcpy(&iovcnt, payload + lengths[0] + lengths[1], sizeof(iovcnt));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
				fprintf(out, "readv(fd=%lld, iov=0x%llx, iovcnt=%llu, res=%lld)", fd, iov, iovcnt, res);
			}
		} else if(hdr->type == NODE_SYSCALL_WRITEV && hdr->nargs == 4) {
			long long fd, res;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			if(lengths[1] == sizeof(unsigned int) && lengths[2] == sizeof(long long)) {
				unsigned int size;
				const unsigned char *data_ptr;
				unsigned int data_len;

				__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
				data_ptr = payload + lengths[0] + lengths[1] + lengths[2];
				data_len = lengths[3];
				fprintf(out, "writev(fd=%lld, size=%u, res=%lld", fd, size, res);
				if(nod_data_enabled()) {
					fputs(", data=", out);
					nod_write_data_encoded(out, data_ptr, data_len, 0);
				}
				fputc(')', out);
			} else {
				unsigned long long iov, iovcnt;
				__builtin_memcpy(&iov, payload + lengths[0], sizeof(iov));
				__builtin_memcpy(&iovcnt, payload + lengths[0] + lengths[1], sizeof(iovcnt));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
				fprintf(out, "writev(fd=%lld, iov=0x%llx, iovcnt=%llu, res=%lld)", fd, iov, iovcnt, res);
			}
		} else if(hdr->type == NODE_SYSCALL_PREADV && hdr->nargs == 5) {
			long long fd, res;
			unsigned long long pos;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			if(lengths[1] == sizeof(unsigned long long) && lengths[2] == sizeof(long long) &&
			   lengths[3] == sizeof(unsigned int)) {
				unsigned int size;
				const unsigned char *data_ptr;
				unsigned int data_len;

				__builtin_memcpy(&pos, payload + lengths[0], sizeof(pos));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
				__builtin_memcpy(&size, payload + lengths[0] + lengths[1] + lengths[2], sizeof(size));
				data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
				data_len = lengths[4];
				fprintf(out, "preadv(fd=%lld, size=%u, pos=%llu, res=%lld", fd, size, pos, res);
				if(nod_data_enabled()) {
					fputs(", data=", out);
					nod_write_data_encoded(out, data_ptr, data_len, 0);
				}
				fputc(')', out);
			} else if(lengths[1] == sizeof(unsigned int) && lengths[2] == sizeof(unsigned long long) &&
			   lengths[3] == sizeof(long long)) {
				unsigned int size;
				const unsigned char *data_ptr;
				unsigned int data_len;

				__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
				__builtin_memcpy(&pos, payload + lengths[0] + lengths[1], sizeof(pos));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
				data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
				data_len = lengths[4];
				fprintf(out, "preadv(fd=%lld, size=%u, pos=%llu, res=%lld", fd, size, pos, res);
				if(nod_data_enabled()) {
					fputs(", data=", out);
					nod_write_data_encoded(out, data_ptr, data_len, 0);
				}
				fputc(')', out);
			} else {
				unsigned long long iov, iovcnt;
				__builtin_memcpy(&iov, payload + lengths[0], sizeof(iov));
				__builtin_memcpy(&iovcnt, payload + lengths[0] + lengths[1], sizeof(iovcnt));
				__builtin_memcpy(&pos, payload + lengths[0] + lengths[1] + lengths[2], sizeof(pos));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
				fprintf(out, "preadv(fd=%lld, iov=0x%llx, iovcnt=%llu, pos=%llu, res=%lld)", fd, iov, iovcnt, pos, res);
			}
		} else if(hdr->type == NODE_SYSCALL_PWRITEV && hdr->nargs == 5) {
			long long fd, res;
			unsigned long long pos;
			__builtin_memcpy(&fd, payload, sizeof(fd));
			if(lengths[1] == sizeof(unsigned int) && lengths[2] == sizeof(unsigned long long) &&
			   lengths[3] == sizeof(long long)) {
				unsigned int size;
				const unsigned char *data_ptr;
				unsigned int data_len;

				__builtin_memcpy(&size, payload + lengths[0], sizeof(size));
				__builtin_memcpy(&pos, payload + lengths[0] + lengths[1], sizeof(pos));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
				data_ptr = payload + lengths[0] + lengths[1] + lengths[2] + lengths[3];
				data_len = lengths[4];
				fprintf(out, "pwritev(fd=%lld, size=%u, pos=%llu, res=%lld", fd, size, pos, res);
				if(nod_data_enabled()) {
					fputs(", data=", out);
					nod_write_data_encoded(out, data_ptr, data_len, 0);
				}
				fputc(')', out);
			} else {
				unsigned long long iov, iovcnt;
				__builtin_memcpy(&iov, payload + lengths[0], sizeof(iov));
				__builtin_memcpy(&iovcnt, payload + lengths[0] + lengths[1], sizeof(iovcnt));
				__builtin_memcpy(&pos, payload + lengths[0] + lengths[1] + lengths[2], sizeof(pos));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
				fprintf(out, "pwritev(fd=%lld, iov=0x%llx, iovcnt=%llu, pos=%llu, res=%lld)", fd, iov, iovcnt, pos, res);
			}
		} else if(hdr->type == NODE_SYSCALL_SPLICE && hdr->nargs == 7) {
			long long fd_in, fd_out, res;
			unsigned int flags;
			unsigned long long off_in, off_out, len;
			__builtin_memcpy(&fd_in, payload, sizeof(fd_in));
			__builtin_memcpy(&off_in, payload + lengths[0], sizeof(off_in));
			__builtin_memcpy(&fd_out, payload + lengths[0] + lengths[1], sizeof(fd_out));
			__builtin_memcpy(&off_out, payload + lengths[0] + lengths[1] + lengths[2], sizeof(off_out));
			__builtin_memcpy(&len, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(len));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
			fprintf(out,
				"splice(fd_in=%lld, off_in=%llu, fd_out=%lld, off_out=%llu, len=%llu, flags=%u, res=%lld)",
				fd_in,
				off_in,
				fd_out,
				off_out,
				len,
				flags,
				res);
		} else if(hdr->type == NODE_SYSCALL_OPEN && (hdr->nargs == 4 || hdr->nargs == 5)) {
			if(hdr->nargs == 5) {
				long long fd;
				unsigned int flags, mode, dev;
				__builtin_memcpy(&fd, payload, sizeof(fd));
				__builtin_memcpy(&flags, payload + lengths[0] + lengths[1], sizeof(flags));
				__builtin_memcpy(&mode, payload + lengths[0] + lengths[1] + lengths[2], sizeof(mode));
				__builtin_memcpy(&dev, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(dev));
				fprintf(out, "open(fd=%lld, path=", fd);
				nod_write_data_encoded(out, payload + lengths[0], lengths[1], 0);
				fprintf(out, ", flags=%u, mode=%u, dev=%u)", flags, mode, dev);
			} else {
				unsigned long long path;
				unsigned int flags, mode;
				long long res;
				__builtin_memcpy(&path, payload, sizeof(path));
				__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
				__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
				fprintf(out, "open(path=0x%llx, flags=%u, mode=%u, res=%lld)", path, flags, mode, res);
			}
		} else if(hdr->type == NODE_SYSCALL_CREAT && (hdr->nargs == 3 || hdr->nargs == 4)) {
			if(hdr->nargs == 4) {
				long long fd;
				unsigned int mode, dev;
				__builtin_memcpy(&fd, payload, sizeof(fd));
				__builtin_memcpy(&mode, payload + lengths[0] + lengths[1], sizeof(mode));
				__builtin_memcpy(&dev, payload + lengths[0] + lengths[1] + lengths[2], sizeof(dev));
				fprintf(out, "creat(fd=%lld, path=", fd);
				nod_write_data_encoded(out, payload + lengths[0], lengths[1], 0);
				fprintf(out, ", mode=%u, dev=%u)", mode, dev);
			} else {
				unsigned long long path;
				unsigned int mode;
				long long res;
				__builtin_memcpy(&path, payload, sizeof(path));
				__builtin_memcpy(&mode, payload + lengths[0], sizeof(mode));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
				fprintf(out, "creat(path=0x%llx, mode=%u, res=%lld)", path, mode, res);
			}
		} else if(hdr->type == NODE_SYSCALL_RMDIR_2 && hdr->nargs == 2) {
			unsigned long long path;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "rmdir(path=0x%llx, res=%lld)", path, res);
		} else if(hdr->type == NODE_SYSCALL_CHROOT && hdr->nargs == 2) {
			unsigned long long path;
			long long res;
			__builtin_memcpy(&path, payload, sizeof(path));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "chroot(path=0x%llx, res=%lld)", path, res);
		} else if(hdr->type == NODE_SYSCALL_BRK_4 && hdr->nargs == 2) {
			unsigned long long addr;
			long long res;
			__builtin_memcpy(&addr, payload, sizeof(addr));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "brk(addr=0x%llx, res=%lld)", addr, res);
		} else if(hdr->type == NODE_SYSCALL_SEMGET && hdr->nargs == 4) {
			long long key, res;
			unsigned int nsems, semflg;
			__builtin_memcpy(&key, payload, sizeof(key));
			__builtin_memcpy(&nsems, payload + lengths[0], sizeof(nsems));
			__builtin_memcpy(&semflg, payload + lengths[0] + lengths[1], sizeof(semflg));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "semget(key=%lld, nsems=%u, semflg=%u, res=%lld)", key, nsems, semflg, res);
		} else if(hdr->type == NODE_SYSCALL_SEMOP && hdr->nargs == 4) {
			long long semid, res;
			unsigned long long sops, nsops;
			__builtin_memcpy(&semid, payload, sizeof(semid));
			__builtin_memcpy(&sops, payload + lengths[0], sizeof(sops));
			__builtin_memcpy(&nsops, payload + lengths[0] + lengths[1], sizeof(nsops));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "semop(semid=%lld, sops=0x%llx, nsops=%llu, res=%lld)", semid, sops, nsops, res);
		} else if(hdr->type == NODE_SYSCALL_SEMCTL && hdr->nargs == 5) {
			long long semid, res;
			unsigned int semnum, cmd;
			unsigned long long arg;
			__builtin_memcpy(&semid, payload, sizeof(semid));
			__builtin_memcpy(&semnum, payload + lengths[0], sizeof(semnum));
			__builtin_memcpy(&cmd, payload + lengths[0] + lengths[1], sizeof(cmd));
			__builtin_memcpy(&arg, payload + lengths[0] + lengths[1] + lengths[2], sizeof(arg));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out, "semctl(semid=%lld, semnum=%u, cmd=%u, arg=0x%llx, res=%lld)", semid, semnum, cmd, arg, res);
		} else if(hdr->type == NODE_SYSCALL_SECCOMP && hdr->nargs == 4) {
			unsigned int op, flags;
			unsigned long long args_ptr;
			long long res;
			__builtin_memcpy(&op, payload, sizeof(op));
			__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
			__builtin_memcpy(&args_ptr, payload + lengths[0] + lengths[1], sizeof(args_ptr));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "seccomp(op=%u, flags=%u, args=0x%llx, res=%lld)", op, flags, args_ptr, res);
		} else if(hdr->type == NODE_SYSCALL_USERFAULTFD && hdr->nargs == 2) {
			unsigned int flags;
			long long res;
			__builtin_memcpy(&flags, payload, sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "userfaultfd(flags=%u, res=%lld)", flags, res);
		} else if(hdr->type == NODE_SYSCALL_COPY_FILE_RANGE && hdr->nargs == 7) {
			long long fd_in, fd_out, res;
			unsigned long long off_in, off_out, len;
			unsigned int flags;
			__builtin_memcpy(&fd_in, payload, sizeof(fd_in));
			__builtin_memcpy(&off_in, payload + lengths[0], sizeof(off_in));
			__builtin_memcpy(&fd_out, payload + lengths[0] + lengths[1], sizeof(fd_out));
			__builtin_memcpy(&off_out, payload + lengths[0] + lengths[1] + lengths[2], sizeof(off_out));
			__builtin_memcpy(&len, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(len));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
			fprintf(out, "copy_file_range(fd_in=%lld, off_in=0x%llx, fd_out=%lld, off_out=0x%llx, len=%llu, flags=%u, res=%lld)", fd_in, off_in, fd_out, off_out, len, flags, res);
		} else if(hdr->type == NODE_SYSCALL_BPF && hdr->nargs == 4) {
			unsigned int cmd, size;
			unsigned long long attr;
			long long res;
			__builtin_memcpy(&cmd, payload, sizeof(cmd));
			__builtin_memcpy(&attr, payload + lengths[0], sizeof(attr));
			__builtin_memcpy(&size, payload + lengths[0] + lengths[1], sizeof(size));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "bpf(cmd=%u, attr=0x%llx, size=%u, res=%lld)", cmd, attr, size, res);
		} else if(hdr->type == NODE_SYSCALL_EPOLL_CREATE && hdr->nargs == 2) {
			unsigned int size;
			long long res;
			__builtin_memcpy(&size, payload, sizeof(size));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "epoll_create(size=%u, res=%lld)", size, res);
		} else if(hdr->type == NODE_SYSCALL_EPOLL_CTL && hdr->nargs == 5) {
			long long epfd, fd, res;
			unsigned int op;
			unsigned long long event;
			__builtin_memcpy(&epfd, payload, sizeof(epfd));
			__builtin_memcpy(&op, payload + lengths[0], sizeof(op));
			__builtin_memcpy(&fd, payload + lengths[0] + lengths[1], sizeof(fd));
			__builtin_memcpy(&event, payload + lengths[0] + lengths[1] + lengths[2], sizeof(event));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out, "epoll_ctl(epfd=%lld, op=%u, fd=%lld, event=0x%llx, res=%lld)", epfd, op, fd, event, res);
		} else if(hdr->type == NODE_SYSCALL_INOTIFY_INIT1 && hdr->nargs == 2) {
			unsigned int flags;
			long long res;
			__builtin_memcpy(&flags, payload, sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
			fprintf(out, "inotify_init1(flags=%u, res=%lld)", flags, res);
		} else if(hdr->type == NODE_SYSCALL_INOTIFY_INIT && (hdr->nargs == 1 || hdr->nargs == 2)) {
			if(hdr->nargs == 2) {
				unsigned int flags;
				long long res;
				__builtin_memcpy(&flags, payload, sizeof(flags));
				__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
				fprintf(out, "inotify_init(flags=%u, res=%lld)", flags, res);
			} else {
				long long res;
				__builtin_memcpy(&res, payload, sizeof(res));
				fprintf(out, "inotify_init(res=%lld)", res);
			}
		} else if(hdr->type == NODE_SYSCALL_SENDFILE && hdr->nargs == 5) {
			long long out_fd, in_fd, res;
			unsigned long long offset, count;
			__builtin_memcpy(&out_fd, payload, sizeof(out_fd));
			__builtin_memcpy(&in_fd, payload + lengths[0], sizeof(in_fd));
			__builtin_memcpy(&offset, payload + lengths[0] + lengths[1], sizeof(offset));
			__builtin_memcpy(&count, payload + lengths[0] + lengths[1] + lengths[2], sizeof(count));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out, "sendfile(out_fd=%lld, in_fd=%lld, offset=0x%llx, count=%llu, res=%lld)", out_fd, in_fd, offset, count, res);
		} else if(hdr->type == NODE_SYSCALL_SYSLOG && hdr->nargs == 4) {
			unsigned int type, len;
			unsigned long long bufp;
			long long res;
			__builtin_memcpy(&type, payload, sizeof(type));
			__builtin_memcpy(&bufp, payload + lengths[0], sizeof(bufp));
			__builtin_memcpy(&len, payload + lengths[0] + lengths[1], sizeof(len));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "syslog(type=%u, bufp=0x%llx, len=%u, res=%lld)", type, bufp, len, res);
		} else if((hdr->type == NODE_SYSCALL_UMOUNT2 || hdr->type == NODE_SYSCALL_UMOUNT) && hdr->nargs == 3) {
			if(hdr->type == NODE_SYSCALL_UMOUNT) {
				unsigned int flags;
				long long res;
				unsigned long long name;
				__builtin_memcpy(&flags, payload, sizeof(flags));
				__builtin_memcpy(&res, payload + lengths[0], sizeof(res));
				__builtin_memcpy(&name, payload + lengths[0] + lengths[1], sizeof(name));
				fprintf(out, "umount(flags=%u, res=%lld, name=0x%llx)", flags, res, name);
			} else {
				unsigned long long target;
				unsigned int flags;
				long long res;
				__builtin_memcpy(&target, payload, sizeof(target));
				__builtin_memcpy(&flags, payload + lengths[0], sizeof(flags));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
				fprintf(out, "umount2(target=0x%llx, flags=%u, res=%lld)", target, flags, res);
			}
		} else if(hdr->type == NODE_SYSCALL_PTRACE && hdr->nargs == 5) {
			unsigned int request;
			long long pid, res;
			unsigned long long addr, data;
			__builtin_memcpy(&request, payload, sizeof(request));
			__builtin_memcpy(&pid, payload + lengths[0], sizeof(pid));
			__builtin_memcpy(&addr, payload + lengths[0] + lengths[1], sizeof(addr));
			__builtin_memcpy(&data, payload + lengths[0] + lengths[1] + lengths[2], sizeof(data));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out, "ptrace(request=%u, pid=%lld, addr=0x%llx, data=0x%llx, res=%lld)", request, pid, addr, data, res);
		} else if((hdr->type == NODE_SYSCALL_LSTAT || hdr->type == NODE_SYSCALL_STAT ||
			  hdr->type == NODE_SYSCALL_STAT64 || hdr->type == NODE_SYSCALL_LSTAT64) &&
			 (hdr->nargs == 2 || hdr->nargs == 3)) {
			const char *name =
				hdr->type == NODE_SYSCALL_STAT ? "stat" :
				(hdr->type == NODE_SYSCALL_STAT64 ? "stat64" :
				 (hdr->type == NODE_SYSCALL_LSTAT64 ? "lstat64" : "lstat"));
			if(hdr->nargs == 2) {
				long long res;
				unsigned long long path;
				__builtin_memcpy(&res, payload, sizeof(res));
				__builtin_memcpy(&path, payload + lengths[0], sizeof(path));
				fprintf(out, "%s(res=%lld, path=0x%llx)", name, res, path);
			} else {
				unsigned long long path, statbuf;
				long long res;
				__builtin_memcpy(&path, payload, sizeof(path));
				__builtin_memcpy(&statbuf, payload + lengths[0], sizeof(statbuf));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
				fprintf(out, "%s(path=0x%llx, statbuf=0x%llx, res=%lld)", name, path, statbuf, res);
			}
		} else if((hdr->type == NODE_SYSCALL_MMAP || hdr->type == NODE_SYSCALL_MMAP2) && hdr->nargs == 7) {
			unsigned long long addr, len, offset;
			unsigned int prot, flags;
			long long fd, res;
			__builtin_memcpy(&addr, payload, sizeof(addr));
			__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
			__builtin_memcpy(&prot, payload + lengths[0] + lengths[1], sizeof(prot));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
			__builtin_memcpy(&fd, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(fd));
			__builtin_memcpy(&offset, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(offset));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
			fprintf(out,
				"%s(addr=0x%llx, len=%llu, prot=%u, flags=%u, fd=%lld, offset=%llu, res=%lld)",
				hdr->type == NODE_SYSCALL_MMAP2 ? "mmap2" : "mmap",
				addr,
				len,
				prot,
				flags,
				fd,
				offset,
				res);
		} else if(hdr->type == NODE_SYSCALL_MPROTECT && hdr->nargs == 4) {
			unsigned long long addr, len;
			unsigned int prot;
			long long res;
			__builtin_memcpy(&addr, payload, sizeof(addr));
			__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
			__builtin_memcpy(&prot, payload + lengths[0] + lengths[1], sizeof(prot));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "mprotect(addr=0x%llx, len=%llu, prot=%u, res=%lld)", addr, len, prot, res);
		} else if(hdr->type == NODE_SYSCALL_MUNMAP && hdr->nargs == 3) {
			unsigned long long addr, len;
			long long res;
			__builtin_memcpy(&addr, payload, sizeof(addr));
			__builtin_memcpy(&len, payload + lengths[0], sizeof(len));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "munmap(addr=0x%llx, len=%llu, res=%lld)", addr, len, res);
		} else if(hdr->type == NODE_SYSCALL_MOUNT && hdr->nargs == 6) {
			unsigned long long source, target, fstype, data;
			unsigned int flags;
			long long res;
			__builtin_memcpy(&source, payload, sizeof(source));
			__builtin_memcpy(&target, payload + lengths[0], sizeof(target));
			__builtin_memcpy(&fstype, payload + lengths[0] + lengths[1], sizeof(fstype));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2], sizeof(flags));
			__builtin_memcpy(&data, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(data));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
			fprintf(out, "mount(source=0x%llx, target=0x%llx, fstype=0x%llx, flags=%u, data=0x%llx, res=%lld)", source, target, fstype, flags, data, res);
		} else if(hdr->type == NODE_SYSCALL_SELECT && (hdr->nargs == 1 || hdr->nargs == 6)) {
			if(hdr->nargs == 1) {
				long long res;
				__builtin_memcpy(&res, payload, sizeof(res));
				fprintf(out, "select(res=%lld)", res);
			} else {
				long long nfds, res;
				unsigned long long rfds, wfds, efds, tv;
				__builtin_memcpy(&nfds, payload, sizeof(nfds));
				__builtin_memcpy(&rfds, payload + lengths[0], sizeof(rfds));
				__builtin_memcpy(&wfds, payload + lengths[0] + lengths[1], sizeof(wfds));
				__builtin_memcpy(&efds, payload + lengths[0] + lengths[1] + lengths[2], sizeof(efds));
				__builtin_memcpy(&tv, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(tv));
				__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(res));
				fprintf(out, "select(nfds=%lld, rfds=0x%llx, wfds=0x%llx, efds=0x%llx, timeout=0x%llx, res=%lld)", nfds, rfds, wfds, efds, tv, res);
			}
		} else if(hdr->type == NODE_SYSCALL_PROCESS_VM_READV && hdr->nargs == 7) {
			long long pid, res;
			unsigned long long lvec, liovcnt, rvec;
			unsigned int riovcnt, flags;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&lvec, payload + lengths[0], sizeof(lvec));
			__builtin_memcpy(&liovcnt, payload + lengths[0] + lengths[1], sizeof(liovcnt));
			__builtin_memcpy(&rvec, payload + lengths[0] + lengths[1] + lengths[2], sizeof(rvec));
			__builtin_memcpy(&riovcnt, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(riovcnt));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
			fprintf(out, "process_vm_readv(pid=%lld, lvec=0x%llx, liovcnt=%llu, rvec=0x%llx, riovcnt=%u, flags=%u, res=%lld)", pid, lvec, liovcnt, rvec, riovcnt, flags, res);
		} else if(hdr->type == NODE_SYSCALL_PROCESS_VM_WRITEV && hdr->nargs == 7) {
			long long pid, res;
			unsigned long long lvec, liovcnt, rvec;
			unsigned int riovcnt, flags;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&lvec, payload + lengths[0], sizeof(lvec));
			__builtin_memcpy(&liovcnt, payload + lengths[0] + lengths[1], sizeof(liovcnt));
			__builtin_memcpy(&rvec, payload + lengths[0] + lengths[1] + lengths[2], sizeof(rvec));
			__builtin_memcpy(&riovcnt, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(riovcnt));
			__builtin_memcpy(&flags, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4], sizeof(flags));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3] + lengths[4] + lengths[5], sizeof(res));
			fprintf(out, "process_vm_writev(pid=%lld, lvec=0x%llx, liovcnt=%llu, rvec=0x%llx, riovcnt=%u, flags=%u, res=%lld)", pid, lvec, liovcnt, rvec, riovcnt, flags, res);
		} else if(hdr->type == NODE_SYSCALL_QUOTACTL && hdr->nargs == 5) {
			unsigned int cmd, id;
			unsigned long long special, addr;
			long long res;
			__builtin_memcpy(&cmd, payload, sizeof(cmd));
			__builtin_memcpy(&special, payload + lengths[0], sizeof(special));
			__builtin_memcpy(&id, payload + lengths[0] + lengths[1], sizeof(id));
			__builtin_memcpy(&addr, payload + lengths[0] + lengths[1] + lengths[2], sizeof(addr));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2] + lengths[3], sizeof(res));
			fprintf(out, "quotactl(cmd=%u, special=0x%llx, id=%u, addr=0x%llx, res=%lld)", cmd, special, id, addr, res);
		} else if(hdr->type == NODE_SYSCALL_PAUSE && hdr->nargs == 1) {
			long long res;
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, "pause(res=%lld)", res);
		} else if(hdr->type == NODE_SYSCALL_SCHED_SETPARAM && hdr->nargs == 3) {
			long long pid;
			unsigned long long param;
			long long res;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&param, payload + lengths[0], sizeof(param));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "sched_setparam(pid=%lld, param=0x%llx, res=%lld)", pid, param, res);
		} else if(hdr->type == NODE_SYSCALL_SCHED_GETPARAM && hdr->nargs == 3) {
			long long pid;
			unsigned long long param;
			long long res;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&param, payload + lengths[0], sizeof(param));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "sched_getparam(pid=%lld, param=0x%llx, res=%lld)", pid, param, res);
		} else if(hdr->type == NODE_SYSCALL_SCHED_SETSCHEDULER && hdr->nargs == 4) {
			long long pid;
			unsigned int policy;
			unsigned long long param;
			long long res;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&policy, payload + lengths[0], sizeof(policy));
			__builtin_memcpy(&param, payload + lengths[0] + lengths[1], sizeof(param));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out,
				"sched_setscheduler(pid=%lld, policy=%u, param=0x%llx, res=%lld)",
				pid,
				policy,
				param,
				res);
		} else if(hdr->type == NODE_SYSCALL_SCHED_GETSCHEDULER && hdr->nargs == 2) {
			long long pid, policy;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&policy, payload + lengths[0], sizeof(policy));
			fprintf(out, "sched_getscheduler(pid=%lld, policy=%lld)", pid, policy);
		} else if(hdr->type == NODE_SYSCALL_SCHED_GET_PRIORITY_MAX && hdr->nargs == 2) {
			unsigned int policy;
			long long max_prio;
			__builtin_memcpy(&policy, payload, sizeof(policy));
			__builtin_memcpy(&max_prio, payload + lengths[0], sizeof(max_prio));
			fprintf(out, "sched_get_priority_max(policy=%u, max_prio=%lld)", policy, max_prio);
		} else if(hdr->type == NODE_SYSCALL_GETITIMER && hdr->nargs == 3) {
			unsigned int which;
			unsigned long long curr;
			long long res;
			__builtin_memcpy(&which, payload, sizeof(which));
			__builtin_memcpy(&curr, payload + lengths[0], sizeof(curr));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "getitimer(which=%u, curr=0x%llx, res=%lld)", which, curr, res);
		} else if(hdr->type == NODE_SYSCALL_SETITIMER && hdr->nargs == 4) {
			unsigned int which;
			unsigned long long next, prev;
			long long res;
			__builtin_memcpy(&which, payload, sizeof(which));
			__builtin_memcpy(&next, payload + lengths[0], sizeof(next));
			__builtin_memcpy(&prev, payload + lengths[0] + lengths[1], sizeof(prev));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1] + lengths[2], sizeof(res));
			fprintf(out, "setitimer(which=%u, next=0x%llx, prev=0x%llx, res=%lld)", which, next, prev, res);
		} else if(hdr->type == NODE_SYSCALL_ALARM && hdr->nargs == 2) {
			unsigned int sec;
			long long remain;
			__builtin_memcpy(&sec, payload, sizeof(sec));
			__builtin_memcpy(&remain, payload + lengths[0], sizeof(remain));
			fprintf(out, "alarm(sec=%u, remain=%lld)", sec, remain);
		} else if(hdr->type == NODE_SYSCALL_SCHED_GET_PRIORITY_MIN && hdr->nargs == 2) {
			unsigned int policy;
			long long min_prio;
			__builtin_memcpy(&policy, payload, sizeof(policy));
			__builtin_memcpy(&min_prio, payload + lengths[0], sizeof(min_prio));
			fprintf(out, "sched_get_priority_min(policy=%u, min_prio=%lld)", policy, min_prio);
		} else if(hdr->type == NODE_SYSCALL_SCHED_RR_GET_INTERVAL && hdr->nargs == 3) {
			long long pid, res;
			unsigned long long tp;
			__builtin_memcpy(&pid, payload, sizeof(pid));
			__builtin_memcpy(&tp, payload + lengths[0], sizeof(tp));
			__builtin_memcpy(&res, payload + lengths[0] + lengths[1], sizeof(res));
			fprintf(out, "sched_rr_get_interval(pid=%lld, tp=0x%llx, res=%lld)", pid, tp, res);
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
		} else if((hdr->type == NODE_SYSCALL_UNLINK_2 || hdr->type == NODE_SYSCALL_UNLINK) && hdr->nargs == 2) {
			long long res;
			const unsigned char *path = payload + lengths[0];
			__builtin_memcpy(&res, payload, sizeof(res));
			fprintf(out, "unlink(res=%lld, path=", res);
			nod_write_data_encoded(out, path, lengths[1], 0);
			fputc(')', out);
		} else if((hdr->type == NODE_SYSCALL_UNLINKAT_2 || hdr->type == NODE_SYSCALL_UNLINKAT) && hdr->nargs == 4) {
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
	} else if((hdr->type == NODE_SYSCALL_CLONE_11 ||
		   hdr->type == NODE_SYSCALL_CLONE_20 ||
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
			hdr->type == NODE_SYSCALL_CLONE_11   ? "clone"
			: hdr->type == NODE_SYSCALL_CLONE_20 ? "clone"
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
			fprintf(out, "%s(ID=%u)", nod_user_event_name(hdr->type), hdr->type);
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
