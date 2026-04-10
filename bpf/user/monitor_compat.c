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
