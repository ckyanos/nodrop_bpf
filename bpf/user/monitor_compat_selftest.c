// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "monitor_compat.h"
#include "../common/shared_defs.h"

static size_t write_u32(unsigned char *buf, size_t off, unsigned int v)
{
	memcpy(buf + off, &v, sizeof(v));
	return off + sizeof(v);
}

static size_t write_u64(unsigned char *buf, size_t off, unsigned long long v)
{
	memcpy(buf + off, &v, sizeof(v));
	return off + sizeof(v);
}

static size_t write_s64(unsigned char *buf, size_t off, long long v)
{
	memcpy(buf + off, &v, sizeof(v));
	return off + sizeof(v);
}

static size_t build_openat_event(unsigned char *out, size_t cap)
{
	struct nod_event_hdr *hdr = (struct nod_event_hdr *)out;
	unsigned short *lens;
	unsigned char *payload;
	size_t off;
	long long fd = 3;
	long long dirfd = NOD_AT_FDCWD;
	const char name[] = "/tmp/demo.txt";
	unsigned int flags = NOD_O_CREAT | NOD_O_WRONLY;
	unsigned int mode = 0644;
	unsigned int dev = 0;
	size_t total;

	if(cap < sizeof(*hdr) + 6 * sizeof(unsigned short) + 64) {
		return 0;
	}

	memset(out, 0, cap);
	hdr->type = NODE_SYSCALL_OPENAT_2;
	hdr->pid = 1234;
	hdr->cpuid = 0;
	hdr->nargs = 6;
	hdr->magic = NOD_EVENT_HDR_MAGIC;

	lens = (unsigned short *)(out + sizeof(*hdr));
	lens[0] = sizeof(fd);
	lens[1] = sizeof(dirfd);
	lens[2] = sizeof(name);
	lens[3] = sizeof(flags);
	lens[4] = sizeof(mode);
	lens[5] = sizeof(dev);

	payload = out + sizeof(*hdr) + 6 * sizeof(unsigned short);
	off = 0;
	off = write_s64(payload, off, fd);
	off = write_s64(payload, off, dirfd);
	memcpy(payload + off, name, sizeof(name));
	off += sizeof(name);
	off = write_u32(payload, off, flags);
	off = write_u32(payload, off, mode);
	off = write_u32(payload, off, dev);

	total = sizeof(*hdr) + 6 * sizeof(unsigned short) + off;
	hdr->len = (unsigned int)total;
	return total;
}

static size_t build_open_event(unsigned char *out, size_t cap)
{
	struct nod_event_hdr *hdr = (struct nod_event_hdr *)out;
	unsigned short *lens;
	unsigned char *payload;
	size_t off;
	long long fd = 5;
	const char name[] = "/tmp/legacy.txt";
	unsigned int flags = NOD_O_CREAT | NOD_O_RDWR;
	unsigned int mode = 0600;
	unsigned int dev = 0;
	size_t total;

	if(cap < sizeof(*hdr) + 5 * sizeof(unsigned short) + 96) {
		return 0;
	}

	memset(out, 0, cap);
	hdr->type = NODE_SYSCALL_OPEN;
	hdr->pid = 1234;
	hdr->cpuid = 0;
	hdr->nargs = 5;
	hdr->magic = NOD_EVENT_HDR_MAGIC;

	lens = (unsigned short *)(out + sizeof(*hdr));
	lens[0] = sizeof(fd);
	lens[1] = sizeof(name) - 1;
	lens[2] = sizeof(flags);
	lens[3] = sizeof(mode);
	lens[4] = sizeof(dev);

	payload = out + sizeof(*hdr) + 5 * sizeof(unsigned short);
	off = 0;
	off = write_s64(payload, off, fd);
	memcpy(payload + off, name, sizeof(name) - 1);
	off += sizeof(name) - 1;
	off = write_u32(payload, off, flags);
	off = write_u32(payload, off, mode);
	off = write_u32(payload, off, dev);

	total = sizeof(*hdr) + 5 * sizeof(unsigned short) + off;
	hdr->len = (unsigned int)total;
	return total;
}

static size_t build_readv_event(unsigned char *out, size_t cap)
{
	struct nod_event_hdr *hdr = (struct nod_event_hdr *)out;
	unsigned short *lens;
	unsigned char *payload;
	size_t off;
	long long fd = 8;
	long long res = 5;
	unsigned int size = 5;
	const char data[] = "hello";
	size_t total;

	if(cap < sizeof(*hdr) + 4 * sizeof(unsigned short) + 64) {
		return 0;
	}

	memset(out, 0, cap);
	hdr->type = NODE_SYSCALL_READV;
	hdr->pid = 1234;
	hdr->cpuid = 0;
	hdr->nargs = 4;
	hdr->magic = NOD_EVENT_HDR_MAGIC;

	lens = (unsigned short *)(out + sizeof(*hdr));
	lens[0] = sizeof(fd);
	lens[1] = sizeof(res);
	lens[2] = sizeof(size);
	lens[3] = sizeof(data) - 1;

	payload = out + sizeof(*hdr) + 4 * sizeof(unsigned short);
	off = 0;
	off = write_s64(payload, off, fd);
	off = write_s64(payload, off, res);
	off = write_u32(payload, off, size);
	memcpy(payload + off, data, sizeof(data) - 1);
	off += sizeof(data) - 1;

	total = sizeof(*hdr) + 4 * sizeof(unsigned short) + off;
	hdr->len = (unsigned int)total;
	return total;
}

static size_t build_preadv_event(unsigned char *out, size_t cap)
{
	struct nod_event_hdr *hdr = (struct nod_event_hdr *)out;
	unsigned short *lens;
	unsigned char *payload;
	size_t off;
	long long fd = 9;
	unsigned long long pos = 32;
	long long res = 5;
	unsigned int size = 5;
	const char data[] = "world";
	size_t total;

	if(cap < sizeof(*hdr) + 5 * sizeof(unsigned short) + 80) {
		return 0;
	}

	memset(out, 0, cap);
	hdr->type = NODE_SYSCALL_PREADV;
	hdr->pid = 1234;
	hdr->cpuid = 0;
	hdr->nargs = 5;
	hdr->magic = NOD_EVENT_HDR_MAGIC;

	lens = (unsigned short *)(out + sizeof(*hdr));
	lens[0] = sizeof(fd);
	lens[1] = sizeof(pos);
	lens[2] = sizeof(res);
	lens[3] = sizeof(size);
	lens[4] = sizeof(data) - 1;

	payload = out + sizeof(*hdr) + 5 * sizeof(unsigned short);
	off = 0;
	off = write_s64(payload, off, fd);
	off = write_u64(payload, off, pos);
	off = write_s64(payload, off, res);
	off = write_u32(payload, off, size);
	memcpy(payload + off, data, sizeof(data) - 1);
	off += sizeof(data) - 1;

	total = sizeof(*hdr) + 5 * sizeof(unsigned short) + off;
	hdr->len = (unsigned int)total;
	return total;
}

static size_t build_exit_event(unsigned char *out, size_t cap)
{
	struct nod_event_hdr *hdr = (struct nod_event_hdr *)out;
	unsigned short *lens;
	unsigned char *payload;
	size_t off = 0;
	unsigned int code = 0;
	size_t total;

	if(cap < sizeof(*hdr) + sizeof(unsigned short) + sizeof(code)) {
		return 0;
	}

	memset(out, 0, cap);
	hdr->type = NODE_SYSCALL_EXIT;
	hdr->pid = 1234;
	hdr->cpuid = 0;
	hdr->nargs = 1;
	hdr->magic = NOD_EVENT_HDR_MAGIC;

	lens = (unsigned short *)(out + sizeof(*hdr));
	lens[0] = sizeof(code);

	payload = out + sizeof(*hdr) + sizeof(unsigned short);
	off = write_u32(payload, off, code);

	total = sizeof(*hdr) + sizeof(unsigned short) + off;
	hdr->len = (unsigned int)total;
	return total;
}

static size_t build_sendto_event(unsigned char *out, size_t cap)
{
	struct nod_event_hdr *hdr = (struct nod_event_hdr *)out;
	unsigned short *lens;
	unsigned char *payload;
	size_t off = 0;
	long long fd = 7;
	unsigned int size = 5;
	struct {
		uint16_t family;
		uint16_t port_be;
		uint32_t v4_addr_be;
		unsigned char v6_addr[16];
		char unix_path[48];
	} addr = {0};
	long long res = 5;
	const char data[] = "hello";
	size_t total;

	if(cap < sizeof(*hdr) + 5 * sizeof(unsigned short) + 256) {
		return 0;
	}

	memset(out, 0, cap);
	hdr->type = NODE_SOCKET_SENDTO;
	hdr->pid = 1234;
	hdr->cpuid = 1;
	hdr->nargs = 5;
	hdr->magic = NOD_EVENT_HDR_MAGIC;

	addr.family = 2;
	addr.port_be = htons(8080);
	addr.v4_addr_be = htonl(0x7f000001);

	lens = (unsigned short *)(out + sizeof(*hdr));
	lens[0] = sizeof(fd);
	lens[1] = sizeof(size);
	lens[2] = sizeof(addr);
	lens[3] = sizeof(res);
	lens[4] = sizeof(data) - 1;

	payload = out + sizeof(*hdr) + 5 * sizeof(unsigned short);
	off = write_s64(payload, off, fd);
	off = write_u32(payload, off, size);
	memcpy(payload + off, &addr, sizeof(addr));
	off += sizeof(addr);
	off = write_s64(payload, off, res);
	memcpy(payload + off, data, sizeof(data) - 1);
	off += sizeof(data) - 1;

	total = sizeof(*hdr) + 5 * sizeof(unsigned short) + off;
	hdr->len = (unsigned int)total;
	return total;
}

int main(void)
{
	unsigned char buf[512];
	size_t len;

	len = build_openat_event(buf, sizeof(buf));
	if(!len) {
		fprintf(stderr, "build_openat_event failed\n");
		return 1;
	}
	nod_monitor_compat_print_event(stdout, buf, len);

	len = build_open_event(buf, sizeof(buf));
	if(!len) {
		fprintf(stderr, "build_open_event failed\n");
		return 1;
	}
	nod_monitor_compat_print_event(stdout, buf, len);

	len = build_readv_event(buf, sizeof(buf));
	if(!len) {
		fprintf(stderr, "build_readv_event failed\n");
		return 1;
	}
	nod_monitor_compat_print_event(stdout, buf, len);

	len = build_preadv_event(buf, sizeof(buf));
	if(!len) {
		fprintf(stderr, "build_preadv_event failed\n");
		return 1;
	}
	nod_monitor_compat_print_event(stdout, buf, len);

	len = build_sendto_event(buf, sizeof(buf));
	if(!len) {
		fprintf(stderr, "build_sendto_event failed\n");
		return 1;
	}
	nod_monitor_compat_print_event(stdout, buf, len);

	len = build_exit_event(buf, sizeof(buf));
	if(!len) {
		fprintf(stderr, "build_exit_event failed\n");
		return 1;
	}
	nod_monitor_compat_print_event(stdout, buf, len);

	return 0;
}
