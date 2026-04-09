// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "threadiso_poc.skel.h"
#include "../common/threadiso_poc_defs.h"

static volatile sig_atomic_t g_stop;

struct threadiso_runtime {
	unsigned int expect_tid;
	unsigned int seen;
};

static void handle_signal(int signo)
{
	(void)signo;
	g_stop = 1;
}

static int on_ring_event(void *ctx, void *data, size_t data_sz)
{
	struct threadiso_runtime *rt = ctx;
	const struct threadiso_poc_event *evt = data;

	if(data_sz < sizeof(*evt)) {
		return 0;
	}

	if(evt->magic != THREADISO_POC_MAGIC) {
		return 0;
	}

	rt->seen += 1;
	printf("threadiso_poc event[%u]: tid=%u pid=%u ts=%llu\n",
	       rt->seen,
	       evt->tid,
	       evt->pid,
	       (unsigned long long)evt->ts_ns);

	if(evt->tid != rt->expect_tid) {
		fprintf(stderr,
			"unexpected tid in event: got=%u expect=%u\n",
			evt->tid,
			rt->expect_tid);
		return -1;
	}

	return 0;
}

static int parse_duration_sec(int argc, char **argv, unsigned int *duration_sec)
{
	if(argc < 2) {
		return 0;
	}

	if(strcmp(argv[1], "--duration-sec") == 0) {
		char *end = NULL;
		unsigned long val;

		if(argc < 3) {
			fprintf(stderr, "missing value for --duration-sec\n");
			return -1;
		}
		errno = 0;
		val = strtoul(argv[2], &end, 10);
		if(errno != 0 || end == argv[2] || *end != '\0' || val == 0) {
			fprintf(stderr, "invalid --duration-sec value: %s\n", argv[2]);
			return -1;
		}
		*duration_sec = (unsigned int)val;
		return 0;
	}

	fprintf(stderr, "unknown argument: %s\n", argv[1]);
	return -1;
}

int main(int argc, char **argv)
{
	struct threadiso_poc_bpf *skel = NULL;
	struct ring_buffer *rb = NULL;
	struct threadiso_runtime rt = {};
	unsigned int duration_sec = 3;
	unsigned int tid;
	int outer_fd = -1;
	int inner_ring_fd = -1;
	int err = 0;
	unsigned int rounds;
	unsigned int key;

	if(parse_duration_sec(argc, argv, &duration_sec) != 0) {
		return 2;
	}

	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	skel = threadiso_poc_bpf__open();
	if(!skel) {
		fprintf(stderr, "failed to open threadiso_poc skeleton\n");
		return 1;
	}

	err = threadiso_poc_bpf__load(skel);
	if(err) {
		fprintf(stderr, "failed to load threadiso_poc skeleton: %d\n", err);
		goto cleanup;
	}

	err = threadiso_poc_bpf__attach(skel);
	if(err) {
		fprintf(stderr, "failed to attach threadiso_poc skeleton: %d\n", err);
		goto cleanup;
	}

	outer_fd = bpf_map__fd(skel->maps.thread_rings);
	if(outer_fd < 0) {
		fprintf(stderr, "failed to get outer map fd\n");
		err = -1;
		goto cleanup;
	}

	inner_ring_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "threadiso_inner", 0, 0, 1 << 16, NULL);
	if(inner_ring_fd < 0) {
		fprintf(stderr,
			"failed to create inner ringbuf map: %s\n",
			strerror(errno));
		err = -1;
		goto cleanup;
	}

	tid = (unsigned int)syscall(SYS_gettid);
	key = tid;
	if(bpf_map_update_elem(outer_fd, &key, &inner_ring_fd, BPF_ANY) != 0) {
		fprintf(stderr,
			"failed to bind tid %u to inner ring map: %s\n",
			tid,
			strerror(errno));
		err = -1;
		goto cleanup;
	}

	rt.expect_tid = tid;
	rb = ring_buffer__new(inner_ring_fd, on_ring_event, &rt, NULL);
	if(!rb) {
		fprintf(stderr, "failed to create ring buffer reader: %s\n", strerror(errno));
		err = -1;
		goto cleanup;
	}

	printf("threadiso_poc started: tid=%u duration=%us\n", tid, duration_sec);

	rounds = duration_sec * 20;
	for(unsigned int i = 0; i < rounds && !g_stop; ++i) {
		(void)syscall(SYS_getpid);
		err = ring_buffer__poll(rb, 50);
		if(err == -EINTR) {
			err = 0;
			break;
		}
		if(err < 0) {
			fprintf(stderr, "ring buffer poll failed: %d\n", err);
			goto cleanup;
		}
	}

	if(rt.seen == 0) {
		fprintf(stderr, "no events received via inner ringbuf map\n");
		err = -1;
		goto cleanup;
	}

	printf("threadiso_poc success: received %u events from dedicated inner ring\n", rt.seen);
	err = 0;

cleanup:
	if(outer_fd >= 0 && rt.expect_tid != 0) {
		unsigned int del_key = rt.expect_tid;
		(void)bpf_map_delete_elem(outer_fd, &del_key);
	}
	ring_buffer__free(rb);
	if(inner_ring_fd >= 0) {
		close(inner_ring_fd);
	}
	threadiso_poc_bpf__destroy(skel);
	return err == 0 ? 0 : 1;
}
