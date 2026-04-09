// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "coop_self_consume.h"
#include "../common/shared_defs.h"

static int handle_coop_event(void *ctx, void *data, size_t data_sz)
{
	struct nod_coop_consumer *consumer = ctx;
	FILE *out = stdout;

	if(consumer && consumer->out) {
		out = consumer->out;
	}
	return nod_monitor_compat_print_event_ex(
		out,
		data,
		data_sz,
		consumer ? consumer->format : NOD_MONITOR_FMT_TEXT);
}

int nod_coop_consumer_open(struct nod_coop_consumer *consumer,
			   const char *thread_rings_pin_path,
			   FILE *out,
			   enum nod_monitor_output_format format)
{
	uint32_t tid;
	int outer_fd;
	int inner_fd;
	struct ring_buffer *rb;

	if(!consumer || !thread_rings_pin_path || thread_rings_pin_path[0] == '\0') {
		return -1;
	}

	memset(consumer, 0, sizeof(*consumer));
	consumer->outer_map_fd = -1;
	consumer->inner_ring_fd = -1;
	consumer->out = out ? out : stdout;
	consumer->format = format;

	outer_fd = bpf_obj_get(thread_rings_pin_path);
	if(outer_fd < 0) {
		return -1;
	}

	inner_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF,
				  "nod_coop_ring",
				  0,
				  0,
				  NOD_BPF_THREAD_RINGBUF_BYTES,
				  NULL);
	if(inner_fd < 0) {
		close(outer_fd);
		return -1;
	}

	tid = (uint32_t)syscall(SYS_gettid);
	if(bpf_map_update_elem(outer_fd, &tid, &inner_fd, BPF_ANY) != 0) {
		close(inner_fd);
		close(outer_fd);
		return -1;
	}

	rb = ring_buffer__new(inner_fd, handle_coop_event, consumer, NULL);
	if(!rb) {
		(void)bpf_map_delete_elem(outer_fd, &tid);
		close(inner_fd);
		close(outer_fd);
		return -1;
	}

	consumer->outer_map_fd = outer_fd;
	consumer->inner_ring_fd = inner_fd;
	consumer->rb = rb;
	consumer->tid = tid;
	return 0;
}

int nod_coop_consumer_poll(struct nod_coop_consumer *consumer, int timeout_ms)
{
	int err;

	if(!consumer || !consumer->rb) {
		return -1;
	}
	err = ring_buffer__poll((struct ring_buffer *)consumer->rb, timeout_ms);
	if(err == -EINTR) {
		return 0;
	}
	return err;
}

void nod_coop_consumer_close(struct nod_coop_consumer *consumer)
{
	if(!consumer) {
		return;
	}

	if(consumer->outer_map_fd >= 0 && consumer->tid != 0) {
		(void)bpf_map_delete_elem(consumer->outer_map_fd, &consumer->tid);
	}
	if(consumer->rb) {
		ring_buffer__free((struct ring_buffer *)consumer->rb);
	}
	if(consumer->inner_ring_fd >= 0) {
		close(consumer->inner_ring_fd);
	}
	if(consumer->outer_map_fd >= 0) {
		close(consumer->outer_map_fd);
	}

	consumer->outer_map_fd = -1;
	consumer->inner_ring_fd = -1;
	consumer->rb = NULL;
	consumer->tid = 0;
}
