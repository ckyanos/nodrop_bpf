#ifndef NODROP_BPF_COOP_SELF_CONSUME_H_
#define NODROP_BPF_COOP_SELF_CONSUME_H_

#include <stdint.h>
#include <stdio.h>

#include "monitor_compat.h"

struct nod_coop_consumer {
	int outer_map_fd;
	int inner_ring_fd;
	void *rb;
	uint32_t tid;
	FILE *out;
	enum nod_monitor_output_format format;
};

int nod_coop_consumer_open(struct nod_coop_consumer *consumer,
			   const char *thread_rings_pin_path,
			   FILE *out,
			   enum nod_monitor_output_format format);

int nod_coop_consumer_poll(struct nod_coop_consumer *consumer, int timeout_ms);

void nod_coop_consumer_close(struct nod_coop_consumer *consumer);

#endif
