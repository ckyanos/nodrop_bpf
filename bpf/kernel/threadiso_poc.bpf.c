// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "../common/threadiso_poc_defs.h"

struct threadiso_inner_ring {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, 16384);
	__type(key, unsigned int);
	__array(values, struct threadiso_inner_ring);
} thread_rings SEC(".maps");

SEC("tp/syscalls/sys_enter_getpid")
int handle_sys_enter_getpid(void *ctx)
{
	unsigned long long pid_tgid = bpf_get_current_pid_tgid();
	unsigned int tid = (unsigned int)pid_tgid;
	void *ring;
	struct threadiso_poc_event evt = {};

	(void)ctx;

	ring = bpf_map_lookup_elem(&thread_rings, &tid);
	if(!ring) {
		return 0;
	}

	evt.ts_ns = bpf_ktime_get_ns();
	evt.tid = tid;
	evt.pid = (unsigned int)(pid_tgid >> 32);
	evt.magic = THREADISO_POC_MAGIC;

	bpf_ringbuf_output(ring, &evt, sizeof(evt), 0);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
