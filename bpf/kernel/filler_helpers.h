#ifndef NODROP_BPF_FILLER_HELPERS_H_
#define NODROP_BPF_FILLER_HELPERS_H_

#include "helpers.h"
#include "event_abi.h"
#include "types.h"
#include "hybrid_kfunc.h"

struct nod_bpf_event_builder {
	struct nod_event_hdr *hdr;
	unsigned short *lengths;
	unsigned char *payload;
	unsigned int payload_off;
	unsigned int curarg;
	unsigned int nargs;
	unsigned int capacity;
};

#define NOD_BPF_BUILDER_MAX_PAYLOAD \
	(NOD_BPF_MAX_EVENT_SIZE - sizeof(struct nod_event_hdr) - \
	 NOD_BPF_MAX_EVENT_PARAMS * sizeof(unsigned short))

static __always_inline void nod_bpf_zero_lengths(unsigned short *lengths)
{
#pragma unroll
	for(int i = 0; i < NOD_BPF_MAX_EVENT_PARAMS; ++i) {
		lengths[i] = 0;
	}
}

static __always_inline void nod_bpf_fill_header(struct nod_event_hdr *hdr, unsigned short type)
{
	hdr->ts = bpf_ktime_get_ns();
	hdr->pid = nod_bpf_tid();
	hdr->cpuid = bpf_get_smp_processor_id();
	hdr->type = type;
	hdr->len = 0;
	hdr->nargs = 0;
	hdr->magic = NOD_EVENT_HDR_MAGIC;
}

static __always_inline int nod_bpf_builder_init(struct nod_bpf_event_builder *builder,
						struct nod_bpf_scratch *scratch,
						unsigned short event_type)
{
	unsigned int nargs = nod_bpf_event_nparams(event_type);
	unsigned int header_size = sizeof(struct nod_event_hdr) + nargs * sizeof(unsigned short);

	if(!nargs || header_size >= NOD_BPF_MAX_EVENT_SIZE) {
		return -1;
	}

	builder->hdr = (struct nod_event_hdr *)scratch->data;
	builder->lengths = (unsigned short *)(scratch->data + sizeof(struct nod_event_hdr));
	builder->payload = scratch->data + header_size;
	builder->payload_off = 0;
	builder->curarg = 0;
	builder->nargs = nargs;
	builder->capacity = NOD_BPF_MAX_EVENT_SIZE - header_size;

	nod_bpf_zero_lengths(builder->lengths);
	nod_bpf_fill_header(builder->hdr, event_type);
	return 0;
}

static __always_inline int nod_bpf_builder_push_u16(struct nod_bpf_event_builder *builder,
					       unsigned short value)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}

	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   builder->capacity - off < sizeof(value) ||
	   NOD_BPF_BUILDER_MAX_PAYLOAD - off < sizeof(value)) {
		return -1;
	}

	*(unsigned short *)(builder->payload + off) = value;
	builder->lengths[idx] = sizeof(value);
	builder->payload_off = off + sizeof(value);
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_builder_push_u32(struct nod_bpf_event_builder *builder,
					       unsigned int value)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}

	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   builder->capacity - off < sizeof(value) ||
	   NOD_BPF_BUILDER_MAX_PAYLOAD - off < sizeof(value)) {
		return -1;
	}

	*(unsigned int *)(builder->payload + off) = value;
	builder->lengths[idx] = sizeof(value);
	builder->payload_off = off + sizeof(value);
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_builder_push_s32(struct nod_bpf_event_builder *builder,
					       int value)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}

	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   builder->capacity - off < sizeof(value) ||
	   NOD_BPF_BUILDER_MAX_PAYLOAD - off < sizeof(value)) {
		return -1;
	}

	*(int *)(builder->payload + off) = value;
	builder->lengths[idx] = sizeof(value);
	builder->payload_off = off + sizeof(value);
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_builder_push_u64(struct nod_bpf_event_builder *builder,
					       unsigned long long value)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}

	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   builder->capacity - off < sizeof(value) ||
	   NOD_BPF_BUILDER_MAX_PAYLOAD - off < sizeof(value)) {
		return -1;
	}

	*(unsigned long long *)(builder->payload + off) = value;
	builder->lengths[idx] = sizeof(value);
	builder->payload_off = off + sizeof(value);
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_builder_push_s64(struct nod_bpf_event_builder *builder,
					       long long value)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}

	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   builder->capacity - off < sizeof(value) ||
	   NOD_BPF_BUILDER_MAX_PAYLOAD - off < sizeof(value)) {
		return -1;
	}

	*(long long *)(builder->payload + off) = value;
	builder->lengths[idx] = sizeof(value);
	builder->payload_off = off + sizeof(value);
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_builder_push_user_str(struct nod_bpf_event_builder *builder,
						    const char *ptr)
{
	long copied;
	unsigned int stored_len;
	unsigned int off;
	unsigned int max_copy;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}

	off = builder->payload_off;
	if(off >= builder->capacity || off >= NOD_BPF_BUILDER_MAX_PAYLOAD) {
		return -1;
	}

	max_copy = builder->capacity - off;
	if(max_copy > NOD_BPF_BUILDER_MAX_PAYLOAD - off) {
		max_copy = NOD_BPF_BUILDER_MAX_PAYLOAD - off;
	}
	if(max_copy > NOD_BPF_MAX_PATH) {
		max_copy = NOD_BPF_MAX_PATH;
	}

	copied = bpf_probe_read_user_str(builder->payload + off,
					 max_copy,
					 ptr);
	if(copied < 0) {
		static const char invalid[] = "(INVAL)";
		unsigned int invalid_len = sizeof(invalid) - 1;

		if(off > builder->capacity ||
		   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
		   builder->capacity - off < invalid_len ||
		   NOD_BPF_BUILDER_MAX_PAYLOAD - off < invalid_len) {
			return -1;
		}

#pragma unroll
		for(int i = 0; i < (int)sizeof(invalid); ++i) {
			builder->payload[off + i] = invalid[i];
		}
		idx = builder->curarg;
		if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
			return -1;
		}
		builder->lengths[idx] = invalid_len;
		builder->payload_off = off + invalid_len;
		builder->curarg = idx + 1;
		return 0;
	}

	stored_len = (unsigned int)copied;
	if(stored_len > 0) {
		stored_len--;
	}
	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	builder->lengths[idx] = (unsigned short)stored_len;
	builder->payload_off = off + stored_len;
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_builder_push_user_mem(struct nod_bpf_event_builder *builder,
						    const void *ptr,
						    unsigned int len)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}

	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   builder->capacity - off < len ||
	   NOD_BPF_BUILDER_MAX_PAYLOAD - off < len) {
		return -1;
	}

	if(len && bpf_probe_read_user(builder->payload + off, len, ptr) < 0) {
		return -1;
	}

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	builder->lengths[idx] = (unsigned short)len;
	builder->payload_off = off + len;
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_builder_push_mem(struct nod_bpf_event_builder *builder,
					       const void *ptr,
					       unsigned int len)
{
	unsigned int off;
	unsigned int idx;

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}

	off = builder->payload_off;
	if(off > builder->capacity ||
	   off > NOD_BPF_BUILDER_MAX_PAYLOAD ||
	   builder->capacity - off < len ||
	   NOD_BPF_BUILDER_MAX_PAYLOAD - off < len) {
		return -1;
	}

	if(len > NOD_BPF_NET_ADDR_MAX) {
		return -1;
	}

	if(len && bpf_probe_read_kernel(builder->payload + off, len, ptr) < 0) {
		return -1;
	}

	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	builder->lengths[idx] = (unsigned short)len;
	builder->payload_off = off + len;
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline void nod_bpf_count_seen(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		__sync_fetch_and_add(&stats->seen, 1);
	}
}

static __always_inline void nod_bpf_count_emitted(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		__sync_fetch_and_add(&stats->emitted, 1);
	}
}

static __always_inline void nod_bpf_count_dropped(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		if(nod_bpf_hybrid_threadlet_full_enabled()) {
			__sync_fetch_and_sub(&stats->seen, 1);
			return;
		}
		__sync_fetch_and_add(&stats->dropped, 1);
		__sync_fetch_and_add(&stats->dropped_ring_full, 1);
		__sync_fetch_and_add(&stats->drop_build_fail, 1);
	}
}

static __always_inline void nod_bpf_count_dropped_submit_enospc(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		__sync_fetch_and_add(&stats->dropped, 1);
		__sync_fetch_and_add(&stats->dropped_ring_full, 1);
		__sync_fetch_and_add(&stats->drop_submit_enospc, 1);
	}
}

static __always_inline void nod_bpf_count_dropped_not_ready(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		__sync_fetch_and_add(&stats->dropped, 1);
		__sync_fetch_and_add(&stats->dropped_not_ready, 1);
		__sync_fetch_and_add(&stats->drop_submit_not_ready, 1);
	}
}

static __always_inline void nod_bpf_count_dropped_output_full(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		__sync_fetch_and_add(&stats->dropped, 1);
		__sync_fetch_and_add(&stats->dropped_ring_full, 1);
		__sync_fetch_and_add(&stats->drop_output_full, 1);
	}
}

static __always_inline void nod_bpf_count_skipped(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		if(nod_bpf_hybrid_threadlet_full_enabled()) {
			__sync_fetch_and_sub(&stats->seen, 1);
			return;
		}
		__sync_fetch_and_add(&stats->skipped, 1);
	}
}

static __always_inline void nod_bpf_count_fallback_exit_regs(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		__sync_fetch_and_add(&stats->fallback_exit_regs, 1);
	}
}

static __always_inline void nod_bpf_count_isolated(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		__sync_fetch_and_add(&stats->isolated, 1);
	}
}

static __always_inline unsigned int nod_bpf_builder_finalize(struct nod_bpf_event_builder *builder)
{
	unsigned int nargs = builder->nargs;
	unsigned int payload_off = builder->payload_off;
	unsigned int total = sizeof(struct nod_event_hdr) +
			     nargs * sizeof(unsigned short) +
			     payload_off;

	if(!nargs || nargs > NOD_BPF_MAX_EVENT_PARAMS ||
	   payload_off >= NOD_BPF_MAX_EVENT_SIZE ||
	   total >= NOD_BPF_MAX_EVENT_SIZE) {
		return 0;
	}
	total &= NOD_BPF_MAX_EVENT_SIZE - 1;

	builder->hdr->len = total;
	builder->hdr->nargs = nargs;
	return total;
}

enum nod_bpf_emit_result {
	NOD_BPF_EMIT_OK = 0,
	NOD_BPF_EMIT_DROPPED = 1,
	NOD_BPF_EMIT_ISOLATED = 2,
};

static __always_inline unsigned long long
nod_bpf_hybrid_submit_flags(const struct nod_event_hdr *hdr)
{
	if(!hdr) {
		return 0;
	}

	if(hdr->type == NODE_SYSCALL_EXIT || hdr->type == NODE_SYSCALL_EXIT_GROUP) {
		return NOD_BPF_THREADLET_SUBMIT_F_FROM_EXIT;
	}
	return 0;
}

static __always_inline enum nod_bpf_emit_result
nod_bpf_emit_hybrid_kfunc(void *data, unsigned int event_size)
{
#ifdef NOD_BPF_HAVE_HYBRID_KFUNC
	struct nod_event_hdr *hdr = data;
	unsigned long long flags;
	unsigned int submit_size;
	int rc;

	if(!nod_hybrid_bpf_submit) {
		nod_bpf_count_dropped_not_ready();
		return NOD_BPF_EMIT_DROPPED;
	}
	if(!event_size || event_size >= NOD_BPF_MAX_EVENT_SIZE) {
		nod_bpf_count_dropped();
		return NOD_BPF_EMIT_DROPPED;
	}
	submit_size = event_size & (NOD_BPF_MAX_EVENT_SIZE - 1);
	if(!submit_size) {
		nod_bpf_count_dropped();
		return NOD_BPF_EMIT_DROPPED;
	}

	flags = nod_bpf_hybrid_submit_flags(hdr);
	rc = nod_hybrid_bpf_submit(data, submit_size, flags);
	if(rc == 0) {
		nod_bpf_count_emitted();
		return NOD_BPF_EMIT_OK;
	}

	if(rc == -NOD_BPF_KFUNC_ENOSPC) {
		nod_bpf_count_dropped_submit_enospc();
	} else {
		nod_bpf_count_dropped_not_ready();
	}
	return NOD_BPF_EMIT_DROPPED;
#else
	(void)data;
	(void)event_size;
	nod_bpf_count_dropped_not_ready();
	return NOD_BPF_EMIT_DROPPED;
#endif
}

static __always_inline long nod_bpf_emit_on_bucket_channel(uint32_t channel,
							   void *data,
							   unsigned int event_size)
{
	switch(channel) {
	case 0:
		return bpf_ringbuf_output(&events, data, event_size, 0);
	case 1:
		return bpf_ringbuf_output(&events_1, data, event_size, 0);
	case 2:
		return bpf_ringbuf_output(&events_2, data, event_size, 0);
	case 3:
		return bpf_ringbuf_output(&events_3, data, event_size, 0);
	case 4:
		return bpf_ringbuf_output(&events_4, data, event_size, 0);
	case 5:
		return bpf_ringbuf_output(&events_5, data, event_size, 0);
	case 6:
		return bpf_ringbuf_output(&events_6, data, event_size, 0);
	case 7:
		return bpf_ringbuf_output(&events_7, data, event_size, 0);
	default:
		return bpf_ringbuf_output(&events, data, event_size, 0);
	}
}

static __always_inline enum nod_bpf_emit_result nod_bpf_emit_event_data(void *data,
									 unsigned int event_size)
{
	uint32_t tid = nod_bpf_tid();
	unsigned int emit_size;
	long rc;

	if(!event_size || event_size >= NOD_BPF_MAX_EVENT_SIZE) {
		nod_bpf_count_dropped();
		return NOD_BPF_EMIT_DROPPED;
	}
	emit_size = event_size & (NOD_BPF_MAX_EVENT_SIZE - 1);
	if(!emit_size) {
		nod_bpf_count_dropped();
		return NOD_BPF_EMIT_DROPPED;
	}

	if(nod_bpf_hybrid_threadlet_full_enabled()) {
		return nod_bpf_emit_hybrid_kfunc(data, emit_size);
	}

	if(nod_bpf_strict_thread_isolation_enabled()) {
		uint32_t *channel = bpf_map_lookup_elem(&tid_channel_map, &tid);
		struct nod_bpf_thread_state_info *state =
			bpf_map_lookup_elem(&thread_state_map, &tid);
		void *thread_ring = bpf_map_lookup_elem(&thread_rings, &tid);
		uint64_t now_ns = bpf_ktime_get_ns();

		if(!channel || !state || state->state != NOD_BPF_THREAD_STATE_ACTIVE || !thread_ring) {
			nod_bpf_count_dropped_not_ready();
			return NOD_BPF_EMIT_DROPPED;
		}
		state->last_seen_ts_ns = now_ns;
		rc = bpf_ringbuf_output(thread_ring, data, emit_size, 0);
	} else {
		uint32_t channel = nod_bpf_output_channel_for_tid(tid);

		rc = nod_bpf_emit_on_bucket_channel(channel, data, emit_size);
	}

	if(rc < 0) {
		nod_bpf_count_dropped_output_full();
		return NOD_BPF_EMIT_DROPPED;
	}
	nod_bpf_count_emitted();
	return NOD_BPF_EMIT_OK;
}

static __always_inline int nod_bpf_builder_emit(struct nod_bpf_event_builder *builder)
{
	unsigned int event_size = nod_bpf_builder_finalize(builder);
	unsigned int bounded_event_size;
	enum nod_bpf_emit_result emit_rc;

	if(!event_size || event_size >= NOD_BPF_MAX_EVENT_SIZE) {
		return -1;
	}
	bounded_event_size = event_size & (NOD_BPF_MAX_EVENT_SIZE - 1);
	if(!bounded_event_size) {
		return -1;
	}
	emit_rc = nod_bpf_emit_event_data(builder->hdr, bounded_event_size);
	if(emit_rc != NOD_BPF_EMIT_OK) {
		return -1;
	}
	return 0;
}

#endif
