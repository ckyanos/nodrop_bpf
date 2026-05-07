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
	unsigned short event_type;
	unsigned long long flags;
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

static __always_inline void nod_bpf_count_drop_build_fail_event(unsigned short event_type)
{
	uint32_t key = event_type;
	uint64_t *value;

	if(key >= NODE_EVENT_MAX) {
		return;
	}
	value = bpf_map_lookup_elem(&drop_build_fail_by_event, &key);
	if(value) {
		__sync_fetch_and_add(value, 1);
	}
}

static __always_inline int nod_bpf_builder_init(struct nod_bpf_event_builder *builder,
						struct nod_bpf_scratch *scratch,
						unsigned short event_type)
{
	unsigned int nargs = nod_bpf_event_nparams(event_type);

	if(!scratch || nargs > NOD_BPF_MAX_EVENT_PARAMS) {
		nod_bpf_count_drop_build_fail_event(event_type);
		return -1;
	}

	builder->hdr = 0;
	builder->lengths = 0;
	builder->payload = scratch->data;
	builder->payload_off = 0;
	builder->curarg = 0;
	builder->nargs = nargs;
	builder->capacity = NOD_BPF_MAX_PATH;
	builder->event_type = event_type;
	builder->flags = (event_type == NODE_SYSCALL_EXIT ||
			  event_type == NODE_SYSCALL_EXIT_GROUP) ?
		NOD_BPF_THREADLET_SUBMIT_F_FROM_EXIT : 0;

#ifdef NOD_BPF_HAVE_HYBRID_KFUNC
		if(!nod_bpf_event_begin || !nod_bpf_event_append_param ||
		   !nod_bpf_event_append_scalar ||
		   !nod_bpf_event_commit || !nod_bpf_event_abort) {
			nod_bpf_count_drop_build_fail_event(event_type);
			return -1;
		}
	if(nod_bpf_event_begin(event_type, builder->flags) != 0) {
		nod_bpf_count_drop_build_fail_event(event_type);
		return -1;
	}
	return 0;
#else
	return -1;
#endif
}

static __always_inline void nod_bpf_builder_abort(struct nod_bpf_event_builder *builder)
{
#ifdef NOD_BPF_HAVE_HYBRID_KFUNC
	if(nod_bpf_event_abort) {
		nod_bpf_event_abort(builder ? builder->event_type : 0);
	}
#else
	(void)builder;
#endif
}

static __always_inline unsigned short
nod_bpf_builder_current_param_type(struct nod_bpf_event_builder *builder)
{
	if(!builder || builder->curarg >= builder->nargs ||
	   builder->curarg >= NOD_BPF_MAX_EVENT_PARAMS) {
		return PT_NONE;
	}
	return nod_bpf_event_param_type(builder->event_type, builder->curarg);
}

static __always_inline int nod_bpf_builder_append(struct nod_bpf_event_builder *builder,
					     const void *data,
					     unsigned int len)
{
#ifdef NOD_BPF_HAVE_HYBRID_KFUNC
	unsigned int idx;
		int rc;

		if(!builder || !nod_bpf_event_append_param) {
			if(builder) {
				nod_bpf_count_drop_build_fail_event(builder->event_type);
			}
			return -1;
	}
	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		nod_bpf_count_drop_build_fail_event(builder->event_type);
		nod_bpf_builder_abort(builder);
		return -1;
	}
		idx &= (NOD_BPF_MAX_EVENT_PARAMS - 1);
		rc = nod_bpf_event_append_param((unsigned short)idx, PT_NONE, data, len);
	if(rc != 0) {
		nod_bpf_count_drop_build_fail_event(builder->event_type);
		nod_bpf_builder_abort(builder);
		return -1;
	}
	builder->curarg = idx + 1;
	return 0;
#else
	(void)builder;
	(void)data;
	(void)len;
	return -1;
#endif
}

static __noinline int nod_bpf_builder_push_scalar(struct nod_bpf_event_builder *builder,
						  long long value)
{
	unsigned int idx;
	int rc;

	if(!builder || !nod_bpf_event_append_scalar) {
		if(builder) {
			nod_bpf_count_drop_build_fail_event(builder->event_type);
		}
		return -1;
	}
	idx = builder->curarg;
	if(idx >= builder->nargs || idx >= NOD_BPF_MAX_EVENT_PARAMS) {
		nod_bpf_count_drop_build_fail_event(builder->event_type);
		nod_bpf_builder_abort(builder);
		return -1;
	}
	idx &= (NOD_BPF_MAX_EVENT_PARAMS - 1);
	rc = nod_bpf_event_append_scalar((unsigned short)idx, value);
	if(rc != 0) {
		nod_bpf_count_drop_build_fail_event(builder->event_type);
		nod_bpf_builder_abort(builder);
		return -1;
	}
	builder->curarg = idx + 1;
	return 0;
}

static __always_inline int nod_bpf_builder_push_u16(struct nod_bpf_event_builder *builder,
					       unsigned short value)
{
	return nod_bpf_builder_push_scalar(builder, value);
}

static __always_inline int nod_bpf_builder_push_u32(struct nod_bpf_event_builder *builder,
					       unsigned int value)
{
	return nod_bpf_builder_push_scalar(builder, value);
}

static __always_inline int nod_bpf_builder_push_s32(struct nod_bpf_event_builder *builder,
					       int value)
{
	return nod_bpf_builder_push_scalar(builder, value);
}

static __always_inline int nod_bpf_builder_push_u64(struct nod_bpf_event_builder *builder,
					       unsigned long long value)
{
	return nod_bpf_builder_push_scalar(builder, (long long)value);
}

static __always_inline int nod_bpf_builder_push_s64(struct nod_bpf_event_builder *builder,
					       long long value)
{
	return nod_bpf_builder_push_scalar(builder, value);
}

static __always_inline int nod_bpf_builder_push_user_str(struct nod_bpf_event_builder *builder,
						    const char *ptr)
{
	long copied;
	unsigned int stored_len;
	unsigned int max_copy;

	if(!builder || !builder->payload || builder->curarg >= builder->nargs ||
	   builder->curarg >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	max_copy = builder->capacity;
	if(max_copy > NOD_BPF_MAX_PATH) {
		max_copy = NOD_BPF_MAX_PATH;
	}

	copied = bpf_probe_read_user_str(builder->payload, max_copy, ptr);
	if(copied < 0) {
		static const char invalid[] = "(INVAL)";

#pragma unroll
		for(int i = 0; i < (int)sizeof(invalid); ++i) {
			builder->payload[i] = invalid[i];
		}
		return nod_bpf_builder_append(builder, builder->payload, sizeof(invalid));
	}

	if(copied <= 0) {
		stored_len = 0;
	} else if(copied > NOD_BPF_MAX_PATH) {
		stored_len = NOD_BPF_MAX_PATH;
	} else {
		stored_len = (unsigned int)copied;
	}
	if(stored_len > builder->capacity || stored_len > NOD_BPF_MAX_PATH) {
		return -1;
	}
	return nod_bpf_builder_append(builder, builder->payload, stored_len);
}

static __always_inline int nod_bpf_builder_push_user_mem(struct nod_bpf_event_builder *builder,
						    const void *ptr,
						    unsigned int len)
{
	if(!builder || !builder->payload || builder->curarg >= builder->nargs ||
	   builder->curarg >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	if(len > builder->capacity || len > NOD_BPF_MAX_PATH) {
		return -1;
	}

	if(len && bpf_probe_read_user(builder->payload, len, ptr) < 0) {
		return -1;
	}
	return nod_bpf_builder_append(builder, builder->payload, len);
}

static __always_inline int nod_bpf_builder_push_mem(struct nod_bpf_event_builder *builder,
					       const void *ptr,
					       unsigned int len)
{
	unsigned int bounded_len = len;

	if(!builder || !builder->payload || builder->curarg >= builder->nargs ||
	   builder->curarg >= NOD_BPF_MAX_EVENT_PARAMS) {
		return -1;
	}
	if(bounded_len > NOD_BPF_NET_ADDR_MAX) {
		bounded_len = NOD_BPF_NET_ADDR_MAX;
	}
	if(bounded_len > NOD_BPF_MAX_PATH) {
		bounded_len = NOD_BPF_MAX_PATH;
	}
	if(bounded_len > builder->capacity) {
		bounded_len = builder->capacity;
	}

	if(bounded_len && bpf_probe_read_kernel(builder->payload, bounded_len, ptr) < 0) {
		return -1;
	}
	return nod_bpf_builder_append(builder, builder->payload, bounded_len);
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
		__sync_fetch_and_add(&stats->skipped, 1);
		__sync_fetch_and_add(&stats->skip_filler_internal, 1);
	}
}

static __always_inline void nod_bpf_count_tail_call_miss(void)
{
	struct nod_bpf_stats *stats = nod_bpf_get_stats();

	if(stats) {
		__sync_fetch_and_add(&stats->skipped, 1);
		__sync_fetch_and_add(&stats->skip_tail_call_miss, 1);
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
	if(!builder || builder->curarg != builder->nargs) {
		return 0;
	}
	return 1;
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
	unsigned short *lengths;
	unsigned long long flags;
	unsigned int nargs;
	unsigned int payload_off;
	int rc;

		if(!nod_bpf_event_begin || !nod_bpf_event_append_param ||
		   !nod_bpf_event_commit || !nod_bpf_event_abort) {
		nod_bpf_count_dropped_not_ready();
		return NOD_BPF_EMIT_DROPPED;
	}
	if(!event_size || event_size >= NOD_BPF_MAX_EVENT_SIZE) {
		nod_bpf_count_dropped();
		return NOD_BPF_EMIT_DROPPED;
	}
	nargs = hdr->nargs;
	if(hdr->magic != NOD_EVENT_HDR_MAGIC ||
	   hdr->type >= NODE_EVENT_MAX ||
	   hdr->len != event_size ||
	   nargs > NOD_BPF_MAX_EVENT_PARAMS) {
		if(hdr->type < NODE_EVENT_MAX) {
			nod_bpf_count_drop_build_fail_event(hdr->type);
		}
		nod_bpf_count_dropped();
		return NOD_BPF_EMIT_DROPPED;
	}

	flags = nod_bpf_hybrid_submit_flags(hdr);
	rc = nod_bpf_event_begin(hdr->type, flags);
	if(rc != 0) {
		nod_bpf_count_dropped_not_ready();
		return NOD_BPF_EMIT_DROPPED;
	}

	lengths = (unsigned short *)((unsigned char *)data + sizeof(*hdr));
	payload_off = sizeof(*hdr) + nargs * sizeof(unsigned short);
#pragma unroll
	for(int i = 0; i < NOD_BPF_MAX_EVENT_PARAMS; ++i) {
		unsigned short len = 0;
		unsigned short param_type = PT_NONE;

		if(i >= nargs) {
			continue;
		}
		len = lengths[i];
		if(payload_off > event_size || event_size - payload_off < len) {
			nod_bpf_event_abort(hdr->type);
			nod_bpf_count_drop_build_fail_event(hdr->type);
			nod_bpf_count_dropped();
			return NOD_BPF_EMIT_DROPPED;
		}
		param_type = nod_bpf_event_param_type(hdr->type, i);
		rc = nod_bpf_event_append_param((unsigned short)i,
						param_type,
						(unsigned char *)data + payload_off,
						len);
		if(rc != 0) {
			nod_bpf_event_abort(hdr->type);
			if(rc == -NOD_BPF_KFUNC_ENOSPC) {
				nod_bpf_count_dropped_submit_enospc();
			} else {
				nod_bpf_count_dropped_not_ready();
			}
			return NOD_BPF_EMIT_DROPPED;
		}
		payload_off += len;
	}

	rc = nod_bpf_event_commit();
	if(rc == 0) {
		nod_bpf_count_emitted();
		return NOD_BPF_EMIT_OK;
	}
	nod_bpf_event_abort(hdr->type);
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

static __always_inline enum nod_bpf_emit_result nod_bpf_emit_event_data(void *data,
									 unsigned int event_size)
{
	unsigned int emit_size;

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

	nod_bpf_count_dropped_not_ready();
	return NOD_BPF_EMIT_DROPPED;
}

static __always_inline int nod_bpf_builder_emit(struct nod_bpf_event_builder *builder)
{
#ifdef NOD_BPF_HAVE_HYBRID_KFUNC
	int rc;

	if(!builder || !nod_bpf_event_commit ||
	   !nod_bpf_builder_finalize(builder)) {
		if(builder) {
			nod_bpf_count_drop_build_fail_event(builder->event_type);
		}
		nod_bpf_builder_abort(builder);
		return -1;
	}
	rc = nod_bpf_event_commit();
	if(rc != 0) {
		nod_bpf_count_drop_build_fail_event(builder->event_type);
		nod_bpf_builder_abort(builder);
		if(rc == -NOD_BPF_KFUNC_ENOSPC) {
			nod_bpf_count_dropped_submit_enospc();
		} else {
			nod_bpf_count_dropped_not_ready();
		}
		return -1;
	}
	nod_bpf_count_emitted();
	return 0;
#else
	(void)builder;
	nod_bpf_count_dropped_not_ready();
	return -1;
#endif
}

#endif
