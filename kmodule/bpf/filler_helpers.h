#ifndef NODROP_BPF_FILLER_HELPERS_H_
#define NODROP_BPF_FILLER_HELPERS_H_

#include "helpers.h"
#include "event_table.h"
#include "types.h"
#include "nodrop_bpf_kfunc.h"
#include "resource_sensing.h"

struct nod_bpf_event_builder {
	unsigned char *payload;
	unsigned int curarg;
	unsigned int nargs;
	unsigned int capacity;
	unsigned int event_bytes;
	unsigned short event_type;
	unsigned long long flags;
};

static __always_inline unsigned int nod_bpf_builder_scalar_len(unsigned short param_type)
{
	switch(param_type) {
	case PT_FLAGS8:
	case PT_UINT8:
	case PT_SIGTYPE:
	case PT_INT8:
		return sizeof(uint8_t);
	case PT_FLAGS16:
	case PT_UINT16:
	case PT_SYSCALLID:
	case PT_INT16:
		return sizeof(uint16_t);
	case PT_FLAGS32:
	case PT_UINT32:
	case PT_MODE:
	case PT_UID:
	case PT_GID:
	case PT_SIGSET:
	case PT_INT32:
		return sizeof(uint32_t);
	case PT_RELTIME:
	case PT_ABSTIME:
	case PT_UINT64:
	case PT_INT64:
	case PT_ERRNO:
	case PT_FD:
	case PT_PID:
		return sizeof(uint64_t);
	default:
		return sizeof(uint64_t);
	}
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

	builder->payload = scratch->data;
	builder->curarg = 0;
	builder->nargs = nargs;
	builder->capacity = NOD_BPF_MAX_PATH;
	builder->event_bytes = sizeof(struct nod_event_hdr) + nargs * sizeof(uint16_t);
	builder->event_type = event_type;
	builder->flags = (event_type == NODE_SYSCALL_EXIT ||
			  event_type == NODE_SYSCALL_EXIT_GROUP) ?
		NODROP_BPF_THREADLET_SUBMIT_F_FROM_EXIT : 0;

#ifdef NOD_BPF_HAVE_NODROP_BPF_KFUNC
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
#ifdef NOD_BPF_HAVE_NODROP_BPF_KFUNC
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
#ifdef NOD_BPF_HAVE_NODROP_BPF_KFUNC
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
	builder->event_bytes += len;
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
	builder->event_bytes += nod_bpf_builder_scalar_len(
		nod_bpf_event_param_type(builder->event_type, idx));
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

static __always_inline int nod_bpf_builder_emit(struct nod_bpf_event_builder *builder)
{
#ifdef NOD_BPF_HAVE_NODROP_BPF_KFUNC
	int rc;

	if(!builder || !nod_bpf_event_commit || builder->curarg != builder->nargs) {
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
	nod_bpf_resource_note_event(builder->event_bytes, builder->event_type);
	return 0;
#else
	(void)builder;
	nod_bpf_count_dropped_not_ready();
	return -1;
#endif
}

#endif
