#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/sched.h>

#include "nodrop.h"
#include "procinfo.h"
#include "threadlet_relay_kmod.h"
#include "hybrid_kmod.h"
#include "config.h"

static __always_inline bool nod_threadlet_force_flush(nod_threadlet_u64 flags)
{
	return (flags & NOD_THREADLET_SUBMIT_F_FORCE_FLUSH) != 0 ||
	       (flags & NOD_THREADLET_SUBMIT_F_FROM_EXIT) != 0;
}

static __always_inline enum nod_threadlet_relay_result nod_threadlet_map_submit_rc(int rc)
{
	if(rc == NOD_SUCCESS || rc == NOD_SUCCESS_LOAD) {
		return NOD_THREADLET_RELAY_OK;
	}

	if(rc == NOD_FAILURE_BUFFER_FULL) {
		return NOD_THREADLET_RELAY_DROP_RING_FULL;
	}

	if(rc == NOD_FAILURE_INVALID_EVENT || rc == NOD_FAILURE_INVALID_USER_MEMORY ||
	   rc == NOD_FAILURE_BUG) {
		return NOD_THREADLET_RELAY_EINVAL;
	}

	if(rc < 0) {
		return NOD_THREADLET_RELAY_DROP_NOT_READY;
	}

	return NOD_THREADLET_RELAY_OK;
}

static __always_inline struct nod_proc_info *nod_threadlet_get_or_create_current(void)
{
	struct nod_proc_info *p = NULL;

	nod_event_from(&p);
	if(p) {
		return p;
	}

	return nod_proc_acquire(NOD_OUT, NULL, -1, current);
}

static enum nod_threadlet_relay_result nod_threadlet_copy_raw_event(struct nod_proc_info *p,
								     const void *evt_ptr,
								     nod_threadlet_u32 evt_len,
								     nod_threadlet_u64 flags)
{
	struct nod_buffer *buffer;
	struct nod_buffer_info *info;
	struct nod_event_statistic *stat;
	nod_threadlet_u32 over_len;
	nod_threadlet_u32 freespace;
	int load_rc;
	bool force_flush;

	if(!p || !evt_ptr || evt_len < sizeof(struct nod_event_hdr) || evt_len > PAGE_SIZE) {
		return NOD_THREADLET_RELAY_EINVAL;
	}

	buffer = &p->buffer;
	info = buffer->info;
	if(!buffer->buffer || !buffer->overflow.addr || !info) {
		return NOD_THREADLET_RELAY_DROP_NOT_READY;
	}

	stat = &per_cpu(g_stat, smp_processor_id());
	force_flush = nod_threadlet_force_flush(flags);

	if(unlikely(buffer->overflow.filled == 1)) {
		over_len = ((struct nod_event_hdr *)buffer->overflow.addr)->len;
		if(over_len == 0 || over_len > BUFFER_SIZE) {
			buffer->overflow.filled = 0;
			return NOD_THREADLET_RELAY_DROP_NOT_READY;
		}

		info->tail = over_len;
		++info->nevents;
		++stat->n_evts;
		memmove(buffer->buffer, buffer->overflow.addr, over_len);
		buffer->overflow.filled = 0;
	}

	freespace = BUFFER_SIZE - info->tail;
	if(freespace < evt_len) {
		memcpy(buffer->overflow.addr, evt_ptr, evt_len);
		((struct nod_event_hdr *)buffer->overflow.addr)->len = evt_len;
		buffer->overflow.filled = 1;
		force_flush = true;
	} else {
		memcpy(buffer->buffer + info->tail, evt_ptr, evt_len);
		((struct nod_event_hdr *)(buffer->buffer + info->tail))->len = evt_len;
		info->tail += evt_len;
		++info->nevents;
		++stat->n_evts;
		if(info->tail >= (BUFFER_SIZE * 3 / 4)) {
			force_flush = true;
		}
	}

	if(force_flush) {
		load_rc = nod_load_monitor(p);
		if(load_rc == NOD_SUCCESS_LOAD || load_rc == NOD_SUCCESS) {
			nod_hybrid_note_attach_ok();
		} else if(load_rc < 0) {
			nod_hybrid_note_attach_fail();
		}
	}

	return NOD_THREADLET_RELAY_OK;
}

bool nod_threadlet_relay_kfunc_ready(void)
{
	/*
	 * Linux 5.15 line in this project uses kmodule-side relay entry as the
	 * readiness boundary. eBPF direct kfunc bridge is introduced in a later
	 * milestone, while full-path gating already enforces no userspace fallback.
	 */
	return true;
}

enum nod_threadlet_relay_result nod_threadlet_submit(const void *evt_ptr,
						     nod_threadlet_u32 evt_len,
						     nod_threadlet_u64 flags)
{
	struct nod_proc_info *p;
	enum nod_threadlet_relay_result result;

	if(!nod_hybrid_threadlet_full_enabled()) {
		return NOD_THREADLET_RELAY_SKIPPED;
	}

	if(!nod_hybrid_should_trace_task(current)) {
		return NOD_THREADLET_RELAY_ISOLATED;
	}

	p = nod_threadlet_get_or_create_current();
	if(!p) {
		result = NOD_THREADLET_RELAY_DROP_NOT_READY;
		nod_hybrid_note_relay_seen();
		nod_hybrid_note_relay_outcome(result);
		return result;
	}

	nod_hybrid_note_relay_seen();
	result = nod_threadlet_copy_raw_event(p, evt_ptr, evt_len, flags);
	nod_hybrid_note_relay_outcome(result);
	return result;
}

enum nod_threadlet_relay_result nod_threadlet_submit_syscall(struct nod_proc_info *p,
							    enum nod_event_type type,
							    struct nod_event_data *event_datap,
							    nod_threadlet_u64 flags)
{
	int rc;
	enum nod_threadlet_relay_result result;

	(void)flags;

	if(!nod_hybrid_threadlet_full_enabled()) {
		return NOD_THREADLET_RELAY_SKIPPED;
	}

	if(!nod_hybrid_should_trace_task(current)) {
		return NOD_THREADLET_RELAY_ISOLATED;
	}

	if(!event_datap) {
		return NOD_THREADLET_RELAY_EINVAL;
	}

	if(!p) {
		p = nod_threadlet_get_or_create_current();
		if(!p) {
			result = NOD_THREADLET_RELAY_DROP_NOT_READY;
			nod_hybrid_note_relay_seen();
			nod_hybrid_note_relay_outcome(result);
			return result;
		}
	}

	nod_hybrid_note_relay_seen();
	rc = record_one_event(p, type, event_datap);
	result = nod_threadlet_map_submit_rc(rc);
	nod_hybrid_note_relay_outcome(result);
	return result;
}

int nod_threadlet_flush_current(nod_threadlet_u32 reason)
{
	struct nod_proc_info *p = NULL;
	int rc;

	(void)reason;

	if(!nod_hybrid_threadlet_full_enabled()) {
		return 0;
	}

	nod_event_from(&p);
	if(!p) {
		return -ENOENT;
	}

	if(!nod_hybrid_should_trace_task(current)) {
		return 0;
	}

	if(!p->buffer.info || p->buffer.info->nevents == 0) {
		return 0;
	}

	rc = nod_load_monitor(p);
	if(rc == NOD_SUCCESS_LOAD || rc == NOD_SUCCESS) {
		nod_hybrid_note_attach_ok();
		return 0;
	}
	if(rc < 0) {
		nod_hybrid_note_attach_fail();
	}
	return rc;
}
