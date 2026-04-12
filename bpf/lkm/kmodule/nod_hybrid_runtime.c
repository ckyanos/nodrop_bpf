#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/atomic.h>

#include "nod_hybrid_runtime.h"

struct nod_hybrid_runtime_ctx {
	bool enabled;
	struct nod_hybrid_enable_req req;
	atomic64_t seen;
	atomic64_t emitted;
	atomic64_t dropped_ring_full;
	atomic64_t dropped_not_ready;
	atomic64_t skipped;
	atomic64_t isolated;
	atomic64_t attach_ok;
	atomic64_t attach_fail;
	atomic64_t dual_write_detected;
	atomic64_t flush_event_exit;
	atomic64_t flush_process_exit;
	atomic64_t flush_stop;
	atomic64_t flush_watermark;
	atomic_t active_threads;
	nod_hybrid_u32 runtime_state;
	bool trace_ready;
	int last_error_code;
	bool invariant_violation;
};

static DEFINE_MUTEX(g_hybrid_runtime_lock);
static struct nod_hybrid_runtime_ctx g_hybrid_runtime = {
	.runtime_state = NOD_HYBRID_RUNTIME_DISABLED,
};

static void __hybrid_reset_counters(void)
{
	atomic64_set(&g_hybrid_runtime.seen, 0);
	atomic64_set(&g_hybrid_runtime.emitted, 0);
	atomic64_set(&g_hybrid_runtime.dropped_ring_full, 0);
	atomic64_set(&g_hybrid_runtime.dropped_not_ready, 0);
	atomic64_set(&g_hybrid_runtime.skipped, 0);
	atomic64_set(&g_hybrid_runtime.isolated, 0);
	atomic64_set(&g_hybrid_runtime.attach_ok, 0);
	atomic64_set(&g_hybrid_runtime.attach_fail, 0);
	atomic64_set(&g_hybrid_runtime.dual_write_detected, 0);
	atomic64_set(&g_hybrid_runtime.flush_event_exit, 0);
	atomic64_set(&g_hybrid_runtime.flush_process_exit, 0);
	atomic64_set(&g_hybrid_runtime.flush_stop, 0);
	atomic64_set(&g_hybrid_runtime.flush_watermark, 0);
	atomic_set(&g_hybrid_runtime.active_threads, 0);
	g_hybrid_runtime.last_error_code = 0;
	g_hybrid_runtime.invariant_violation = false;
}

static bool __hybrid_should_trace_task_unsafe(const struct task_struct *task)
{
	if(!task || !g_hybrid_runtime.enabled) {
		return false;
	}
	if(g_hybrid_runtime.req.mode == NOD_HYBRID_MODE_GLOBAL) {
		return true;
	}
	if(g_hybrid_runtime.req.mode == NOD_HYBRID_MODE_TARGETED) {
		return (nod_hybrid_u32)task->tgid == g_hybrid_runtime.req.target_pid;
	}
	return false;
}

int nod_hybrid_runtime_enable(const struct nod_hybrid_enable_req *req)
{
	if(!req) {
		return -EINVAL;
	}
	if(req->mode != NOD_HYBRID_MODE_TARGETED && req->mode != NOD_HYBRID_MODE_GLOBAL) {
		return -EINVAL;
	}
	if(req->mode == NOD_HYBRID_MODE_TARGETED && req->target_pid == 0) {
		return -EINVAL;
	}

	mutex_lock(&g_hybrid_runtime_lock);
	g_hybrid_runtime.enabled = true;
	memcpy(&g_hybrid_runtime.req, req, sizeof(g_hybrid_runtime.req));
	g_hybrid_runtime.runtime_state = NOD_HYBRID_RUNTIME_ENABLED;
	g_hybrid_runtime.trace_ready = false;
	__hybrid_reset_counters();
	mutex_unlock(&g_hybrid_runtime_lock);
	return 0;
}

int nod_hybrid_runtime_disable(void)
{
	mutex_lock(&g_hybrid_runtime_lock);
	g_hybrid_runtime.enabled = false;
	memset(&g_hybrid_runtime.req, 0, sizeof(g_hybrid_runtime.req));
	g_hybrid_runtime.runtime_state = NOD_HYBRID_RUNTIME_DISABLED;
	g_hybrid_runtime.trace_ready = false;
	__hybrid_reset_counters();
	mutex_unlock(&g_hybrid_runtime_lock);
	return 0;
}

int nod_hybrid_runtime_start_recording(void)
{
	int rc = 0;

	mutex_lock(&g_hybrid_runtime_lock);
	if(!g_hybrid_runtime.enabled) {
		rc = -EINVAL;
		goto out;
	}
	g_hybrid_runtime.trace_ready = true;
	g_hybrid_runtime.runtime_state = NOD_HYBRID_RUNTIME_RECORDING;
out:
	mutex_unlock(&g_hybrid_runtime_lock);
	return rc;
}

int nod_hybrid_runtime_stop_recording(void)
{
	int rc = 0;

	mutex_lock(&g_hybrid_runtime_lock);
	if(!g_hybrid_runtime.enabled) {
		rc = -EINVAL;
		goto out;
	}
	g_hybrid_runtime.runtime_state = NOD_HYBRID_RUNTIME_STOPPING;
	g_hybrid_runtime.trace_ready = false;
	if(g_hybrid_runtime.enabled) {
		g_hybrid_runtime.runtime_state = NOD_HYBRID_RUNTIME_ENABLED;
	}
out:
	mutex_unlock(&g_hybrid_runtime_lock);
	return rc;
}

bool nod_hybrid_runtime_is_recording(void)
{
	return READ_ONCE(g_hybrid_runtime.enabled) &&
	       READ_ONCE(g_hybrid_runtime.runtime_state) == NOD_HYBRID_RUNTIME_RECORDING &&
	       READ_ONCE(g_hybrid_runtime.trace_ready);
}

bool nod_hybrid_runtime_should_trace_task(const struct task_struct *task)
{
	bool ok;

	mutex_lock(&g_hybrid_runtime_lock);
	ok = __hybrid_should_trace_task_unsafe(task);
	mutex_unlock(&g_hybrid_runtime_lock);
	return ok;
}

bool nod_hybrid_runtime_should_trace_ids(nod_hybrid_u32 tgid, nod_hybrid_u32 tid)
{
	bool ok = false;

	(void)tid;
	mutex_lock(&g_hybrid_runtime_lock);
	if(g_hybrid_runtime.enabled) {
		if(g_hybrid_runtime.req.mode == NOD_HYBRID_MODE_GLOBAL) {
			ok = true;
		} else if(g_hybrid_runtime.req.mode == NOD_HYBRID_MODE_TARGETED) {
			ok = (tgid == g_hybrid_runtime.req.target_pid);
		}
	}
	mutex_unlock(&g_hybrid_runtime_lock);
	return ok;
}

bool nod_hybrid_runtime_tracepoint_debug_enabled(void)
{
	return false;
}

nod_hybrid_u32 nod_hybrid_runtime_target_pid(void)
{
	nod_hybrid_u32 target = 0;

	mutex_lock(&g_hybrid_runtime_lock);
	if(g_hybrid_runtime.enabled &&
	   g_hybrid_runtime.req.mode == NOD_HYBRID_MODE_TARGETED) {
		target = g_hybrid_runtime.req.target_pid;
	}
	mutex_unlock(&g_hybrid_runtime_lock);
	return target;
}

nod_hybrid_u32 nod_hybrid_runtime_mode(void)
{
	nod_hybrid_u32 mode = 0;

	mutex_lock(&g_hybrid_runtime_lock);
	if(g_hybrid_runtime.enabled) {
		mode = g_hybrid_runtime.req.mode;
	}
	mutex_unlock(&g_hybrid_runtime_lock);
	return mode;
}

void nod_hybrid_runtime_note_seen(void)
{
	atomic64_inc(&g_hybrid_runtime.seen);
}

void nod_hybrid_runtime_note_emitted(void)
{
	atomic64_inc(&g_hybrid_runtime.emitted);
}

void nod_hybrid_runtime_note_dropped_ring_full(void)
{
	atomic64_inc(&g_hybrid_runtime.dropped_ring_full);
}

void nod_hybrid_runtime_note_dropped_not_ready(void)
{
	atomic64_inc(&g_hybrid_runtime.dropped_not_ready);
}

void nod_hybrid_runtime_note_skipped(void)
{
	atomic64_inc(&g_hybrid_runtime.skipped);
}

void nod_hybrid_runtime_note_isolated(void)
{
	atomic64_inc(&g_hybrid_runtime.isolated);
}

void nod_hybrid_runtime_set_active_threads(nod_hybrid_u32 active_threads)
{
	atomic_set(&g_hybrid_runtime.active_threads, (int)active_threads);
}

void nod_hybrid_runtime_note_flush(enum nod_threadlet_flush_reason reason)
{
	switch(reason) {
	case NOD_THREADLET_FLUSH_EVENT_EXIT:
		atomic64_inc(&g_hybrid_runtime.flush_event_exit);
		break;
	case NOD_THREADLET_FLUSH_PROCESS_EXIT:
		atomic64_inc(&g_hybrid_runtime.flush_process_exit);
		break;
	case NOD_THREADLET_FLUSH_STOP:
		atomic64_inc(&g_hybrid_runtime.flush_stop);
		break;
	case NOD_THREADLET_FLUSH_BUFFER_WATERMARK:
		atomic64_inc(&g_hybrid_runtime.flush_watermark);
		break;
	default:
		break;
	}
}

void nod_hybrid_runtime_set_last_error(int err)
{
	mutex_lock(&g_hybrid_runtime_lock);
	g_hybrid_runtime.last_error_code = err;
	mutex_unlock(&g_hybrid_runtime_lock);
}

void nod_hybrid_runtime_set_invariant_violation(bool violated)
{
	mutex_lock(&g_hybrid_runtime_lock);
	g_hybrid_runtime.invariant_violation = violated;
	mutex_unlock(&g_hybrid_runtime_lock);
}

int nod_hybrid_runtime_query(struct nod_hybrid_status *status)
{
	nod_hybrid_u64 seen;
	nod_hybrid_u64 emitted;
	nod_hybrid_u64 dropped_ring_full;
	nod_hybrid_u64 dropped_not_ready;
	nod_hybrid_u64 skipped;
	nod_hybrid_u64 isolated;
	nod_hybrid_u64 dropped_total;
	bool enabled;
	nod_hybrid_u32 runtime_state;
	bool trace_ready;
	struct nod_hybrid_enable_req req = {};

	if(!status) {
		return -EINVAL;
	}

	mutex_lock(&g_hybrid_runtime_lock);
	enabled = g_hybrid_runtime.enabled;
	runtime_state = g_hybrid_runtime.runtime_state;
	trace_ready = g_hybrid_runtime.trace_ready;
	req = g_hybrid_runtime.req;
	mutex_unlock(&g_hybrid_runtime_lock);

	seen = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.seen);
	emitted = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.emitted);
	dropped_ring_full = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.dropped_ring_full);
	dropped_not_ready = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.dropped_not_ready);
	skipped = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.skipped);
	isolated = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.isolated);
	dropped_total = dropped_ring_full + dropped_not_ready;

	memset(status, 0, sizeof(*status));
	status->enabled = enabled ? 1U : 0U;
	status->mode = req.mode;
	status->target_pid = req.target_pid;
	status->seen = seen;
	status->emitted = emitted;
	status->dropped_ring_full = dropped_ring_full;
	status->dropped_not_ready = dropped_not_ready;
	status->dropped_total = dropped_total;
	status->skipped = skipped;
	status->isolated = isolated;
	status->attach_ok = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.attach_ok);
	status->attach_fail = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.attach_fail);
	status->dual_write_detected =
		atomic64_read(&g_hybrid_runtime.dual_write_detected) ? 1U : 0U;
	status->active_threads = (nod_hybrid_u32)atomic_read(&g_hybrid_runtime.active_threads);
	status->threadlet_active_threads = status->active_threads;
	status->relay_mode = req.relay_mode;
	status->hybrid_threadlet_full_enable = req.hybrid_threadlet_full_enable;
	status->runtime_state = runtime_state;
	status->kfunc_ready = trace_ready ? 1U : 0U;
	status->relay_ready = (enabled &&
			       req.relay_mode == NOD_HYBRID_RELAY_MODE_THREADLET_FULL &&
			       req.hybrid_threadlet_full_enable != 0 &&
			       trace_ready) ? 1U : 0U;
	status->hybrid_full_gate = (status->kfunc_ready && status->relay_ready &&
				    status->dual_write_detected == 0U) ? 1U : 0U;
	status->flush_event_exit =
		(nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.flush_event_exit);
	status->flush_process_exit =
		(nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.flush_process_exit);
	status->flush_stop = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.flush_stop);
	status->flush_watermark =
		(nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.flush_watermark);
	status->last_error_code = g_hybrid_runtime.last_error_code;
	status->invariant_violation = g_hybrid_runtime.invariant_violation ? 1U : 0U;

	return 0;
}
