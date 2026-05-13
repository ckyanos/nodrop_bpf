#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/atomic.h>

#include "runtime.h"

struct runtime_ctx {
	bool enabled;
	struct nodrop_bpf_enable_req req;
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
	nodrop_bpf_u32 runtime_state;
	bool trace_ready;
	int last_error_code;
	bool invariant_violation;
};

static DEFINE_MUTEX(g_runtime_lock);
static struct runtime_ctx g_runtime = {
	.runtime_state = NODROP_BPF_RUNTIME_DISABLED,
};

static void __runtime_reset_counters(void)
{
	atomic64_set(&g_runtime.seen, 0);
	atomic64_set(&g_runtime.emitted, 0);
	atomic64_set(&g_runtime.dropped_ring_full, 0);
	atomic64_set(&g_runtime.dropped_not_ready, 0);
	atomic64_set(&g_runtime.skipped, 0);
	atomic64_set(&g_runtime.isolated, 0);
	atomic64_set(&g_runtime.attach_ok, 0);
	atomic64_set(&g_runtime.attach_fail, 0);
	atomic64_set(&g_runtime.dual_write_detected, 0);
	atomic64_set(&g_runtime.flush_event_exit, 0);
	atomic64_set(&g_runtime.flush_process_exit, 0);
	atomic64_set(&g_runtime.flush_stop, 0);
	atomic64_set(&g_runtime.flush_watermark, 0);
	atomic_set(&g_runtime.active_threads, 0);
	g_runtime.last_error_code = 0;
	g_runtime.invariant_violation = false;
}

static bool __runtime_comm_matches(const char *comm)
{
	if(!comm) {
		return false;
	}
	return strncmp(comm, g_runtime.req.target_comm, NODROP_BPF_COMM_LEN) == 0;
}

static bool __runtime_should_trace_task(const struct task_struct *task)
{
	nodrop_bpf_u32 mode;
	nodrop_bpf_u32 target;

	if(!task) {
		return false;
	}
	if(!READ_ONCE(g_runtime.enabled)) {
		return false;
	}
	mode = READ_ONCE(g_runtime.req.mode);
	target = READ_ONCE(g_runtime.req.target_pid);
	if(mode == NODROP_BPF_MODE_GLOBAL) {
		return true;
	}
	if(mode == NODROP_BPF_MODE_TARGETED) {
		return (nodrop_bpf_u32)task->tgid == target;
	}
	if(mode == NODROP_BPF_MODE_COMM) {
		return __runtime_comm_matches(task->comm);
	}
	return false;
}

int runtime_enable(const struct nodrop_bpf_enable_req *req)
{
	if(!req) {
		return -EINVAL;
	}
	if(req->mode != NODROP_BPF_MODE_TARGETED &&
	   req->mode != NODROP_BPF_MODE_GLOBAL &&
	   req->mode != NODROP_BPF_MODE_COMM) {
		return -EINVAL;
	}
	if(req->mode == NODROP_BPF_MODE_TARGETED && req->target_pid == 0) {
		return -EINVAL;
	}
	if(req->mode == NODROP_BPF_MODE_COMM && req->target_comm[0] == '\0') {
		return -EINVAL;
	}

	mutex_lock(&g_runtime_lock);
	g_runtime.enabled = true;
	memcpy(&g_runtime.req, req, sizeof(g_runtime.req));
	g_runtime.runtime_state = NODROP_BPF_RUNTIME_ENABLED;
	g_runtime.trace_ready = false;
	__runtime_reset_counters();
	mutex_unlock(&g_runtime_lock);
	return 0;
}

int runtime_disable(void)
{
	mutex_lock(&g_runtime_lock);
	g_runtime.enabled = false;
	memset(&g_runtime.req, 0, sizeof(g_runtime.req));
	g_runtime.runtime_state = NODROP_BPF_RUNTIME_DISABLED;
	g_runtime.trace_ready = false;
	__runtime_reset_counters();
	mutex_unlock(&g_runtime_lock);
	return 0;
}

int runtime_start_recording(void)
{
	int rc = 0;

	mutex_lock(&g_runtime_lock);
	if(!g_runtime.enabled) {
		rc = -EINVAL;
		goto out;
	}
	g_runtime.trace_ready = true;
	g_runtime.runtime_state = NODROP_BPF_RUNTIME_RECORDING;
out:
	mutex_unlock(&g_runtime_lock);
	return rc;
}

int runtime_stop_recording(void)
{
	int rc = 0;

	mutex_lock(&g_runtime_lock);
	if(!g_runtime.enabled) {
		rc = -EINVAL;
		goto out;
	}
	g_runtime.runtime_state = NODROP_BPF_RUNTIME_STOPPING;
	g_runtime.trace_ready = false;
	if(g_runtime.enabled) {
		g_runtime.runtime_state = NODROP_BPF_RUNTIME_ENABLED;
	}
out:
	mutex_unlock(&g_runtime_lock);
	return rc;
}

bool runtime_is_recording(void)
{
	return READ_ONCE(g_runtime.enabled) &&
	       READ_ONCE(g_runtime.runtime_state) == NODROP_BPF_RUNTIME_RECORDING &&
	       READ_ONCE(g_runtime.trace_ready);
}

bool runtime_should_trace_task(const struct task_struct *task)
{
	return __runtime_should_trace_task(task);
}

bool runtime_should_trace_ids(nodrop_bpf_u32 tgid, nodrop_bpf_u32 tid)
{
	(void)tid;
	if(!READ_ONCE(g_runtime.enabled)) {
		return false;
	}
	if(READ_ONCE(g_runtime.req.mode) == NODROP_BPF_MODE_GLOBAL) {
		return true;
	}
	if(READ_ONCE(g_runtime.req.mode) == NODROP_BPF_MODE_TARGETED) {
		return tgid == READ_ONCE(g_runtime.req.target_pid);
	}
	return false;
}

bool runtime_tracepoint_debug_enabled(void)
{
	return false;
}

nodrop_bpf_u32 runtime_target_pid(void)
{
	nodrop_bpf_u32 target = 0;

	mutex_lock(&g_runtime_lock);
	if(g_runtime.enabled &&
	   g_runtime.req.mode == NODROP_BPF_MODE_TARGETED) {
		target = g_runtime.req.target_pid;
	}
	mutex_unlock(&g_runtime_lock);
	return target;
}

nodrop_bpf_u32 runtime_mode(void)
{
	nodrop_bpf_u32 mode = 0;

	mutex_lock(&g_runtime_lock);
	if(g_runtime.enabled) {
		mode = g_runtime.req.mode;
	}
	mutex_unlock(&g_runtime_lock);
	return mode;
}

void runtime_note_seen(void)
{
	atomic64_inc(&g_runtime.seen);
}

void runtime_note_emitted(void)
{
	atomic64_inc(&g_runtime.emitted);
}

void runtime_note_dropped_ring_full(void)
{
	atomic64_inc(&g_runtime.dropped_ring_full);
}

void runtime_note_dropped_not_ready(void)
{
	atomic64_inc(&g_runtime.dropped_not_ready);
}

void runtime_note_skipped(void)
{
	atomic64_inc(&g_runtime.skipped);
}

void runtime_note_isolated(void)
{
	atomic64_inc(&g_runtime.isolated);
}

void runtime_set_active_threads(nodrop_bpf_u32 active_threads)
{
	atomic_set(&g_runtime.active_threads, (int)active_threads);
}

void runtime_note_flush(enum nod_threadlet_flush_reason reason)
{
	switch(reason) {
	case NOD_THREADLET_FLUSH_EVENT_EXIT:
		atomic64_inc(&g_runtime.flush_event_exit);
		break;
	case NOD_THREADLET_FLUSH_PROCESS_EXIT:
		atomic64_inc(&g_runtime.flush_process_exit);
		break;
	case NOD_THREADLET_FLUSH_STOP:
		atomic64_inc(&g_runtime.flush_stop);
		break;
	case NOD_THREADLET_FLUSH_BUFFER_WATERMARK:
		atomic64_inc(&g_runtime.flush_watermark);
		break;
	default:
		break;
	}
}

void runtime_set_last_error(int err)
{
	mutex_lock(&g_runtime_lock);
	g_runtime.last_error_code = err;
	mutex_unlock(&g_runtime_lock);
}

void runtime_set_invariant_violation(bool violated)
{
	mutex_lock(&g_runtime_lock);
	g_runtime.invariant_violation = violated;
	mutex_unlock(&g_runtime_lock);
}

int runtime_query(struct nodrop_bpf_status *status)
{
	nodrop_bpf_u64 seen;
	nodrop_bpf_u64 emitted;
	nodrop_bpf_u64 dropped_ring_full;
	nodrop_bpf_u64 dropped_not_ready;
	nodrop_bpf_u64 skipped;
	nodrop_bpf_u64 isolated;
	nodrop_bpf_u64 dropped_total;
	bool enabled;
	nodrop_bpf_u32 runtime_state;
	bool trace_ready;
	struct nodrop_bpf_enable_req req = {};

	if(!status) {
		return -EINVAL;
	}

	mutex_lock(&g_runtime_lock);
	enabled = g_runtime.enabled;
	runtime_state = g_runtime.runtime_state;
	trace_ready = g_runtime.trace_ready;
	req = g_runtime.req;
	mutex_unlock(&g_runtime_lock);

	seen = (nodrop_bpf_u64)atomic64_read(&g_runtime.seen);
	emitted = (nodrop_bpf_u64)atomic64_read(&g_runtime.emitted);
	dropped_ring_full = (nodrop_bpf_u64)atomic64_read(&g_runtime.dropped_ring_full);
	dropped_not_ready = (nodrop_bpf_u64)atomic64_read(&g_runtime.dropped_not_ready);
	skipped = (nodrop_bpf_u64)atomic64_read(&g_runtime.skipped);
	isolated = (nodrop_bpf_u64)atomic64_read(&g_runtime.isolated);
	dropped_total = dropped_ring_full + dropped_not_ready;

	memset(status, 0, sizeof(*status));
	status->enabled = enabled ? 1U : 0U;
	status->mode = req.mode;
	status->target_pid = req.target_pid;
	memcpy(status->target_comm, req.target_comm, sizeof(status->target_comm));
	status->seen = seen;
	status->emitted = emitted;
	status->dropped_ring_full = dropped_ring_full;
	status->dropped_not_ready = dropped_not_ready;
	status->dropped_total = dropped_total;
	status->skipped = skipped;
	status->isolated = isolated;
	status->attach_ok = (nodrop_bpf_u64)atomic64_read(&g_runtime.attach_ok);
	status->attach_fail = (nodrop_bpf_u64)atomic64_read(&g_runtime.attach_fail);
	status->dual_write_detected =
		atomic64_read(&g_runtime.dual_write_detected) ? 1U : 0U;
	status->active_threads = (nodrop_bpf_u32)atomic_read(&g_runtime.active_threads);
	status->threadlet_active_threads = status->active_threads;
	status->threadlet_mode = req.threadlet_mode;
	status->nodrop_bpf_threadlet_enable = req.nodrop_bpf_threadlet_enable;
	status->runtime_state = runtime_state;
	status->kfunc_ready = trace_ready ? 1U : 0U;
	status->threadlet_ready = (enabled &&
			       req.threadlet_mode == NODROP_BPF_THREADLET_MODE_FULL &&
			       req.nodrop_bpf_threadlet_enable != 0 &&
			       trace_ready) ? 1U : 0U;
	status->nodrop_bpf_gate = (status->kfunc_ready && status->threadlet_ready &&
				    status->dual_write_detected == 0U) ? 1U : 0U;
	status->flush_event_exit =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_event_exit);
	status->flush_process_exit =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_process_exit);
	status->flush_stop = (nodrop_bpf_u64)atomic64_read(&g_runtime.flush_stop);
	status->flush_watermark =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_watermark);
	status->last_error_code = g_runtime.last_error_code;
	status->invariant_violation = g_runtime.invariant_violation ? 1U : 0U;

	return 0;
}
