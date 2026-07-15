#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/atomic.h>

#include "nodrop.h"

struct runtime_ctx {
	bool enabled;
	struct nodrop_bpf_enable_req req;
	atomic64_t seen;
	atomic64_t emitted;
	atomic64_t dropped_ring_full;
	atomic64_t dropped_not_ready;
	atomic64_t skipped;
	atomic64_t filtered;
	atomic64_t attach_ok;
	atomic64_t attach_fail;
	atomic64_t flush_event_exit;
	atomic64_t flush_process_exit;
	atomic64_t flush_stop;
	atomic64_t flush_watermark;
	atomic_t stop_flush_pending;
	atomic_t active_threads;
	nodrop_bpf_u32 runtime_state;
	nodrop_bpf_u64 capture_generation;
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
	atomic64_set(&g_runtime.filtered, 0);
	atomic64_set(&g_runtime.attach_ok, 0);
	atomic64_set(&g_runtime.attach_fail, 0);
	atomic64_set(&g_runtime.flush_event_exit, 0);
	atomic64_set(&g_runtime.flush_process_exit, 0);
	atomic64_set(&g_runtime.flush_stop, 0);
	atomic64_set(&g_runtime.flush_watermark, 0);
	atomic_set(&g_runtime.stop_flush_pending, 0);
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
	nodrop_bpf_u64 generation;
	bool policy_enabled;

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
	if(req->policy.enabled &&
	   (req->policy.reserved != 0 || req->policy.mtime_ns == 0 ||
	    req->policy.path[0] != '/' ||
	    !memchr(req->policy.path, '\0', sizeof(req->policy.path)))) {
		return -EINVAL;
	}

	mutex_lock(&g_runtime_lock);
	g_runtime.enabled = true;
	memcpy(&g_runtime.req, req, sizeof(g_runtime.req));
	g_runtime.capture_generation++;
	if(g_runtime.capture_generation == 0) {
		g_runtime.capture_generation = 1;
	}
	generation = g_runtime.capture_generation;
	policy_enabled = req->policy.enabled != 0;
	g_runtime.runtime_state = NODROP_BPF_RUNTIME_ENABLED;
	g_runtime.trace_ready = false;
	__runtime_reset_counters();
	mutex_unlock(&g_runtime_lock);
	threadlet_reset_lua_status(generation, policy_enabled, true);
	return 0;
}

int runtime_disable(void)
{
	nodrop_bpf_u64 generation = 0;
	bool reset_lua = false;

	mutex_lock(&g_runtime_lock);
	if(!g_runtime.enabled &&
	   g_runtime.runtime_state == NODROP_BPF_RUNTIME_DISABLED) {
		goto out;
	}
	g_runtime.enabled = false;
	memset(&g_runtime.req, 0, sizeof(g_runtime.req));
	g_runtime.capture_generation++;
	if(g_runtime.capture_generation == 0) {
		g_runtime.capture_generation = 1;
	}
	generation = g_runtime.capture_generation;
	g_runtime.runtime_state = NODROP_BPF_RUNTIME_DISABLED;
	g_runtime.trace_ready = false;
	__runtime_reset_counters();
	reset_lua = true;
out:
	mutex_unlock(&g_runtime_lock);
	if(reset_lua) {
		threadlet_reset_lua_status(generation, false, false);
	}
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
	if(g_runtime.runtime_state == NODROP_BPF_RUNTIME_RECORDING &&
	   g_runtime.trace_ready) {
		goto out;
	}
	atomic_set(&g_runtime.stop_flush_pending, 1);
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
		goto out;
	}
	if(g_runtime.runtime_state == NODROP_BPF_RUNTIME_RECORDING ||
	   g_runtime.trace_ready) {
		g_runtime.runtime_state = NODROP_BPF_RUNTIME_STOPPING;
		g_runtime.trace_ready = false;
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

nodrop_bpf_u64 runtime_capture_generation(void)
{
	return READ_ONCE(g_runtime.capture_generation);
}

bool runtime_lua_policy_enabled(void)
{
	return READ_ONCE(g_runtime.enabled) &&
	       READ_ONCE(g_runtime.req.policy.enabled) != 0;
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

void runtime_note_filtered(void)
{
	atomic64_inc(&g_runtime.filtered);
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
		if(atomic_cmpxchg(&g_runtime.stop_flush_pending, 1, 0) == 1) {
			atomic64_inc(&g_runtime.flush_stop);
		}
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
	WRITE_ONCE(g_runtime.last_error_code, err);
}

void runtime_set_invariant_violation(bool violated)
{
	WRITE_ONCE(g_runtime.invariant_violation, violated);
}

int runtime_query(struct nodrop_bpf_status *status)
{
	nodrop_bpf_u64 seen;
	nodrop_bpf_u64 emitted;
	nodrop_bpf_u64 dropped_ring_full;
	nodrop_bpf_u64 dropped_not_ready;
	nodrop_bpf_u64 skipped;
	nodrop_bpf_u64 filtered;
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
	filtered = (nodrop_bpf_u64)atomic64_read(&g_runtime.filtered);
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
	status->filtered = filtered;
	status->attach_ok = (nodrop_bpf_u64)atomic64_read(&g_runtime.attach_ok);
	status->attach_fail = (nodrop_bpf_u64)atomic64_read(&g_runtime.attach_fail);
	status->active_threads = (nodrop_bpf_u32)atomic_read(&g_runtime.active_threads);
	status->threadlet_active_threads = status->active_threads;
	status->runtime_state = runtime_state;
	status->kfunc_ready = trace_ready ? 1U : 0U;
	status->threadlet_ready = (enabled && trace_ready) ? 1U : 0U;
	status->nodrop_bpf_gate = (status->kfunc_ready && status->threadlet_ready) ? 1U : 0U;
	status->flush_event_exit =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_event_exit);
	status->flush_process_exit =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_process_exit);
	status->flush_stop = (nodrop_bpf_u64)atomic64_read(&g_runtime.flush_stop);
	status->flush_watermark =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_watermark);
	status->last_error_code = READ_ONCE(g_runtime.last_error_code);
	status->invariant_violation =
		READ_ONCE(g_runtime.invariant_violation) ? 1U : 0U;
	status->policy = req.policy;

	return 0;
}

int runtime_query_policy(struct nodrop_bpf_policy *policy)
{
	if(!policy) {
		return -EINVAL;
	}
	mutex_lock(&g_runtime_lock);
	*policy = g_runtime.req.policy;
	mutex_unlock(&g_runtime_lock);
	return 0;
}

int runtime_query_lua(struct nodrop_bpf_lua_status *status)
{
	bool enabled;
	bool policy_enabled;
	nodrop_bpf_u64 generation;
	nodrop_bpf_u64 errors;

	if(!status) {
		return -EINVAL;
	}

	mutex_lock(&g_runtime_lock);
	enabled = g_runtime.enabled;
	policy_enabled = g_runtime.req.policy.enabled != 0;
	generation = g_runtime.capture_generation;
	mutex_unlock(&g_runtime_lock);

	memset(status, 0, sizeof(*status));
	status->abi_version = NODROP_BPF_LUA_STATUS_ABI_VERSION;
	threadlet_query_lua_status(status, generation);

	if(!enabled || !policy_enabled) {
		status->state = NODROP_BPF_LUA_DISABLED;
		return 0;
	}

	errors = status->load_errors + status->init_errors +
		 status->runtime_errors + status->unknown_fields +
		 status->result_errors;
	if(status->loads_ok == 0) {
		status->state = errors == 0 ? NODROP_BPF_LUA_PENDING :
			NODROP_BPF_LUA_FAILED;
	} else {
		status->state = errors == 0 ? NODROP_BPF_LUA_READY :
			NODROP_BPF_LUA_DEGRADED;
	}
	return 0;
}
