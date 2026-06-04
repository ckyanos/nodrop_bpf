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
	atomic64_t flush_resource_pressure;
	atomic64_t flush_cost_pressure;
	atomic64_t flush_cgroup_fairness;
	atomic64_t flush_sched_pressure;
	atomic64_t flush_stall_pressure;
	atomic64_t hint_generated;
	atomic64_t hint_seen;
	atomic64_t hint_dropped;
	atomic64_t hint_applied;
	atomic64_t hint_expired;
	atomic64_t sched_hint_seen;
	atomic64_t sched_hint_dropped;
	atomic64_t stall_hint_seen;
	atomic64_t stall_hint_dropped;
	atomic64_t resource_pressure_threads;
	atomic64_t resource_pressure_cgroups;
	atomic64_t resource_watermark_bytes;
	atomic64_t pressure_normal;
	atomic64_t pressure_high;
	atomic_t active_threads;
	nodrop_bpf_u32 runtime_state;
	nodrop_bpf_u64 generation;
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
	atomic64_set(&g_runtime.flush_resource_pressure, 0);
	atomic64_set(&g_runtime.flush_cost_pressure, 0);
	atomic64_set(&g_runtime.flush_cgroup_fairness, 0);
	atomic64_set(&g_runtime.flush_sched_pressure, 0);
	atomic64_set(&g_runtime.flush_stall_pressure, 0);
	atomic64_set(&g_runtime.hint_generated, 0);
	atomic64_set(&g_runtime.hint_seen, 0);
	atomic64_set(&g_runtime.hint_dropped, 0);
	atomic64_set(&g_runtime.hint_applied, 0);
	atomic64_set(&g_runtime.hint_expired, 0);
	atomic64_set(&g_runtime.sched_hint_seen, 0);
	atomic64_set(&g_runtime.sched_hint_dropped, 0);
	atomic64_set(&g_runtime.stall_hint_seen, 0);
	atomic64_set(&g_runtime.stall_hint_dropped, 0);
	atomic64_set(&g_runtime.resource_pressure_threads, 0);
	atomic64_set(&g_runtime.resource_pressure_cgroups, 0);
	atomic64_set(&g_runtime.resource_watermark_bytes, 0);
	atomic64_set(&g_runtime.pressure_normal, 0);
	atomic64_set(&g_runtime.pressure_high, 0);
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
	g_runtime.generation++;
	g_runtime.runtime_state = NODROP_BPF_RUNTIME_ENABLED;
	g_runtime.trace_ready = false;
	threadlet_reset_resource_states();
	__runtime_reset_counters();
	mutex_unlock(&g_runtime_lock);
	return 0;
}

int runtime_disable(void)
{
	mutex_lock(&g_runtime_lock);
	g_runtime.enabled = false;
	memset(&g_runtime.req, 0, sizeof(g_runtime.req));
	g_runtime.generation++;
	g_runtime.runtime_state = NODROP_BPF_RUNTIME_DISABLED;
	g_runtime.trace_ready = false;
	threadlet_reset_resource_states();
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

bool runtime_resource_aware_enabled(void)
{
	return READ_ONCE(g_runtime.enabled) &&
	       READ_ONCE(g_runtime.req.resource_aware) != 0;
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
		atomic64_inc(&g_runtime.flush_stop);
		break;
	case NOD_THREADLET_FLUSH_BUFFER_WATERMARK:
		atomic64_inc(&g_runtime.flush_watermark);
		break;
	case NOD_THREADLET_FLUSH_RESOURCE_PRESSURE:
		atomic64_inc(&g_runtime.flush_resource_pressure);
		break;
	case NOD_THREADLET_FLUSH_COST_PRESSURE:
		atomic64_inc(&g_runtime.flush_cost_pressure);
		break;
	case NOD_THREADLET_FLUSH_CGROUP_FAIRNESS:
		atomic64_inc(&g_runtime.flush_cgroup_fairness);
		break;
	case NOD_THREADLET_FLUSH_SCHED_PRESSURE:
		atomic64_inc(&g_runtime.flush_sched_pressure);
		break;
	case NOD_THREADLET_FLUSH_STALL_PRESSURE:
		atomic64_inc(&g_runtime.flush_stall_pressure);
		break;
	default:
		break;
	}
}

void runtime_note_hint_generated(void)
{
	atomic64_inc(&g_runtime.hint_generated);
}

void runtime_note_hint_seen(void)
{
	atomic64_inc(&g_runtime.hint_seen);
}

void runtime_note_hint_dropped(void)
{
	atomic64_inc(&g_runtime.hint_dropped);
}

void runtime_note_hint_applied(void)
{
	atomic64_inc(&g_runtime.hint_applied);
}

void runtime_note_hint_expired(void)
{
	atomic64_inc(&g_runtime.hint_expired);
}

void runtime_note_sched_hint_seen(void)
{
	atomic64_inc(&g_runtime.sched_hint_seen);
}

void runtime_note_sched_hint_dropped(void)
{
	atomic64_inc(&g_runtime.sched_hint_dropped);
}

void runtime_note_stall_hint_seen(void)
{
	atomic64_inc(&g_runtime.stall_hint_seen);
}

void runtime_note_stall_hint_dropped(void)
{
	atomic64_inc(&g_runtime.stall_hint_dropped);
}

void runtime_note_pressure_normal(void)
{
	atomic64_inc(&g_runtime.pressure_normal);
}

void runtime_note_pressure_high(void)
{
	atomic64_inc(&g_runtime.pressure_high);
}

void runtime_resource_pressure_thread_inc(void)
{
	atomic64_inc(&g_runtime.resource_pressure_threads);
}

void runtime_resource_pressure_thread_dec(void)
{
	s64 old;

	do {
		old = atomic64_read(&g_runtime.resource_pressure_threads);
		if(old <= 0) {
			return;
		}
	} while(atomic64_cmpxchg(&g_runtime.resource_pressure_threads, old, old - 1) != old);
}

void runtime_note_resource_pressure_cgroup(void)
{
	atomic64_inc(&g_runtime.resource_pressure_cgroups);
}

void runtime_set_resource_watermark(nodrop_bpf_u64 bytes)
{
	atomic64_set(&g_runtime.resource_watermark_bytes, (s64)bytes);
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
	nodrop_bpf_u64 filtered;
	nodrop_bpf_u64 dropped_total;
	bool enabled;
	nodrop_bpf_u32 runtime_state;
	bool trace_ready;
	struct nodrop_bpf_enable_req req = {};

	if(!status) {
		return -EINVAL;
	}

	threadlet_expire_resource_states();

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
	status->resource_aware = req.resource_aware ? 1U : 0U;
	status->flush_event_exit =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_event_exit);
	status->flush_process_exit =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_process_exit);
	status->flush_stop = (nodrop_bpf_u64)atomic64_read(&g_runtime.flush_stop);
	status->flush_watermark =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_watermark);
	status->flush_resource_pressure =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_resource_pressure);
	status->flush_cost_pressure =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_cost_pressure);
	status->flush_cgroup_fairness =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_cgroup_fairness);
	status->flush_sched_pressure =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_sched_pressure);
	status->flush_stall_pressure =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.flush_stall_pressure);
	status->hint_generated =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.hint_generated);
	status->hint_seen = (nodrop_bpf_u64)atomic64_read(&g_runtime.hint_seen);
	status->hint_dropped = (nodrop_bpf_u64)atomic64_read(&g_runtime.hint_dropped);
	status->hint_applied = (nodrop_bpf_u64)atomic64_read(&g_runtime.hint_applied);
	status->hint_expired = (nodrop_bpf_u64)atomic64_read(&g_runtime.hint_expired);
	status->sched_hint_seen =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.sched_hint_seen);
	status->sched_hint_dropped =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.sched_hint_dropped);
	status->stall_hint_seen =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.stall_hint_seen);
	status->stall_hint_dropped =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.stall_hint_dropped);
	status->resource_pressure_threads =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.resource_pressure_threads);
	status->resource_pressure_cgroups =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.resource_pressure_cgroups);
	status->resource_watermark_bytes =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.resource_watermark_bytes);
	status->pressure_normal =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.pressure_normal);
	status->pressure_high =
		(nodrop_bpf_u64)atomic64_read(&g_runtime.pressure_high);
	status->last_error_code = g_runtime.last_error_code;
	status->invariant_violation = g_runtime.invariant_violation ? 1U : 0U;

	return 0;
}

void runtime_fill_resource_snapshot(struct nodrop_bpf_resource_snapshot_req *req)
{
	nodrop_bpf_u64 dropped_ring_full;
	nodrop_bpf_u64 dropped_not_ready;
	struct nodrop_bpf_enable_req enable_req = {};
	nodrop_bpf_u32 runtime_state;
	nodrop_bpf_u64 generation;
	bool invariant_violation;

	if(!req) {
		return;
	}

	mutex_lock(&g_runtime_lock);
	enable_req = g_runtime.req;
	runtime_state = g_runtime.runtime_state;
	generation = g_runtime.generation;
	invariant_violation = g_runtime.invariant_violation;
	mutex_unlock(&g_runtime_lock);

	dropped_ring_full = (nodrop_bpf_u64)atomic64_read(&g_runtime.dropped_ring_full);
	dropped_not_ready = (nodrop_bpf_u64)atomic64_read(&g_runtime.dropped_not_ready);
	req->runtime_state = runtime_state;
	req->mode = enable_req.mode;
	req->target_pid = enable_req.target_pid;
	req->resource_aware = enable_req.resource_aware ? 1U : 0U;
	req->runtime_generation = generation;
	req->dropped_total = dropped_ring_full + dropped_not_ready;
	req->invariant_violation = invariant_violation ? 1U : 0U;
}
