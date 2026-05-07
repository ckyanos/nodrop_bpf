#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/string.h>
#include <linux/sched.h>

#include "nodrop.h"
#include "hybrid_kmod.h"
#include "threadlet_kmod.h"

struct nod_hybrid_runtime {
	bool enabled;
	struct nod_hybrid_enable_req req;
	atomic64_t attach_ok;
	atomic64_t attach_fail;
	atomic64_t dual_write_detected;
	atomic64_t threadlet_seen;
	atomic64_t threadlet_emitted;
	atomic64_t threadlet_dropped_ring_full;
	atomic64_t threadlet_dropped_not_ready;
	atomic64_t threadlet_skipped;
	atomic64_t threadlet_isolated;
};

static DEFINE_MUTEX(g_hybrid_lock);
static struct nod_hybrid_runtime g_hybrid_runtime = {};

static void __hybrid_reset_runtime_counters(void)
{
	atomic64_set(&g_hybrid_runtime.attach_ok, 0);
	atomic64_set(&g_hybrid_runtime.attach_fail, 0);
	atomic64_set(&g_hybrid_runtime.dual_write_detected, 0);
	atomic64_set(&g_hybrid_runtime.threadlet_seen, 0);
	atomic64_set(&g_hybrid_runtime.threadlet_emitted, 0);
	atomic64_set(&g_hybrid_runtime.threadlet_dropped_ring_full, 0);
	atomic64_set(&g_hybrid_runtime.threadlet_dropped_not_ready, 0);
	atomic64_set(&g_hybrid_runtime.threadlet_skipped, 0);
	atomic64_set(&g_hybrid_runtime.threadlet_isolated, 0);
}

static int __hybrid_count_active(struct nod_proc_info *this, unsigned long *ret, va_list args)
{
	struct nod_hybrid_status *status = va_arg(args, struct nod_hybrid_status *);

	(void)ret;
	if(!status) {
		return NOD_PROC_TRAVERSE_CONTINUE;
	}

	switch(this->status) {
	case NOD_IN:
	case NOD_RESTORE_CONTEXT:
	case NOD_RESTORE_SECURITY:
		status->active_threads += 1U;
		break;
	default:
		break;
	}

	return NOD_PROC_TRAVERSE_CONTINUE;
}

static int __hybrid_flush_one(struct nod_proc_info *this, unsigned long *ret, va_list args)
{
	int rc;

	(void)ret;
	(void)args;
	if(!this || !this->buffer.info || this->buffer.info->nevents == 0) {
		return NOD_PROC_TRAVERSE_CONTINUE;
	}

	rc = nod_load_monitor(this);
	if(rc == NOD_SUCCESS_LOAD || rc == NOD_SUCCESS) {
		nod_hybrid_note_attach_ok();
	} else if(rc < 0) {
		nod_hybrid_note_attach_fail();
	}
	return NOD_PROC_TRAVERSE_CONTINUE;
}

static void __hybrid_fill_kmod_stats(struct nod_hybrid_status *status)
{
	int cpu;
	struct nod_event_statistic *stat;
	bool full_mode = READ_ONCE(g_hybrid_runtime.enabled) &&
			 READ_ONCE(g_hybrid_runtime.req.hybrid_threadlet_full_enable) != 0 &&
			 READ_ONCE(g_hybrid_runtime.req.threadlet_mode) ==
				 NOD_HYBRID_THREADLET_MODE_FULL;

	status->seen = 0;
	status->dropped_ring_full = 0;
	status->dropped_not_ready = 0;
	status->skipped = 0;
	status->isolated = 0;

	if(full_mode) {
		status->seen = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.threadlet_seen);
		status->emitted = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.threadlet_emitted);
		status->dropped_ring_full =
			(nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.threadlet_dropped_ring_full);
		status->dropped_not_ready =
			(nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.threadlet_dropped_not_ready);
		status->skipped = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.threadlet_skipped);
		status->isolated = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.threadlet_isolated);
		status->dropped_total = status->dropped_ring_full + status->dropped_not_ready;
		return;
	}

	for_each_possible_cpu(cpu) {
		stat = &per_cpu(g_stat, cpu);
		status->seen += stat->n_evts;
		status->dropped_ring_full += stat->n_drop_evts;
		status->skipped += stat->n_drop_evts_unsolved;
	}

	if(status->seen >= status->skipped) {
		status->emitted = status->seen - status->skipped;
	} else {
		status->emitted = 0;
	}
	status->dropped_total = status->dropped_ring_full + status->dropped_not_ready;
}

static void __hybrid_fill_readiness(struct nod_hybrid_status *status)
{
	bool enabled = READ_ONCE(g_hybrid_runtime.enabled);
	nod_hybrid_u32 threadlet_mode = READ_ONCE(g_hybrid_runtime.req.threadlet_mode);
	nod_hybrid_u32 full_enable = READ_ONCE(g_hybrid_runtime.req.hybrid_threadlet_full_enable);
	nod_hybrid_u64 dual_write = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.dual_write_detected);

	status->threadlet_mode = threadlet_mode;
	status->hybrid_threadlet_full_enable = full_enable;
	status->threadlet_active_threads = status->active_threads;
	status->dual_write_detected = dual_write ? 1U : 0U;
	status->kfunc_ready = nod_threadlet_kfunc_ready() ? 1U : 0U;
	status->threadlet_ready = (enabled && full_enable &&
			       threadlet_mode == NOD_HYBRID_THREADLET_MODE_FULL &&
			       status->kfunc_ready) ? 1U : 0U;
	status->hybrid_full_gate = (status->threadlet_ready && status->kfunc_ready &&
				    status->dual_write_detected == 0U) ? 1U : 0U;
}

int nod_hybrid_ioctl_enable(const struct nod_hybrid_enable_req *req)
{
	struct nod_hybrid_enable_req tmp = {};

	if(!req) {
		return -EINVAL;
	}
	if(req->mode != NOD_HYBRID_MODE_TARGETED && req->mode != NOD_HYBRID_MODE_GLOBAL) {
		return -EINVAL;
	}
	if(req->mode == NOD_HYBRID_MODE_TARGETED && req->target_pid == 0) {
		return -EINVAL;
	}
	if(req->threadlet_mode != NOD_HYBRID_THREADLET_MODE_NONE &&
	   req->threadlet_mode != NOD_HYBRID_THREADLET_MODE_FULL) {
		return -EINVAL;
	}

	memcpy(&tmp, req, sizeof(tmp));
	if(tmp.ring_size_mb == 0) {
		tmp.ring_size_mb = 1;
	}
	if(tmp.max_channels == 0) {
		tmp.max_channels = 1;
	}
	if(tmp.threadlet_mode == NOD_HYBRID_THREADLET_MODE_NONE) {
		tmp.threadlet_mode = NOD_HYBRID_THREADLET_MODE_FULL;
	}
	if(tmp.hybrid_threadlet_full_enable == 0) {
		tmp.hybrid_threadlet_full_enable = 1;
	}
	tmp.flags |= NOD_HYBRID_FLAG_NO_FALLBACK;
	tmp.flags |= NOD_HYBRID_FLAG_NO_DUAL_WRITE;
	tmp.bpffs_dir[NOD_HYBRID_BPFFS_DIR_MAX - 1] = '\0';

	mutex_lock(&g_hybrid_lock);
	g_hybrid_runtime.enabled = true;
	g_hybrid_runtime.req = tmp;
	__hybrid_reset_runtime_counters();
	mutex_unlock(&g_hybrid_lock);

	return 0;
}

int nod_hybrid_ioctl_disable(void)
{
	bool should_flush;

	mutex_lock(&g_hybrid_lock);
	should_flush = g_hybrid_runtime.enabled &&
		       g_hybrid_runtime.req.hybrid_threadlet_full_enable != 0 &&
		       g_hybrid_runtime.req.threadlet_mode == NOD_HYBRID_THREADLET_MODE_FULL;
	g_hybrid_runtime.enabled = false;
	memset(&g_hybrid_runtime.req, 0, sizeof(g_hybrid_runtime.req));
	__hybrid_reset_runtime_counters();
	mutex_unlock(&g_hybrid_lock);

	if(should_flush) {
		(void)nod_proc_traverse(__hybrid_flush_one, NULL);
	}
	return 0;
}

int nod_hybrid_ioctl_query(struct nod_hybrid_status *status)
{
	if(!status) {
		return -EINVAL;
	}

	memset(status, 0, sizeof(*status));
	__hybrid_fill_kmod_stats(status);
	(void)nod_proc_traverse(__hybrid_count_active, status);

	mutex_lock(&g_hybrid_lock);
	status->enabled = g_hybrid_runtime.enabled ? 1U : 0U;
	status->mode = g_hybrid_runtime.req.mode;
	status->target_pid = g_hybrid_runtime.req.target_pid;
	status->attach_ok = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.attach_ok);
	status->attach_fail = (nod_hybrid_u64)atomic64_read(&g_hybrid_runtime.attach_fail);
	status->dual_write_detected =
		atomic64_read(&g_hybrid_runtime.dual_write_detected) ? 1U : 0U;
	mutex_unlock(&g_hybrid_lock);
	__hybrid_fill_readiness(status);

	return 0;
}

void nod_hybrid_note_attach_ok(void)
{
	if(READ_ONCE(g_hybrid_runtime.enabled)) {
		atomic64_inc(&g_hybrid_runtime.attach_ok);
	}
}

void nod_hybrid_note_attach_fail(void)
{
	if(READ_ONCE(g_hybrid_runtime.enabled)) {
		atomic64_inc(&g_hybrid_runtime.attach_fail);
	}
}

void nod_hybrid_note_dual_write(void)
{
	if(READ_ONCE(g_hybrid_runtime.enabled)) {
		atomic64_inc(&g_hybrid_runtime.dual_write_detected);
	}
}

void nod_hybrid_note_threadlet_seen(void)
{
	if(READ_ONCE(g_hybrid_runtime.enabled)) {
		atomic64_inc(&g_hybrid_runtime.threadlet_seen);
	}
}

void nod_hybrid_note_threadlet_outcome(enum nod_threadlet_result result)
{
	if(!READ_ONCE(g_hybrid_runtime.enabled)) {
		return;
	}

	switch(result) {
	case NOD_THREADLET_OK:
		atomic64_inc(&g_hybrid_runtime.threadlet_emitted);
		break;
	case NOD_THREADLET_DROP_RING_FULL:
		atomic64_inc(&g_hybrid_runtime.threadlet_dropped_ring_full);
		break;
	case NOD_THREADLET_DROP_NOT_READY:
	case NOD_THREADLET_EINVAL:
		atomic64_inc(&g_hybrid_runtime.threadlet_dropped_not_ready);
		break;
	case NOD_THREADLET_SKIPPED:
		atomic64_inc(&g_hybrid_runtime.threadlet_skipped);
		break;
	case NOD_THREADLET_ISOLATED:
		atomic64_inc(&g_hybrid_runtime.threadlet_isolated);
		break;
	default:
		atomic64_inc(&g_hybrid_runtime.threadlet_dropped_not_ready);
		break;
	}
}

bool nod_hybrid_enabled(void)
{
	return READ_ONCE(g_hybrid_runtime.enabled);
}

bool nod_hybrid_threadlet_full_enabled(void)
{
	return READ_ONCE(g_hybrid_runtime.enabled) &&
	       READ_ONCE(g_hybrid_runtime.req.hybrid_threadlet_full_enable) != 0 &&
	       READ_ONCE(g_hybrid_runtime.req.threadlet_mode) == NOD_HYBRID_THREADLET_MODE_FULL;
}

bool nod_hybrid_should_trace_task(const struct task_struct *task)
{
	nod_hybrid_u32 mode;
	nod_hybrid_u32 target_pid;

	if(!task) {
		return false;
	}
	if(!nod_hybrid_threadlet_full_enabled()) {
		return true;
	}

	mode = READ_ONCE(g_hybrid_runtime.req.mode);
	target_pid = READ_ONCE(g_hybrid_runtime.req.target_pid);
	if(mode == NOD_HYBRID_MODE_GLOBAL) {
		return true;
	}
	if(mode == NOD_HYBRID_MODE_TARGETED) {
		return (nod_hybrid_u32)task->tgid == target_pid;
	}
	return false;
}
