#include <linux/kernel.h>
#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/ktime.h>
#include <linux/tracepoint.h>
#include <linux/ptrace.h>
#include <linux/version.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <asm/syscall.h>

#include "nod_hybrid_trace.h"
#include "nod_hybrid_runtime.h"
#include "nod_bpf_dataplane.h"
#include "nod_bpf_exit_hook.h"
#include "threadlet_relay_abi.h"

#ifndef CONFIG_HAVE_SYSCALL_TRACEPOINTS
#error The kernel must have HAVE_SYSCALL_TRACEPOINTS enabled.
#endif

#if (LINUX_VERSION_CODE < KERNEL_VERSION(3, 15, 0))
#define TRACEPOINT_PROBE_REGISTER(name, func) tracepoint_probe_register(name, func)
#define TRACEPOINT_PROBE_UNREGISTER(name, func) tracepoint_probe_unregister(name, func)
#define TRACEPOINT_PROBE(probe, args...) static void probe(args)
#else
#define TRACEPOINT_PROBE_REGISTER(tp, func) tracepoint_probe_register(tp, func, NULL)
#define TRACEPOINT_PROBE_UNREGISTER(tp, func) tracepoint_probe_unregister(tp, func, NULL)
#define TRACEPOINT_PROBE(probe, args...) static void probe(void *__data, args)
#endif

#define HYBRID_THREAD_CTX_BITS 10
#define HYBRID_THREAD_BUF_CAP 64U
#define HYBRID_THREAD_FLUSH_WATERMARK 32U

struct hybrid_thread_ctx {
	struct hlist_node node;
	pid_t tid;
	u32 head;
	u32 tail;
	u32 pending;
	u64 last_seen_ns;
	u64 flushed_events;
	struct nod_hybrid_submit_req queue[HYBRID_THREAD_BUF_CAP];
};

static DEFINE_SPINLOCK(g_thread_ctx_lock);
static DEFINE_HASHTABLE(g_thread_ctx_table, HYBRID_THREAD_CTX_BITS);
static atomic_t g_thread_ctx_count = ATOMIC_INIT(0);

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
static struct tracepoint *g_tp_sys_exit;
static struct tracepoint *g_tp_sys_enter;
static struct tracepoint *g_tp_sched_process_exit;
#endif
static bool g_trace_registered;
static bool g_trace_enter_registered;
static bool g_trace_exit_registered;
static bool g_trace_sched_registered;

static __always_inline nod_hybrid_u32 __resolve_tgid_from_tid(nod_hybrid_u32 tid)
{
	struct task_struct *task;
	nod_hybrid_u32 tgid = 0;

	if(tid == 0) {
		return 0;
	}

	rcu_read_lock();
	task = pid_task(find_vpid((pid_t)tid), PIDTYPE_PID);
	if(task) {
		tgid = (nod_hybrid_u32)task->tgid;
	}
	rcu_read_unlock();
	return tgid;
}

static __always_inline bool __is_exit_syscall(long id)
{
	return id == __NR_exit || id == __NR_exit_group;
}

static enum nod_threadlet_relay_result
__enqueue_event_with_tgid_locked(struct hybrid_thread_ctx *ctx,
				 const struct nod_hybrid_submit_req *evt,
				 nod_hybrid_u32 tgid)
{
	struct nod_hybrid_submit_req *slot;

	if(!ctx || !evt) {
		return NOD_THREADLET_RELAY_EINVAL;
	}
	if(ctx->pending >= HYBRID_THREAD_BUF_CAP) {
		return NOD_THREADLET_RELAY_DROP_RING_FULL;
	}
	slot = &ctx->queue[ctx->tail];
	*slot = *evt;
	slot->hdr.tgid = tgid;
	ctx->tail = (ctx->tail + 1U) % HYBRID_THREAD_BUF_CAP;
	ctx->pending += 1U;
	return NOD_THREADLET_RELAY_OK;
}

static enum nod_threadlet_relay_result
__enqueue_sys_exit_event_locked(struct hybrid_thread_ctx *ctx,
				long syscall_id,
				long ret,
				nod_hybrid_u32 tgid,
				nod_hybrid_u32 tid,
				nod_threadlet_u16 cpu,
				nod_threadlet_u64 ts_ns,
				bool from_exit)
{
	struct nod_hybrid_submit_req *slot;

	if(!ctx) {
		return NOD_THREADLET_RELAY_EINVAL;
	}
	if(ctx->pending >= HYBRID_THREAD_BUF_CAP) {
		return NOD_THREADLET_RELAY_DROP_RING_FULL;
	}

	slot = &ctx->queue[ctx->tail];
	memset(slot, 0, sizeof(*slot));
	slot->hdr.event_type = (nod_threadlet_u16)(syscall_id & 0xffff);
	slot->hdr.nargs = 1;
	slot->hdr.len = (nod_threadlet_u32)sizeof(*slot);
	slot->hdr.tgid = tgid;
	slot->hdr.tid = tid;
	slot->hdr.cpu = cpu;
	slot->hdr.flags = from_exit ? (nod_threadlet_u16)NOD_THREADLET_SUBMIT_F_FROM_EXIT : 0U;
	slot->hdr.ts_ns = ts_ns;
	slot->hdr.arg_lens[0] = (nod_threadlet_u16)sizeof(ret);
	slot->payload_len = sizeof(ret);
	slot->submit_flags = from_exit ? NOD_THREADLET_SUBMIT_F_FROM_EXIT : 0ULL;
	memcpy(slot->payload, &ret, sizeof(ret));

	ctx->tail = (ctx->tail + 1U) % HYBRID_THREAD_BUF_CAP;
	ctx->pending += 1U;
	return NOD_THREADLET_RELAY_OK;
}

static void __flush_thread_ctx_locked(struct hybrid_thread_ctx *ctx, enum nod_threadlet_flush_reason reason)
{
	if(!ctx) {
		return;
	}
	nod_hybrid_runtime_note_flush(reason);
	ctx->flushed_events += (u64)ctx->pending;
	ctx->pending = 0;
	ctx->head = 0;
	ctx->tail = 0;
}

static struct hybrid_thread_ctx *__find_thread_ctx_locked(pid_t tid)
{
	struct hybrid_thread_ctx *ctx;

	hash_for_each_possible(g_thread_ctx_table, ctx, node, (u32)tid) {
		if(ctx->tid == tid) {
			return ctx;
		}
	}
	return NULL;
}

static struct hybrid_thread_ctx *__get_or_create_thread_ctx(pid_t tid, bool *created)
{
	struct hybrid_thread_ctx *ctx;
	struct hybrid_thread_ctx *exists;
	unsigned long flags;

	if(created) {
		*created = false;
	}

	spin_lock_irqsave(&g_thread_ctx_lock, flags);
	ctx = __find_thread_ctx_locked(tid);
	if(ctx) {
		spin_unlock_irqrestore(&g_thread_ctx_lock, flags);
		return ctx;
	}
	spin_unlock_irqrestore(&g_thread_ctx_lock, flags);

	ctx = kzalloc(sizeof(*ctx), GFP_ATOMIC);
	if(!ctx) {
		return NULL;
	}
	ctx->tid = tid;

	spin_lock_irqsave(&g_thread_ctx_lock, flags);
	exists = __find_thread_ctx_locked(tid);
	if(exists) {
		spin_unlock_irqrestore(&g_thread_ctx_lock, flags);
		kfree(ctx);
		return exists;
	}
	hash_add(g_thread_ctx_table, &ctx->node, (u32)tid);
	atomic_inc(&g_thread_ctx_count);
	spin_unlock_irqrestore(&g_thread_ctx_lock, flags);

	if(created) {
		*created = true;
	}
	nod_hybrid_runtime_set_active_threads((nod_hybrid_u32)atomic_read(&g_thread_ctx_count));
	return ctx;
}

static void __remove_thread_ctx(pid_t tid)
{
	struct hybrid_thread_ctx *ctx;
	unsigned long flags;

	spin_lock_irqsave(&g_thread_ctx_lock, flags);
	ctx = __find_thread_ctx_locked(tid);
	if(ctx) {
		hash_del(&ctx->node);
		atomic_dec(&g_thread_ctx_count);
	}
	spin_unlock_irqrestore(&g_thread_ctx_lock, flags);

	if(ctx) {
		kfree(ctx);
		nod_hybrid_runtime_set_active_threads((nod_hybrid_u32)atomic_read(&g_thread_ctx_count));
	}
}

void nod_hybrid_trace_flush_all(void)
{
	int bkt;
	struct hybrid_thread_ctx *ctx;
	unsigned long flags;

	spin_lock_irqsave(&g_thread_ctx_lock, flags);
	hash_for_each(g_thread_ctx_table, bkt, ctx, node) {
		__flush_thread_ctx_locked(ctx, NOD_THREADLET_FLUSH_STOP);
	}
	spin_unlock_irqrestore(&g_thread_ctx_lock, flags);
}

static void __clear_all_thread_ctx(void)
{
	int bkt;
	struct hybrid_thread_ctx *ctx;
	struct hlist_node *tmp;
	unsigned long flags;

	spin_lock_irqsave(&g_thread_ctx_lock, flags);
	hash_for_each_safe(g_thread_ctx_table, bkt, tmp, ctx, node) {
		hash_del(&ctx->node);
		kfree(ctx);
	}
	atomic_set(&g_thread_ctx_count, 0);
	spin_unlock_irqrestore(&g_thread_ctx_lock, flags);
	nod_hybrid_runtime_set_active_threads(0);
}

TRACEPOINT_PROBE(hybrid_sys_enter_probe, struct pt_regs *regs, long id)
{
	(void)id;
	if(unlikely(current->flags & PF_KTHREAD)) {
		return;
	}
	nod_bpf_dataplane_prepare_current(regs);
}

TRACEPOINT_PROBE(hybrid_sys_exit_probe, struct pt_regs *regs, long ret)
{
	pid_t tid;
	long id;
	struct hybrid_thread_ctx *ctx;
	enum nod_threadlet_relay_result relay_rc;
	bool need_flush = false;
	bool remove_ctx = false;
	enum nod_threadlet_flush_reason flush_reason = NOD_THREADLET_FLUSH_NONE;
	unsigned long flags;

	(void)ret;

	if(unlikely(current->flags & PF_KTHREAD)) {
		return;
	}
	nod_bpf_dataplane_prepare_current(regs);
	if(nod_hybrid_runtime_is_recording()) {
		nod_bpf_dataplane_flush_current(regs);
	}
	if(!nod_hybrid_runtime_tracepoint_debug_enabled()) {
		return;
	}

	if(!nod_hybrid_runtime_is_recording()) {
		return;
	}

	nod_hybrid_runtime_note_seen();

	if(!nod_hybrid_runtime_should_trace_task(current)) {
		nod_hybrid_runtime_note_isolated();
		return;
	}

	tid = current->pid;

	ctx = __get_or_create_thread_ctx(tid, NULL);
	if(!ctx) {
		nod_hybrid_runtime_note_dropped_not_ready();
		return;
	}
	id = syscall_get_nr(current, regs);
	if(id < 0) {
		nod_hybrid_runtime_note_skipped();
		return;
	}

	spin_lock_irqsave(&g_thread_ctx_lock, flags);
	ctx->last_seen_ns = (nod_threadlet_u64)ktime_get_real_ns();
	relay_rc = __enqueue_sys_exit_event_locked(ctx,
						   id,
						   ret,
						   (nod_hybrid_u32)current->tgid,
						   (nod_hybrid_u32)tid,
						   (nod_threadlet_u16)raw_smp_processor_id(),
						   (nod_threadlet_u64)ctx->last_seen_ns,
						   __is_exit_syscall(id));
	if(relay_rc == NOD_THREADLET_RELAY_OK) {
		if(__is_exit_syscall(id)) {
			need_flush = true;
			remove_ctx = true;
			flush_reason = NOD_THREADLET_FLUSH_EVENT_EXIT;
		} else if(ctx->pending >= HYBRID_THREAD_FLUSH_WATERMARK) {
			need_flush = true;
			flush_reason = NOD_THREADLET_FLUSH_BUFFER_WATERMARK;
		}
	} else if(__is_exit_syscall(id)) {
		need_flush = true;
		flush_reason = NOD_THREADLET_FLUSH_EVENT_EXIT;
	}

	if(need_flush) {
		__flush_thread_ctx_locked(ctx, flush_reason);
	}
	spin_unlock_irqrestore(&g_thread_ctx_lock, flags);

	if(relay_rc == NOD_THREADLET_RELAY_OK) {
		nod_hybrid_runtime_note_emitted();
	} else if(relay_rc == NOD_THREADLET_RELAY_DROP_RING_FULL) {
		nod_hybrid_runtime_note_dropped_ring_full();
		nod_hybrid_runtime_set_last_error(-ENOSPC);
	} else {
		nod_hybrid_runtime_note_dropped_not_ready();
		nod_hybrid_runtime_set_last_error(-EAGAIN);
	}

	if(remove_ctx) {
		__remove_thread_ctx(tid);
	}
}

TRACEPOINT_PROBE(hybrid_sched_process_exit_probe, struct task_struct *tsk)
{
	if(!tsk) {
		return;
	}
	nod_bpf_dataplane_release_task(tsk);
	if(!nod_hybrid_runtime_tracepoint_debug_enabled()) {
		return;
	}
	if(!nod_hybrid_runtime_is_recording()) {
		__remove_thread_ctx(tsk->pid);
		return;
	}
	if(nod_hybrid_runtime_should_trace_task(tsk)) {
		struct hybrid_thread_ctx *ctx;
		unsigned long flags;

		spin_lock_irqsave(&g_thread_ctx_lock, flags);
		ctx = __find_thread_ctx_locked(tsk->pid);
		if(ctx) {
			__flush_thread_ctx_locked(ctx, NOD_THREADLET_FLUSH_PROCESS_EXIT);
		}
		spin_unlock_irqrestore(&g_thread_ctx_lock, flags);
	}
	__remove_thread_ctx(tsk->pid);
}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
static void __visit_tracepoint(struct tracepoint *tp, void *priv)
{
	(void)priv;
	if(!strcmp(tp->name, "sys_exit")) {
		g_tp_sys_exit = tp;
	} else if(!strcmp(tp->name, "sys_enter")) {
		g_tp_sys_enter = tp;
	} else if(!strcmp(tp->name, "sched_process_exit")) {
		g_tp_sched_process_exit = tp;
	}
}

static int __get_tracepoint_handles(void)
{
	for_each_kernel_tracepoint(__visit_tracepoint, NULL);
	if(!g_tp_sys_enter || !g_tp_sys_exit || !g_tp_sched_process_exit) {
		return -ENOENT;
	}
	return 0;
}
#endif

int nod_hybrid_trace_prepare_start(void)
{
	int rc;

	if(g_trace_enter_registered) {
		return 0;
	}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
	rc = __get_tracepoint_handles();
	if(rc != 0) {
		return rc;
	}
	rc = TRACEPOINT_PROBE_REGISTER(g_tp_sys_enter, hybrid_sys_enter_probe);
#else
	rc = TRACEPOINT_PROBE_REGISTER("sys_enter", hybrid_sys_enter_probe);
#endif
	if(rc == 0) {
		g_trace_enter_registered = true;
		g_trace_registered = true;
	}
	return rc;
}

int nod_hybrid_trace_start(void)
{
	int rc;

	if(g_trace_exit_registered && g_trace_enter_registered && g_trace_sched_registered) {
		return 0;
	}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
	rc = __get_tracepoint_handles();
	if(rc != 0) {
		return rc;
	}
	if(!g_trace_exit_registered) {
		rc = TRACEPOINT_PROBE_REGISTER(g_tp_sys_exit, hybrid_sys_exit_probe);
		if(rc != 0) {
			return rc;
		}
		g_trace_exit_registered = true;
	}
	if(!g_trace_enter_registered) {
		rc = TRACEPOINT_PROBE_REGISTER(g_tp_sys_enter, hybrid_sys_enter_probe);
		if(rc != 0) {
			TRACEPOINT_PROBE_UNREGISTER(g_tp_sys_exit, hybrid_sys_exit_probe);
			g_trace_exit_registered = false;
			return rc;
		}
		g_trace_enter_registered = true;
	}
	if(!g_trace_sched_registered) {
		rc = TRACEPOINT_PROBE_REGISTER(g_tp_sched_process_exit, hybrid_sched_process_exit_probe);
		if(rc != 0) {
			TRACEPOINT_PROBE_UNREGISTER(g_tp_sys_enter, hybrid_sys_enter_probe);
			TRACEPOINT_PROBE_UNREGISTER(g_tp_sys_exit, hybrid_sys_exit_probe);
			g_trace_enter_registered = false;
			g_trace_exit_registered = false;
			return rc;
		}
		g_trace_sched_registered = true;
	}
#else
	if(!g_trace_exit_registered) {
		rc = TRACEPOINT_PROBE_REGISTER("sys_exit", hybrid_sys_exit_probe);
		if(rc != 0) {
			return rc;
		}
		g_trace_exit_registered = true;
	}
	if(!g_trace_enter_registered) {
		rc = TRACEPOINT_PROBE_REGISTER("sys_enter", hybrid_sys_enter_probe);
		if(rc != 0) {
			TRACEPOINT_PROBE_UNREGISTER("sys_exit", hybrid_sys_exit_probe);
			g_trace_exit_registered = false;
			return rc;
		}
		g_trace_enter_registered = true;
	}
	if(!g_trace_sched_registered) {
		rc = TRACEPOINT_PROBE_REGISTER("sched_process_exit", hybrid_sched_process_exit_probe);
		if(rc != 0) {
			TRACEPOINT_PROBE_UNREGISTER("sys_enter", hybrid_sys_enter_probe);
			TRACEPOINT_PROBE_UNREGISTER("sys_exit", hybrid_sys_exit_probe);
			g_trace_enter_registered = false;
			g_trace_exit_registered = false;
			return rc;
		}
		g_trace_sched_registered = true;
	}
#endif
	rc = nod_bpf_exit_hook_start();
	if(rc != 0) {
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
		if(g_trace_enter_registered) {
			TRACEPOINT_PROBE_UNREGISTER(g_tp_sys_enter, hybrid_sys_enter_probe);
		}
		if(g_trace_exit_registered) {
			TRACEPOINT_PROBE_UNREGISTER(g_tp_sys_exit, hybrid_sys_exit_probe);
		}
		if(g_trace_sched_registered) {
			TRACEPOINT_PROBE_UNREGISTER(g_tp_sched_process_exit, hybrid_sched_process_exit_probe);
		}
#else
		if(g_trace_enter_registered) {
			TRACEPOINT_PROBE_UNREGISTER("sys_enter", hybrid_sys_enter_probe);
		}
		if(g_trace_exit_registered) {
			TRACEPOINT_PROBE_UNREGISTER("sys_exit", hybrid_sys_exit_probe);
		}
		if(g_trace_sched_registered) {
			TRACEPOINT_PROBE_UNREGISTER("sched_process_exit", hybrid_sched_process_exit_probe);
		}
#endif
		g_trace_enter_registered = false;
		g_trace_exit_registered = false;
		g_trace_sched_registered = false;
		return rc;
	}

	g_trace_registered = true;
	return 0;
}

void nod_hybrid_trace_stop(void)
{
	if(!g_trace_registered) {
		return;
	}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
	nod_bpf_exit_hook_stop();
	if(g_trace_enter_registered) {
		TRACEPOINT_PROBE_UNREGISTER(g_tp_sys_enter, hybrid_sys_enter_probe);
	}
	if(g_trace_exit_registered) {
		TRACEPOINT_PROBE_UNREGISTER(g_tp_sys_exit, hybrid_sys_exit_probe);
	}
	if(g_trace_sched_registered) {
		TRACEPOINT_PROBE_UNREGISTER(g_tp_sched_process_exit, hybrid_sched_process_exit_probe);
	}
#else
	nod_bpf_exit_hook_stop();
	if(g_trace_enter_registered) {
		TRACEPOINT_PROBE_UNREGISTER("sys_enter", hybrid_sys_enter_probe);
	}
	if(g_trace_exit_registered) {
		TRACEPOINT_PROBE_UNREGISTER("sys_exit", hybrid_sys_exit_probe);
	}
	if(g_trace_sched_registered) {
		TRACEPOINT_PROBE_UNREGISTER("sched_process_exit", hybrid_sched_process_exit_probe);
	}
#endif
	g_trace_registered = false;
	g_trace_enter_registered = false;
	g_trace_exit_registered = false;
	g_trace_sched_registered = false;
	__clear_all_thread_ctx();
}

int nod_hybrid_trace_submit(const struct nod_hybrid_submit_req *req)
{
	struct hybrid_thread_ctx *ctx;
	enum nod_threadlet_relay_result relay_rc;
	enum nod_threadlet_flush_reason flush_reason = NOD_THREADLET_FLUSH_NONE;
	bool need_flush = false;
	bool remove_ctx = false;
	unsigned long flags;
	nod_hybrid_u32 tid;
	nod_hybrid_u32 tgid;
	nod_hybrid_u32 resolved_tgid;

	if(!req) {
		return -EINVAL;
	}
	if(!nod_hybrid_runtime_is_recording()) {
		return -EAGAIN;
	}

	tid = req->hdr.tid;
	tgid = req->hdr.tgid;
	if(tid == 0 || req->payload_len > NOD_HYBRID_SUBMIT_MAX_PAYLOAD ||
	   req->hdr.nargs > NOD_THREADLET_MAX_ARGS) {
		nod_hybrid_runtime_note_seen();
		nod_hybrid_runtime_note_dropped_not_ready();
		nod_hybrid_runtime_set_last_error(-EINVAL);
		return -EINVAL;
	}

	/*
	 * eBPF event header currently carries only thread id. For targeted mode,
	 * resolve tgid from tid in-kernel so worker threads of target process
	 * are not incorrectly isolated.
	 */
	resolved_tgid = __resolve_tgid_from_tid(tid);
	if(resolved_tgid != 0) {
		tgid = resolved_tgid;
	} else if(nod_hybrid_runtime_mode() == NOD_HYBRID_MODE_TARGETED) {
		/*
		 * During thread teardown, tid->task lookup can briefly fail.
		 * In targeted mode, fall back to configured target_pid to avoid
		 * false isolated accounting for already-filtered events.
		 */
		nod_hybrid_u32 target = nod_hybrid_runtime_target_pid();
		if(target != 0) {
			tgid = target;
		}
	}

	nod_hybrid_runtime_note_seen();
	if(!nod_hybrid_runtime_should_trace_ids(tgid, tid)) {
		nod_hybrid_runtime_note_isolated();
		return 0;
	}

	ctx = __get_or_create_thread_ctx((pid_t)tid, NULL);
	if(!ctx) {
		nod_hybrid_runtime_note_dropped_not_ready();
		nod_hybrid_runtime_set_last_error(-ENOMEM);
		return -ENOMEM;
	}

	spin_lock_irqsave(&g_thread_ctx_lock, flags);
	ctx->last_seen_ns = req->hdr.ts_ns;
	relay_rc = __enqueue_event_with_tgid_locked(ctx, req, tgid);
	if(relay_rc == NOD_THREADLET_RELAY_OK) {
		if((req->submit_flags & (NOD_THREADLET_SUBMIT_F_FORCE_FLUSH |
					 NOD_THREADLET_SUBMIT_F_FROM_EXIT)) != 0ULL) {
			need_flush = true;
			if((req->submit_flags & NOD_THREADLET_SUBMIT_F_FROM_EXIT) != 0ULL) {
				remove_ctx = true;
			}
			flush_reason = NOD_THREADLET_FLUSH_EVENT_EXIT;
		} else if(ctx->pending >= HYBRID_THREAD_FLUSH_WATERMARK) {
			need_flush = true;
			flush_reason = NOD_THREADLET_FLUSH_BUFFER_WATERMARK;
		}
	}
	if(need_flush) {
		__flush_thread_ctx_locked(ctx, flush_reason);
	}
	spin_unlock_irqrestore(&g_thread_ctx_lock, flags);

	if(relay_rc == NOD_THREADLET_RELAY_OK) {
		nod_hybrid_runtime_note_emitted();
		if(remove_ctx) {
			__remove_thread_ctx((pid_t)tid);
		}
		return 0;
	}
	if(relay_rc == NOD_THREADLET_RELAY_DROP_RING_FULL) {
		nod_hybrid_runtime_note_dropped_ring_full();
		nod_hybrid_runtime_set_last_error(-ENOSPC);
		return -ENOSPC;
	}

	nod_hybrid_runtime_note_dropped_not_ready();
	nod_hybrid_runtime_set_last_error(-EAGAIN);
	return -EAGAIN;
}
