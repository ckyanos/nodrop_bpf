#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/tracepoint.h>
#include <linux/ptrace.h>
#include <linux/version.h>
#include <linux/sched/signal.h>

#include "nodrop.h"

#if (LINUX_VERSION_CODE < KERNEL_VERSION(3, 15, 0))
#define TRACEPOINT_PROBE_REGISTER(name, func) tracepoint_probe_register(name, func)
#define TRACEPOINT_PROBE_UNREGISTER(name, func) tracepoint_probe_unregister(name, func)
#define TRACEPOINT_PROBE(probe, args...) static void probe(args)
#else
#define TRACEPOINT_PROBE_REGISTER(tp, func) tracepoint_probe_register(tp, func, NULL)
#define TRACEPOINT_PROBE_UNREGISTER(tp, func) tracepoint_probe_unregister(tp, func, NULL)
#define TRACEPOINT_PROBE(probe, args...) static void probe(void *__data, args)
#endif

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
static struct tracepoint *g_tp_sched_process_exit;
#endif
enum nod_trace_state {
	NOD_TRACE_DOWN = 0,
	NOD_TRACE_UP,
	NOD_TRACE_CLEANUP_PENDING,
};

static DEFINE_MUTEX(g_trace_lock);
static enum nod_trace_state g_trace_state = NOD_TRACE_DOWN;
static bool g_trace_sched_registered;
static bool g_trace_module_ref_held;

static bool trace_module_ref_detach_locked(void)
{
	if(g_trace_module_ref_held) {
		g_trace_module_ref_held = false;
		return true;
	}
	return false;
}

void trace_flush_all(void)
{
	runtime_note_flush(NOD_THREADLET_FLUSH_STOP);
}

TRACEPOINT_PROBE(sched_process_exit_probe, struct task_struct *tsk)
{
	if(!tsk) {
		return;
	}
	threadlet_release_task(tsk);
}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
static void __visit_tracepoint(struct tracepoint *tp, void *priv)
{
	(void)priv;
	if(!strcmp(tp->name, "sched_process_exit")) {
		g_tp_sched_process_exit = tp;
	}
}

static int __get_tracepoint_handles(void)
{
	for_each_kernel_tracepoint(__visit_tracepoint, NULL);
	if(!g_tp_sched_process_exit) {
		return -ENOENT;
	}
	return 0;
}
#endif

int trace_prepare_start(void)
{
	int rc = 0;

	mutex_lock(&g_trace_lock);
	if(g_trace_state == NOD_TRACE_CLEANUP_PENDING) {
		rc = -EBUSY;
	}
	mutex_unlock(&g_trace_lock);
	return rc;
}

int trace_start(void)
{
	int rc;
	int cleanup_rc;
	bool put_module = false;

	mutex_lock(&g_trace_lock);
	if(g_trace_state == NOD_TRACE_UP) {
		mutex_unlock(&g_trace_lock);
		return 0;
	}
	if(g_trace_state == NOD_TRACE_CLEANUP_PENDING) {
		mutex_unlock(&g_trace_lock);
		return -EBUSY;
	}
	if(!try_module_get(THIS_MODULE)) {
		mutex_unlock(&g_trace_lock);
		return -ENODEV;
	}
	g_trace_module_ref_held = true;

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
	rc = __get_tracepoint_handles();
	if(rc != 0) {
		goto fail_clean;
	}
	if(!g_trace_sched_registered) {
		rc = TRACEPOINT_PROBE_REGISTER(g_tp_sched_process_exit, sched_process_exit_probe);
		if(rc != 0) {
			goto fail_clean;
		}
		g_trace_sched_registered = true;
	}
#else
	if(!g_trace_sched_registered) {
		rc = TRACEPOINT_PROBE_REGISTER("sched_process_exit", sched_process_exit_probe);
		if(rc != 0) {
			goto fail_clean;
		}
		g_trace_sched_registered = true;
	}
#endif
	rc = exit_hook_start();
	if(rc != 0) {
	fail_clean:
		cleanup_rc = exit_hook_stop();
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
		if(g_trace_sched_registered) {
			int unregister_rc = TRACEPOINT_PROBE_UNREGISTER(
				g_tp_sched_process_exit, sched_process_exit_probe);

			if(unregister_rc == 0) {
				tracepoint_synchronize_unregister();
				g_trace_sched_registered = false;
			} else if(cleanup_rc == 0) {
				cleanup_rc = unregister_rc;
			}
		}
#else
		if(g_trace_sched_registered) {
			int unregister_rc = TRACEPOINT_PROBE_UNREGISTER(
				"sched_process_exit", sched_process_exit_probe);

			if(unregister_rc == 0) {
				tracepoint_synchronize_unregister();
				g_trace_sched_registered = false;
			} else if(cleanup_rc == 0) {
				cleanup_rc = unregister_rc;
			}
		}
#endif
		if(cleanup_rc == 0) {
			g_trace_state = NOD_TRACE_DOWN;
			put_module = trace_module_ref_detach_locked();
		} else {
			g_trace_state = NOD_TRACE_CLEANUP_PENDING;
		}
		mutex_unlock(&g_trace_lock);
		if(put_module) {
			module_put(THIS_MODULE);
		}
		return cleanup_rc != 0 ? cleanup_rc : rc;
	}

	g_trace_state = NOD_TRACE_UP;
	mutex_unlock(&g_trace_lock);
	return 0;
}

int trace_stop(void)
{
	int rc;
	bool put_module;

	mutex_lock(&g_trace_lock);
	if(g_trace_state == NOD_TRACE_DOWN && !g_trace_sched_registered &&
	   !g_trace_module_ref_held) {
		mutex_unlock(&g_trace_lock);
		return 0;
	}
	rc = threadlet_wait_active_monitors(5000);
	if(rc != 0) {
		mutex_unlock(&g_trace_lock);
		return rc;
	}
	rc = exit_hook_stop();
	if(rc != 0) {
		g_trace_state = NOD_TRACE_CLEANUP_PENDING;
		mutex_unlock(&g_trace_lock);
		return rc;
	}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
	if(g_trace_sched_registered) {
		rc = TRACEPOINT_PROBE_UNREGISTER(g_tp_sched_process_exit,
					 sched_process_exit_probe);
		if(rc != 0) {
			g_trace_state = NOD_TRACE_CLEANUP_PENDING;
			mutex_unlock(&g_trace_lock);
			return rc;
		}
		tracepoint_synchronize_unregister();
		g_trace_sched_registered = false;
	}
#else
	if(g_trace_sched_registered) {
		rc = TRACEPOINT_PROBE_UNREGISTER("sched_process_exit",
					 sched_process_exit_probe);
		if(rc != 0) {
			g_trace_state = NOD_TRACE_CLEANUP_PENDING;
			mutex_unlock(&g_trace_lock);
			return rc;
		}
		tracepoint_synchronize_unregister();
		g_trace_sched_registered = false;
	}
#endif
	g_trace_state = NOD_TRACE_DOWN;
	put_module = trace_module_ref_detach_locked();
	mutex_unlock(&g_trace_lock);
	if(put_module) {
		module_put(THIS_MODULE);
	}
	return 0;
}
