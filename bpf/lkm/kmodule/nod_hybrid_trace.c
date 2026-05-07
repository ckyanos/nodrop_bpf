#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/tracepoint.h>
#include <linux/ptrace.h>
#include <linux/version.h>
#include <linux/sched/signal.h>

#include "nod_hybrid_trace.h"
#include "nod_hybrid_runtime.h"
#include "nod_bpf_threadlet.h"
#include "nod_bpf_exit_hook.h"
#include "threadlet_abi.h"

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
static bool g_trace_registered;
static bool g_trace_sched_registered;

void nod_hybrid_trace_flush_all(void)
{
	nod_hybrid_runtime_note_flush(NOD_THREADLET_FLUSH_STOP);
}

TRACEPOINT_PROBE(hybrid_sched_process_exit_probe, struct task_struct *tsk)
{
	if(!tsk) {
		return;
	}
	nod_bpf_threadlet_release_task(tsk);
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

int nod_hybrid_trace_prepare_start(void)
{
	return 0;
}

int nod_hybrid_trace_start(void)
{
	int rc;

	if(g_trace_registered) {
		return 0;
	}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
	rc = __get_tracepoint_handles();
	if(rc != 0) {
		return rc;
	}
	if(!g_trace_sched_registered) {
		rc = TRACEPOINT_PROBE_REGISTER(g_tp_sched_process_exit, hybrid_sched_process_exit_probe);
		if(rc != 0) {
			return rc;
		}
		g_trace_sched_registered = true;
	}
#else
	if(!g_trace_sched_registered) {
		rc = TRACEPOINT_PROBE_REGISTER("sched_process_exit", hybrid_sched_process_exit_probe);
		if(rc != 0) {
			return rc;
		}
		g_trace_sched_registered = true;
	}
#endif
	rc = nod_bpf_exit_hook_start();
	if(rc != 0) {
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(3, 15, 0))
		if(g_trace_sched_registered) {
			TRACEPOINT_PROBE_UNREGISTER(g_tp_sched_process_exit, hybrid_sched_process_exit_probe);
		}
#else
		if(g_trace_sched_registered) {
			TRACEPOINT_PROBE_UNREGISTER("sched_process_exit", hybrid_sched_process_exit_probe);
		}
#endif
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
	if(g_trace_sched_registered) {
		TRACEPOINT_PROBE_UNREGISTER(g_tp_sched_process_exit, hybrid_sched_process_exit_probe);
	}
#else
	nod_bpf_exit_hook_stop();
	if(g_trace_sched_registered) {
		TRACEPOINT_PROBE_UNREGISTER("sched_process_exit", hybrid_sched_process_exit_probe);
	}
#endif
	g_trace_registered = false;
	g_trace_sched_registered = false;
}
