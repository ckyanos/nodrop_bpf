#include <linux/mutex.h>
#include <linux/string.h>

#include "nod_hybrid_runtime.h"

struct nod_hybrid_runtime_state {
	bool enabled;
	struct nod_hybrid_enable_req req;
	struct nod_hybrid_status status;
};

static DEFINE_MUTEX(g_hybrid_runtime_lock);
static struct nod_hybrid_runtime_state g_hybrid_runtime = {};

static void __hybrid_reset_status(struct nod_hybrid_status *st)
{
	memset(st, 0, sizeof(*st));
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
	__hybrid_reset_status(&g_hybrid_runtime.status);
	g_hybrid_runtime.status.enabled = 1;
	g_hybrid_runtime.status.mode = req->mode;
	g_hybrid_runtime.status.target_pid = req->target_pid;
	g_hybrid_runtime.status.relay_mode = req->relay_mode;
	g_hybrid_runtime.status.hybrid_threadlet_full_enable = req->hybrid_threadlet_full_enable;
	g_hybrid_runtime.status.kfunc_ready = 1;
	g_hybrid_runtime.status.relay_ready =
		(req->hybrid_threadlet_full_enable != 0 &&
		 req->relay_mode == NOD_HYBRID_RELAY_MODE_THREADLET_FULL) ? 1 : 0;
	g_hybrid_runtime.status.hybrid_full_gate =
		(g_hybrid_runtime.status.kfunc_ready && g_hybrid_runtime.status.relay_ready) ? 1 : 0;
	mutex_unlock(&g_hybrid_runtime_lock);

	return 0;
}

int nod_hybrid_runtime_disable(void)
{
	mutex_lock(&g_hybrid_runtime_lock);
	g_hybrid_runtime.enabled = false;
	memset(&g_hybrid_runtime.req, 0, sizeof(g_hybrid_runtime.req));
	__hybrid_reset_status(&g_hybrid_runtime.status);
	mutex_unlock(&g_hybrid_runtime_lock);
	return 0;
}

int nod_hybrid_runtime_query(struct nod_hybrid_status *status)
{
	if(!status) {
		return -EINVAL;
	}

	mutex_lock(&g_hybrid_runtime_lock);
	memcpy(status, &g_hybrid_runtime.status, sizeof(*status));
	if(g_hybrid_runtime.enabled) {
		status->enabled = 1;
		status->mode = g_hybrid_runtime.req.mode;
		status->target_pid = g_hybrid_runtime.req.target_pid;
		status->relay_mode = g_hybrid_runtime.req.relay_mode;
		status->hybrid_threadlet_full_enable = g_hybrid_runtime.req.hybrid_threadlet_full_enable;
		status->kfunc_ready = 1;
		status->relay_ready =
			(status->hybrid_threadlet_full_enable != 0 &&
			 status->relay_mode == NOD_HYBRID_RELAY_MODE_THREADLET_FULL) ? 1 : 0;
		status->hybrid_full_gate =
			(status->kfunc_ready && status->relay_ready &&
			 status->dual_write_detected == 0) ? 1 : 0;
	}
	mutex_unlock(&g_hybrid_runtime_lock);
	return 0;
}
