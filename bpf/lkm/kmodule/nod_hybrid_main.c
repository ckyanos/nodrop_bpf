#include <linux/init.h>
#include <linux/module.h>

#include "nod_hybrid_proc.h"
#include "nod_hybrid_trace.h"
#include "nod_hybrid_runtime.h"
#include "nod_hybrid_kfunc.h"
#include "nod_bpf_threadlet.h"
#include "nodrop.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("NoDrop eBPF Hybrid");
MODULE_DESCRIPTION("Independent Hybrid kmodule for nodrop_hybrid_ctl");

static int nod_hybrid_init(void)
{
	int rc = nod_bpf_threadlet_init();

	if(rc != 0) {
		pr_err("nodrop_hybrid: nodrop threadlet init failed (%d)\n", rc);
		return rc;
	}
	rc = loader_init();
	if(rc != 0) {
		nod_bpf_threadlet_destroy();
		pr_err("nodrop_hybrid: loader init failed (%d)\n", rc);
		return rc;
	}
	rc = nod_hybrid_proc_init();
	if(rc != 0) {
		loader_destory();
		nod_bpf_threadlet_destroy();
		pr_err("nodrop_hybrid: hybrid proc init failed (%d)\n", rc);
		return rc;
	}
	rc = nod_hybrid_kfunc_register();
	if(rc != 0) {
		nod_hybrid_proc_destroy();
		loader_destory();
		nod_bpf_threadlet_destroy();
		pr_err("nodrop_hybrid: kfunc init failed (%d)\n", rc);
		return rc;
	}
	pr_info("nodrop_hybrid: installed\n");
	return 0;
}

static void nod_hybrid_exit(void)
{
	nod_hybrid_kfunc_unregister();
	nod_hybrid_runtime_stop_recording();
	nod_hybrid_trace_flush_all();
	nod_hybrid_trace_stop();
	nod_hybrid_runtime_disable();
	nod_hybrid_proc_destroy();
	loader_destory();
	nod_bpf_threadlet_destroy();
	pr_info("nodrop_hybrid: uninstalled\n");
}

module_init(nod_hybrid_init);
module_exit(nod_hybrid_exit);
