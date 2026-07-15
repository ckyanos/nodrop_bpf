#include <linux/init.h>
#include <linux/module.h>

#include "nodrop.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("NoDrop eBPF NoDrop BPF");
MODULE_DESCRIPTION("Independent NoDrop BPF kmodule for nodrop_bpf_ctl");

static int nodrop_bpf_init(void)
{
	int rc = threadlet_init();

	if(rc != 0) {
		pr_err("nodrop_bpf: nodrop threadlet init failed (%d)\n", rc);
		return rc;
	}
	rc = loader_init();
	if(rc != 0) {
		threadlet_destroy();
		pr_err("nodrop_bpf: loader init failed (%d)\n", rc);
		return rc;
	}
	rc = proc_init();
	if(rc != 0) {
		loader_destory();
		threadlet_destroy();
		pr_err("nodrop_bpf: nodrop_bpf proc init failed (%d)\n", rc);
		return rc;
	}
	rc = kfunc_register();
	if(rc != 0) {
		proc_destroy();
		loader_destory();
		threadlet_destroy();
		pr_err("nodrop_bpf: kfunc init failed (%d)\n", rc);
		return rc;
	}
	pr_info("nodrop_bpf: installed\n");
	return 0;
}

static void nodrop_bpf_exit(void)
{
	/* Unpublish the control plane and complete procfs rundown before any
	 * runtime or loader state reachable from its callbacks is dismantled. */
	proc_destroy();
	threadlet_proc_destroy();
	kfunc_unregister();
	if(threadlet_stop() != 0) {
		pr_err("nodrop_bpf: unload drain did not complete\n");
	}
	runtime_stop_recording();
	trace_flush_all();
	trace_stop();
	runtime_disable();
	loader_destory();
	threadlet_destroy();
	pr_info("nodrop_bpf: uninstalled\n");
}

module_init(nodrop_bpf_init);
module_exit(nodrop_bpf_exit);
