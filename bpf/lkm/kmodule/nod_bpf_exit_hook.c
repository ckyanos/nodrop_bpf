#include <linux/errno.h>
#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/version.h>
#include <asm/syscall.h>
#include <asm/unistd.h>

#include "nod_bpf_dataplane.h"
#include "nod_bpf_exit_hook.h"
#include "nod_hybrid_runtime.h"
#include "nodrop.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
#define NOD_EXIT_FTRACE_REGS_TYPE struct ftrace_regs
static inline struct pt_regs *nod_exit_ftrace_get_regs(struct ftrace_regs *fregs)
{
	return ftrace_get_regs(fregs);
}

static inline void nod_exit_ftrace_set_ip(struct ftrace_regs *fregs, unsigned long ip)
{
	ftrace_regs_set_instruction_pointer(fregs, ip);
}
#else
#define NOD_EXIT_FTRACE_REGS_TYPE struct pt_regs
static inline struct pt_regs *nod_exit_ftrace_get_regs(struct pt_regs *regs)
{
	return regs;
}

static inline void nod_exit_ftrace_set_ip(struct pt_regs *regs, unsigned long ip)
{
	instruction_pointer_set(regs, ip);
}
#endif

typedef long (*nod_x64_sys_call_t)(const struct pt_regs *, unsigned int);

static struct ftrace_ops g_exit_ftrace_ops;
static nod_x64_sys_call_t g_old_x64_sys_call;
static unsigned long g_x64_sys_call_addr;
static bool g_exit_ftrace_hooked;
static bool g_exit_ftrace_stopping = true;

static struct kprobe g_kp_lookup = {
	.symbol_name = "kallsyms_lookup_name",
};

static bool unsafe_exit_hooks = false;
module_param_named(unsafe_exit_hooks, unsafe_exit_hooks, bool, 0644);
MODULE_PARM_DESC(unsafe_exit_hooks,
		 "Enable experimental exit/exit_group monitor flush hook");

static unsigned long nod_exit_lookup_name(const char *name)
{
	typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
	kallsyms_lookup_name_t kallsyms_lookup_name;
	unsigned long addr = 0;

	if(register_kprobe(&g_kp_lookup) != 0) {
		return 0;
	}
	kallsyms_lookup_name = (kallsyms_lookup_name_t)g_kp_lookup.addr;
	if(kallsyms_lookup_name) {
		addr = kallsyms_lookup_name(name);
	}
	unregister_kprobe(&g_kp_lookup);
	return addr;
}

static __always_inline bool nod_exit_is_exit_nr(unsigned int nr)
{
	return nr == __NR_exit || nr == __NR_exit_group;
}

static long notrace nod_x64_sys_call_exit_hook(const struct pt_regs *regs, unsigned int nr)
{
	int rc;

	if(unlikely(!g_old_x64_sys_call)) {
		return -ENOSYS;
	}
	if(unlikely(!nod_exit_is_exit_nr(nr))) {
		return g_old_x64_sys_call(regs, nr);
	}
	if(unlikely(!nod_hybrid_runtime_is_recording() ||
		    !nod_hybrid_runtime_should_trace_task(current))) {
		return g_old_x64_sys_call(regs, nr);
	}
	rc = nod_bpf_dataplane_force_exit_flush_current((struct pt_regs *)regs);
	if(rc == NOD_SUCCESS_LOAD) {
		return -EAGAIN;
	}
	return g_old_x64_sys_call(regs, nr);
}

static void notrace nod_x64_sys_call_exit_thunk(unsigned long ip,
						unsigned long parent_ip,
						struct ftrace_ops *ops,
						NOD_EXIT_FTRACE_REGS_TYPE *fregs)
{
	struct pt_regs *regs;
	unsigned int nr;

	(void)ip;
	(void)ops;
	if(within_module(parent_ip, THIS_MODULE)) {
		return;
	}
	if(unlikely(READ_ONCE(g_exit_ftrace_stopping))) {
		return;
	}
	if(unlikely(current->flags & PF_KTHREAD)) {
		return;
	}
	if(unlikely(!nod_hybrid_runtime_is_recording() ||
		    !nod_hybrid_runtime_should_trace_task(current))) {
		return;
	}

	regs = nod_exit_ftrace_get_regs(fregs);
	if(!regs) {
		return;
	}
	nr = (unsigned int)regs->si;
	if(!nod_exit_is_exit_nr(nr)) {
		return;
	}

	nod_exit_ftrace_set_ip(fregs, (unsigned long)nod_x64_sys_call_exit_hook);
}

int nod_bpf_exit_hook_start(void)
{
	int rc;

	if(!unsafe_exit_hooks) {
		return 0;
	}
	if(g_exit_ftrace_hooked) {
		return 0;
	}

	g_x64_sys_call_addr = nod_exit_lookup_name("x64_sys_call");
	if(!g_x64_sys_call_addr) {
		pr_err("nodrop_bpf: cannot find x64_sys_call for ftrace exit hook\n");
		return -ENOENT;
	}

	memset(&g_exit_ftrace_ops, 0, sizeof(g_exit_ftrace_ops));
	g_exit_ftrace_ops.func = nod_x64_sys_call_exit_thunk;
	g_exit_ftrace_ops.flags = FTRACE_OPS_FL_SAVE_REGS |
				  FTRACE_OPS_FL_RECURSION |
				  FTRACE_OPS_FL_IPMODIFY;

	rc = ftrace_set_filter_ip(&g_exit_ftrace_ops, g_x64_sys_call_addr, 0, 0);
	if(rc != 0) {
		pr_err("nodrop_bpf: set ftrace filter x64_sys_call failed (%d)\n", rc);
		return rc;
	}

	g_old_x64_sys_call = (nod_x64_sys_call_t)g_x64_sys_call_addr;
	WRITE_ONCE(g_exit_ftrace_stopping, false);
	rc = register_ftrace_function(&g_exit_ftrace_ops);
	if(rc != 0) {
		pr_err("nodrop_bpf: register ftrace exit hook failed (%d)\n", rc);
		ftrace_set_filter_ip(&g_exit_ftrace_ops, g_x64_sys_call_addr, 1, 0);
		memset(&g_exit_ftrace_ops, 0, sizeof(g_exit_ftrace_ops));
		g_x64_sys_call_addr = 0;
		g_old_x64_sys_call = NULL;
		WRITE_ONCE(g_exit_ftrace_stopping, true);
		return rc;
	}

	g_exit_ftrace_hooked = true;
	pr_info("nodrop_bpf: ftrace exit/exit_group hook enabled\n");
	return 0;
}

void nod_bpf_exit_hook_stop(void)
{
	int rc;

	if(!g_exit_ftrace_hooked) {
		return;
	}

	WRITE_ONCE(g_exit_ftrace_stopping, true);
	rc = unregister_ftrace_function(&g_exit_ftrace_ops);
	if(rc != 0) {
		pr_warn("nodrop_bpf: unregister ftrace exit hook failed (%d)\n", rc);
	}
	if(g_x64_sys_call_addr) {
		ftrace_set_filter_ip(&g_exit_ftrace_ops, g_x64_sys_call_addr, 1, 0);
	}
	memset(&g_exit_ftrace_ops, 0, sizeof(g_exit_ftrace_ops));
	g_exit_ftrace_hooked = false;
	g_x64_sys_call_addr = 0;
	g_old_x64_sys_call = NULL;
}
