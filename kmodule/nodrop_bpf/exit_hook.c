#include <linux/errno.h>
#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/version.h>
#include <asm/syscall.h>
#include <asm/unistd.h>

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
typedef void (*nod_do_exit_t)(long code);

static void notrace nod_do_exit_restore_thunk(unsigned long ip,
					       unsigned long parent_ip,
					       struct ftrace_ops *ops,
					       NOD_EXIT_FTRACE_REGS_TYPE *fregs);
static void notrace nod_x64_sys_call_exit_thunk(unsigned long ip,
						unsigned long parent_ip,
						struct ftrace_ops *ops,
						NOD_EXIT_FTRACE_REGS_TYPE *fregs);
static int nod_do_exit_restore_stop(void);
static __noreturn void notrace nod_do_exit_hook(long code);

/* ftrace initializes private hash and lock state inside each ops object.
 * Keep these objects intact after their first filter/register operation so a
 * later start can safely reuse the Linux 6.8 lifecycle state. */
static struct ftrace_ops g_exit_ftrace_ops = {
	.func = nod_x64_sys_call_exit_thunk,
	.flags = FTRACE_OPS_FL_SAVE_REGS |
		 FTRACE_OPS_FL_RECURSION |
		 FTRACE_OPS_FL_IPMODIFY,
};
static struct ftrace_ops g_do_exit_ftrace_ops = {
	.func = nod_do_exit_restore_thunk,
	.flags = FTRACE_OPS_FL_SAVE_REGS |
		 FTRACE_OPS_FL_RECURSION |
		 FTRACE_OPS_FL_IPMODIFY,
};
static nod_x64_sys_call_t g_old_x64_sys_call;
static nod_do_exit_t g_old_do_exit;
static unsigned long g_x64_sys_call_addr;
static unsigned long g_do_exit_addr;
static bool g_exit_ftrace_hooked;
static bool g_exit_ftrace_filtered;
static bool g_do_exit_ftrace_hooked;
static bool g_do_exit_ftrace_filtered;
static bool g_exit_ftrace_stopping = true;

static unsigned long nod_exit_lookup_name(const char *name)
{
	typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
	struct kprobe kp = {
		.symbol_name = "kallsyms_lookup_name",
	};
	kallsyms_lookup_name_t kallsyms_lookup_name;
	unsigned long addr = 0;
	int rc;

	rc = register_kprobe(&kp);
	if(rc != 0) {
		pr_err("nodrop_bpf: register kallsyms lookup kprobe failed (%d)\n", rc);
		return 0;
	}
	kallsyms_lookup_name = (kallsyms_lookup_name_t)kp.addr;
	if(kallsyms_lookup_name) {
		addr = kallsyms_lookup_name(name);
	}
	unregister_kprobe(&kp);
	return addr;
}

static __always_inline bool nod_exit_is_exit_nr(unsigned int nr)
{
	return nr == __NR_exit || nr == __NR_exit_group;
}

static void notrace nod_do_exit_restore_thunk(unsigned long ip,
				       unsigned long parent_ip,
				       struct ftrace_ops *ops,
				       NOD_EXIT_FTRACE_REGS_TYPE *fregs)
{
	(void)ip;
	(void)ops;
	if(within_module(parent_ip, THIS_MODULE)) {
		return;
	}
	if(unlikely(READ_ONCE(g_exit_ftrace_stopping)) ||
	   unlikely(current->flags & PF_KTHREAD) ||
	   unlikely(!fregs) || unlikely(!READ_ONCE(g_old_do_exit))) {
		return;
	}
	nod_exit_ftrace_set_ip(fregs, (unsigned long)nod_do_exit_hook);
}

static __noreturn void notrace nod_do_exit_hook(long code)
{
	nod_do_exit_t old_do_exit = READ_ONCE(g_old_do_exit);

	if(unlikely(!old_do_exit)) {
		pr_emerg("nodrop_bpf: do_exit redirect lost original target\n");
		BUG();
	}
	threadlet_prepare_do_exit_current();
	old_do_exit(code);
	BUG();
}

static int nod_do_exit_restore_start(void)
{
	int cleanup_rc;
	int rc;

	g_do_exit_addr = nod_exit_lookup_name("do_exit");
	if(!g_do_exit_addr) {
		pr_err("nodrop_bpf: cannot find do_exit for fatal monitor cleanup\n");
		return -ENOENT;
	}
	g_old_do_exit = (nod_do_exit_t)g_do_exit_addr;
	rc = ftrace_set_filter_ip(&g_do_exit_ftrace_ops, g_do_exit_addr, 0, 0);
	if(rc != 0) {
		pr_err("nodrop_bpf: set ftrace filter do_exit failed (%d)\n", rc);
		g_old_do_exit = NULL;
		g_do_exit_addr = 0;
		return rc;
	}
	g_do_exit_ftrace_filtered = true;
	rc = register_ftrace_function(&g_do_exit_ftrace_ops);
	if(rc != 0) {
		pr_err("nodrop_bpf: register do_exit restore hook failed (%d)\n", rc);
		cleanup_rc = nod_do_exit_restore_stop();
		if(cleanup_rc != 0) {
			pr_err("nodrop_bpf: cleanup after do_exit hook failure failed (%d)\n",
			       cleanup_rc);
			return cleanup_rc;
		}
		return rc;
	}
	g_do_exit_ftrace_hooked = true;
	return 0;
}

static int nod_do_exit_restore_stop(void)
{
	int rc;

	if(g_do_exit_ftrace_hooked) {
		rc = unregister_ftrace_function(&g_do_exit_ftrace_ops);
		if(rc != 0) {
			pr_err("nodrop_bpf: unregister do_exit restore hook failed (%d)\n",
			       rc);
			return rc;
		}
		g_do_exit_ftrace_hooked = false;
		/* An IPMODIFY callback may already have redirected a task that has left
		 * ftrace but not entered nod_do_exit_hook yet.  Wait before any later
		 * cleanup path can clear the original target pointer. */
		synchronize_rcu_tasks_rude();
	}
	if(g_do_exit_ftrace_filtered) {
		if(!g_do_exit_addr) {
			pr_err("nodrop_bpf: do_exit filter state has no address\n");
			return -EINVAL;
		}
		rc = ftrace_set_filter_ip(&g_do_exit_ftrace_ops,
					  g_do_exit_addr, 1, 0);
		if(rc != 0) {
			pr_err("nodrop_bpf: remove ftrace filter do_exit failed (%d)\n",
			       rc);
			return rc;
		}
		g_do_exit_ftrace_filtered = false;
	}
	g_old_do_exit = NULL;
	g_do_exit_addr = 0;
	return 0;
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
	rc = threadlet_force_exit_flush_current((struct pt_regs *)regs);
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
	regs = nod_exit_ftrace_get_regs(fregs);
	if(!regs) {
		return;
	}
	nr = (unsigned int)regs->si;
	if(!nod_exit_is_exit_nr(nr)) {
		return;
	}
	if(!threadlet_prepare_exit_hook()) {
		return;
	}

	nod_exit_ftrace_set_ip(fregs, (unsigned long)nod_x64_sys_call_exit_hook);
}

static int nod_x64_sys_call_exit_stop(void)
{
	int rc;

	if(g_exit_ftrace_hooked) {
		rc = unregister_ftrace_function(&g_exit_ftrace_ops);
		if(rc != 0) {
			pr_err("nodrop_bpf: unregister ftrace exit hook failed (%d)\n", rc);
			return rc;
		}
		g_exit_ftrace_hooked = false;
	}
	if(g_exit_ftrace_filtered) {
		if(!g_x64_sys_call_addr) {
			pr_err("nodrop_bpf: x64_sys_call filter state has no address\n");
			return -EINVAL;
		}
		rc = ftrace_set_filter_ip(&g_exit_ftrace_ops,
					  g_x64_sys_call_addr, 1, 0);
		if(rc != 0) {
			pr_err("nodrop_bpf: remove ftrace filter x64_sys_call failed (%d)\n",
			       rc);
			return rc;
		}
		g_exit_ftrace_filtered = false;
	}
	g_x64_sys_call_addr = 0;
	g_old_x64_sys_call = NULL;
	return 0;
}

int exit_hook_start(void)
{
	int cleanup_rc;
	int rc;

	if(g_exit_ftrace_hooked && g_exit_ftrace_filtered &&
	   g_do_exit_ftrace_hooked && g_do_exit_ftrace_filtered &&
	   g_old_do_exit &&
	   !READ_ONCE(g_exit_ftrace_stopping)) {
		return 0;
	}
	if(g_exit_ftrace_hooked || g_exit_ftrace_filtered ||
	   g_do_exit_ftrace_hooked || g_do_exit_ftrace_filtered ||
	   g_x64_sys_call_addr || g_do_exit_addr || g_old_x64_sys_call ||
	   g_old_do_exit) {
		pr_err("nodrop_bpf: cannot start ftrace exit hooks with cleanup pending\n");
		return -EBUSY;
	}
	rc = nod_do_exit_restore_start();
	if(rc != 0) {
		return rc;
	}

	g_x64_sys_call_addr = nod_exit_lookup_name("x64_sys_call");
	if(!g_x64_sys_call_addr) {
		pr_err("nodrop_bpf: cannot find x64_sys_call for ftrace exit hook\n");
		cleanup_rc = exit_hook_stop();
		if(cleanup_rc != 0) {
			pr_err("nodrop_bpf: cleanup after x64_sys_call lookup failure failed (%d)\n",
			       cleanup_rc);
			return cleanup_rc;
		}
		return -ENOENT;
	}

	rc = ftrace_set_filter_ip(&g_exit_ftrace_ops, g_x64_sys_call_addr, 0, 0);
	if(rc != 0) {
		pr_err("nodrop_bpf: set ftrace filter x64_sys_call failed (%d)\n", rc);
		cleanup_rc = exit_hook_stop();
		if(cleanup_rc != 0) {
			pr_err("nodrop_bpf: cleanup after x64_sys_call filter failure failed (%d)\n",
			       cleanup_rc);
			return cleanup_rc;
		}
		return rc;
	}
	g_exit_ftrace_filtered = true;

	g_old_x64_sys_call = (nod_x64_sys_call_t)g_x64_sys_call_addr;
	WRITE_ONCE(g_exit_ftrace_stopping, false);
	rc = register_ftrace_function(&g_exit_ftrace_ops);
	if(rc != 0) {
		pr_err("nodrop_bpf: register ftrace exit hook failed (%d)\n", rc);
		WRITE_ONCE(g_exit_ftrace_stopping, true);
		cleanup_rc = exit_hook_stop();
		if(cleanup_rc != 0) {
			pr_err("nodrop_bpf: cleanup after ftrace exit registration failure failed (%d)\n",
			       cleanup_rc);
			return cleanup_rc;
		}
		return rc;
	}

	g_exit_ftrace_hooked = true;
	pr_info("nodrop_bpf: ftrace exit/exit_group hook enabled\n");
	return 0;
}

int exit_hook_stop(void)
{
	int first_rc = 0;
	int rc;

	if(!g_exit_ftrace_hooked && !g_exit_ftrace_filtered &&
	   !g_do_exit_ftrace_hooked && !g_do_exit_ftrace_filtered &&
	   !g_x64_sys_call_addr && !g_do_exit_addr && !g_old_x64_sys_call &&
	   !g_old_do_exit) {
		return 0;
	}

	WRITE_ONCE(g_exit_ftrace_stopping, true);
	rc = nod_x64_sys_call_exit_stop();
	if(rc != 0) {
		first_rc = rc;
	}
	rc = nod_do_exit_restore_stop();
	if(rc != 0) {
		if(first_rc == 0) {
			first_rc = rc;
		}
	}
	return first_rc;
}
