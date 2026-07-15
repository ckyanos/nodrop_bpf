#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/uaccess.h>
#include <linux/types.h>
#include <linux/fs.h>
#include <linux/ptrace.h>
#include <linux/signal.h>
#include <linux/thread_info.h>
#include <linux/types.h>
#include <linux/fdtable.h>
#include "nodrop.h"
#include "common.h"
#include "procinfo.h"


enum which_selector {
	FS,
	GS
};

unsigned int 
nod_get_seccomp(void)
{
    return seccomp_mode(&current->seccomp);
}

static void 
nod_write_fsbase(unsigned long fsbase)
{
    preempt_disable();
    loadsegment(fs, 0);
    wrmsrl(MSR_FS_BASE, fsbase);
    current->thread.FSBASE = fsbase;
    preempt_enable();
}

static void
nod_write_gsbase(unsigned long gsbase)
{
    preempt_disable();
    load_gs_index(0);
    wrmsrl(MSR_KERNEL_GS_BASE, gsbase);
    current->thread.GSBASE = gsbase;
    preempt_enable();
}

static void 
__restore_security(struct nod_proc_security *sec)
{
    if (!sec->available)
        return;

    // Restore signals
    sigprocmask(SIG_SETMASK, &sec->sigset, 0);

    /* Kernel will wake up futex address pointed to `current->clear_child_tid` at do_exit().
     * This address may be modified by monitor so it should be saved and restored when exit the monitor */
    current->clear_child_tid = (int __user *)sec->child_tid;

    sec->available = 0;
}

int
nod_prepare_security(struct nod_proc_info *p)
{
    sigset_t sigset;
    struct nod_proc_security *sec = &p->sec;
    if (sec->available)
        return -EBUSY;

    /* The monitor executes in the target mm, whose sibling threads can alter
     * mappings.  Never carry elevated credentials or weaken seccomp across a
     * return to userspace; an incompatible target sandbox must fail closed. */
    sec->old_cred = NULL;
    sec->seccomp_mode = nod_get_seccomp();

    // Block all signals except SIGKILL and SIGSTOP
    sigfillset(&sigset);
    sigdelsetmask(&sigset, sigmask(SIGKILL)|sigmask(SIGSTOP));
    sigprocmask(SIG_SETMASK, &sigset, &sec->sigset);

    /* TODO:
     *  - robust_list may be saved too */
    sec->child_tid = (unsigned long)current->clear_child_tid;

    sec->available = 1;
    return 0;
}

void
nod_restore_security(struct nod_proc_info *p)
{
    __restore_security(&p->sec);
}

void
nod_restore_context(struct nod_proc_info *p, struct pt_regs *regs)
{
    struct nod_proc_context *ctx = &p->ctx;

    if (!ctx->available)
        return;

    memcpy(regs, &ctx->regs, sizeof(*regs));

    nod_write_gsbase(ctx->gsbase);
    nod_write_fsbase(ctx->fsbase);

    ctx->available = 0;
}

void
nod_prepare_context(struct nod_proc_info *p, struct pt_regs *regs)
{
    struct nod_proc_context *ctx = &p->ctx;

    ctx->fsbase = current->thread.FSBASE;
    ctx->gsbase = current->thread.GSBASE;

    memcpy(&ctx->regs, regs, sizeof(*regs));

    ctx->available = 1;
}
