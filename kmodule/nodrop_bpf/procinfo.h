#ifndef PROCINFO_H_
#define PROCINFO_H_

#include <linux/ptrace.h>
#include <linux/limits.h>
#include <linux/signal.h>
#include <linux/hashtable.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "events.h"
#include "common.h"

struct cred;
struct file;

struct nod_user_mapping {
	unsigned long addr;
	unsigned long len;
	unsigned long cookie_pgoff;
	unsigned long cookie_pages;
	bool registered;
};

enum nod_proc_status {
    NOD_UNKNOWN = 0,
	NOD_IN = 1,
	NOD_OUT = 2,
	NOD_CLONE = 3,
	NOD_SHARE = 4,
	NOD_RESTORE_CONTEXT = 5,
	NOD_RESTORE_SECURITY = 6,
};

struct nod_proc_context {
	int available;
	unsigned long fsbase;
	unsigned long gsbase;
	struct pt_regs regs;
};

struct nod_proc_security {
	int available;
	/* Following item should be switched in kernel */
	unsigned long child_tid;
	unsigned int seccomp_mode;
	sigset_t sigset;
	const struct cred *old_cred;
};

struct nod_proc_info {
	struct hlist_node rcu;
	struct list_head daemon_node;
	struct rcu_head rcu_head;
	refcount_t refs;
	pid_t pid;
	struct task_struct *task;
	struct mm_struct *mm;
	struct nod_buffer buffer;
	int ioctl_fd;
	u64 output_start_us;
	dev_t raw_output_device;
	unsigned long raw_output_inode;
	bool raw_output_initialized;
	uint64_t load_addr;
	uint64_t interp_load_addr;
	uint64_t entry_addr;
	uint64_t stack_addr;
	uint64_t stack_info_addr;
	unsigned long monitor_image_addr;
	unsigned long monitor_image_len;
	unsigned long monitor_interp_addr;
	unsigned long monitor_interp_len;
	unsigned long monitor_stack_addr;
	unsigned long monitor_stack_len;
	struct work_struct monitor_cleanup_work;
	struct work_struct storage_free_work;
	bool monitor_cleanup_mm_held;
	bool monitor_module_ref_held;
	bool retired;
	struct nod_user_mapping buffer_mapping;
	struct nod_user_mapping buffer_info_mapping;
	struct file *active_ioctl_file;
	struct file *active_raw_output_file;
	struct file *active_store_dir_file;
	struct callback_head monitor_work;
	bool monitor_work_queued;
	bool monitor_work_ref_held;
	bool mm_refresh_pending;
	unsigned long bpf_flush_flags;
	enum nod_proc_status status;
	struct nod_proc_context ctx;
	struct nod_proc_security sec;
	struct nod_stack_info stack;
};

#define nod_proc_set_in(proc)			nod_proc_set_status(proc, NOD_IN, -1)
#define nod_proc_set_out(proc)			nod_proc_set_status(proc, NOD_OUT, -1)
#define nod_proc_set_security(proc, fd)	nod_proc_set_status(proc, NOD_RESTORE_SECURITY, fd)
#define nod_proc_set_context(proc, fd)	nod_proc_set_status(proc, NOD_RESTORE_CONTEXT, fd)
#define nod_proc_set_status(proc, _status, _fd) \
	do{(proc)->status = (_status); (proc)->ioctl_fd = (_fd);}while(0)

#define NOD_PROC_TRAVERSE_CONTINUE  0
#define NOD_PROC_TRAVERSE_BREAK 	1

#endif //PROCINFO_H_
