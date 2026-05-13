#ifndef NODROP_BPF_LKM_THREADLET_H_
#define NODROP_BPF_LKM_THREADLET_H_

#include <linux/types.h>
#include <linux/sched.h>
#include <linux/ptrace.h>

#include "events.h"
#include "procinfo.h"

#define THREADLET_RAW_MAX_EVENT_SIZE 4096U

struct threadlet_raw_submit {
	const void *data;
	u32 len;
	u64 flags;
};

int threadlet_init(void);
void threadlet_destroy(void);

int threadlet_start(void);
void threadlet_stop(void);

int threadlet_seed_current(void);
int threadlet_prepare_current(struct pt_regs *regs);
void threadlet_release_task(struct task_struct *task);
int threadlet_submit_raw(const struct threadlet_raw_submit *submit);
int threadlet_event_begin(u16 type, u64 flags);
int threadlet_event_append_param(u16 idx, u16 param_type,
					 const void *data, u32 len);
int threadlet_event_append_scalar(u16 idx, s64 value);
int threadlet_event_commit(void);
int threadlet_event_abort(u32 reason);
bool threadlet_needs_flush_current(void);
int threadlet_flush_current(struct pt_regs *regs);
int threadlet_force_exit_flush_current(struct pt_regs *regs);

#endif
