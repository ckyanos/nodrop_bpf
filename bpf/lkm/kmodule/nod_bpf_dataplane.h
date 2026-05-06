#ifndef NOD_BPF_DATAPLANE_H_
#define NOD_BPF_DATAPLANE_H_

#include <linux/types.h>
#include <linux/sched.h>
#include <linux/ptrace.h>

#include "events.h"
#include "procinfo.h"

#define NOD_BPF_RAW_MAX_EVENT_SIZE 4096U

struct nod_bpf_raw_submit {
	const void *data;
	u32 len;
	u64 flags;
};

int nod_bpf_dataplane_init(void);
void nod_bpf_dataplane_destroy(void);

int nod_bpf_dataplane_start(void);
void nod_bpf_dataplane_stop(void);

int nod_bpf_dataplane_seed_current(void);
int nod_bpf_dataplane_prepare_current(struct pt_regs *regs);
void nod_bpf_dataplane_release_task(struct task_struct *task);
int nod_bpf_dataplane_submit_raw(const struct nod_bpf_raw_submit *submit);
int nod_bpf_dataplane_event_begin(u16 type, u64 flags);
int nod_bpf_dataplane_event_append_param(u16 idx, u16 param_type,
					 const void *data, u32 len);
int nod_bpf_dataplane_event_append_scalar(u16 idx, s64 value);
int nod_bpf_dataplane_event_commit(void);
int nod_bpf_dataplane_event_abort(u32 reason);
bool nod_bpf_dataplane_needs_flush_current(void);
int nod_bpf_dataplane_flush_current(struct pt_regs *regs);
int nod_bpf_dataplane_force_exit_flush_current(struct pt_regs *regs);

#endif
