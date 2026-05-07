#ifndef NODROP_BPF_LKM_HYBRID_KMOD_H_
#define NODROP_BPF_LKM_HYBRID_KMOD_H_

#include "nodrop_bpf_abi.h"
#include "threadlet_abi.h"
#include <linux/sched.h>

int nodrop_bpf_ioctl_enable(const struct nodrop_bpf_enable_req *req);
int nodrop_bpf_ioctl_disable(void);
int nodrop_bpf_ioctl_query(struct nodrop_bpf_status *status);

void nodrop_bpf_note_attach_ok(void);
void nodrop_bpf_note_attach_fail(void);
void nodrop_bpf_note_dual_write(void);
void nodrop_bpf_note_threadlet_seen(void);
void nodrop_bpf_note_threadlet_outcome(enum nod_threadlet_result result);
bool nodrop_bpf_enabled(void);
bool nodrop_bpf_threadlet_full_enabled(void);
bool nodrop_bpf_should_trace_task(const struct task_struct *task);

#endif
