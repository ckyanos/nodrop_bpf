#ifndef NODROP_BPF_LKM_HYBRID_KMOD_H_
#define NODROP_BPF_LKM_HYBRID_KMOD_H_

#include "hybrid_abi.h"
#include "threadlet_relay_abi.h"
#include <linux/sched.h>

int nod_hybrid_ioctl_enable(const struct nod_hybrid_enable_req *req);
int nod_hybrid_ioctl_disable(void);
int nod_hybrid_ioctl_query(struct nod_hybrid_status *status);

void nod_hybrid_note_attach_ok(void);
void nod_hybrid_note_attach_fail(void);
void nod_hybrid_note_dual_write(void);
void nod_hybrid_note_relay_seen(void);
void nod_hybrid_note_relay_outcome(enum nod_threadlet_relay_result result);
bool nod_hybrid_enabled(void);
bool nod_hybrid_threadlet_full_enabled(void);
bool nod_hybrid_should_trace_task(const struct task_struct *task);

#endif
