#ifndef NODROP_BPF_LKM_NOD_HYBRID_RUNTIME_H_
#define NODROP_BPF_LKM_NOD_HYBRID_RUNTIME_H_

#include "hybrid_abi.h"
#include "threadlet_abi.h"
#include <linux/sched.h>

int nod_hybrid_runtime_enable(const struct nod_hybrid_enable_req *req);
int nod_hybrid_runtime_disable(void);
int nod_hybrid_runtime_query(struct nod_hybrid_status *status);
int nod_hybrid_runtime_start_recording(void);
int nod_hybrid_runtime_stop_recording(void);

bool nod_hybrid_runtime_is_recording(void);
bool nod_hybrid_runtime_should_trace_task(const struct task_struct *task);
bool nod_hybrid_runtime_should_trace_ids(nod_hybrid_u32 tgid, nod_hybrid_u32 tid);
bool nod_hybrid_runtime_tracepoint_debug_enabled(void);
nod_hybrid_u32 nod_hybrid_runtime_target_pid(void);
nod_hybrid_u32 nod_hybrid_runtime_mode(void);

void nod_hybrid_runtime_note_seen(void);
void nod_hybrid_runtime_note_emitted(void);
void nod_hybrid_runtime_note_dropped_ring_full(void);
void nod_hybrid_runtime_note_dropped_not_ready(void);
void nod_hybrid_runtime_note_skipped(void);
void nod_hybrid_runtime_note_isolated(void);
void nod_hybrid_runtime_set_active_threads(nod_hybrid_u32 active_threads);
void nod_hybrid_runtime_note_flush(enum nod_threadlet_flush_reason reason);
void nod_hybrid_runtime_set_last_error(int err);
void nod_hybrid_runtime_set_invariant_violation(bool violated);

#endif
