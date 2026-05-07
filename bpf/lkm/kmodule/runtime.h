#ifndef NODROP_BPF_LKM_NODROP_BPF_RUNTIME_H_
#define NODROP_BPF_LKM_NODROP_BPF_RUNTIME_H_

#include "nodrop_bpf_abi.h"
#include "threadlet_abi.h"
#include <linux/sched.h>

int runtime_enable(const struct nodrop_bpf_enable_req *req);
int runtime_disable(void);
int runtime_query(struct nodrop_bpf_status *status);
int runtime_start_recording(void);
int runtime_stop_recording(void);

bool runtime_is_recording(void);
bool runtime_should_trace_task(const struct task_struct *task);
bool runtime_should_trace_ids(nodrop_bpf_u32 tgid, nodrop_bpf_u32 tid);
bool runtime_tracepoint_debug_enabled(void);
nodrop_bpf_u32 runtime_target_pid(void);
nodrop_bpf_u32 runtime_mode(void);

void runtime_note_seen(void);
void runtime_note_emitted(void);
void runtime_note_dropped_ring_full(void);
void runtime_note_dropped_not_ready(void);
void runtime_note_skipped(void);
void runtime_note_isolated(void);
void runtime_set_active_threads(nodrop_bpf_u32 active_threads);
void runtime_note_flush(enum nod_threadlet_flush_reason reason);
void runtime_set_last_error(int err);
void runtime_set_invariant_violation(bool violated);

#endif
