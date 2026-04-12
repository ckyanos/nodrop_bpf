#ifndef NODROP_BPF_LKM_THREADLET_RELAY_KMOD_H_
#define NODROP_BPF_LKM_THREADLET_RELAY_KMOD_H_

#include <linux/types.h>

#include "threadlet_relay_abi.h"
#include "events.h"

struct nod_proc_info;
struct nod_event_data;

enum nod_threadlet_relay_result nod_threadlet_submit(const void *evt_ptr,
						     nod_threadlet_u32 evt_len,
						     nod_threadlet_u64 flags);

enum nod_threadlet_relay_result nod_threadlet_submit_syscall(struct nod_proc_info *p,
							    enum nod_event_type type,
							    struct nod_event_data *event_datap,
							    nod_threadlet_u64 flags);

int nod_threadlet_flush_current(nod_threadlet_u32 reason);

/*
 * Runtime capability probe for Hybrid full-gate.
 * If this returns false, userspace must fail fast instead of silently degrading.
 */
bool nod_threadlet_relay_kfunc_ready(void);

#endif
