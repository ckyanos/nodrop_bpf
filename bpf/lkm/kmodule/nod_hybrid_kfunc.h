#ifndef NODROP_BPF_LKM_NOD_HYBRID_KFUNC_H_
#define NODROP_BPF_LKM_NOD_HYBRID_KFUNC_H_

#include <linux/types.h>

int nod_hybrid_kfunc_register(void);
void nod_hybrid_kfunc_unregister(void);

int nod_bpf_event_begin(u16 type, u64 flags);
int nod_bpf_event_append_param(u16 idx, u16 param_type,
			       const void *data, u32 data__sz);
int nod_bpf_event_append_scalar(u16 idx, s64 value);
int nod_bpf_event_commit(void);
int nod_bpf_event_abort(u32 reason);

#endif
