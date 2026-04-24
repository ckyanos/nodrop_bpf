#ifndef NODROP_BPF_LKM_NOD_HYBRID_KFUNC_H_
#define NODROP_BPF_LKM_NOD_HYBRID_KFUNC_H_

#include <linux/types.h>

int nod_hybrid_kfunc_register(void);
void nod_hybrid_kfunc_unregister(void);

int nod_hybrid_bpf_submit(const void *data, u32 data__sz, u64 flags);

#endif
