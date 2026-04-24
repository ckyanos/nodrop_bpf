#ifndef NODROP_BPF_HYBRID_KFUNC_H_
#define NODROP_BPF_HYBRID_KFUNC_H_

#include "../common/shared_defs.h"

#define NOD_BPF_KFUNC_EAGAIN 11
#define NOD_BPF_KFUNC_ENOSPC 28

#define NOD_BPF_THREADLET_SUBMIT_F_FORCE_FLUSH (1ULL << 0)
#define NOD_BPF_THREADLET_SUBMIT_F_FROM_EXIT (1ULL << 1)

#ifdef NOD_BPF_ENABLE_HYBRID_KFUNC
extern int nod_hybrid_bpf_submit(const void *data, unsigned int data__sz,
				 unsigned long long flags) __ksym __weak;
#define NOD_BPF_HAVE_HYBRID_KFUNC 1
#endif

#endif
