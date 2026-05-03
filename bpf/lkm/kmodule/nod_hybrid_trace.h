#ifndef NODROP_BPF_LKM_NOD_HYBRID_TRACE_H_
#define NODROP_BPF_LKM_NOD_HYBRID_TRACE_H_

#include "hybrid_abi.h"

int nod_hybrid_trace_start(void);
int nod_hybrid_trace_prepare_start(void);
void nod_hybrid_trace_stop(void);
void nod_hybrid_trace_flush_all(void);
int nod_hybrid_trace_submit(const struct nod_hybrid_submit_req *req);

#endif
