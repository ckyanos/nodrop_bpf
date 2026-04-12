#ifndef NODROP_BPF_LKM_NOD_HYBRID_RUNTIME_H_
#define NODROP_BPF_LKM_NOD_HYBRID_RUNTIME_H_

#include "hybrid_abi.h"

int nod_hybrid_runtime_enable(const struct nod_hybrid_enable_req *req);
int nod_hybrid_runtime_disable(void);
int nod_hybrid_runtime_query(struct nod_hybrid_status *status);

#endif
