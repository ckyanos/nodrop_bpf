#ifndef NODROP_BPF_LKM_NOD_HYBRID_TRACE_H_
#define NODROP_BPF_LKM_NOD_HYBRID_TRACE_H_

int nod_hybrid_trace_start(void);
int nod_hybrid_trace_prepare_start(void);
void nod_hybrid_trace_stop(void);
void nod_hybrid_trace_flush_all(void);

#endif
