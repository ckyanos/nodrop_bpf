#ifndef NODROP_BPF_LKM_NODROP_BPF_TRACE_H_
#define NODROP_BPF_LKM_NODROP_BPF_TRACE_H_

int trace_start(void);
int trace_prepare_start(void);
void trace_stop(void);
void trace_flush_all(void);

#endif
