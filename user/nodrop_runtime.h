#ifndef NODROP_RUNTIME_H_
#define NODROP_RUNTIME_H_

#include "nodrop_user.h"

int enable_nodrop_bpf_threadlet_runtime(const struct nod_runtime_config *runtime,
					const struct nod_filter_config *filter);
int start_nodrop_bpf_threadlet_recording(void);
void stop_nodrop_bpf_threadlet_runtime(void);

#endif
