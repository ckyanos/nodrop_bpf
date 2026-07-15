#ifndef NODROP_RUNTIME_H_
#define NODROP_RUNTIME_H_

#include "nodrop_user.h"

struct nodrop_bpf;
struct nodrop_bpf_status;

int enable_nodrop_bpf_threadlet_runtime(const struct nod_runtime_config *runtime,
						const struct nod_filter_config *filter);
int start_nodrop_bpf_threadlet_recording(void);
int open_nodrop_bpf_admission(struct nodrop_bpf *skel);
int quiesce_nodrop_bpf_ingress(struct nodrop_bpf *skel);
int stop_nodrop_bpf_threadlet_recording(void);
int report_nodrop_bpf_threadlet_final_status(struct nodrop_bpf_status *out);
int disable_nodrop_bpf_threadlet_runtime(struct nodrop_bpf_status *out);

#endif
