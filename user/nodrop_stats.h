#ifndef NODROP_STATS_H_
#define NODROP_STATS_H_

#include "../include/nodrop_bpf/nodrop_bpf_abi.h"
#include "nodrop_user.h"

struct nodrop_bpf;

int report_runtime_stats(struct nodrop_bpf *skel,
			 const char *stats_file_path,
			 const char *tag,
			 struct nod_runtime_stats *out);
int write_completion_receipt(const char *path,
			     const char *run_id,
			     const struct nod_runtime_stats *ebpf,
			     const struct nodrop_bpf_status *threadlet,
			     const struct nodrop_bpf_status *disabled);

#endif
