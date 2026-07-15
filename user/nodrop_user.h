#ifndef NODROP_USER_H_
#define NODROP_USER_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../include/nodrop_bpf/shared_defs.h"

struct nod_filter_config {
	uint32_t pid;
	uint32_t tid;
	uint32_t uid;
	char comm[NOD_BPF_COMM_LEN];
};

struct nod_runtime_config {
	bool live;
	bool self_only;
	bool pid_set;
	bool tid_set;
	bool uid_set;
	bool comm_set;
	uint32_t pid;
	uint32_t tid;
	uint32_t uid;
	char comm[NOD_BPF_COMM_LEN];
	uint32_t data_snaplen;
	uint32_t thread_ring_size_mb;
	uint32_t duration_sec;
	uint32_t stats_interval_sec;
	const char *stats_file_path;
	const char *nodrop_bpf_ioctl_path;
	const char *lua_path;
	uint64_t lua_mtime_ns;
	const char *run_id;
	const char *completion_receipt_path;
};

struct nod_runtime_stats {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
	uint64_t dropped_ring_full;
	uint64_t dropped_not_ready;
	uint64_t skipped;
	uint64_t skip_tail_call_miss;
	uint64_t skip_filler_internal;
	uint64_t filtered;
	uint64_t drop_build_fail;
	uint64_t drop_submit_enospc;
	uint64_t drop_submit_not_ready;
	uint64_t drop_output_full;
};

#endif
