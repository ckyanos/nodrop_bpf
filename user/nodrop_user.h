#ifndef NODROP_USER_H_
#define NODROP_USER_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../include/nodrop_bpf/shared_defs.h"

#define NOD_PROTECTED_SET_MAX NOD_BPF_PROTECTED_SET_MAX

struct nod_filter_config {
	uint32_t pid;
	uint32_t tid;
	uint32_t uid;
	uint32_t protected_pid;
	uint32_t protected_tid;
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
	uint32_t protected_pids[NOD_PROTECTED_SET_MAX];
	uint32_t protected_tids[NOD_PROTECTED_SET_MAX];
	size_t protected_pid_count;
	size_t protected_tid_count;
	uint32_t data_snaplen;
	uint32_t drop_policy;
	uint32_t thread_isolation_enable;
	uint32_t thread_budget_events;
	uint32_t thread_reserved_events;
	uint32_t thread_bucket_count;
	uint32_t thread_bucket_budget_events;
	uint32_t isolation_channels;
	uint32_t strict_thread_isolation_enable;
	uint32_t nodrop_bpf_threadlet_enable;
	uint32_t thread_window_ms;
	uint32_t thread_sync_interval_ms;
	uint32_t thread_ring_size_mb;
	uint32_t duration_sec;
	uint32_t stats_interval_sec;
	const char *stats_file_path;
	const char *nodrop_bpf_ioctl_path;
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
	uint64_t isolated;
	uint64_t drop_build_fail;
	uint64_t drop_submit_enospc;
	uint64_t drop_submit_not_ready;
	uint64_t drop_output_full;
	uint64_t fallback_exit_regs;
};

#endif
