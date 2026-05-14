/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Bundled NoDrop BPF table snapshot. Do not edit. */
#ifndef NODROP_BPF_TABLES_DYNAMIC_PARAMS_H_
#define NODROP_BPF_TABLES_DYNAMIC_PARAMS_H_

#include "../../../include/nodrop_bpf/shared_defs.h"

struct nodrop_bpf_dynamic_param_row {
	unsigned char type;
	unsigned char fmt;
};

static const struct nodrop_bpf_dynamic_param_row sockopt_dynamic_param[] = {
	[NOD_SOCKOPT_IDX_UNKNOWN] = { .type = PT_BYTEBUF, .fmt = PF_HEX },
	[NOD_SOCKOPT_IDX_ERRNO] = { .type = PT_ERRNO, .fmt = PF_DEC },
	[NOD_SOCKOPT_IDX_UINT32] = { .type = PT_UINT32, .fmt = PF_DEC },
	[NOD_SOCKOPT_IDX_UINT64] = { .type = PT_UINT64, .fmt = PF_DEC },
	[NOD_SOCKOPT_IDX_TIMEVAL] = { .type = PT_RELTIME, .fmt = PF_DEC },
};

static const struct nodrop_bpf_dynamic_param_row ptrace_dynamic_param[] = {
	[NOD_PTRACE_IDX_UINT64] = { .type = PT_UINT64, .fmt = PF_HEX },
	[NOD_PTRACE_IDX_SIGTYPE] = { .type = PT_SIGTYPE, .fmt = PF_DEC },
};

static const struct nodrop_bpf_dynamic_param_row bpf_dynamic_param[] = {
	[NOD_BPF_IDX_FD] = { .type = PT_FD, .fmt = PF_DEC },
	[NOD_BPF_IDX_RES] = { .type = PT_ERRNO, .fmt = PF_DEC },
};

#endif
