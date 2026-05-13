#ifndef NODROP_BPF_EVENT_TABLE_H_
#define NODROP_BPF_EVENT_TABLE_H_

#include "../common/shared_defs.h"
#include "nodrop_bpf_tables/event_schema.h"
#include "nodrop_bpf_tables/event_filler_table.h"
#include "nodrop_bpf_tables/filler_ids.h"

#define NOD_BPF_MAX_AUTOFILL_ARGS NODROP_BPF_MAX_AUTOFILL_ARGS
#define NOD_BPF_APT_REG NODROP_BPF_APT_REG
#define NOD_BPF_APT_SOCK NODROP_BPF_APT_SOCK
#define NOD_BPF_NOD_FILLER_MAX NODROP_BPF_FILLER_MAX

struct nod_bpf_event_entry {
	unsigned short filler_id;
	unsigned short nparams;
	unsigned short n_autofill_args;
	unsigned short paramtype;
};

static __always_inline unsigned int nod_bpf_event_nparams(unsigned short event_type)
{
	if(event_type >= NODE_EVENT_MAX) {
		return 0;
	}
	return nodrop_bpf_event_schema[event_type].nparams;
}

static __always_inline unsigned short nod_bpf_event_param_type(unsigned short event_type,
							      unsigned int idx)
{
	if(event_type >= NODE_EVENT_MAX || idx >= NODROP_BPF_MAX_EVENT_PARAMS ||
	   idx >= nodrop_bpf_event_schema[event_type].nparams) {
		return PT_NONE;
	}
	return nodrop_bpf_event_schema[event_type].params[idx].type;
}

static __always_inline unsigned short nod_bpf_event_filler_id(unsigned short event_type)
{
	if(event_type >= NODE_EVENT_MAX) {
		return NODROP_BPF_FILLER_MAX;
	}
	return nodrop_bpf_event_filler_table[event_type].filler_id;
}

static __always_inline unsigned short nod_bpf_event_autofill_nargs(unsigned short event_type)
{
	if(event_type >= NODE_EVENT_MAX) {
		return 0;
	}
	return nodrop_bpf_event_filler_table[event_type].n_autofill_args;
}

static __always_inline unsigned short nod_bpf_event_autofill_paramtype(unsigned short event_type)
{
	if(event_type >= NODE_EVENT_MAX) {
		return NODROP_BPF_APT_REG;
	}
	return nodrop_bpf_event_filler_table[event_type].paramtype;
}

static __always_inline short nod_bpf_event_autofill_arg_id(unsigned short event_type,
							   unsigned int idx)
{
	if(event_type >= NODE_EVENT_MAX || idx >= NODROP_BPF_MAX_AUTOFILL_ARGS) {
		return 0;
	}
	return nodrop_bpf_event_filler_table[event_type].autofill_args[idx].id;
}

static __always_inline long long nod_bpf_event_autofill_default(unsigned short event_type,
								unsigned int idx)
{
	if(event_type >= NODE_EVENT_MAX || idx >= NODROP_BPF_MAX_AUTOFILL_ARGS) {
		return 0;
	}
	return nodrop_bpf_event_filler_table[event_type].autofill_args[idx].default_val;
}

#endif
