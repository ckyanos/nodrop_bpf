#ifndef NODROP_BPF_EVENT_ABI_H_
#define NODROP_BPF_EVENT_ABI_H_

#include "../common/event_table_defs.h"
#include "event_table.h"

enum nod_bpf_autofill_source {
	NOD_BPF_AUTOFILL_ARG = 1,
	NOD_BPF_AUTOFILL_RET = 2,
	NOD_BPF_AUTOFILL_DEFAULT = 3,
};

enum nod_bpf_autofill_width {
	NOD_BPF_AUTOFILL_S32 = 1,
	NOD_BPF_AUTOFILL_U32 = 2,
	NOD_BPF_AUTOFILL_S64 = 3,
	NOD_BPF_AUTOFILL_U64 = 4,
	NOD_BPF_AUTOFILL_STR = 5,
};

struct nod_bpf_autofill_spec {
	unsigned char source;
	unsigned char arg_index;
	unsigned char width;
	long long default_val;
};

static __always_inline unsigned int nod_bpf_event_nparams(unsigned short event_type)
{
	return nod_event_nparams_lookup(event_type);
}

static __always_inline bool nod_bpf_event_autofill_lookup(unsigned short event_type,
							  unsigned int param_index,
							  struct nod_bpf_autofill_spec *spec)
{
	if(!spec) {
		return false;
	}

#define NOD_BPF_AUTOFILL_SOURCE_ARG NOD_BPF_AUTOFILL_ARG
#define NOD_BPF_AUTOFILL_SOURCE_RET NOD_BPF_AUTOFILL_RET
#define NOD_BPF_AUTOFILL_SOURCE_DEFAULT NOD_BPF_AUTOFILL_DEFAULT
#define NOD_BPF_AUTOFILL_WIDTH_S32 NOD_BPF_AUTOFILL_S32
#define NOD_BPF_AUTOFILL_WIDTH_U32 NOD_BPF_AUTOFILL_U32
#define NOD_BPF_AUTOFILL_WIDTH_S64 NOD_BPF_AUTOFILL_S64
#define NOD_BPF_AUTOFILL_WIDTH_U64 NOD_BPF_AUTOFILL_U64
#define NOD_BPF_AUTOFILL_WIDTH_STR NOD_BPF_AUTOFILL_STR
#define NOD_BPF_AUTOFILL_IF(evt, idx, src, val, width_name) \
	if(event_type == (unsigned short)(evt) && param_index == (unsigned int)(idx)) { \
		spec->source = NOD_BPF_AUTOFILL_SOURCE_##src; \
		spec->arg_index = (unsigned char)(val); \
		spec->width = NOD_BPF_AUTOFILL_WIDTH_##width_name; \
		spec->default_val = (long long)(val); \
		return true; \
	}
	NOD_EVENT_AUTOFILL_TABLE(NOD_BPF_AUTOFILL_IF)
#undef NOD_BPF_AUTOFILL_IF
#undef NOD_BPF_AUTOFILL_WIDTH_U64
#undef NOD_BPF_AUTOFILL_WIDTH_S64
#undef NOD_BPF_AUTOFILL_WIDTH_U32
#undef NOD_BPF_AUTOFILL_WIDTH_S32
#undef NOD_BPF_AUTOFILL_WIDTH_STR
#undef NOD_BPF_AUTOFILL_SOURCE_DEFAULT
#undef NOD_BPF_AUTOFILL_SOURCE_RET
#undef NOD_BPF_AUTOFILL_SOURCE_ARG
	return false;
}

#endif
