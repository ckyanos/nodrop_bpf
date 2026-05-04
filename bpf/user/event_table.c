#include "event_table.h"

#include <stddef.h>

#include "../common/event_param_defs.h"
#include "../common/event_table_defs.h"
#include "../common/nodrop_event_info_table.h"
#include "../common/shared_defs.h"

static const struct nod_user_event_param_desc g_default_params[NOD_BPF_MAX_EVENT_PARAMS] = {
	{"p0", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p1", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p2", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p3", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p4", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p5", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p6", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p7", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p8", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p9", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p10", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p11", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p12", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p13", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p14", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p15", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p16", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p17", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p18", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p19", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p20", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p21", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p22", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p23", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p24", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p25", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p26", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p27", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p28", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p29", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p30", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
	{"p31", 0, 0, -1, "PT_UNKNOWN", "PF_UNKNOWN", "NONE"},
};

struct nod_user_param_override {
	uint16_t event_type;
	uint16_t index;
	struct nod_user_event_param_desc desc;
};

#define NOD_USER_PARAM_OVERRIDE(evt, idx, pname, ptype, pflag, pdyn_idx, pdyn_tok) \
	{                                                                        \
		.event_type = (uint16_t)(evt),                                   \
		.index = (uint16_t)(idx),                                        \
		.desc = {                                                        \
			.name = (pname),                                         \
			.type = 0,                                               \
			.print_flag = 0,                                         \
			.dynamic_idx = (int16_t)(pdyn_idx),                      \
			.type_token = (ptype),                                   \
			.print_token = (pflag),                                  \
			.dynamic_token = (pdyn_tok),                             \
		},                                                               \
	},

static const struct nod_user_param_override g_user_param_overrides[] = {
	NOD_EVENT_PARAM_META_TABLE(NOD_USER_PARAM_OVERRIDE)
};

#undef NOD_USER_PARAM_OVERRIDE

static const struct nod_user_event_info *nod_find_event_info(uint16_t event_type)
{
	const struct nod_bpf_event_info *info = nod_bpf_event_info_get(event_type);
	static __thread struct nod_user_event_info user_info;

	if(!info) {
		return NULL;
	}

	user_info.event_type = event_type;
	user_info.event_token = NULL;
	user_info.event_name = info->name;
	user_info.nparams = info->nparams;
	user_info.category = info->category;
	user_info.flags = info->flags;
	user_info.params = g_default_params;
	return &user_info;
}

const struct nod_user_event_info *nod_user_event_info_get(uint16_t event_type)
{
	return nod_find_event_info(event_type);
}

const char *nod_user_event_name(uint16_t event_type)
{
	const struct nod_user_event_info *info = nod_find_event_info(event_type);

	if(!info) {
		return "syscall";
	}
	return info->event_name ? info->event_name : "syscall";
}

unsigned int nod_user_event_expected_nparams(uint16_t event_type)
{
	const struct nod_user_event_info *info = nod_find_event_info(event_type);

	if(!info) {
		return 0;
	}
	return info->nparams;
}

const struct nod_user_event_param_desc *nod_user_event_param_desc(uint16_t event_type,
								   unsigned int index)
{
	const struct nod_user_event_info *info = nod_find_event_info(event_type);
	size_t i;

	if(!info || index >= info->nparams || index >= NOD_BPF_MAX_EVENT_PARAMS) {
		return NULL;
	}

	for(i = 0; i < sizeof(g_user_param_overrides) / sizeof(g_user_param_overrides[0]); ++i) {
		if(g_user_param_overrides[i].event_type == event_type &&
		   g_user_param_overrides[i].index == index) {
			return &g_user_param_overrides[i].desc;
		}
	}

	return &g_default_params[index];
}

const char *nod_user_event_param_name(uint16_t event_type, unsigned int index)
{
	const struct nod_user_event_param_desc *desc =
		nod_user_event_param_desc(event_type, index);

	if(!desc || !desc->name || desc->name[0] == '\0') {
		return "p";
	}
	return desc->name;
}
