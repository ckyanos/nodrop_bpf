#include "event_table.h"

#include <ctype.h>
#include <stddef.h>
#include <string.h>

#include "../common/event_param_defs.h"
#include "../common/event_table_defs.h"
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

#define NOD_USER_EVENT_ROW(evt, np)                                             \
	{                                                                        \
		.event_type = (uint16_t)(evt),                                   \
		.event_token = #evt,                                             \
		.event_name = NULL,                                              \
		.nparams = (uint16_t)(np),                                       \
		.category = 0,                                                   \
		.flags = 0,                                                      \
		.params = g_default_params,                                      \
	},

static const struct nod_user_event_info g_user_event_table[] = {
	NOD_EVENT_NPARAMS_TABLE(NOD_USER_EVENT_ROW)
};

#undef NOD_USER_EVENT_ROW

static const struct nod_user_event_info *nod_find_event_info(uint16_t event_type)
{
	size_t i;

	for(i = 0; i < sizeof(g_user_event_table) / sizeof(g_user_event_table[0]); ++i) {
		if(g_user_event_table[i].event_type == event_type) {
			return &g_user_event_table[i];
		}
	}
	return NULL;
}

static const char *nod_render_event_name(const char *token)
{
	static __thread char buf[64];
	const char *src = token;
	size_t len;
	size_t wi = 0;

	if(!src) {
		return "syscall";
	}
	if(strcmp(token, "NODE_SOCKET_ACCEPT4_5") == 0) {
		return "accept";
	}
	if(strcmp(token, "NODE_SYSCALL_EPOLLWAIT") == 0) {
		return "epoll_wait";
	}
	if(strcmp(token, "NODE_GENERIC") == 0) {
		return "syscall";
	}

	if(strncmp(src, "NODE_SYSCALL_", 13) == 0) {
		src += 13;
	} else if(strncmp(src, "NODE_SOCKET_", 12) == 0) {
		src += 12;
	}

	len = strlen(src);
	while(len > 0 && src[len - 1] >= '0' && src[len - 1] <= '9') {
		--len;
	}
	if(len > 0 && src[len - 1] == '_') {
		--len;
	}

	for(size_t i = 0; i < len && wi + 1 < sizeof(buf); ++i) {
		buf[wi++] = (char)tolower((unsigned char)src[i]);
	}
	buf[wi] = '\0';
	if(buf[0] == '\0') {
		return token;
	}
	return buf;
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
	return nod_render_event_name(info->event_token);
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
