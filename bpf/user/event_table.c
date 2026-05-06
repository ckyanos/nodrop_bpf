#include "event_table.h"

#include <stddef.h>

#include "../../include/events.h"

static const char *nod_param_type_token(enum nod_param_type type)
{
	switch(type) {
	case PT_NONE: return "PT_NONE";
	case PT_INT8: return "PT_INT8";
	case PT_INT16: return "PT_INT16";
	case PT_INT32: return "PT_INT32";
	case PT_INT64: return "PT_INT64";
	case PT_UINT8: return "PT_UINT8";
	case PT_UINT16: return "PT_UINT16";
	case PT_UINT32: return "PT_UINT32";
	case PT_UINT64: return "PT_UINT64";
	case PT_CHARBUF: return "PT_CHARBUF";
	case PT_BYTEBUF: return "PT_BYTEBUF";
	case PT_ERRNO: return "PT_ERRNO";
	case PT_FD: return "PT_FD";
	case PT_PID: return "PT_PID";
	case PT_FSPATH: return "PT_FSPATH";
	case PT_SYSCALLID: return "PT_SYSCALLID";
	case PT_SOCKADDR: return "PT_SOCKADDR";
	case PT_SOCKTUPLE: return "PT_SOCKTUPLE";
	case PT_FLAGS8: return "PT_FLAGS8";
	case PT_FLAGS16: return "PT_FLAGS16";
	case PT_FLAGS32: return "PT_FLAGS32";
	case PT_SIGTYPE: return "PT_SIGTYPE";
	case PT_RELTIME: return "PT_RELTIME";
	case PT_ABSTIME: return "PT_ABSTIME";
	case PT_DYN: return "PT_DYN";
	case PT_FDLIST: return "PT_FDLIST";
	case PT_MODE: return "PT_MODE";
	case PT_FSRELPATH: return "PT_FSRELPATH";
	default: return "PT_UNKNOWN";
	}
}

static const char *nod_print_format_token(enum nod_print_format fmt)
{
	switch(fmt) {
	case PF_NA: return "PF_NA";
	case PF_DEC: return "PF_DEC";
	case PF_HEX: return "PF_HEX";
	case PF_OCT: return "PF_OCT";
	default: return "PF_UNKNOWN";
	}
}

static const char *nod_dynamic_token(const struct nod_param_info *param)
{
	if(!param || param->type != PT_DYN) {
		return NULL;
	}
	if(param->info == sockopt_dynamic_param) {
		return "NOD_SOCKOPT_IDX_MAX";
	}
	if(param->info == ptrace_dynamic_param) {
		return "NOD_PTRACE_IDX_MAX";
	}
	if(param->info == bpf_dynamic_param) {
		return "NOD_BPF_IDX_MAX";
	}
	return NULL;
}

static int16_t nod_dynamic_dirfd_idx(const struct nod_param_info *param)
{
	unsigned long raw;

	if(!param || !param->info || param->type == PT_DYN) {
		return -1;
	}

	raw = (unsigned long)param->info;
	if(raw < NOD_MAX_EVENT_PARAMS) {
		return (int16_t)raw;
	}

	return -1;
}

static const struct nod_user_event_info *nod_find_event_info(uint16_t event_type)
{
	const struct nod_event_info *info;
	static __thread struct nod_user_event_info user_info;

	if(event_type >= NODE_EVENT_MAX) {
		return NULL;
	}

	info = &g_event_info[event_type];
	if(info->name[0] == '\0') {
		return NULL;
	}

	user_info.event_type = event_type;
	user_info.event_token = NULL;
	user_info.event_name = info->name;
	user_info.nparams = info->nparams;
	user_info.category = info->category;
	user_info.flags = info->flags;
	user_info.params = NULL;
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
	const struct nod_param_info *param;
	static __thread struct nod_user_event_param_desc desc;

	if(!info || index >= info->nparams || index >= NOD_MAX_EVENT_PARAMS) {
		return NULL;
	}

	param = &g_event_info[event_type].params[index];
	desc.name = param->name;
	desc.type = (uint16_t)param->type;
	desc.print_flag = (uint16_t)param->fmt;
	desc.dynamic_idx = nod_dynamic_dirfd_idx(param);
	desc.type_token = nod_param_type_token(param->type);
	desc.print_token = nod_print_format_token(param->fmt);
	desc.dynamic_token = nod_dynamic_token(param);

	return &desc;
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
