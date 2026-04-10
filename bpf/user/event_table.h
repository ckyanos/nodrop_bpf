#ifndef NODROP_BPF_USER_EVENT_TABLE_H_
#define NODROP_BPF_USER_EVENT_TABLE_H_

#include <stdint.h>

struct nod_user_event_param_desc {
	const char *name;
	uint16_t type;
	uint16_t print_flag;
	int16_t dynamic_idx;
	const char *type_token;
	const char *print_token;
	const char *dynamic_token;
};

struct nod_user_event_info {
	uint16_t event_type;
	const char *event_token;
	const char *event_name;
	uint16_t nparams;
	uint32_t category;
	uint32_t flags;
	const struct nod_user_event_param_desc *params;
};

const struct nod_user_event_info *nod_user_event_info_get(uint16_t event_type);
const char *nod_user_event_name(uint16_t event_type);
unsigned int nod_user_event_expected_nparams(uint16_t event_type);
const struct nod_user_event_param_desc *nod_user_event_param_desc(uint16_t event_type,
								   unsigned int index);
const char *nod_user_event_param_name(uint16_t event_type, unsigned int index);

#endif /* NODROP_BPF_USER_EVENT_TABLE_H_ */
