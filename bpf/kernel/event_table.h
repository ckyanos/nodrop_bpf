#ifndef NODROP_BPF_KERNEL_EVENT_TABLE_H_
#define NODROP_BPF_KERNEL_EVENT_TABLE_H_

#include "../common/shared_defs.h"
#include "../common/nodrop_event_info_table.h"

static __always_inline unsigned int nod_event_nparams_lookup(unsigned short event_type)
{
	const struct nod_bpf_event_info *info = nod_bpf_event_info_get(event_type);

	return info ? (unsigned int)info->nparams : 0;
}

#endif /* NODROP_BPF_KERNEL_EVENT_TABLE_H_ */
