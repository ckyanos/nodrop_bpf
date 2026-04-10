#ifndef NODROP_BPF_EVENT_ABI_H_
#define NODROP_BPF_EVENT_ABI_H_

#include "event_table.h"

static __always_inline unsigned int nod_bpf_event_nparams(unsigned short event_type)
{
	return nod_event_nparams_lookup(event_type);
}

#endif

