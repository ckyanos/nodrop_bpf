#ifndef NODROP_BPF_KERNEL_EVENT_TABLE_H_
#define NODROP_BPF_KERNEL_EVENT_TABLE_H_

#include "../common/shared_defs.h"
#include "../common/event_table_defs.h"

static __always_inline unsigned int nod_event_nparams_lookup(unsigned short event_type)
{
	switch(event_type) {
#define NOD_EVENT_NPARAM_CASE(evt, np) \
	case evt: \
		return (unsigned int)(np);
		NOD_EVENT_NPARAMS_TABLE(NOD_EVENT_NPARAM_CASE)
#undef NOD_EVENT_NPARAM_CASE
	default:
		return 0;
	}
}

#endif /* NODROP_BPF_KERNEL_EVENT_TABLE_H_ */

