#ifndef NODROP_BPF_EVENT_FILLERS_H_
#define NODROP_BPF_EVENT_FILLERS_H_

#include "sysdig_ppm_fillers.h"

#define NOD_BPF_FILLER_ENUM_FN(x) NOD_BPF_FILLER_##x,
enum nod_bpf_event_filler {
	FILLER_LIST_MAPPER(NOD_BPF_FILLER_ENUM_FN)
	NOD_BPF_FILLER_MAX,
};
#undef NOD_BPF_FILLER_ENUM_FN

#endif
