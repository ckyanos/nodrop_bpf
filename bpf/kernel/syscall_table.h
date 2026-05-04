#ifndef NODROP_BPF_SYSCALL_TABLE_H_
#define NODROP_BPF_SYSCALL_TABLE_H_

#ifdef __TARGET_ARCH_x86
#include <asm/unistd_64.h>
#else
#include <asm/unistd.h>
#endif

#include "event_fillers.h"

#define UF_USED (1U << 0)
#define UF_NEVER_DROP (1U << 1)
#define UF_ALWAYS_DROP (1U << 2)
#define UF_SIMPLEDRIVER_KEEP (1U << 3)
#define NOD_BPF_SYSCALL_TABLE_SIZE 512

struct nod_bpf_syscall_event_row {
	unsigned int flags;
	unsigned short event_type;
};

struct nod_bpf_syscall_dispatch {
	unsigned short event_type;
	unsigned short filler;
};

struct nod_bpf_event_dispatch {
	unsigned short filler;
};

static __always_inline bool nod_bpf_lookup_event_dispatch(unsigned short event_type,
							  struct nod_bpf_event_dispatch *out)
{
	if(!out) {
		return false;
	}

	switch(event_type) {
	#define NOD_BPF_EVENT_DISPATCH_ENTRY(event, filler_id) \
	case event: \
		out->filler = filler_id; \
		return true;
#include "event_dispatch_table.h"
#undef NOD_BPF_EVENT_DISPATCH_ENTRY
	default:
		return false;
	}
}

static const struct nod_bpf_syscall_event_row g_syscall_event_table[NOD_BPF_SYSCALL_TABLE_SIZE] = {
#include "syscall_table_entries.h"
};

static __always_inline bool nod_bpf_lookup_syscall_dispatch(long syscall_id,
							     struct nod_bpf_syscall_dispatch *out)
{
	struct nod_bpf_event_dispatch event_dispatch = {};
	struct nod_bpf_syscall_event_row syscall_event = {};
	long sid = syscall_id;

	if(!out) {
		return false;
	}

#ifdef __X32_SYSCALL_BIT
	if(sid & __X32_SYSCALL_BIT) {
		sid &= ~__X32_SYSCALL_BIT;
	}
#endif

	if(sid < 0 || sid >= NOD_BPF_SYSCALL_TABLE_SIZE) {
		return false;
	}

	syscall_event = g_syscall_event_table[sid];
	if(!(syscall_event.flags & UF_USED)) {
		return false;
	}

	out->event_type = syscall_event.event_type;
	if(!nod_bpf_lookup_event_dispatch(syscall_event.event_type, &event_dispatch)) {
		return false;
	}
	out->filler = event_dispatch.filler;
	return true;
}

#endif
