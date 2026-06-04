#ifndef NODROP_BPF_SYSCALL_TABLE_H_
#define NODROP_BPF_SYSCALL_TABLE_H_

#ifdef __TARGET_ARCH_x86
#include <asm/unistd_64.h>
#else
#include <asm/unistd.h>
#endif

#include "event_fillers.h"
#include "generated/syscall_event_table.h"

struct nod_bpf_syscall_dispatch {
	unsigned short event_type;
	unsigned short filler;
};

struct nod_bpf_event_dispatch {
	unsigned short filler;
};

static __always_inline bool nod_bpf_lookup_syscall_dispatch(long syscall_id,
							     struct nod_bpf_syscall_dispatch *out)
{
	struct nodrop_bpf_syscall_event_row syscall_event = {};
	long sid = syscall_id;
	unsigned int idx;

	if(!out) {
		return false;
	}

#ifdef __X32_SYSCALL_BIT
	if(sid & __X32_SYSCALL_BIT) {
		sid &= ~__X32_SYSCALL_BIT;
	}
#endif

	if(sid < 0 || sid >= NODROP_BPF_SYSCALL_TABLE_SIZE) {
		return false;
	}
	idx = (unsigned int)sid;
	if(idx >= NODROP_BPF_SYSCALL_TABLE_SIZE) {
		return false;
	}
	/* The generated syscall table is 512 entries; the mask keeps the
	 * verifier's table index bound stable across helper-heavy call sites.
	 */
	idx &= (NODROP_BPF_SYSCALL_TABLE_SIZE - 1);

#ifdef __NR_exit
	if(idx == __NR_exit) {
		out->event_type = NODE_SYSCALL_EXIT;
		out->filler = nod_bpf_event_filler_id(NODE_SYSCALL_EXIT);
		return out->filler < NOD_BPF_FILLER_MAX;
	}
#endif
#ifdef __NR_exit_group
	if(idx == __NR_exit_group) {
		out->event_type = NODE_SYSCALL_EXIT_GROUP;
		out->filler = nod_bpf_event_filler_id(NODE_SYSCALL_EXIT_GROUP);
		return out->filler < NOD_BPF_FILLER_MAX;
	}
#endif

	syscall_event = nodrop_bpf_syscall_event_table[idx];
	if(!(syscall_event.flags & UF_USED)) {
		return false;
	}

	out->event_type = syscall_event.event_type;
	out->filler = nod_bpf_event_filler_id(syscall_event.event_type);
	if(out->filler >= NOD_BPF_FILLER_MAX) {
		return false;
	}
	return true;
}

#endif
