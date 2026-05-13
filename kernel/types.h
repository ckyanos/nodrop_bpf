#ifndef NODROP_BPF_TYPES_H_
#define NODROP_BPF_TYPES_H_

#include "../common/shared_defs.h"

struct nod_bpf_sys_enter_args {
	unsigned long long unused;
	long id;
	unsigned long args[NOD_BPF_MAX_ARGS];
};

struct nod_bpf_sys_exit_args {
	unsigned long long unused;
	long id;
	long ret;
	unsigned long args[NOD_BPF_MAX_ARGS];
};

#endif
