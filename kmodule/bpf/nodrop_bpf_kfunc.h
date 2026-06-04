#ifndef NODROP_BPF_KFUNC_H_
#define NODROP_BPF_KFUNC_H_

#include "../../include/nodrop_bpf/shared_defs.h"

#define NOD_BPF_KFUNC_EAGAIN 11
#define NOD_BPF_KFUNC_ENOSPC 28

#define NODROP_BPF_THREADLET_SUBMIT_F_FORCE_FLUSH (1ULL << 0)
#define NODROP_BPF_THREADLET_SUBMIT_F_FROM_EXIT (1ULL << 1)

#ifdef NOD_BPF_ENABLE_NODROP_BPF_KFUNC
extern int nod_bpf_event_begin(unsigned short type,
			       unsigned long long flags) __ksym __weak;
extern int nod_bpf_event_append_param(unsigned short idx,
				      unsigned short param_type,
				      const void *data,
				      unsigned int data__sz) __ksym __weak;
extern int nod_bpf_event_append_scalar(unsigned short idx,
				       long long value) __ksym __weak;
extern int nod_bpf_event_commit(void) __ksym __weak;
extern int nod_bpf_event_abort(unsigned int reason) __ksym __weak;
extern int nod_bpf_resource_hint(unsigned int tid,
				 unsigned long long cgroup_id,
				 unsigned long long rates,
				 unsigned long long meta) __ksym __weak;
extern int nod_bpf_resource_sched_hint(unsigned int tid,
				       unsigned long long oncpu_ns,
				       unsigned long long offcpu_ns,
				       unsigned long long meta) __ksym __weak;
extern int nod_bpf_resource_stall_hint(unsigned int tid,
				       unsigned int family,
				       unsigned long long latency_ns,
				       unsigned long long meta) __ksym __weak;
#define NOD_BPF_HAVE_NODROP_BPF_KFUNC 1
#endif

#endif
