#include <linux/errno.h>
#include <linux/export.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "nodrop.h"

BTF_SET8_START(kfunc_ids)
BTF_ID_FLAGS(func, nod_bpf_event_begin)
BTF_ID_FLAGS(func, nod_bpf_event_append_param)
BTF_ID_FLAGS(func, nod_bpf_event_append_scalar)
BTF_ID_FLAGS(func, nod_bpf_event_commit)
BTF_ID_FLAGS(func, nod_bpf_event_abort)
BTF_ID_FLAGS(func, nod_bpf_resource_hint)
BTF_ID_FLAGS(func, nod_bpf_resource_sched_hint)
BTF_ID_FLAGS(func, nod_bpf_resource_stall_hint)
BTF_SET8_END(kfunc_ids)

static const struct btf_kfunc_id_set kfunc_set = {
	.owner = THIS_MODULE,
	.set = &kfunc_ids,
};

int kfunc_register(void)
{
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_TRACING,
					 &kfunc_set);
}

void kfunc_unregister(void)
{
}

__bpf_kfunc int nod_bpf_event_begin(u16 type, u64 flags)
{
	return threadlet_event_begin(type, flags);
}
EXPORT_SYMBOL_GPL(nod_bpf_event_begin);

__bpf_kfunc int nod_bpf_event_append_param(u16 idx, u16 param_type,
					   const void *data, u32 data__sz)
{
	return threadlet_event_append_param(idx, param_type, data, data__sz);
}
EXPORT_SYMBOL_GPL(nod_bpf_event_append_param);

__bpf_kfunc int nod_bpf_event_append_scalar(u16 idx, s64 value)
{
	return threadlet_event_append_scalar(idx, value);
}
EXPORT_SYMBOL_GPL(nod_bpf_event_append_scalar);

__bpf_kfunc int nod_bpf_event_commit(void)
{
	return threadlet_event_commit();
}
EXPORT_SYMBOL_GPL(nod_bpf_event_commit);

__bpf_kfunc int nod_bpf_event_abort(u32 reason)
{
	return threadlet_event_abort(reason);
}
EXPORT_SYMBOL_GPL(nod_bpf_event_abort);

__bpf_kfunc int nod_bpf_resource_hint(u32 tid, u64 cgroup_id, u64 rates, u64 meta)
{
	runtime_note_hint_generated();
	return threadlet_resource_hint(tid, cgroup_id, rates, meta);
}
EXPORT_SYMBOL_GPL(nod_bpf_resource_hint);

__bpf_kfunc int nod_bpf_resource_sched_hint(u32 tid, u64 oncpu_ns, u64 offcpu_ns,
					    u64 meta)
{
	runtime_note_hint_generated();
	return threadlet_resource_sched_hint(tid, oncpu_ns, offcpu_ns, meta);
}
EXPORT_SYMBOL_GPL(nod_bpf_resource_sched_hint);

__bpf_kfunc int nod_bpf_resource_stall_hint(u32 tid, u32 family, u64 latency_ns,
					    u64 meta)
{
	runtime_note_hint_generated();
	return threadlet_resource_stall_hint(tid, family, latency_ns, meta);
}
EXPORT_SYMBOL_GPL(nod_bpf_resource_stall_hint);
