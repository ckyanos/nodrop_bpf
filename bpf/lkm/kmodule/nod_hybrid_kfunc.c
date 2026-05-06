#include <linux/errno.h>
#include <linux/export.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "nod_hybrid_kfunc.h"
#include "nod_bpf_dataplane.h"
#include "threadlet_relay_abi.h"

BTF_SET8_START(nod_hybrid_kfunc_ids)
BTF_ID_FLAGS(func, nod_bpf_event_begin)
BTF_ID_FLAGS(func, nod_bpf_event_append_param)
BTF_ID_FLAGS(func, nod_bpf_event_append_scalar)
BTF_ID_FLAGS(func, nod_bpf_event_commit)
BTF_ID_FLAGS(func, nod_bpf_event_abort)
BTF_SET8_END(nod_hybrid_kfunc_ids)

static const struct btf_kfunc_id_set nod_hybrid_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &nod_hybrid_kfunc_ids,
};

int nod_hybrid_kfunc_register(void)
{
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_TRACING,
					 &nod_hybrid_kfunc_set);
}

void nod_hybrid_kfunc_unregister(void)
{
}

__bpf_kfunc int nod_bpf_event_begin(u16 type, u64 flags)
{
	return nod_bpf_dataplane_event_begin(type, flags);
}
EXPORT_SYMBOL_GPL(nod_bpf_event_begin);

__bpf_kfunc int nod_bpf_event_append_param(u16 idx, u16 param_type,
					   const void *data, u32 data__sz)
{
	return nod_bpf_dataplane_event_append_param(idx, param_type, data, data__sz);
}
EXPORT_SYMBOL_GPL(nod_bpf_event_append_param);

__bpf_kfunc int nod_bpf_event_append_scalar(u16 idx, s64 value)
{
	return nod_bpf_dataplane_event_append_scalar(idx, value);
}
EXPORT_SYMBOL_GPL(nod_bpf_event_append_scalar);

__bpf_kfunc int nod_bpf_event_commit(void)
{
	return nod_bpf_dataplane_event_commit();
}
EXPORT_SYMBOL_GPL(nod_bpf_event_commit);

__bpf_kfunc int nod_bpf_event_abort(u32 reason)
{
	return nod_bpf_dataplane_event_abort(reason);
}
EXPORT_SYMBOL_GPL(nod_bpf_event_abort);
