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
BTF_ID_FLAGS(func, nod_hybrid_bpf_submit)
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

__bpf_kfunc int nod_hybrid_bpf_submit(const void *data, u32 data__sz, u64 flags)
{
	struct nod_bpf_raw_submit submit = {
		.data = data,
		.len = data__sz,
		.flags = flags,
	};

	return nod_bpf_dataplane_submit_raw(&submit);
}
EXPORT_SYMBOL_GPL(nod_hybrid_bpf_submit);
