#include <linux/errno.h>
#include <linux/export.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "nod_hybrid_kfunc.h"
#include "nod_hybrid_trace.h"
#include "threadlet_relay_abi.h"

#define NOD_BPF_RAW_EVENT_HDR_MAGIC 0xCAFEBABEU
#define NOD_BPF_RAW_MAX_EVENT_SIZE 1024U

struct nod_bpf_raw_event_hdr {
	u64 ts;
	u32 pid;
	u16 cpuid;
	u16 type;
	u32 len;
	u32 nargs;
	u32 magic;
};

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
	const struct nod_bpf_raw_event_hdr *raw = data;
	const u16 *arg_lens;
	const u8 *payload;
	struct nod_hybrid_submit_req *req;
	u32 header_sz;
	u32 payload_len;
	u32 i;
	int rc;

	if(!data || data__sz < sizeof(*raw) || data__sz > NOD_BPF_RAW_MAX_EVENT_SIZE) {
		return -EINVAL;
	}
	if(raw->magic != NOD_BPF_RAW_EVENT_HDR_MAGIC ||
	   raw->nargs > NOD_THREADLET_MAX_ARGS ||
	   raw->len != data__sz) {
		return -EINVAL;
	}

	header_sz = (u32)sizeof(*raw) + raw->nargs * (u32)sizeof(u16);
	if(header_sz > data__sz) {
		return -EINVAL;
	}

	payload_len = data__sz - header_sz;
	if(payload_len > NOD_HYBRID_SUBMIT_MAX_PAYLOAD) {
		return -EMSGSIZE;
	}

	req = kzalloc(sizeof(*req), GFP_ATOMIC);
	if(!req) {
		return -ENOMEM;
	}

	arg_lens = (const u16 *)((const u8 *)data + sizeof(*raw));
	payload = (const u8 *)data + header_sz;

	req->hdr.event_type = raw->type;
	req->hdr.nargs = (nod_threadlet_u16)raw->nargs;
	req->hdr.len = (nod_threadlet_u32)(sizeof(req->hdr) + payload_len);
	req->hdr.tgid = raw->pid;
	req->hdr.tid = raw->pid;
	req->hdr.cpu = raw->cpuid;
	req->hdr.flags = (flags & NOD_THREADLET_SUBMIT_F_FROM_EXIT) ?
		(nod_threadlet_u16)NOD_THREADLET_SUBMIT_F_FROM_EXIT : 0U;
	req->hdr.ts_ns = raw->ts;
	for(i = 0; i < raw->nargs; i++) {
		req->hdr.arg_lens[i] = arg_lens[i];
	}
	req->payload_len = payload_len;
	req->submit_flags = flags;
	if(payload_len > 0) {
		memcpy(req->payload, payload, payload_len);
	}

	rc = nod_hybrid_trace_submit(req);
	kfree(req);
	return rc;
}
EXPORT_SYMBOL_GPL(nod_hybrid_bpf_submit);
