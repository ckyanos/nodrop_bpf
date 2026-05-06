#ifndef NODROP_BPF_TAIL_CALLED_AUTOFILL_H_
#define NODROP_BPF_TAIL_CALLED_AUTOFILL_H_

#include "../../filler_helpers.h"

static __noinline int
nod_bpf_autofill_push_value(struct nod_bpf_event_builder *builder,
			    long long value)
{
	unsigned short type = nod_bpf_builder_current_param_type(builder);

	switch(type) {
	case PT_CHARBUF:
	case PT_FSPATH:
	case PT_FSRELPATH:
		return nod_bpf_builder_push_user_str(builder, (const char *)value);
	case PT_BYTEBUF:
	case PT_SOCKADDR:
	case PT_SOCKTUPLE:
	case PT_FDLIST:
	case PT_DYN:
	case PT_CHARBUFARRAY:
	case PT_CHARBUF_PAIR_ARRAY:
		nod_bpf_builder_abort(builder);
		return -1;
	default:
		return nod_bpf_builder_push_s64(builder, value);
	}
}

static __always_inline long long
nod_bpf_autofill_source_value(unsigned short event_type,
			      unsigned int idx,
			      const unsigned long *sys_args,
			      long ret,
			      int *ok)
{
	short id = nod_bpf_event_autofill_arg_id(event_type, idx);

	if(id == NOD_BPF_AF_ID_RETVAL) {
		*ok = 1;
		return ret;
	}
	if(id == NOD_BPF_AF_ID_USEDEFAULT) {
		*ok = 1;
		return nod_bpf_event_autofill_default(event_type, idx);
	}
	if(id >= 0 && id < NOD_BPF_MAX_ARGS && sys_args) {
		*ok = 1;
		return sys_args[id];
	}
	*ok = 0;
	return 0;
}

static __always_inline int
nod_bpf_emit_autofill_event(unsigned short event_type,
			    const unsigned long *sys_args,
			    long ret)
{
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	unsigned int nparams = nod_bpf_event_nparams(event_type);
	unsigned int nauto = nod_bpf_event_autofill_nargs(event_type);

	if(!nod_bpf_thread_budget_allow_event(event_type)) {
		nod_bpf_count_isolated();
		return -1;
	}
	if(!nparams || nparams > NOD_BPF_MAX_EVENT_PARAMS ||
	   nauto < nparams || nauto > NOD_BPF_MAX_AUTOFILL_ARGS) {
		nod_bpf_count_dropped();
		return -1;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, event_type) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}

#pragma unroll
	for(int i = 0; i < NOD_BPF_MAX_AUTOFILL_ARGS; ++i) {
		long long value;
		int ok = 0;

		if(i >= nparams) {
			continue;
		}
		value = nod_bpf_autofill_source_value(event_type,
						      (unsigned int)i,
						      sys_args,
						      ret,
						      &ok);
		if(!ok || nod_bpf_autofill_push_value(&builder, value) < 0) {
			goto drop;
		}
	}

	if(nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_count_dropped();
		return -1;
	}
	return 0;

drop:
	nod_bpf_builder_abort(&builder);
	nod_bpf_count_dropped();
	return -1;
}

static __always_inline int
nod_bpf_emit_autofill_exit_event(unsigned short event_type,
				 const struct nod_bpf_sys_exit_args *ctx)
{
	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	return nod_bpf_emit_autofill_event(event_type, ctx->args, ctx->ret);
}

static __always_inline int
nod_bpf_emit_autofill_enter_event(unsigned short event_type,
				  const struct nod_bpf_sys_enter_args *ctx)
{
	if(!ctx) {
		nod_bpf_count_skipped();
		return -1;
	}
	return nod_bpf_emit_autofill_event(event_type, ctx->args, 0);
}

#endif
