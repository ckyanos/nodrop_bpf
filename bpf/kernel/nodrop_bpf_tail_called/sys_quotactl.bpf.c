/* Active NoDrop tail-called filler. Included by programs.h. */

#include "fillers.h"

struct nod_bpf_quotactl_if_dqblk {
	uint64_t dqb_bhardlimit;
	uint64_t dqb_bsoftlimit;
	uint64_t dqb_curspace;
	uint64_t dqb_ihardlimit;
	uint64_t dqb_isoftlimit;
	uint64_t dqb_btime;
	uint64_t dqb_itime;
	uint32_t dqb_valid;
};

struct nod_bpf_quotactl_if_dqinfo {
	uint64_t dqi_bgrace;
	uint64_t dqi_igrace;
	uint32_t dqi_flags;
	uint32_t dqi_valid;
};

static __always_inline uint8_t nod_bpf_quotactl_type_to_nod(unsigned int cmd)
{
	switch(cmd & NOD_BPF_SUBCMDMASK) {
	case NOD_BPF_USRQUOTA:
		return NOD_USRQUOTA;
	case NOD_BPF_GRPQUOTA:
		return NOD_GRPQUOTA;
	default:
		return 0;
	}
}

static __always_inline uint16_t nod_bpf_quotactl_cmd_to_nod(unsigned int cmd)
{
	switch(cmd >> NOD_BPF_SUBCMDSHIFT) {
	case NOD_BPF_Q_SYNC: return NOD_Q_SYNC;
	case NOD_BPF_Q_QUOTAON: return NOD_Q_QUOTAON;
	case NOD_BPF_Q_QUOTAOFF: return NOD_Q_QUOTAOFF;
	case NOD_BPF_Q_GETFMT: return NOD_Q_GETFMT;
	case NOD_BPF_Q_GETINFO: return NOD_Q_GETINFO;
	case NOD_BPF_Q_SETINFO: return NOD_Q_SETINFO;
	case NOD_BPF_Q_GETQUOTA: return NOD_Q_GETQUOTA;
	case NOD_BPF_Q_SETQUOTA: return NOD_Q_SETQUOTA;
	case NOD_BPF_Q_XQUOTAON: return NOD_Q_XQUOTAON;
	case NOD_BPF_Q_XQUOTAOFF: return NOD_Q_XQUOTAOFF;
	case NOD_BPF_Q_XGETQUOTA: return NOD_Q_XGETQUOTA;
	case NOD_BPF_Q_XSETQLIM: return NOD_Q_XSETQLIM;
	case NOD_BPF_Q_XGETQSTAT: return NOD_Q_XGETQSTAT;
	case NOD_BPF_Q_XQUOTARM: return NOD_Q_XQUOTARM;
	case NOD_BPF_Q_XQUOTASYNC: return NOD_Q_XQUOTASYNC;
	default: return 0;
	}
}

static __always_inline uint8_t nod_bpf_quotactl_fmt_to_nod(unsigned int fmt)
{
	switch(fmt) {
	case NOD_BPF_QFMT_VFS_OLD: return NOD_QFMT_VFS_OLD;
	case NOD_BPF_QFMT_VFS_V0: return NOD_QFMT_VFS_V0;
	case NOD_BPF_QFMT_VFS_V1: return NOD_QFMT_VFS_V1;
	default: return NOD_QFMT_NOT_USED;
	}
}

static __always_inline int nod_bpf_quotactl_push_empty_string(struct nod_bpf_event_builder *builder)
{
	if(!builder || !builder->payload) {
		return -1;
	}

	builder->payload[0] = '\0';
	return nod_bpf_builder_append(builder, builder->payload, 1);
}

static __noinline int nod_bpf_quotactl_emit_params(struct nod_bpf_event_builder *builder,
						   const struct nod_bpf_misc_args *args,
						   long ret)
{
	struct nod_bpf_quotactl_if_dqblk dqblk = {};
	struct nod_bpf_quotactl_if_dqinfo dqinfo = {};
	uint16_t cmd = nod_bpf_quotactl_cmd_to_nod(args->arg0);
	uint8_t quota_type = nod_bpf_quotactl_type_to_nod(args->arg0);
	uint32_t id = 0;
	uint8_t quota_fmt = NOD_QFMT_NOT_USED;
	uint8_t quota_fmt_out = NOD_QFMT_NOT_USED;
	unsigned long long addr = args->ptr1;

	if(cmd == NOD_Q_GETQUOTA || cmd == NOD_Q_SETQUOTA ||
	   cmd == NOD_Q_XGETQUOTA || cmd == NOD_Q_XSETQLIM) {
		id = args->arg1;
	}
	if(cmd == NOD_Q_QUOTAON) {
		quota_fmt = nod_bpf_quotactl_fmt_to_nod(args->arg1);
	}

	if(nod_bpf_builder_push_u16(builder, cmd) < 0 ||
	   nod_bpf_builder_push_u32(builder, quota_type) < 0 ||
	   nod_bpf_builder_push_u32(builder, id) < 0 ||
	   nod_bpf_builder_push_u32(builder, quota_fmt) < 0 ||
	   nod_bpf_builder_push_s64(builder, ret) < 0 ||
	   nod_bpf_builder_push_user_str(builder, (const char *)args->ptr0) < 0) {
		return -1;
	}

	if(cmd == NOD_Q_QUOTAON) {
		if(nod_bpf_builder_push_user_str(builder, (const char *)addr) < 0) {
			return -1;
		}
	} else if(nod_bpf_quotactl_push_empty_string(builder) < 0) {
		return -1;
	}

	if((cmd == NOD_Q_GETQUOTA || cmd == NOD_Q_SETQUOTA) &&
	   bpf_probe_read_user(&dqblk, sizeof(dqblk), (const void *)addr) < 0) {
		return -1;
	}

	if(nod_bpf_builder_push_u64(builder, (dqblk.dqb_valid & NOD_BPF_QIF_BLIMITS) ? dqblk.dqb_bhardlimit : 0) < 0 ||
	   nod_bpf_builder_push_u64(builder, (dqblk.dqb_valid & NOD_BPF_QIF_BLIMITS) ? dqblk.dqb_bsoftlimit : 0) < 0 ||
	   nod_bpf_builder_push_u64(builder, (dqblk.dqb_valid & NOD_BPF_QIF_SPACE) ? dqblk.dqb_curspace : 0) < 0 ||
	   nod_bpf_builder_push_u64(builder, (dqblk.dqb_valid & NOD_BPF_QIF_ILIMITS) ? dqblk.dqb_ihardlimit : 0) < 0 ||
	   nod_bpf_builder_push_u64(builder, (dqblk.dqb_valid & NOD_BPF_QIF_ILIMITS) ? dqblk.dqb_isoftlimit : 0) < 0 ||
	   nod_bpf_builder_push_u64(builder, (dqblk.dqb_valid & NOD_BPF_QIF_BTIME) ? dqblk.dqb_btime : 0) < 0 ||
	   nod_bpf_builder_push_u64(builder, (dqblk.dqb_valid & NOD_BPF_QIF_ITIME) ? dqblk.dqb_itime : 0) < 0) {
		return -1;
	}

	if((cmd == NOD_Q_GETINFO || cmd == NOD_Q_SETINFO) &&
	   bpf_probe_read_user(&dqinfo, sizeof(dqinfo), (const void *)addr) < 0) {
		return -1;
	}

	if(cmd == NOD_Q_GETFMT) {
		uint32_t fmt_tmp = 0;

		if(bpf_probe_read_user(&fmt_tmp, sizeof(fmt_tmp), (const void *)addr) < 0) {
			return -1;
		}
		quota_fmt_out = nod_bpf_quotactl_fmt_to_nod(fmt_tmp);
	}

	if(nod_bpf_builder_push_u64(builder, (dqinfo.dqi_valid & NOD_BPF_IIF_BGRACE) ? dqinfo.dqi_bgrace : 0) < 0 ||
	   nod_bpf_builder_push_u64(builder, (dqinfo.dqi_valid & NOD_BPF_IIF_IGRACE) ? dqinfo.dqi_igrace : 0) < 0 ||
	   nod_bpf_builder_push_u32(builder, (dqinfo.dqi_valid & NOD_BPF_IIF_FLAGS) ? dqinfo.dqi_flags : 0) < 0 ||
	   nod_bpf_builder_push_u32(builder, quota_fmt_out) < 0) {
		return -1;
	}

	return 0;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(tail_enter_sys_quotactl, struct pt_regs *regs, long id)
{
	struct nod_bpf_sys_enter_args *enter_args = nod_bpf_enter_scratch();
	struct nod_bpf_misc_args args = {};
	uint32_t tid = nod_bpf_tid();

	if(!enter_args) {
		return 0;
	}

	args.event_type = nod_bpf_event_type_from_syscall(enter_args->id);
	args.arg0 = (unsigned int)enter_args->args[0];
	args.ptr0 = (unsigned long long)enter_args->args[1];
	args.arg1 = (unsigned int)enter_args->args[2];
	args.ptr1 = (unsigned long long)enter_args->args[3];
	bpf_map_update_elem(&inflight_misc, &tid, &args, BPF_ANY);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(tail_exit_sys_quotactl, struct pt_regs *regs, long ret)
{
	struct nod_bpf_misc_args *args;
	struct nod_bpf_scratch *scratch;
	struct nod_bpf_event_builder builder = {};
	uint32_t tid = nod_bpf_tid();

	nod_bpf_count_seen();
	args = bpf_map_lookup_elem(&inflight_misc, &tid);
	if(!args) {
		nod_bpf_count_skipped();
		return 0;
	}

	if(!nod_bpf_thread_budget_allow_event(args->event_type)) {
		nod_bpf_count_isolated();
		goto out;
	}

	scratch = nod_bpf_get_scratch();
	if(!scratch || nod_bpf_builder_init(&builder, scratch, args->event_type) < 0) {
		nod_bpf_count_dropped();
		goto out;
	}

	if(nod_bpf_quotactl_emit_params(&builder, args, ret) < 0 ||
	   nod_bpf_builder_emit(&builder) < 0) {
		nod_bpf_builder_abort(&builder);
		nod_bpf_count_dropped();
	}

out:
	bpf_map_delete_elem(&inflight_misc, &tid);
	return 0;
}
