/* Helpers for active NoDrop tail-called programs. */

#define NOD_BPF_ENTER_TAIL_PROG(prog_name, body) \
	SEC("tp_btf/sys_enter") \
	int BPF_PROG(prog_name, struct pt_regs *regs, long id) \
	{ \
		struct nod_bpf_sys_enter_args *args = nod_bpf_enter_scratch(); \
		if(!args) { \
			return 0; \
		} \
		body; \
		return 0; \
	}

#define NOD_BPF_EXIT_TAIL_PROG(prog_name, body) \
	SEC("tp_btf/sys_exit") \
	int BPF_PROG(prog_name, struct pt_regs *regs, long ret) \
	{ \
		struct nod_bpf_sys_exit_args *args = nod_bpf_exit_scratch(); \
		if(!args) { \
			return 0; \
		} \
		body; \
		return 0; \
	}

#define NOD_BPF_EXACT_TAIL_PROG(filler_name, enter_body, exit_body) \
	NOD_BPF_ENTER_TAIL_PROG(tail_enter_##filler_name, enter_body) \
	NOD_BPF_EXIT_TAIL_PROG(tail_exit_##filler_name, \
		nod_bpf_count_seen(); \
		exit_body)

#define NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(filler_name, enter_body) \
	NOD_BPF_ENTER_TAIL_PROG(tail_enter_##filler_name, enter_body) \
	NOD_BPF_EXIT_TAIL_PROG(tail_exit_##filler_name, nod_bpf_emit_autofill_exit_and_cleanup(args))
