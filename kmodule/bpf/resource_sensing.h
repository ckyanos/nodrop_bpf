#ifndef NODROP_BPF_RESOURCE_SENSING_H_
#define NODROP_BPF_RESOURCE_SENSING_H_

#include "helpers.h"
#include "nodrop_bpf_kfunc.h"

#define NOD_BPF_RESOURCE_WINDOW_NS 100000000ULL
#define NOD_BPF_RESOURCE_EVENT_PRESSURE 64ULL
#define NOD_BPF_RESOURCE_EVENT_HIGH 256ULL
#define NOD_BPF_RESOURCE_BYTES_PRESSURE (64ULL * 1024ULL)
#define NOD_BPF_RESOURCE_BYTES_HIGH (256ULL * 1024ULL)
#define NOD_BPF_RESOURCE_COST_PRESSURE 96U
#define NOD_BPF_RESOURCE_COST_HIGH 128U
#define NOD_BPF_RESOURCE_SCHED_HINT_NS NOD_BPF_RESOURCE_WINDOW_NS
#define NOD_BPF_RESOURCE_STALL_HINT_NS NOD_BPF_RESOURCE_WINDOW_NS
#define NOD_BPF_RESOURCE_STALL_PRESSURE_NS 5000000ULL
#define NOD_BPF_RESOURCE_STALL_HIGH_NS 20000000ULL

#define NOD_BPF_RESOURCE_STALL_NONE 0U
#define NOD_BPF_RESOURCE_STALL_FD 1U
#define NOD_BPF_RESOURCE_STALL_FS 2U
#define NOD_BPF_RESOURCE_STALL_NET 3U

enum nod_bpf_resource_pressure_level {
	NOD_BPF_RESOURCE_NORMAL = 0,
	NOD_BPF_RESOURCE_PRESSURE = 1,
	NOD_BPF_RESOURCE_HIGH = 2,
};

static __always_inline uint32_t nod_bpf_resource_u64_to_u32(uint64_t value)
{
	return value > 0xffffffffULL ? 0xffffffffU : (uint32_t)value;
}

static __always_inline uint16_t nod_bpf_resource_u32_to_u16(uint32_t value)
{
	return value > 0xffffU ? 0xffffU : (uint16_t)value;
}

static __always_inline uint32_t
nod_bpf_resource_rate_u32(uint64_t count, uint64_t elapsed_ns)
{
	uint64_t rate;

	if(elapsed_ns == 0) {
		return nod_bpf_resource_u64_to_u32(count);
	}
	if(count > (uint64_t)~0ULL / 1000000000ULL) {
		return 0xffffffffU;
	}
	rate = count * 1000000000ULL / elapsed_ns;
	return nod_bpf_resource_u64_to_u32(rate);
}

static __always_inline uint64_t
nod_bpf_resource_add_u64(uint64_t value, uint64_t delta)
{
	return value > (uint64_t)~0ULL - delta ? (uint64_t)~0ULL : value + delta;
}

static __always_inline uint8_t nod_bpf_resource_cost_class(unsigned int event_bytes)
{
	if(event_bytes >= NOD_BPF_RESOURCE_COST_HIGH) {
		return NOD_BPF_RESOURCE_HIGH;
	}
	if(event_bytes >= NOD_BPF_RESOURCE_COST_PRESSURE) {
		return NOD_BPF_RESOURCE_PRESSURE;
	}
	return NOD_BPF_RESOURCE_NORMAL;
}

static __always_inline uint8_t
nod_bpf_resource_pressure_level(uint64_t event_count, uint64_t event_bytes)
{
	if(event_count >= NOD_BPF_RESOURCE_EVENT_HIGH ||
	   event_bytes >= NOD_BPF_RESOURCE_BYTES_HIGH) {
		return NOD_BPF_RESOURCE_HIGH;
	}
	if(event_count >= NOD_BPF_RESOURCE_EVENT_PRESSURE ||
	   event_bytes >= NOD_BPF_RESOURCE_BYTES_PRESSURE) {
		return NOD_BPF_RESOURCE_PRESSURE;
	}
	return NOD_BPF_RESOURCE_NORMAL;
}

static __always_inline uint8_t
nod_bpf_resource_stall_family(unsigned short event_type)
{
	switch(event_type) {
	case NODE_SYSCALL_CLOSE:
	case NODE_SYSCALL_READ:
	case NODE_SYSCALL_WRITE:
	case NODE_SYSCALL_FSTAT:
	case NODE_SYSCALL_PREAD:
	case NODE_SYSCALL_PWRITE:
	case NODE_SYSCALL_READV:
	case NODE_SYSCALL_WRITEV:
	case NODE_SYSCALL_PREADV:
	case NODE_SYSCALL_PWRITEV:
	case NODE_SYSCALL_SENDFILE:
	case NODE_SYSCALL_FLOCK:
	case NODE_SYSCALL_FDATASYNC:
	case NODE_SYSCALL_FSYNC:
	case NODE_SYSCALL_FSTATFS:
	case NODE_SYSCALL_FTRUNCATE:
	case NODE_SYSCALL_FALLOCATE:
	case NODE_SYSCALL_SYNC_FILE_RANGE:
	case NODE_SYSCALL_COPY_FILE_RANGE:
	case NODE_SYSCALL_FCHOWN:
	case NODE_SYSCALL_FCHOWNAT:
	case NODE_SYSCALL_FCHMOD:
		return NOD_BPF_RESOURCE_STALL_FD;
	case NODE_SYSCALL_OPEN:
	case NODE_SYSCALL_CREAT:
	case NODE_SYSCALL_STAT:
	case NODE_SYSCALL_LSTAT:
	case NODE_SYSCALL_OPENAT:
	case NODE_SYSCALL_LINK:
	case NODE_SYSCALL_LINKAT:
	case NODE_SYSCALL_UNLINK:
	case NODE_SYSCALL_UNLINKAT:
	case NODE_SYSCALL_RENAME:
	case NODE_SYSCALL_RENAMEAT:
	case NODE_SYSCALL_SYMLINK:
	case NODE_SYSCALL_SYMLINKAT:
	case NODE_SYSCALL_ACCESS:
	case NODE_SYSCALL_MKDIRAT:
	case NODE_SYSCALL_OPENAT_2:
	case NODE_SYSCALL_LINK_2:
	case NODE_SYSCALL_LINKAT_2:
	case NODE_SYSCALL_FCHMODAT:
	case NODE_SYSCALL_CHMOD:
	case NODE_SYSCALL_RENAMEAT2:
	case NODE_SYSCALL_OPENAT2:
	case NODE_SYSCALL_SYNC:
	case NODE_SYSCALL_SYNCFS:
	case NODE_SYSCALL_STATFS:
	case NODE_SYSCALL_TRUNCATE:
	case NODE_SYSCALL_FACCESSAT:
	case NODE_SYSCALL_CHOWN:
	case NODE_SYSCALL_LCHOWN:
	case NODE_SYSCALL_MKNOD:
	case NODE_SYSCALL_MKNODAT:
	case NODE_SYSCALL_UTIME:
	case NODE_SYSCALL_UTIMES:
	case NODE_SYSCALL_UTIMENSAT:
	case NODE_SYSCALL_READLINK:
	case NODE_SYSCALL_READLINKAT:
	case NODE_SYSCALL_NEWFSTATAT:
	case NODE_SYSCALL_STATX:
		return NOD_BPF_RESOURCE_STALL_FS;
	case NODE_SOCKET_SOCKET:
	case NODE_SOCKET_BIND:
	case NODE_SOCKET_CONNECT:
	case NODE_SOCKET_LISTEN:
	case NODE_SOCKET_ACCEPT:
	case NODE_SOCKET_SEND:
	case NODE_SOCKET_SENDTO:
	case NODE_SOCKET_RECV:
	case NODE_SOCKET_RECVFROM:
	case NODE_SOCKET_SHUTDOWN:
	case NODE_SOCKET_GETSOCKNAME:
	case NODE_SOCKET_GETPEERNAME:
	case NODE_SOCKET_SOCKETPAIR:
	case NODE_SOCKET_SETSOCKOPT:
	case NODE_SOCKET_GETSOCKOPT:
	case NODE_SOCKET_SENDMSG:
	case NODE_SOCKET_SENDMMSG:
	case NODE_SOCKET_RECVMSG:
	case NODE_SOCKET_RECVMMSG:
	case NODE_SOCKET_ACCEPT4:
	case NODE_SOCKET_ACCEPT_5:
	case NODE_SOCKET_ACCEPT4_5:
		return NOD_BPF_RESOURCE_STALL_NET;
	default:
		return NOD_BPF_RESOURCE_STALL_NONE;
	}
}

static __always_inline void nod_bpf_resource_enter(void)
{
	struct nod_bpf_resource_state init = {};
	struct nod_bpf_resource_state *state;
	uint32_t tid;
	uint64_t now;

	if(!nod_bpf_resource_aware_enabled()) {
		return;
	}

	tid = nod_bpf_tid();
	now = bpf_ktime_get_ns();
	state = bpf_map_lookup_elem(&resource_state, &tid);
	if(!state) {
		init.enter_ns = now;
		init.window_start_ns = now;
		init.last_cpu = bpf_get_smp_processor_id();
		init.cgroup_id = bpf_get_current_cgroup_id();
		init.sched_oncpu_start_ns = now;
		bpf_map_update_elem(&resource_state, &tid, &init, BPF_ANY);
		return;
	}

	state->enter_ns = now;
	state->cgroup_id = bpf_get_current_cgroup_id();
	if(state->sched_oncpu_start_ns == 0) {
		state->sched_oncpu_start_ns = now;
	}
}

static __always_inline struct nod_bpf_resource_state *
nod_bpf_resource_lookup_task_state(struct task_struct *task, uint32_t *tid_out)
{
	uint32_t tid;

	if(!task) {
		return 0;
	}
	tid = (uint32_t)BPF_CORE_READ(task, pid);
	if(tid == 0) {
		return 0;
	}
	if(tid_out) {
		*tid_out = tid;
	}
	return bpf_map_lookup_elem(&resource_state, &tid);
}

static __always_inline void
nod_bpf_resource_maybe_emit_sched_hint(uint32_t tid,
				       struct nod_bpf_resource_state *state,
				       uint64_t now,
				       bool force,
				       bool running);

static __always_inline void
nod_bpf_resource_note_sched_switch(struct task_struct *prev,
				   struct task_struct *next)
{
	struct nod_bpf_resource_state *state;
	uint64_t now;
	uint32_t prev_tid = 0;

	if(!nod_bpf_resource_aware_enabled()) {
		return;
	}

	now = bpf_ktime_get_ns();
	state = nod_bpf_resource_lookup_task_state(prev, &prev_tid);
	if(state) {
		if(state->sched_oncpu_start_ns != 0 &&
		   now >= state->sched_oncpu_start_ns) {
			state->oncpu_ns = nod_bpf_resource_add_u64(
				state->oncpu_ns,
				now - state->sched_oncpu_start_ns);
		}
		state->sched_oncpu_start_ns = 0;
		state->sched_last_switch_out_ns = now;
		state->sched_switch_count++;
		nod_bpf_resource_maybe_emit_sched_hint(prev_tid, state, now, false, false);
	}

	state = nod_bpf_resource_lookup_task_state(next, 0);
	if(state) {
		if(state->sched_last_switch_out_ns != 0 &&
		   now >= state->sched_last_switch_out_ns) {
			state->offcpu_ns = nod_bpf_resource_add_u64(
				state->offcpu_ns,
				now - state->sched_last_switch_out_ns);
		}
		if(state->sched_wakeup_ns != 0 && now >= state->sched_wakeup_ns) {
			state->runqueue_latency_ns = nod_bpf_resource_add_u64(
				state->runqueue_latency_ns,
				now - state->sched_wakeup_ns);
		}
		state->sched_wakeup_ns = 0;
		state->sched_oncpu_start_ns = now;
		state->sched_switch_count++;
	}
}

static __always_inline void
nod_bpf_resource_note_sched_wakeup(struct task_struct *task)
{
	struct nod_bpf_resource_state *state;

	if(!nod_bpf_resource_aware_enabled()) {
		return;
	}

	state = nod_bpf_resource_lookup_task_state(task, 0);
	if(!state) {
		return;
	}
	state->sched_wakeup_ns = bpf_ktime_get_ns();
	state->sched_wakeup_count++;
}

static __always_inline void
nod_bpf_resource_maybe_emit_sched_hint(uint32_t tid,
				       struct nod_bpf_resource_state *state,
				       uint64_t now,
				       bool force,
				       bool running)
{
#ifdef NOD_BPF_HAVE_NODROP_BPF_KFUNC
	uint64_t oncpu_ns;
	uint64_t offcpu_ns;
	uint64_t runqueue_latency_ns;
	uint64_t meta;
	uint16_t sched_switch_count;
	uint16_t sched_wakeup_count;
	int rc;

	if(!nod_bpf_resource_sched_hint || !state) {
		return;
	}
	if(!force &&
	   state->last_sched_hint_ns != 0 &&
	   now >= state->last_sched_hint_ns &&
	   now - state->last_sched_hint_ns < NOD_BPF_RESOURCE_SCHED_HINT_NS) {
		return;
	}

	oncpu_ns = state->oncpu_ns;
	if(state->sched_oncpu_start_ns != 0 && now >= state->sched_oncpu_start_ns) {
		oncpu_ns = nod_bpf_resource_add_u64(
			oncpu_ns, now - state->sched_oncpu_start_ns);
	}
	offcpu_ns = state->offcpu_ns;
	runqueue_latency_ns = state->runqueue_latency_ns;
	sched_switch_count = nod_bpf_resource_u32_to_u16(state->sched_switch_count);
	sched_wakeup_count = nod_bpf_resource_u32_to_u16(state->sched_wakeup_count);
	meta = ((uint64_t)sched_wakeup_count << 48) |
	       ((uint64_t)sched_switch_count << 32) |
	       nod_bpf_resource_u64_to_u32(runqueue_latency_ns);

	rc = nod_bpf_resource_sched_hint(tid, oncpu_ns, offcpu_ns, meta);
	if(rc != 0) {
		return;
	}

	state->last_sched_hint_ns = now;
	state->oncpu_ns = 0;
	state->offcpu_ns = 0;
	state->runqueue_latency_ns = 0;
	state->sched_switch_count = 0;
	state->sched_wakeup_count = 0;
	state->sched_wakeup_ns = 0;
	if(running) {
		state->sched_last_switch_out_ns = 0;
		state->sched_oncpu_start_ns = now;
	} else {
		state->sched_last_switch_out_ns = now;
		state->sched_oncpu_start_ns = 0;
	}
#else
	(void)tid;
	(void)state;
	(void)now;
	(void)force;
	(void)running;
#endif
}

static __always_inline void
nod_bpf_resource_maybe_emit_sched_hint_running(uint32_t tid,
					       struct nod_bpf_resource_state *state,
					       uint64_t now,
					       bool force)
{
	nod_bpf_resource_maybe_emit_sched_hint(tid, state, now, force, true);
}

static __always_inline void
nod_bpf_resource_maybe_emit_stall_hint(uint32_t tid,
				       struct nod_bpf_resource_state *state,
				       uint64_t now,
				       unsigned short event_type,
				       uint64_t latency_ns)
{
#ifdef NOD_BPF_HAVE_NODROP_BPF_KFUNC
	uint8_t family;
	uint64_t meta;
	uint32_t count;
	bool should_hint;
	int rc;

	if(!nod_bpf_resource_stall_hint || !state ||
	   latency_ns < NOD_BPF_RESOURCE_STALL_PRESSURE_NS) {
		return;
	}

	family = nod_bpf_resource_stall_family(event_type);
	if(family == NOD_BPF_RESOURCE_STALL_NONE) {
		return;
	}

	state->stall_family = family;
	state->stall_count++;
	if(latency_ns > state->stall_max_latency_ns) {
		state->stall_max_latency_ns = latency_ns;
	}

	should_hint = state->last_stall_hint_ns == 0 ||
		      now < state->last_stall_hint_ns ||
		      now - state->last_stall_hint_ns >= NOD_BPF_RESOURCE_STALL_HINT_NS ||
		      latency_ns >= NOD_BPF_RESOURCE_STALL_HIGH_NS;
	if(!should_hint) {
		return;
	}

	count = state->stall_count;
	meta = ((uint64_t)state->stall_seq << 32) | count;
	rc = nod_bpf_resource_stall_hint(
		tid, family, state->stall_max_latency_ns, meta);
	if(rc != 0) {
		return;
	}

	state->last_stall_hint_ns = now;
	state->stall_count = 0;
	state->stall_max_latency_ns = 0;
	state->stall_seq++;
#else
	(void)tid;
	(void)state;
	(void)now;
	(void)event_type;
	(void)latency_ns;
#endif
}

static __always_inline void
nod_bpf_resource_note_event(unsigned int event_bytes, unsigned short event_type)
{
#ifdef NOD_BPF_HAVE_NODROP_BPF_KFUNC
	struct nod_bpf_resource_state *state;
	uint64_t now;
	uint64_t elapsed_ns;
	uint64_t event_rate64;
	uint64_t bytes_rate64;
	uint64_t latency64;
	uint64_t rates;
	uint64_t meta;
	uint32_t event_rate;
	uint32_t bytes_rate;
	uint32_t latency_ns;
	uint32_t migration_count;
	uint32_t tid;
	uint32_t cpu;
	uint8_t cost_class;
	uint8_t pressure_level;
	bool should_hint = false;

	if(!nod_bpf_resource_aware_enabled() || !nod_bpf_resource_hint) {
		return;
	}

	tid = nod_bpf_tid();
	state = bpf_map_lookup_elem(&resource_state, &tid);
	if(!state) {
		return;
	}

	now = bpf_ktime_get_ns();
	if(state->window_start_ns == 0 ||
	   now < state->window_start_ns ||
	   now - state->window_start_ns >= NOD_BPF_RESOURCE_WINDOW_NS) {
		state->window_start_ns = now;
		state->event_count = 0;
		state->event_bytes = 0;
		state->migration_count = 0;
	}

	cpu = bpf_get_smp_processor_id();
	if(cpu != state->last_cpu) {
		state->migration_count++;
		state->last_cpu = cpu;
	}

	state->event_count++;
	state->event_bytes += event_bytes;
	cost_class = nod_bpf_resource_cost_class(event_bytes);
	pressure_level = nod_bpf_resource_pressure_level(state->event_count,
							 state->event_bytes);
	if(cost_class > pressure_level) {
		pressure_level = cost_class;
	}

	if(pressure_level != state->pressure_level) {
		if(pressure_level != NOD_BPF_RESOURCE_NORMAL ||
		   state->last_hint_ns == 0 ||
		   now - state->last_hint_ns >= NOD_BPF_RESOURCE_WINDOW_NS) {
			should_hint = true;
		}
	} else if(pressure_level != NOD_BPF_RESOURCE_NORMAL &&
		  (state->last_hint_ns == 0 ||
		   now - state->last_hint_ns >= NOD_BPF_RESOURCE_WINDOW_NS)) {
		should_hint = true;
	}

	latency64 = state->enter_ns && now >= state->enter_ns ? now - state->enter_ns : 0;
	nod_bpf_resource_maybe_emit_stall_hint(tid, state, now, event_type, latency64);

	if(!should_hint) {
		nod_bpf_resource_maybe_emit_sched_hint_running(tid, state, now, false);
		return;
	}

	elapsed_ns = now >= state->window_start_ns ? now - state->window_start_ns : 0;
	event_rate64 = nod_bpf_resource_rate_u32(state->event_count, elapsed_ns);
	bytes_rate64 = nod_bpf_resource_rate_u32(state->event_bytes, elapsed_ns);
	event_rate = (uint32_t)event_rate64;
	bytes_rate = (uint32_t)bytes_rate64;
	latency_ns = nod_bpf_resource_u64_to_u32(latency64);
	migration_count = state->migration_count > 0xffffU ? 0xffffU : state->migration_count;

	rates = ((uint64_t)bytes_rate << 32) | event_rate;
	meta = ((uint64_t)cost_class << 56) |
	       ((uint64_t)state->window_seq << 48) |
	       ((uint64_t)migration_count << 32) |
	       latency_ns;

	nod_bpf_resource_hint(tid, state->cgroup_id, rates, meta);
	nod_bpf_resource_maybe_emit_sched_hint_running(tid, state, now, true);

	state->last_hint_ns = now;
	state->pressure_level = pressure_level;
	state->window_seq++;
	state->window_start_ns = now;
	state->event_count = 0;
	state->event_bytes = 0;
	state->migration_count = 0;
#else
	(void)event_bytes;
	(void)event_type;
#endif
}

#endif
