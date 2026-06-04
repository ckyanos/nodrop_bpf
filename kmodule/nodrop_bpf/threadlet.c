#include <linux/errno.h>
#include <linux/hashtable.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pkeys.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>

#include "config.h"
#include "nodrop.h"

#define NOD_BPF_FLUSH_F_WATERMARK	(1UL << 0)
#define NOD_BPF_FLUSH_F_FROM_EXIT	(1UL << 1)
#define NOD_BPF_SUBMIT_F_FORCE_FLUSH	(1ULL << 0)
#define NOD_BPF_SUBMIT_F_FROM_EXIT	(1ULL << 1)
#define NOD_BPF_FLUSH_WATERMARK_BYTES	(BUFFER_SIZE * 3 / 4)
#define NOD_BPF_RESOURCE_WATERMARK_BYTES	(BUFFER_SIZE / 2)
#define NOD_BPF_RESOURCE_HIGH_WATERMARK_BYTES	(BUFFER_SIZE / 4)
#define NOD_BPF_RESOURCE_EVENT_BUDGET	128U
#define NOD_BPF_RESOURCE_COST_BUDGET	64U
#define NOD_BPF_RESOURCE_HIGH_COST_BUDGET	32U
#define NOD_BPF_RESOURCE_SCHED_EVENT_BUDGET	64U
#define NOD_BPF_RESOURCE_SCHED_HIGH_EVENT_BUDGET	32U
#define NOD_BPF_RESOURCE_STALL_EVENT_BUDGET	32U
#define NOD_BPF_RESOURCE_STALL_HIGH_EVENT_BUDGET	16U
#define NOD_BPF_RESOURCE_HINT_TTL_MS	2000U
#define NOD_BPF_RESOURCE_EVENT_RATE_PRESSURE	640U
#define NOD_BPF_RESOURCE_EVENT_RATE_HIGH	2560U
#define NOD_BPF_RESOURCE_EVENT_RATE_RELEASE	480U
#define NOD_BPF_RESOURCE_BYTES_RATE_PRESSURE	(640U * 1024U)
#define NOD_BPF_RESOURCE_BYTES_RATE_HIGH	(2560U * 1024U)
#define NOD_BPF_RESOURCE_BYTES_RATE_RELEASE	(480U * 1024U)
#define NOD_BPF_RESOURCE_COST_PRESSURE	1U
#define NOD_BPF_RESOURCE_COST_HIGH	2U
#define NOD_BPF_RESOURCE_SCHED_RUNQUEUE_PRESSURE_NS	1000000U
#define NOD_BPF_RESOURCE_SCHED_RUNQUEUE_HIGH_NS		5000000U
#define NOD_BPF_RESOURCE_SCHED_RUNQUEUE_RELEASE_NS	750000U
#define NOD_BPF_RESOURCE_SCHED_WAKEUP_PRESSURE		2U
#define NOD_BPF_RESOURCE_STALL_PRESSURE_NS		5000000U
#define NOD_BPF_RESOURCE_STALL_HIGH_NS			20000000U
#define NOD_BPF_RESOURCE_STALL_RELEASE_NS		4000000U
#define NOD_BPF_KFUNC_MAX_EVENT_SIZE	PAGE_SIZE

enum nod_resource_pressure_level {
	NOD_RESOURCE_PRESSURE_NORMAL = 0,
	NOD_RESOURCE_PRESSURE_ACTIVE = 1,
	NOD_RESOURCE_PRESSURE_HIGH = 2,
};

struct threadlet_policy {
	u32 watermark_bytes;
	u32 event_budget;
	enum nod_threadlet_flush_reason flush_reason;
	u8 pressure_level;
	bool cgroup_pressure;
};

struct threadlet_cgroup_pressure {
	struct hlist_node node;
	u64 cgroup_id;
	u32 pressure_count;
};

static DEFINE_HASHTABLE(g_proc_table, 10);
static DEFINE_HASHTABLE(g_cgroup_pressure_table, 8);
static DEFINE_SPINLOCK(g_proc_table_lock);
static struct kmem_cache *g_proc_cache;
static struct proc_dir_entry *g_nodrop_proc;
static bool g_recording;
static unsigned long g_resource_expire_sweep_jiffies;

static void nod_bpf_monitor_task_work(struct callback_head *work);

struct nod_bpf_event_builder {
	bool active;
	u16 type;
	u32 nargs;
	u32 curarg;
	u32 data_off;
	u64 flags;
	u8 data[NOD_BPF_KFUNC_MAX_EVENT_SIZE];
};

static DEFINE_PER_CPU(struct nod_bpf_event_builder, g_bpf_event_builder);

static bool threadlet_policy_flush_reason(enum nod_threadlet_flush_reason reason)
{
	return reason == NOD_THREADLET_FLUSH_RESOURCE_PRESSURE ||
	       reason == NOD_THREADLET_FLUSH_COST_PRESSURE ||
	       reason == NOD_THREADLET_FLUSH_CGROUP_FAIRNESS ||
	       reason == NOD_THREADLET_FLUSH_SCHED_PRESSURE ||
	       reason == NOD_THREADLET_FLUSH_STALL_PRESSURE;
}

static u32 threadlet_min_u32(u32 lhs, u32 rhs)
{
	if(lhs == 0) {
		return rhs;
	}
	if(rhs == 0) {
		return lhs;
	}
	return lhs < rhs ? lhs : rhs;
}

static u8 threadlet_resource_pressure_level(u8 prev_level,
					    u32 event_rate,
					    u32 bytes_rate,
					    u8 event_cost_class)
{
	if(event_rate >= NOD_BPF_RESOURCE_EVENT_RATE_HIGH ||
	   bytes_rate >= NOD_BPF_RESOURCE_BYTES_RATE_HIGH ||
	   event_cost_class >= NOD_BPF_RESOURCE_COST_HIGH) {
		return NOD_RESOURCE_PRESSURE_HIGH;
	}
	if(event_rate >= NOD_BPF_RESOURCE_EVENT_RATE_PRESSURE ||
	   bytes_rate >= NOD_BPF_RESOURCE_BYTES_RATE_PRESSURE ||
	   event_cost_class >= NOD_BPF_RESOURCE_COST_PRESSURE) {
		return NOD_RESOURCE_PRESSURE_ACTIVE;
	}
	if(prev_level != NOD_RESOURCE_PRESSURE_NORMAL &&
	   (event_rate >= NOD_BPF_RESOURCE_EVENT_RATE_RELEASE ||
	    bytes_rate >= NOD_BPF_RESOURCE_BYTES_RATE_RELEASE)) {
		return NOD_RESOURCE_PRESSURE_ACTIVE;
	}
	return NOD_RESOURCE_PRESSURE_NORMAL;
}

static struct threadlet_cgroup_pressure *
threadlet_cgroup_pressure_find_locked(u64 cgroup_id)
{
	struct threadlet_cgroup_pressure *cg;

	if(cgroup_id == 0) {
		return NULL;
	}
	hash_for_each_possible(g_cgroup_pressure_table, cg, node, (u32)cgroup_id) {
		if(cg->cgroup_id == cgroup_id) {
			return cg;
		}
	}
	return NULL;
}

static void threadlet_cgroup_pressure_inc_locked(u64 cgroup_id)
{
	struct threadlet_cgroup_pressure *cg;

	if(cgroup_id == 0) {
		return;
	}
	cg = threadlet_cgroup_pressure_find_locked(cgroup_id);
	if(cg) {
		cg->pressure_count++;
		return;
	}
	cg = kzalloc(sizeof(*cg), GFP_ATOMIC);
	if(!cg) {
		return;
	}
	cg->cgroup_id = cgroup_id;
	cg->pressure_count = 1;
	hash_add(g_cgroup_pressure_table, &cg->node, (u32)cgroup_id);
}

static void threadlet_cgroup_pressure_dec_locked(u64 cgroup_id)
{
	struct threadlet_cgroup_pressure *cg;

	cg = threadlet_cgroup_pressure_find_locked(cgroup_id);
	if(!cg) {
		return;
	}
	if(cg->pressure_count > 1) {
		cg->pressure_count--;
		return;
	}
	hash_del(&cg->node);
	kfree(cg);
}

static void threadlet_cgroup_pressure_clear_locked(void)
{
	struct threadlet_cgroup_pressure *cg;
	struct hlist_node *tmp;
	int bkt;

	hash_for_each_safe(g_cgroup_pressure_table, bkt, tmp, cg, node) {
		hash_del(&cg->node);
		kfree(cg);
	}
}

static void threadlet_resource_set_pressure_counted(struct nod_proc_info *p,
						    bool pressured)
{
	u64 cgroup_id;

	if(!p) {
		return;
	}
	cgroup_id = p->resource.cgroup_id;
	if(pressured && !p->resource.pressure_counted) {
		p->resource.pressure_counted = true;
		p->resource.pressure_counted_cgroup_id = cgroup_id;
		threadlet_cgroup_pressure_inc_locked(cgroup_id);
		runtime_resource_pressure_thread_inc();
	} else if(pressured && p->resource.pressure_counted &&
		  p->resource.pressure_counted_cgroup_id != cgroup_id) {
		threadlet_cgroup_pressure_dec_locked(p->resource.pressure_counted_cgroup_id);
		p->resource.pressure_counted_cgroup_id = cgroup_id;
		threadlet_cgroup_pressure_inc_locked(cgroup_id);
	} else if(!pressured && p->resource.pressure_counted) {
		p->resource.pressure_counted = false;
		threadlet_cgroup_pressure_dec_locked(p->resource.pressure_counted_cgroup_id);
		p->resource.pressure_counted_cgroup_id = 0;
		runtime_resource_pressure_thread_dec();
	}
}

static bool threadlet_resource_hint_expired(const struct nod_proc_info *p,
					   unsigned long now)
{
	unsigned long expires;

	if(!p || !p->resource.hint_valid) {
		return false;
	}
	expires = p->resource.last_hint_jiffies +
		  msecs_to_jiffies(NOD_BPF_RESOURCE_HINT_TTL_MS);
	return time_after(now, expires);
}

static bool threadlet_sched_hint_expired(const struct nod_proc_info *p,
					unsigned long now)
{
	unsigned long expires;

	if(!p || !p->resource.sched_hint_valid) {
		return false;
	}
	expires = p->resource.last_sched_hint_jiffies +
		  msecs_to_jiffies(NOD_BPF_RESOURCE_HINT_TTL_MS);
	return time_after(now, expires);
}

static bool threadlet_stall_hint_expired(const struct nod_proc_info *p,
					unsigned long now)
{
	unsigned long expires;

	if(!p || !p->resource.stall_hint_valid) {
		return false;
	}
	expires = p->resource.last_stall_hint_jiffies +
		  msecs_to_jiffies(NOD_BPF_RESOURCE_HINT_TTL_MS);
	return time_after(now, expires);
}

static u8 threadlet_resource_effective_pressure_level(const struct nod_proc_info *p,
						     unsigned long now)
{
	if(!p || !p->resource.hint_valid ||
	   threadlet_resource_hint_expired(p, now)) {
		return NOD_RESOURCE_PRESSURE_NORMAL;
	}
	return threadlet_resource_pressure_level(p->resource.pressure_level,
						p->resource.event_rate,
						p->resource.bytes_rate,
						p->resource.event_cost_class);
}

static bool threadlet_resource_event_pressure(const struct nod_proc_info *p,
					     unsigned long now)
{
	return threadlet_resource_effective_pressure_level(p, now) !=
	       NOD_RESOURCE_PRESSURE_NORMAL;
}

static bool threadlet_sched_pressure_active(const struct nod_proc_info *p,
					   unsigned long now)
{
	if(!p || !p->resource.sched_hint_valid ||
	   threadlet_sched_hint_expired(p, now)) {
		return false;
	}
	return (p->resource.sched_runqueue_latency_ns >=
			NOD_BPF_RESOURCE_SCHED_RUNQUEUE_PRESSURE_NS &&
		p->resource.sched_wakeup_count >=
			NOD_BPF_RESOURCE_SCHED_WAKEUP_PRESSURE) ||
	       (p->resource.sched_pressure_active &&
		p->resource.sched_runqueue_latency_ns >=
			NOD_BPF_RESOURCE_SCHED_RUNQUEUE_RELEASE_NS &&
		p->resource.sched_wakeup_count > 0);
}

static bool threadlet_stall_family_valid(u32 family)
{
	return family == NODROP_BPF_RESOURCE_STALL_FD ||
	       family == NODROP_BPF_RESOURCE_STALL_FS ||
	       family == NODROP_BPF_RESOURCE_STALL_NET;
}

static bool threadlet_stall_pressure_active(const struct nod_proc_info *p,
					   unsigned long now)
{
	if(!p || !p->resource.stall_hint_valid ||
	   threadlet_stall_hint_expired(p, now) ||
	   !threadlet_stall_family_valid(p->resource.stall_family)) {
		return false;
	}
	return p->resource.stall_latency_ns >= NOD_BPF_RESOURCE_STALL_PRESSURE_NS ||
	       (p->resource.stall_pressure_active &&
		p->resource.stall_latency_ns >= NOD_BPF_RESOURCE_STALL_RELEASE_NS);
}

static void threadlet_resource_apply_policy_classification(struct nod_proc_info *p,
							  unsigned long now)
{
	u8 level;
	bool sched_active;
	bool stall_active;

	if(!p) {
		return;
	}

	level = threadlet_resource_effective_pressure_level(p, now);
	if(p->resource.pressure_level != level) {
		u8 old_level = p->resource.pressure_level;

		p->resource.pressure_level = level;
		if(level == NOD_RESOURCE_PRESSURE_HIGH) {
			runtime_note_pressure_high();
		} else if(level == NOD_RESOURCE_PRESSURE_NORMAL &&
			  old_level != NOD_RESOURCE_PRESSURE_NORMAL) {
			runtime_note_pressure_normal();
		}
	}

	sched_active = threadlet_sched_pressure_active(p, now);
	stall_active = threadlet_stall_pressure_active(p, now);
	p->resource.sched_pressure_active = sched_active;
	p->resource.stall_pressure_active = stall_active;
	threadlet_resource_set_pressure_counted(
		p, level != NOD_RESOURCE_PRESSURE_NORMAL);
	p->resource.pressure_refresh_needed = false;
}

static void threadlet_resource_clear_one(struct nod_proc_info *p)
{
	if(!p) {
		return;
	}

	threadlet_resource_set_pressure_counted(p, false);
	memset(&p->resource, 0, sizeof(p->resource));
	if(p->bpf_flush_flags == 0 &&
	   threadlet_policy_flush_reason(
		   (enum nod_threadlet_flush_reason)p->bpf_flush_reason)) {
		p->bpf_flush_reason = NOD_THREADLET_FLUSH_NONE;
	}
}

static void threadlet_resource_clear_hint_one(struct nod_proc_info *p)
{
	if(!p) {
		return;
	}

	threadlet_resource_set_pressure_counted(p, false);
	p->resource.cgroup_id = 0;
	p->resource.event_rate = 0;
	p->resource.bytes_rate = 0;
	p->resource.syscall_latency_ns = 0;
	p->resource.migration_count = 0;
	p->resource.event_cost_class = 0;
	p->resource.pressure_level = 0;
	p->resource.window_seq = 0;
	p->resource.hint_valid = false;
	p->resource.cgroup_pressure = false;
	p->resource.pressure_refresh_needed = false;
	p->resource.last_hint_jiffies = 0;
	if(p->bpf_flush_flags == 0 &&
	   threadlet_policy_flush_reason(
		   (enum nod_threadlet_flush_reason)p->bpf_flush_reason)) {
		p->bpf_flush_reason = NOD_THREADLET_FLUSH_NONE;
	}
}

static void threadlet_resource_clear_sched_one(struct nod_proc_info *p)
{
	if(!p) {
		return;
	}

	p->resource.sched_oncpu_ns = 0;
	p->resource.sched_offcpu_ns = 0;
	p->resource.sched_runqueue_latency_ns = 0;
	p->resource.sched_switch_count = 0;
	p->resource.sched_wakeup_count = 0;
	p->resource.sched_hint_valid = false;
	p->resource.sched_pressure_active = false;
	p->resource.last_sched_hint_jiffies = 0;
}

static void threadlet_resource_clear_stall_one(struct nod_proc_info *p)
{
	if(!p) {
		return;
	}

	p->resource.stall_family = NODROP_BPF_RESOURCE_STALL_NONE;
	p->resource.stall_latency_ns = 0;
	p->resource.stall_count = 0;
	p->resource.stall_hint_valid = false;
	p->resource.stall_pressure_active = false;
	p->resource.last_stall_hint_jiffies = 0;
}

static bool threadlet_resource_expire_one(struct nod_proc_info *p,
					  unsigned long now)
{
	bool expired = false;

	if(!p) {
		return false;
	}

	if(threadlet_resource_hint_expired(p, now)) {
		if(p->resource.pressure_level != NOD_RESOURCE_PRESSURE_NORMAL) {
			runtime_note_pressure_normal();
		}
		threadlet_resource_clear_hint_one(p);
		runtime_note_hint_expired();
		expired = true;
	}

	if(threadlet_sched_hint_expired(p, now)) {
		threadlet_resource_clear_sched_one(p);
		expired = true;
	}

	if(threadlet_stall_hint_expired(p, now)) {
		threadlet_resource_clear_stall_one(p);
		expired = true;
	}

	return expired;
}

static bool threadlet_sched_pressure(const struct nod_proc_info *p,
				     unsigned long now,
				     bool *high);
static bool threadlet_stall_pressure(const struct nod_proc_info *p,
				     unsigned long now,
				     bool *high);

static bool threadlet_any_pressure_locked(unsigned long now)
{
	struct nod_proc_info *p;
	bool high;
	int bkt;

	hash_for_each(g_proc_table, bkt, p, rcu) {
		if(threadlet_resource_event_pressure(p, now)) {
			return true;
		}
		if(threadlet_sched_pressure(p, now, &high) ||
		   threadlet_stall_pressure(p, now, &high)) {
			return true;
		}
	}
	return false;
}

static bool threadlet_resource_sweep_expired_locked(unsigned long now)
{
	struct nod_proc_info *p;
	bool expired = false;
	int bkt;

	hash_for_each(g_proc_table, bkt, p, rcu) {
		if(threadlet_resource_expire_one(p, now)) {
			expired = true;
		}
	}
	return expired;
}

static bool threadlet_resource_maybe_sweep_expired_locked(unsigned long now)
{
	unsigned long interval = msecs_to_jiffies(100);

	if(g_resource_expire_sweep_jiffies != 0 &&
	   time_before(now, g_resource_expire_sweep_jiffies + interval)) {
		return false;
	}
	g_resource_expire_sweep_jiffies = now;
	return threadlet_resource_sweep_expired_locked(now);
}

static bool threadlet_cgroup_pressure_locked(const struct nod_proc_info *p,
					    u8 pressure_level)
{
	struct threadlet_cgroup_pressure *cg;

	if(!p || !p->resource.hint_valid ||
	   pressure_level == NOD_RESOURCE_PRESSURE_NORMAL ||
	   p->resource.cgroup_id == 0) {
		return false;
	}

	cg = threadlet_cgroup_pressure_find_locked(p->resource.cgroup_id);
	return cg && cg->pressure_count > 1;
}

static bool threadlet_sched_pressure(const struct nod_proc_info *p,
				     unsigned long now,
				     bool *high)
{
	if(high) {
		*high = false;
	}
	if(!threadlet_sched_pressure_active(p, now)) {
		return false;
	}
	if(p->resource.sched_runqueue_latency_ns >=
	   NOD_BPF_RESOURCE_SCHED_RUNQUEUE_HIGH_NS) {
		if(high) {
			*high = true;
		}
		return true;
	}
	return p->resource.sched_runqueue_latency_ns >=
	       NOD_BPF_RESOURCE_SCHED_RUNQUEUE_PRESSURE_NS;
}

static bool threadlet_stall_pressure(const struct nod_proc_info *p,
				     unsigned long now,
				     bool *high)
{
	if(high) {
		*high = false;
	}
	if(!threadlet_stall_pressure_active(p, now)) {
		return false;
	}
	if(p->resource.stall_latency_ns >= NOD_BPF_RESOURCE_STALL_HIGH_NS) {
		if(high) {
			*high = true;
		}
		return true;
	}
	return p->resource.stall_latency_ns >= NOD_BPF_RESOURCE_STALL_PRESSURE_NS;
}

static void threadlet_policy_eval_locked(struct nod_proc_info *p,
					 struct threadlet_policy *policy,
					 bool apply)
{
	unsigned long now = jiffies;
	u8 level;
	bool cgroup_pressure;
	bool sched_high;
	bool stall_high;
	bool expired;
	bool cost_pressure;
	bool cost_high;

	policy->watermark_bytes = NOD_BPF_FLUSH_WATERMARK_BYTES;
	policy->event_budget = 0;
	policy->flush_reason = NOD_THREADLET_FLUSH_BUFFER_WATERMARK;
	policy->pressure_level = NOD_RESOURCE_PRESSURE_NORMAL;
	policy->cgroup_pressure = false;

	if(!runtime_resource_aware_enabled() || !p) {
		return;
	}

	if(apply) {
		expired = threadlet_resource_expire_one(p, now);
		expired |= threadlet_resource_maybe_sweep_expired_locked(now);
		threadlet_resource_apply_policy_classification(p, now);
		if(expired && !threadlet_any_pressure_locked(now)) {
			runtime_set_resource_watermark(0);
		}
	}
	if(!p->resource.hint_valid && !p->resource.sched_hint_valid &&
	   !p->resource.stall_hint_valid) {
		return;
	}

	level = apply ? p->resource.pressure_level :
		threadlet_resource_effective_pressure_level(p, now);
	policy->pressure_level = level;

	if(p->resource.hint_valid && !threadlet_resource_hint_expired(p, now)) {
		if(level >= NOD_RESOURCE_PRESSURE_ACTIVE) {
			policy->watermark_bytes = NOD_BPF_RESOURCE_WATERMARK_BYTES;
			policy->flush_reason = NOD_THREADLET_FLUSH_RESOURCE_PRESSURE;
			if(level >= NOD_RESOURCE_PRESSURE_HIGH) {
				policy->watermark_bytes = NOD_BPF_RESOURCE_HIGH_WATERMARK_BYTES;
				policy->event_budget = NOD_BPF_RESOURCE_EVENT_BUDGET;
			}
		}

		cost_pressure =
			p->resource.event_cost_class >= NOD_BPF_RESOURCE_COST_PRESSURE ||
			(p->resource.bytes_rate >= NOD_BPF_RESOURCE_BYTES_RATE_PRESSURE &&
			 p->resource.event_rate < NOD_BPF_RESOURCE_EVENT_RATE_PRESSURE);
		cost_high =
			p->resource.event_cost_class >= NOD_BPF_RESOURCE_COST_HIGH ||
			(p->resource.bytes_rate >= NOD_BPF_RESOURCE_BYTES_RATE_HIGH &&
			 p->resource.event_rate < NOD_BPF_RESOURCE_EVENT_RATE_PRESSURE);
		if(cost_pressure) {
			policy->watermark_bytes = threadlet_min_u32(
				policy->watermark_bytes,
				cost_high ?
					NOD_BPF_RESOURCE_HIGH_WATERMARK_BYTES :
					NOD_BPF_RESOURCE_WATERMARK_BYTES);
			policy->event_budget = cost_high ?
				NOD_BPF_RESOURCE_HIGH_COST_BUDGET :
				NOD_BPF_RESOURCE_COST_BUDGET;
			policy->flush_reason = NOD_THREADLET_FLUSH_COST_PRESSURE;
		}
	}

	if(threadlet_stall_pressure(p, now, &stall_high) &&
	   policy->flush_reason != NOD_THREADLET_FLUSH_COST_PRESSURE) {
		policy->watermark_bytes = threadlet_min_u32(
			policy->watermark_bytes,
			stall_high ? NOD_BPF_RESOURCE_HIGH_WATERMARK_BYTES :
				     NOD_BPF_RESOURCE_WATERMARK_BYTES);
		policy->event_budget = threadlet_min_u32(
			policy->event_budget,
			stall_high ? NOD_BPF_RESOURCE_STALL_HIGH_EVENT_BUDGET :
				     NOD_BPF_RESOURCE_STALL_EVENT_BUDGET);
		policy->flush_reason = NOD_THREADLET_FLUSH_STALL_PRESSURE;
	}

	if(threadlet_sched_pressure(p, now, &sched_high) &&
	   policy->flush_reason != NOD_THREADLET_FLUSH_COST_PRESSURE &&
	   policy->flush_reason != NOD_THREADLET_FLUSH_STALL_PRESSURE) {
		policy->watermark_bytes = threadlet_min_u32(
			policy->watermark_bytes,
			sched_high ? NOD_BPF_RESOURCE_HIGH_WATERMARK_BYTES :
				     NOD_BPF_RESOURCE_WATERMARK_BYTES);
		policy->event_budget = threadlet_min_u32(
			policy->event_budget,
			sched_high ? NOD_BPF_RESOURCE_SCHED_HIGH_EVENT_BUDGET :
				     NOD_BPF_RESOURCE_SCHED_EVENT_BUDGET);
		policy->flush_reason = NOD_THREADLET_FLUSH_SCHED_PRESSURE;
	}

	cgroup_pressure = level != NOD_RESOURCE_PRESSURE_NORMAL ?
		threadlet_cgroup_pressure_locked(p, level) : false;
	policy->cgroup_pressure = cgroup_pressure;
	if(apply) {
		p->resource.cgroup_pressure = cgroup_pressure;
	}
	if(cgroup_pressure &&
	   policy->flush_reason != NOD_THREADLET_FLUSH_COST_PRESSURE &&
	   policy->flush_reason != NOD_THREADLET_FLUSH_STALL_PRESSURE) {
		policy->watermark_bytes = threadlet_min_u32(policy->watermark_bytes,
							   NOD_BPF_RESOURCE_HIGH_WATERMARK_BYTES);
		policy->event_budget = threadlet_min_u32(policy->event_budget,
							 NOD_BPF_RESOURCE_EVENT_BUDGET);
		policy->flush_reason = NOD_THREADLET_FLUSH_CGROUP_FAIRNESS;
	}
}

static void threadlet_policy_eval(struct nod_proc_info *p,
				  struct threadlet_policy *policy)
{
	threadlet_policy_eval_locked(p, policy, true);
}

static void threadlet_policy_preview(struct nod_proc_info *p,
				     struct threadlet_policy *policy)
{
	threadlet_policy_eval_locked(p, policy, false);
}

static void threadlet_mark_flush(struct nod_proc_info *p,
				 unsigned long flush_flag,
				 enum nod_threadlet_flush_reason reason,
				 u32 watermark_bytes)
{
	bool policy_reason = threadlet_policy_flush_reason(reason);
	bool had_policy_reason;
	enum nod_threadlet_flush_reason old_reason;

	if(!p) {
		return;
	}

	had_policy_reason = (p->bpf_flush_flags != 0) &&
			    threadlet_policy_flush_reason(
				    (enum nod_threadlet_flush_reason)p->bpf_flush_reason);
	old_reason = (enum nod_threadlet_flush_reason)p->bpf_flush_reason;
	p->bpf_flush_flags |= flush_flag;
	if(reason != NOD_THREADLET_FLUSH_NONE) {
		p->bpf_flush_reason = reason;
	}
	if(policy_reason && (!had_policy_reason || old_reason != reason)) {
		p->policy_applied_count++;
		if(reason == NOD_THREADLET_FLUSH_RESOURCE_PRESSURE) {
			p->flush_resource_pressure_count++;
		} else if(reason == NOD_THREADLET_FLUSH_COST_PRESSURE) {
			p->flush_cost_pressure_count++;
		} else if(reason == NOD_THREADLET_FLUSH_CGROUP_FAIRNESS) {
			p->flush_cgroup_fairness_count++;
		} else if(reason == NOD_THREADLET_FLUSH_SCHED_PRESSURE) {
			p->flush_sched_pressure_count++;
		} else if(reason == NOD_THREADLET_FLUSH_STALL_PRESSURE) {
			p->flush_stall_pressure_count++;
		}
		runtime_note_hint_applied();
		runtime_note_flush(reason);
		runtime_set_resource_watermark(watermark_bytes);
		if(reason == NOD_THREADLET_FLUSH_CGROUP_FAIRNESS) {
			runtime_note_resource_pressure_cgroup();
		}
	}
}

static enum nod_threadlet_flush_reason
threadlet_current_flush_reason(struct nod_proc_info *p, unsigned long flush_flags)
{
	if(flush_flags & NOD_BPF_FLUSH_F_FROM_EXIT) {
		return NOD_THREADLET_FLUSH_EVENT_EXIT;
	}
	if(p && p->bpf_flush_reason != NOD_THREADLET_FLUSH_NONE) {
		return (enum nod_threadlet_flush_reason)p->bpf_flush_reason;
	}
	return NOD_THREADLET_FLUSH_BUFFER_WATERMARK;
}

static int threadlet_builder_append(struct nod_bpf_event_builder *builder,
					    u16 idx, const void *data, u32 len)
{
	struct nod_event_hdr *hdr;
	u16 *sizes;

	if(!data && len != 0) {
		return -EINVAL;
	}
	if(len > NOD_MAX_ARG_SIZE) {
		return -E2BIG;
	}
	if(!builder || !builder->active) {
		return -EINVAL;
	}
	if(idx != builder->curarg || idx >= builder->nargs) {
		return -EINVAL;
	}
	if(builder->data_off + len > NOD_BPF_KFUNC_MAX_EVENT_SIZE) {
		return -ENOSPC;
	}

	sizes = (u16 *)(builder->data + sizeof(struct nod_event_hdr));
	sizes[idx] = (u16)len;
	if(len != 0) {
		memcpy(builder->data + builder->data_off, data, len);
		builder->data_off += len;
	}
	builder->curarg++;

	hdr = (struct nod_event_hdr *)builder->data;
	hdr->len = builder->data_off;
	return 0;
}

static bool nod_bpf_param_len_valid(enum nod_param_type type, u32 len)
{
	switch(type) {
	case PT_CHARBUF:
	case PT_FSPATH:
	case PT_FSRELPATH:
	case PT_BYTEBUF:
	case PT_SOCKADDR:
	case PT_SOCKTUPLE:
	case PT_FDLIST:
	case PT_DYN:
		return len <= NOD_MAX_ARG_SIZE;
	case PT_FLAGS8:
	case PT_UINT8:
	case PT_SIGTYPE:
	case PT_INT8:
		return len == sizeof(u8);
	case PT_FLAGS16:
	case PT_UINT16:
	case PT_SYSCALLID:
	case PT_INT16:
		return len == sizeof(u16);
	case PT_FLAGS32:
	case PT_UINT32:
	case PT_MODE:
	case PT_UID:
	case PT_GID:
	case PT_SIGSET:
	case PT_INT32:
		return len == sizeof(u32);
	case PT_RELTIME:
	case PT_ABSTIME:
	case PT_UINT64:
	case PT_INT64:
	case PT_ERRNO:
	case PT_FD:
	case PT_PID:
		return len == sizeof(u64);
	default:
		return false;
	}
}

static bool nod_bpf_task_can_run_monitor(struct task_struct *task,
					 struct nod_proc_info *p)
{
	struct mm_struct *mm;

	if(!task || !p || (task->flags & PF_KTHREAD) || (task->flags & PF_EXITING)) {
		return false;
	}
	mm = READ_ONCE(task->mm);
	if(!mm) {
		return false;
	}
	if(p->mm && p->mm != mm) {
		return false;
	}
	return true;
}

static void nod_bpf_refresh_proc_mm(struct nod_proc_info *p)
{
	struct mm_struct *mm;

	if(!p || !current || (current->flags & PF_KTHREAD)) {
		return;
	}
	mm = READ_ONCE(current->mm);
	if(!mm || p->mm == mm) {
		return;
	}
	if(p->monitor_stack_addr && p->mm == current->mm) {
		vm_munmap(p->monitor_stack_addr, p->monitor_stack_len);
	}
	p->monitor_stack_addr = 0;
	p->monitor_stack_len = 0;
	p->entry_addr = 0;
	p->load_addr = 0;
	p->interp_load_addr = 0;
	p->stack_addr = 0;
	p->stack_info_addr = 0;
	p->stack.fsbase = 0;
	p->stack.ioctl_fd = -1;
	p->mm = mm;
	p->stack.pkey = mm_pkey_alloc(mm);
}

static struct nod_proc_info *__find_proc_info_locked(pid_t pid)
{
	struct nod_proc_info *p;

	hash_for_each_possible(g_proc_table, p, rcu, (u32)pid) {
		if(p->pid == pid) {
			return p;
		}
	}
	return NULL;
}

static struct nod_proc_info *nod_bpf_find_proc_info(pid_t pid)
{
	struct nod_proc_info *p;
	unsigned long flags;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	p = __find_proc_info_locked(pid);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return p;
}

void reset_buffer(struct nod_buffer *buffer, int flags)
{
	if(!buffer || !buffer->info) {
		return;
	}
	if(flags & NOD_INIT_INFO) {
		buffer->info->nevents = 0;
		buffer->info->tail = 0;
		buffer->overflow.filled = 0;
	}
	if(flags & NOD_INIT_COUNT) {
		buffer->event_count = 0;
	}
}

void free_buffer(struct nod_buffer *buffer)
{
	if(!buffer) {
		return;
	}
	if(buffer->info) {
		vfree(buffer->info);
		buffer->info = NULL;
	}
	if(buffer->buffer) {
		vfree(buffer->buffer);
		buffer->buffer = NULL;
	}
	if(buffer->overflow.addr) {
		free_page((unsigned long)buffer->overflow.addr);
		buffer->overflow.addr = NULL;
		buffer->overflow.filled = 0;
	}
	if(buffer->str_storage) {
		free_page((unsigned long)buffer->str_storage);
		buffer->str_storage = NULL;
	}
}

int init_buffer(struct nod_buffer *buffer)
{
	int ret = -ENOMEM;

	memset(buffer, 0, sizeof(*buffer));
	if(BUFFER_SIZE / PAGE_SIZE * PAGE_SIZE != BUFFER_SIZE) {
		return -EINVAL;
	}

	buffer->str_storage = (char *)__get_free_page(GFP_USER);
	if(!buffer->str_storage) {
		goto err;
	}
	buffer->overflow.addr = (char *)__get_free_page(GFP_KERNEL);
	if(!buffer->overflow.addr) {
		goto err;
	}
	buffer->info = vmalloc_user(sizeof(struct nod_buffer_info));
	if(!buffer->info) {
		goto err;
	}
	buffer->buffer = vmalloc_user(BUFFER_SIZE);
	if(!buffer->buffer) {
		goto err;
	}
	memset(buffer->buffer, 0, BUFFER_SIZE);
	buffer->info->n_solved_evts = 0;
	reset_buffer(buffer, NOD_INIT_INFO | NOD_INIT_COUNT);
	return 0;

err:
	free_buffer(buffer);
	return ret;
}

static void nod_bpf_free_procinfo_rcu(struct rcu_head *rcu)
{
	struct nod_proc_info *p = container_of(rcu, struct nod_proc_info, rcu_head);

	free_buffer(&p->buffer);
	kmem_cache_free(g_proc_cache, p);
}

static struct nod_proc_info *nod_bpf_alloc_procinfo(struct task_struct *task)
{
	struct nod_proc_info *p;

	p = kmem_cache_alloc(g_proc_cache, GFP_KERNEL);
	if(!p) {
		return NULL;
	}
	nod_init_procinfo(task, p);
	p->ioctl_fd = -1;
	if(init_buffer(&p->buffer) != 0) {
		kmem_cache_free(g_proc_cache, p);
		return NULL;
	}
	return p;
}

static struct nod_proc_info *nod_bpf_get_or_create_current(void)
{
	struct nod_proc_info *p;
	struct nod_proc_info *newp;
	unsigned long flags;
	pid_t pid = current->pid;

	p = nod_bpf_find_proc_info(pid);
	if(p) {
		return p;
	}

	newp = nod_bpf_alloc_procinfo(current);
	if(!newp) {
		return NULL;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	p = __find_proc_info_locked(pid);
	if(p) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		free_buffer(&newp->buffer);
		kmem_cache_free(g_proc_cache, newp);
		return p;
	}
	hash_add(g_proc_table, &newp->rcu, (u32)newp->pid);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return newp;
}

static void nod_bpf_remove_procinfo(struct nod_proc_info *p)
{
	unsigned long flags;

	if(!p) {
		return;
	}
	spin_lock_irqsave(&g_proc_table_lock, flags);
	threadlet_resource_set_pressure_counted(p, false);
	hash_del(&p->rcu);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	call_rcu(&p->rcu_head, nod_bpf_free_procinfo_rcu);
}

int threadlet_prepare_current(struct pt_regs *regs)
{
	struct nod_proc_info *p;

	p = nod_bpf_find_proc_info(current->pid);
	if(p && p->status == NOD_RESTORE_CONTEXT) {
		nod_restore_security(p);
		nod_restore_context(p, regs);
		nod_proc_set_out(p);
		return 1;
	}
	if(p && p->status == NOD_RESTORE_SECURITY) {
		nod_restore_security(p);
		return 1;
	}
	if(!READ_ONCE(g_recording) || !runtime_should_trace_task(current)) {
		return 0;
	}
	p = nod_bpf_get_or_create_current();
	if(!p) {
		runtime_note_dropped_not_ready();
		runtime_set_last_error(-ENOMEM);
		return -ENOMEM;
	}
	return 0;
}

int threadlet_seed_current(void)
{
	struct nod_proc_info *p;

	if(!READ_ONCE(g_recording) || !runtime_should_trace_task(current)) {
		return 0;
	}
	p = nod_bpf_get_or_create_current();
	if(!p) {
		runtime_note_dropped_not_ready();
		runtime_set_last_error(-ENOMEM);
		return -ENOMEM;
	}
	return 0;
}

void threadlet_release_task(struct task_struct *task)
{
	struct nod_proc_info *p;

	if(!task) {
		return;
	}
	p = nod_bpf_find_proc_info(task->pid);
	if(p) {
		nod_bpf_remove_procinfo(p);
	}
}

int threadlet_submit_raw(const struct threadlet_raw_submit *submit)
{
	const struct nod_event_hdr *src;
	struct nod_proc_info *p;
	struct nod_buffer *buffer;
	struct nod_buffer_info *info;
	struct nod_event_hdr *dst;
	struct threadlet_policy policy;
	unsigned long flags;
	bool from_overflow = false;
	u32 freespace;

	if(!submit || !submit->data ||
	   submit->len < sizeof(struct nod_event_hdr) ||
	   submit->len > THREADLET_RAW_MAX_EVENT_SIZE) {
		return -EINVAL;
	}
	if(!READ_ONCE(g_recording) || !runtime_is_recording()) {
		return -EAGAIN;
	}
	src = submit->data;
	if(src->magic != NOD_EVENT_HDR_MAGIC ||
	   src->len != submit->len ||
	   src->nargs > 32) {
		return -EINVAL;
	}
	if(!runtime_should_trace_task(current)) {
		runtime_note_filtered();
		return -EAGAIN;
	}

	runtime_note_seen();
	p = nod_bpf_find_proc_info(current->pid);
	if(!p) {
		p = nod_bpf_get_or_create_current();
		if(!p) {
			runtime_note_dropped_not_ready();
			runtime_set_last_error(-ENOMEM);
			return -ENOMEM;
		}
	}
	if(p->status == NOD_IN ||
	   p->status == NOD_RESTORE_CONTEXT ||
	   p->status == NOD_RESTORE_SECURITY) {
		return 0;
	}
	nod_bpf_refresh_proc_mm(p);

	buffer = &p->buffer;
	info = buffer->info;
	spin_lock_irqsave(&g_proc_table_lock, flags);
	threadlet_policy_eval(p, &policy);
	p->last_policy_reason = policy.flush_reason;
	p->last_policy_watermark_bytes = policy.watermark_bytes;
	p->last_policy_event_budget = policy.event_budget;
	if(buffer->overflow.filled && info->tail == 0) {
		struct nod_event_hdr *overflow_hdr =
			(struct nod_event_hdr *)buffer->overflow.addr;

		memcpy(buffer->buffer, buffer->overflow.addr, overflow_hdr->len);
		info->tail = overflow_hdr->len;
		info->nevents++;
		buffer->event_count++;
		buffer->overflow.filled = 0;
	}
	freespace = BUFFER_SIZE - info->tail;
	if(freespace < submit->len) {
		dst = (struct nod_event_hdr *)buffer->overflow.addr;
		buffer->overflow.filled = 1;
		threadlet_mark_flush(p,
				     NOD_BPF_FLUSH_F_WATERMARK,
				     policy.flush_reason,
				     policy.watermark_bytes);
		from_overflow = true;
	} else {
		dst = (struct nod_event_hdr *)(buffer->buffer + info->tail);
	}

	memcpy(dst, submit->data, submit->len);
	dst->tid = current->pid;
	dst->cpuid = raw_smp_processor_id();
	if(dst->type >= NODE_EVENT_MAX) {
		dst->type = NODE_GENERIC;
	}
	if(!from_overflow) {
		info->tail += submit->len;
		info->nevents++;
		buffer->event_count++;
		if(info->tail >= policy.watermark_bytes ||
		   (policy.event_budget != 0 && info->nevents >= policy.event_budget)) {
			threadlet_mark_flush(p,
					     NOD_BPF_FLUSH_F_WATERMARK,
					     policy.flush_reason,
					     policy.watermark_bytes);
		}
	}
	if((submit->flags & (NOD_BPF_SUBMIT_F_FORCE_FLUSH |
			     NOD_BPF_SUBMIT_F_FROM_EXIT)) != 0ULL) {
		if(submit->flags & NOD_BPF_SUBMIT_F_FROM_EXIT) {
			threadlet_mark_flush(p,
					     NOD_BPF_FLUSH_F_FROM_EXIT,
					     NOD_THREADLET_FLUSH_EVENT_EXIT,
					     policy.watermark_bytes);
		} else {
			threadlet_mark_flush(p,
					     NOD_BPF_FLUSH_F_WATERMARK,
					     policy.flush_reason,
					     policy.watermark_bytes);
		}
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	runtime_note_emitted();
	return 0;
}

int threadlet_event_begin(u16 type, u64 flags)
{
	struct nod_bpf_event_builder *builder;
	struct nod_event_hdr *hdr;
	u32 nargs;
	u32 data_off;

	if(type >= NODE_EVENT_MAX) {
		return -EINVAL;
	}
	if(!READ_ONCE(g_recording) || !runtime_is_recording()) {
		return -EAGAIN;
	}
	if(!runtime_should_trace_task(current)) {
		runtime_note_filtered();
		return -EAGAIN;
	}

	nargs = g_event_info[type].nparams;
	if(nargs > NOD_MAX_EVENT_PARAMS) {
		return -EINVAL;
	}
	data_off = sizeof(*hdr) + nargs * sizeof(u16);
	if(data_off > NOD_BPF_KFUNC_MAX_EVENT_SIZE) {
		return -E2BIG;
	}

	builder = this_cpu_ptr(&g_bpf_event_builder);
	if(builder->active) {
		return -EBUSY;
	}

	memset(builder, 0, sizeof(*builder));
	builder->active = true;
	builder->type = type;
	builder->nargs = nargs;
	builder->data_off = data_off;
	builder->flags = flags;

	hdr = (struct nod_event_hdr *)builder->data;
	hdr->ts = ktime_get_ns();
	hdr->tid = current->pid;
	hdr->cpuid = raw_smp_processor_id();
	hdr->type = type;
	hdr->len = data_off;
	hdr->nargs = nargs;
	hdr->magic = NOD_EVENT_HDR_MAGIC;
	return 0;
}

int threadlet_event_append_param(u16 idx, u16 param_type,
					 const void *data, u32 len)
{
	struct nod_bpf_event_builder *builder;
	const struct nod_param_info *param_info;

	if(!data && len != 0) {
		return -EINVAL;
	}
	if(len > NOD_MAX_ARG_SIZE) {
		return -E2BIG;
	}

	builder = this_cpu_ptr(&g_bpf_event_builder);
	if(!builder->active) {
		return -EINVAL;
	}
	if(idx != builder->curarg || idx >= builder->nargs) {
		return -EINVAL;
	}
	if(builder->data_off + len > NOD_BPF_KFUNC_MAX_EVENT_SIZE) {
		return -ENOSPC;
	}

	param_info = &g_event_info[builder->type].params[idx];
	if(param_type != PT_NONE &&
	   param_info->type != PT_DYN &&
	   param_info->type != param_type) {
		return -EINVAL;
	}
	if(!nod_bpf_param_len_valid(param_info->type, len)) {
		return -EINVAL;
	}

	return threadlet_builder_append(builder, idx, data, len);
}

int threadlet_event_append_scalar(u16 idx, s64 value)
{
	struct nod_bpf_event_builder *builder;
	const struct nod_param_info *param_info;
	union {
		u8 u8_value;
		u16 u16_value;
		u32 u32_value;
		u64 u64_value;
	} scalar;
	u32 len;

	builder = this_cpu_ptr(&g_bpf_event_builder);
	if(!builder->active) {
		return -EINVAL;
	}
	if(idx != builder->curarg || idx >= builder->nargs) {
		return -EINVAL;
	}

	param_info = &g_event_info[builder->type].params[idx];
	switch(param_info->type) {
	case PT_FLAGS8:
	case PT_UINT8:
	case PT_SIGTYPE:
	case PT_INT8:
		scalar.u8_value = (u8)value;
		len = sizeof(scalar.u8_value);
		return threadlet_builder_append(builder, idx, &scalar.u8_value, len);
	case PT_FLAGS16:
	case PT_UINT16:
	case PT_SYSCALLID:
	case PT_INT16:
		scalar.u16_value = (u16)value;
		len = sizeof(scalar.u16_value);
		return threadlet_builder_append(builder, idx, &scalar.u16_value, len);
	case PT_FLAGS32:
	case PT_UINT32:
	case PT_MODE:
	case PT_UID:
	case PT_GID:
	case PT_SIGSET:
	case PT_INT32:
		scalar.u32_value = (u32)value;
		len = sizeof(scalar.u32_value);
		return threadlet_builder_append(builder, idx, &scalar.u32_value, len);
	case PT_RELTIME:
	case PT_ABSTIME:
	case PT_UINT64:
	case PT_INT64:
	case PT_ERRNO:
	case PT_FD:
	case PT_PID:
		scalar.u64_value = (u64)value;
		len = sizeof(scalar.u64_value);
		return threadlet_builder_append(builder, idx, &scalar.u64_value, len);
	default:
		return -EINVAL;
	}
}

int threadlet_event_commit(void)
{
	struct nod_bpf_event_builder *builder;
	struct threadlet_raw_submit submit;
	int ret;

	builder = this_cpu_ptr(&g_bpf_event_builder);
	if(!builder->active) {
		return -EINVAL;
	}
	if(builder->curarg != builder->nargs) {
		ret = -EINVAL;
		goto out;
	}

	submit.data = builder->data;
	submit.len = ((struct nod_event_hdr *)builder->data)->len;
	submit.flags = builder->flags;
	ret = threadlet_submit_raw(&submit);

out:
	memset(builder, 0, sizeof(*builder));
	return ret;
}

int threadlet_event_abort(u32 reason)
{
	struct nod_bpf_event_builder *builder;

	(void)reason;
	builder = this_cpu_ptr(&g_bpf_event_builder);
	memset(builder, 0, sizeof(*builder));
	return 0;
}

int threadlet_resource_hint(u32 tid, u64 cgroup_id, u64 rates, u64 meta)
{
	struct nod_proc_info *p;
	unsigned long flags;
	u32 event_rate = (u32)rates;
	u32 bytes_rate = (u32)(rates >> 32);
	u32 syscall_latency_ns = (u32)meta;
	u32 migration_count = (u32)((meta >> 32) & 0xffffULL);
	u8 window_seq = (u8)((meta >> 48) & 0xffULL);
	u8 event_cost_class = (u8)((meta >> 56) & 0xffULL);

	if(!runtime_resource_aware_enabled() ||
	   !runtime_is_recording() ||
	   tid != (u32)current->pid ||
	   !runtime_should_trace_task(current)) {
		runtime_note_hint_dropped();
		return -EAGAIN;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	p = __find_proc_info_locked((pid_t)tid);
	if(!p || p->status == NOD_IN) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		runtime_note_hint_dropped();
		return -ENOENT;
	}

	p->resource.cgroup_id = cgroup_id;
	p->resource.event_rate = event_rate;
	p->resource.bytes_rate = bytes_rate;
	p->resource.syscall_latency_ns = syscall_latency_ns;
	p->resource.migration_count = migration_count;
	p->resource.event_cost_class = event_cost_class;
	p->resource.window_seq = window_seq;
	p->resource.hint_valid = true;
	p->resource.pressure_refresh_needed = true;
	p->resource.last_hint_jiffies = jiffies;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	runtime_note_hint_seen();
	return 0;
}

int threadlet_resource_sched_hint(u32 tid, u64 oncpu_ns, u64 offcpu_ns, u64 meta)
{
	struct nod_proc_info *p;
	unsigned long flags;
	u32 runqueue_latency_ns = (u32)meta;
	u32 sched_switch_count = (u32)((meta >> 32) & 0xffffULL);
	u32 sched_wakeup_count = (u32)((meta >> 48) & 0xffffULL);

	if(!runtime_resource_aware_enabled() ||
	   !runtime_is_recording() ||
	   tid != (u32)current->pid ||
	   !runtime_should_trace_task(current)) {
		runtime_note_sched_hint_dropped();
		return -EAGAIN;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	p = __find_proc_info_locked((pid_t)tid);
	if(!p || p->status == NOD_IN) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		runtime_note_sched_hint_dropped();
		return -ENOENT;
	}

	p->resource.sched_oncpu_ns = oncpu_ns;
	p->resource.sched_offcpu_ns = offcpu_ns;
	p->resource.sched_runqueue_latency_ns = runqueue_latency_ns;
	p->resource.sched_switch_count = sched_switch_count;
	p->resource.sched_wakeup_count = sched_wakeup_count;
	p->resource.sched_hint_valid = true;
	p->resource.pressure_refresh_needed = true;
	p->resource.last_sched_hint_jiffies = jiffies;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	runtime_note_sched_hint_seen();
	return 0;
}

int threadlet_resource_stall_hint(u32 tid, u32 family, u64 latency_ns, u64 meta)
{
	struct nod_proc_info *p;
	unsigned long flags;
	u32 stall_count = (u32)meta;

	if(!runtime_resource_aware_enabled() ||
	   !runtime_is_recording() ||
	   tid != (u32)current->pid ||
	   !runtime_should_trace_task(current) ||
	   (family != NODROP_BPF_RESOURCE_STALL_FD &&
	    family != NODROP_BPF_RESOURCE_STALL_FS &&
	    family != NODROP_BPF_RESOURCE_STALL_NET)) {
		runtime_note_stall_hint_dropped();
		return -EAGAIN;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	p = __find_proc_info_locked((pid_t)tid);
	if(!p || p->status == NOD_IN) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		runtime_note_stall_hint_dropped();
		return -ENOENT;
	}

	p->resource.stall_family = family;
	p->resource.stall_latency_ns =
		latency_ns > U32_MAX ? U32_MAX : (u32)latency_ns;
	p->resource.stall_count = stall_count;
	p->resource.stall_hint_valid = true;
	p->resource.pressure_refresh_needed = true;
	p->resource.last_stall_hint_jiffies = jiffies;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	runtime_note_stall_hint_seen();
	return 0;
}

int threadlet_flush_current(struct pt_regs *regs)
{
	struct nod_proc_info *p;
	unsigned long flush_flags;
	int rc;

	p = nod_bpf_find_proc_info(current->pid);
	if(!p || p->status == NOD_IN) {
		return 0;
	}
	if(!nod_bpf_task_can_run_monitor(current, p)) {
		runtime_set_last_error(-ESRCH);
		return 0;
	}
	if(!p->bpf_flush_flags ||
	   (p->buffer.info->tail == 0 && !p->buffer.overflow.filled)) {
		return 0;
	}
	flush_flags = p->bpf_flush_flags;
	rc = nod_load_monitor_regs(p, regs);
	if(rc == NOD_SUCCESS_LOAD) {
		enum nod_threadlet_flush_reason reason =
			threadlet_current_flush_reason(p, flush_flags);

		p->bpf_flush_flags = 0;
		p->bpf_flush_reason = NOD_THREADLET_FLUSH_NONE;
		p->monitor_work_queued = false;
		if(!threadlet_policy_flush_reason(reason)) {
			runtime_note_flush(reason);
		}
		return NOD_SUCCESS_LOAD;
	}
	runtime_set_last_error(rc);
	return rc;
}

int threadlet_force_exit_flush_current(struct pt_regs *regs)
{
	struct nod_proc_info *p;
	int rc;

	(void)regs;
	if(!READ_ONCE(g_recording)) {
		return 0;
	}
	p = nod_bpf_find_proc_info(current->pid);
	if(!p) {
		return 0;
	}
	if(p->status == NOD_IN) {
		/*
		 * Match nodrop-kmod exit_filter(): when the monitor re-enters
		 * exit/exit_group, restore security before allowing the real
		 * exit syscall to continue. This preserves clear_child_tid so
		 * pthread_join receives the kernel futex wake from do_exit().
		 */
		nod_restore_security(p);
		return 0;
	}
	if(!nod_bpf_task_can_run_monitor(current, p)) {
		runtime_set_last_error(-ESRCH);
		return 0;
	}
	if(p->buffer.info->tail == 0 && !p->buffer.overflow.filled) {
		return 0;
	}

	threadlet_mark_flush(p,
			     NOD_BPF_FLUSH_F_FROM_EXIT,
			     NOD_THREADLET_FLUSH_EVENT_EXIT,
			     NOD_BPF_FLUSH_WATERMARK_BYTES);
	rc = nod_load_monitor(p);
	if(rc == NOD_SUCCESS_LOAD) {
		p->bpf_flush_flags = 0;
		p->bpf_flush_reason = NOD_THREADLET_FLUSH_NONE;
		p->monitor_work_queued = false;
		runtime_note_flush(NOD_THREADLET_FLUSH_EVENT_EXIT);
		return NOD_SUCCESS_LOAD;
	}
	runtime_set_last_error(rc);
	return rc;
}

static void nod_bpf_monitor_task_work(struct callback_head *work)
{
	struct nod_proc_info *p = container_of(work, struct nod_proc_info, monitor_work);
	unsigned long flush_flags;
	int rc;

	p->monitor_work_queued = false;
	if(p->status == NOD_IN ||
	   !nod_bpf_task_can_run_monitor(current, p) ||
	   !p->bpf_flush_flags ||
	   (p->buffer.info->tail == 0 && !p->buffer.overflow.filled)) {
		return;
	}

	flush_flags = p->bpf_flush_flags;
	rc = nod_load_monitor(p);
	if(rc == NOD_SUCCESS_LOAD) {
		enum nod_threadlet_flush_reason reason =
			threadlet_current_flush_reason(p, flush_flags);

		p->bpf_flush_flags = 0;
		p->bpf_flush_reason = NOD_THREADLET_FLUSH_NONE;
		if(!threadlet_policy_flush_reason(reason)) {
			runtime_note_flush(reason);
		}
	} else {
		runtime_set_last_error(rc);
	}
}

bool threadlet_needs_flush_current(void)
{
	struct nod_proc_info *p;

	if(!READ_ONCE(g_recording)) {
		return false;
	}
	p = nod_bpf_find_proc_info(current->pid);
	if(!p || p->status == NOD_IN) {
		return false;
	}
	if(!p->bpf_flush_flags ||
	   (p->buffer.info->tail == 0 && !p->buffer.overflow.filled)) {
		return false;
	}
	return true;
}

static int __proc_buf_reset(struct nod_proc_info *p, unsigned long *ret, va_list args)
{
	(void)ret;
	(void)args;
	reset_buffer(&p->buffer, NOD_INIT_INFO | NOD_INIT_COUNT);
	threadlet_resource_clear_one(p);
	p->bpf_flush_reason = NOD_THREADLET_FLUSH_NONE;
	return 0;
}

static int __proc_bufcount_read(struct nod_proc_info *p, unsigned long *ret, va_list args)
{
	struct buffer_count_info *info = va_arg(args, struct buffer_count_info *);

	(void)ret;
	info->event_count += p->buffer.event_count;
	info->unflushed_count += p->buffer.info->nevents;
	info->unflushed_len += p->buffer.info->tail;
	return 0;
}

static void threadlet_queue_stop_flush_locked(struct nod_proc_info *p)
{
	if(!p->buffer.info ||
	   p->status == NOD_IN ||
	   (p->buffer.info->tail == 0 && !p->buffer.overflow.filled)) {
		return;
	}

	threadlet_mark_flush(p,
			     NOD_BPF_FLUSH_F_WATERMARK,
			     NOD_THREADLET_FLUSH_STOP,
			     NOD_BPF_FLUSH_WATERMARK_BYTES);
}

static void threadlet_queue_stop_flushes(void)
{
	struct nod_proc_info *p;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	hash_for_each(g_proc_table, bkt, p, rcu) {
		threadlet_queue_stop_flush_locked(p);
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
}

void threadlet_expire_resource_states(void)
{
	unsigned long flags;
	unsigned long now = jiffies;
	bool expired = false;

	if(!runtime_resource_aware_enabled()) {
		return;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	expired = threadlet_resource_sweep_expired_locked(now);
	if(expired && !threadlet_any_pressure_locked(now)) {
		runtime_set_resource_watermark(0);
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
}

void threadlet_reset_resource_states(void)
{
	struct nod_proc_info *p;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	hash_for_each(g_proc_table, bkt, p, rcu) {
		threadlet_resource_clear_one(p);
	}
	threadlet_cgroup_pressure_clear_locked();
	g_resource_expire_sweep_jiffies = 0;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	runtime_set_resource_watermark(0);
}

int threadlet_resource_snapshot(struct nodrop_bpf_resource_snapshot_entry *entries,
				u32 max_entries,
				u32 filter_tgid,
				u32 filter_tid,
				u32 *count,
				u32 *total,
				u32 *snapshot_flags)
{
	struct nod_proc_info *p;
	unsigned long flags;
	unsigned long now = jiffies;
	u32 stored = 0;
	u32 seen = 0;
	int bkt;

	if((max_entries != 0 && !entries) || !count || !total || !snapshot_flags) {
		return -EINVAL;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	hash_for_each(g_proc_table, bkt, p, rcu) {
		struct nodrop_bpf_resource_snapshot_entry entry = {};
		struct threadlet_policy policy;

		if(filter_tgid != 0 && (u32)p->tgid != filter_tgid) {
			continue;
		}
		if(filter_tid != 0 && (u32)p->pid != filter_tid) {
			continue;
		}
		seen++;
		if(stored >= max_entries) {
			continue;
		}

		threadlet_policy_preview(p, &policy);
		entry.tid = (nodrop_bpf_u32)p->pid;
		entry.tgid = (nodrop_bpf_u32)p->tgid;
		entry.nod_status = (nodrop_bpf_u32)p->status;
		entry.flush_pending = p->bpf_flush_flags != 0 ? 1U : 0U;
		entry.pending_flush_reason = p->bpf_flush_reason;
		entry.last_policy_reason = p->last_policy_reason;
		entry.last_policy_watermark_bytes = p->last_policy_watermark_bytes;
		entry.last_policy_event_budget = p->last_policy_event_budget;
		entry.policy_applied_count = p->policy_applied_count;
		entry.flush_resource_pressure_count = p->flush_resource_pressure_count;
		entry.flush_cost_pressure_count = p->flush_cost_pressure_count;
		entry.flush_cgroup_fairness_count = p->flush_cgroup_fairness_count;
		entry.flush_sched_pressure_count = p->flush_sched_pressure_count;
		entry.flush_stall_pressure_count = p->flush_stall_pressure_count;
		entry.hint_valid = p->resource.hint_valid ? 1U : 0U;
		entry.cgroup_id = p->resource.cgroup_id;
		entry.event_rate = p->resource.event_rate;
		entry.bytes_rate = p->resource.bytes_rate;
		entry.event_cost_class = p->resource.event_cost_class;
		entry.syscall_latency_ns = p->resource.syscall_latency_ns;
		entry.migration_count = p->resource.migration_count;
		entry.sched_hint_valid = p->resource.sched_hint_valid ? 1U : 0U;
		entry.sched_oncpu_ns = p->resource.sched_oncpu_ns;
		entry.sched_offcpu_ns = p->resource.sched_offcpu_ns;
		entry.sched_runqueue_latency_ns =
			p->resource.sched_runqueue_latency_ns;
		entry.sched_switch_count = p->resource.sched_switch_count;
		entry.sched_wakeup_count = p->resource.sched_wakeup_count;
		entry.stall_hint_valid = p->resource.stall_hint_valid ? 1U : 0U;
		entry.stall_family = p->resource.stall_family;
		entry.stall_latency_ns = p->resource.stall_latency_ns;
		entry.stall_count = p->resource.stall_count;
		entry.pressure_level = policy.pressure_level;
		entry.window_seq = p->resource.window_seq;
		entry.cgroup_pressure = policy.cgroup_pressure ? 1U : 0U;
		if(p->resource.hint_valid &&
		   time_after_eq(now, p->resource.last_hint_jiffies)) {
			entry.last_hint_age_ms =
				(nodrop_bpf_u64)jiffies_to_msecs(
					now - p->resource.last_hint_jiffies);
		}
		if(p->resource.sched_hint_valid &&
		   time_after_eq(now, p->resource.last_sched_hint_jiffies)) {
			entry.last_sched_hint_age_ms =
				(nodrop_bpf_u64)jiffies_to_msecs(
					now - p->resource.last_sched_hint_jiffies);
		}
		if(p->resource.stall_hint_valid &&
		   time_after_eq(now, p->resource.last_stall_hint_jiffies)) {
			entry.last_stall_hint_age_ms =
				(nodrop_bpf_u64)jiffies_to_msecs(
					now - p->resource.last_stall_hint_jiffies);
		}
		entry.policy_reason = policy.flush_reason;
		entry.policy_watermark_bytes = policy.watermark_bytes;
		entry.policy_event_budget = policy.event_budget;
		entry.bpf_flush_flags = (nodrop_bpf_u64)p->bpf_flush_flags;
		entry.bpf_flush_reason = p->bpf_flush_reason;
		if(p->buffer.info) {
			entry.buffer_nevents = p->buffer.info->nevents;
			entry.buffer_tail = p->buffer.info->tail;
		}
		entry.buffer_event_count = p->buffer.event_count;
		entries[stored++] = entry;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	*count = stored;
	*total = seen;
	*snapshot_flags = stored < seen ? NODROP_BPF_RESOURCE_SNAPSHOT_F_TRUNCATED : 0U;
	return 0;
}

unsigned long nod_proc_traverse(int (*func)(struct nod_proc_info *,
						       unsigned long *, va_list), ...)
{
	struct nod_proc_info *p;
	unsigned long ret = 0;
	int bkt;
	va_list args;

	rcu_read_lock();
	hash_for_each_rcu(g_proc_table, bkt, p, rcu) {
		va_start(args, func);
		if(func(p, &ret, args) != 0) {
			va_end(args);
			break;
		}
		va_end(args);
	}
	rcu_read_unlock();
	return ret;
}

struct nod_proc_info *nod_proc_acquire(enum nod_proc_status status,
				       enum nod_proc_status *pre,
				       int ioctl_fd,
				       struct task_struct *task)
{
	struct nod_proc_info *p;

	p = nod_bpf_get_or_create_current();
	if(p) {
		if(pre) {
			*pre = p->status;
		}
		nod_proc_set_status(p, status, ioctl_fd);
	}
	return p;
}

enum nod_proc_status nod_proc_release(struct task_struct *task)
{
	struct nod_proc_info *p = nod_bpf_find_proc_info(task->pid);
	enum nod_proc_status status = NOD_UNKNOWN;

	if(p) {
		status = p->status;
		nod_bpf_remove_procinfo(p);
	}
	return status;
}

void nod_init_procinfo(struct task_struct *task, struct nod_proc_info *p)
{
	memset(p, 0, sizeof(*p));
	INIT_LIST_HEAD(&p->daemon_node);
	p->pid = task->pid;
	p->tgid = task->tgid;
	p->mm = task->mm;
	p->ioctl_fd = -1;
	p->status = NOD_OUT;
	init_task_work(&p->monitor_work, nod_bpf_monitor_task_work);
	if(p->mm) {
		p->stack.pkey = mm_pkey_alloc(p->mm);
	}
}

int nod_copy_procinfo(struct task_struct *task, struct nod_proc_info *p)
{
	(void)task;
	(void)p;
	return NOD_SUCCESS;
}

int nod_share_procinfo(struct task_struct *task, struct nod_proc_info *p)
{
	(void)task;
	(void)p;
	return NOD_SUCCESS;
}

int nod_proc_check_mm(struct nod_proc_info *p, unsigned long addr, unsigned long length)
{
	(void)p;
	(void)addr;
	(void)length;
	return 0;
}

void nod_free_procinfo(struct nod_proc_info *p)
{
	if(p->monitor_stack_addr && current->mm == p->mm) {
		vm_munmap(p->monitor_stack_addr, p->monitor_stack_len);
		p->monitor_stack_addr = 0;
		p->monitor_stack_len = 0;
	}
	free_buffer(&p->buffer);
	kmem_cache_free(g_proc_cache, p);
}

static int nod_bpf_proc_open(struct inode *inode, struct file *filp)
{
	(void)inode;
	filp->private_data = nod_bpf_find_proc_info(current->pid);
	return 0;
}

static ssize_t nod_bpf_proc_read(struct file *filp, char __user *buf, size_t count, loff_t *off)
{
	char kbuf[32];
	struct buffer_count_info info = {};
	int len;

	(void)filp;
	if(*off > 0) {
		return 0;
	}
		nod_proc_traverse(__proc_bufcount_read, &info);
	len = scnprintf(kbuf, sizeof(kbuf), "%llu\n", info.event_count);
	if(count < (size_t)len) {
		return -EINVAL;
	}
	if(copy_to_user(buf, kbuf, len)) {
		return -EFAULT;
	}
	*off = len;
	return len;
}

static long nod_bpf_proc_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct nod_proc_info *p = filp->private_data;
	struct buffer_count_info cinfo = {};
	struct nod_stack_info stack;
	int ret = 0;

	switch(cmd) {
	case NOD_IOCTL_CLEAR_BUFFER:
		nod_proc_traverse(__proc_buf_reset);
		break;
	case NOD_IOCTL_READ_BUFFER_COUNT_INFO:
		nod_proc_traverse(__proc_bufcount_read, &cinfo);
		if(copy_to_user((void __user *)arg, &cinfo, sizeof(cinfo))) {
			ret = -EFAULT;
		}
		break;
	case NOD_IOCTL_START_RECORDING:
		ret = threadlet_start();
		break;
	case NOD_IOCTL_STOP_RECORDING:
		threadlet_stop();
		break;
	case NOD_IOCTL_RESTORE_SECURITY:
		case NOD_IOCTL_RESTORE_CONTEXT:
			if(!p || p->pid != current->pid) {
				pr_warn_ratelimited("nodrop_bpf: restore ioctl no proc current=%d p=%px\n",
						    current->pid, p);
				ret = -ENODEV;
				break;
			}
			if(copy_from_user(&stack, (void __user *)arg, sizeof(stack))) {
				pr_warn_ratelimited("nodrop_bpf: restore ioctl copy stack failed pid=%d\n",
						    current->pid);
				ret = -EFAULT;
				break;
			}
			if(stack.hash != nod_calc_hash(&stack)) {
				pr_warn_ratelimited("nodrop_bpf: restore ioctl hash mismatch pid=%d got=%lx want=%lx fd=%d stack=%llx-%llx sp=%llx info=%llx\n",
						    current->pid,
						    stack.hash,
						    nod_calc_hash(&stack),
						    stack.ioctl_fd,
						    (unsigned long long)stack.stack_start,
						    (unsigned long long)stack.stack_end,
						    (unsigned long long)stack.stack_addr,
						    (unsigned long long)stack.stack_info_addr);
				ret = -EINVAL;
				break;
			}
		memcpy(&p->stack, &stack, sizeof(stack));
		p->stack_addr = stack.stack_addr;
		p->stack_info_addr = stack.stack_info_addr;
		if(cmd == NOD_IOCTL_RESTORE_CONTEXT) {
			ret = p->ctx.available ? (int)p->ctx.regs.ax : 0;
			nod_restore_security(p);
			nod_restore_context(p, current_pt_regs());
			nod_proc_set_out(p);
		} else {
			nod_restore_security(p);
			nod_proc_set_out(p);
		}
		p->stack.ioctl_fd = -1;
		break;
	default:
		ret = -EINVAL;
		break;
	}
	return ret;
}

static int nod_bpf_proc_mmap(struct file *filp, struct vm_area_struct *vma)
{
	struct nod_proc_info *p = filp->private_data;
	long length = vma->vm_end - vma->vm_start;

	if(!p) {
		return -ENODEV;
	}
	if(vma->vm_pgoff != 0) {
		return -EIO;
	}
	if(length <= PAGE_SIZE) {
		return remap_vmalloc_range(vma, p->buffer.info, 0);
	}
	if(length == BUFFER_SIZE) {
		if(vma->vm_flags & VM_WRITE) {
			return -EINVAL;
		}
		return remap_vmalloc_range(vma, p->buffer.buffer, 0);
	}
	return -EIO;
}

static int nod_bpf_proc_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	filp->private_data = NULL;
	return 0;
}

static const struct proc_ops g_nod_bpf_proc_ops = {
	.proc_open = nod_bpf_proc_open,
	.proc_read = nod_bpf_proc_read,
	.proc_ioctl = nod_bpf_proc_ioctl,
	.proc_release = nod_bpf_proc_release,
	.proc_mmap = nod_bpf_proc_mmap,
};

int threadlet_start(void)
{
	threadlet_reset_resource_states();
	WRITE_ONCE(g_recording, true);
	return 0;
}

void threadlet_stop(void)
{
	threadlet_queue_stop_flushes();
	WRITE_ONCE(g_recording, false);
	threadlet_reset_resource_states();
}

int threadlet_init(void)
{
	g_proc_cache = kmem_cache_create("nod_bpf_proc_info_cache",
					 sizeof(struct nod_proc_info), 0, 0, NULL);
	if(!g_proc_cache) {
		return -ENOMEM;
	}
	g_nodrop_proc = proc_create(NOD_IOCTL_NAME, 0666, NULL, &g_nod_bpf_proc_ops);
	if(!g_nodrop_proc) {
		kmem_cache_destroy(g_proc_cache);
		g_proc_cache = NULL;
		return -EFAULT;
	}
	return 0;
}

void threadlet_destroy(void)
{
	struct nod_proc_info *p;
	struct hlist_node *tmp;
	int bkt;

	threadlet_stop();
	WRITE_ONCE(g_recording, false);
	if(g_nodrop_proc) {
		proc_remove(g_nodrop_proc);
		g_nodrop_proc = NULL;
	}
	spin_lock(&g_proc_table_lock);
	hash_for_each_safe(g_proc_table, bkt, tmp, p, rcu) {
		threadlet_resource_set_pressure_counted(p, false);
		hash_del(&p->rcu);
		call_rcu(&p->rcu_head, nod_bpf_free_procinfo_rcu);
	}
	threadlet_cgroup_pressure_clear_locked();
	spin_unlock(&g_proc_table_lock);
	rcu_barrier();
	if(g_proc_cache) {
		kmem_cache_destroy(g_proc_cache);
		g_proc_cache = NULL;
	}
}
