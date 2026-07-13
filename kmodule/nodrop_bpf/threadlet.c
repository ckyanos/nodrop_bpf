#include <linux/errno.h>
#include <linux/hashtable.h>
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
#define NOD_BPF_KFUNC_MAX_EVENT_SIZE	PAGE_SIZE

static DEFINE_HASHTABLE(g_proc_table, 10);
static DEFINE_SPINLOCK(g_proc_table_lock);
static struct kmem_cache *g_proc_cache;
static struct proc_dir_entry *g_nodrop_proc;
static bool g_recording;
static nodrop_bpf_u64 g_lua_generation;
static struct nodrop_bpf_lua_status g_lua_retired;

static void nod_bpf_monitor_task_work(struct callback_head *work);

static void nod_bpf_lua_status_reset(struct nod_lua_buffer_status *status,
				     bool policy_enabled)
{
	memset((void *)status, 0, sizeof(*status));
	status->abi_version = NODROP_BPF_LUA_STATUS_ABI_VERSION;
	status->state = policy_enabled ? NODROP_BPF_LUA_PENDING :
		NODROP_BPF_LUA_DISABLED;
}

static void nod_bpf_lua_status_add_buffer(struct nodrop_bpf_lua_status *dst,
					  const struct nod_lua_buffer_status *src)
{
	if(!dst || !src ||
	   READ_ONCE(src->abi_version) != NODROP_BPF_LUA_STATUS_ABI_VERSION) {
		return;
	}
	dst->loads_ok += READ_ONCE(src->loads_ok);
	dst->load_errors += READ_ONCE(src->load_errors);
	dst->init_errors += READ_ONCE(src->init_errors);
	dst->events_seen += READ_ONCE(src->events_seen);
	dst->events_processed += READ_ONCE(src->events_processed);
	dst->runtime_errors += READ_ONCE(src->runtime_errors);
	dst->unknown_fields += READ_ONCE(src->unknown_fields);
	dst->results_emitted += READ_ONCE(src->results_emitted);
	dst->result_errors += READ_ONCE(src->result_errors);
}

static void nod_bpf_lua_status_add_status(struct nodrop_bpf_lua_status *dst,
					  const struct nodrop_bpf_lua_status *src)
{
	if(!dst || !src ||
	   src->abi_version != NODROP_BPF_LUA_STATUS_ABI_VERSION) {
		return;
	}
	dst->loads_ok += src->loads_ok;
	dst->load_errors += src->load_errors;
	dst->init_errors += src->init_errors;
	dst->events_seen += src->events_seen;
	dst->events_processed += src->events_processed;
	dst->runtime_errors += src->runtime_errors;
	dst->unknown_fields += src->unknown_fields;
	dst->results_emitted += src->results_emitted;
	dst->result_errors += src->result_errors;
}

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
	buffer->info->capture_generation = runtime_capture_generation();
	nod_bpf_lua_status_reset(&buffer->info->lua,
				   runtime_lua_policy_enabled());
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
	if(p->buffer.info &&
	   READ_ONCE(p->buffer.info->capture_generation) == g_lua_generation) {
		nod_bpf_lua_status_add_buffer(&g_lua_retired, &p->buffer.info->lua);
	}
	hash_del(&p->rcu);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	call_rcu(&p->rcu_head, nod_bpf_free_procinfo_rcu);
}

void threadlet_reset_lua_status(nodrop_bpf_u64 generation,
				bool policy_enabled, bool reset_threads)
{
	struct nod_proc_info *p;
	unsigned long flags;
	int bkt;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	g_lua_generation = generation;
	memset(&g_lua_retired, 0, sizeof(g_lua_retired));
	g_lua_retired.abi_version = NODROP_BPF_LUA_STATUS_ABI_VERSION;
	g_lua_retired.state = policy_enabled ? NODROP_BPF_LUA_PENDING :
		NODROP_BPF_LUA_DISABLED;
	if(reset_threads) {
		hash_for_each(g_proc_table, bkt, p, rcu) {
			if(!p->buffer.info) {
				continue;
			}
			WRITE_ONCE(p->buffer.info->capture_generation, generation);
			nod_bpf_lua_status_reset(&p->buffer.info->lua,
						   policy_enabled);
		}
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
}

void threadlet_query_lua_status(struct nodrop_bpf_lua_status *status,
				nodrop_bpf_u64 generation)
{
	struct nod_proc_info *p;
	unsigned long flags;
	int bkt;

	if(!status) {
		return;
	}
	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(generation == g_lua_generation) {
		nod_bpf_lua_status_add_status(status, &g_lua_retired);
		hash_for_each(g_proc_table, bkt, p, rcu) {
			if(!p->buffer.info ||
			   READ_ONCE(p->buffer.info->capture_generation) != generation) {
				continue;
			}
			nod_bpf_lua_status_add_buffer(status, &p->buffer.info->lua);
		}
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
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
		p->bpf_flush_flags |= NOD_BPF_FLUSH_F_WATERMARK;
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
		if(info->tail >= NOD_BPF_FLUSH_WATERMARK_BYTES) {
			p->bpf_flush_flags |= NOD_BPF_FLUSH_F_WATERMARK;
		}
	}
	if((submit->flags & (NOD_BPF_SUBMIT_F_FORCE_FLUSH |
			     NOD_BPF_SUBMIT_F_FROM_EXIT)) != 0ULL) {
		p->bpf_flush_flags |= (submit->flags & NOD_BPF_SUBMIT_F_FROM_EXIT) ?
			NOD_BPF_FLUSH_F_FROM_EXIT : NOD_BPF_FLUSH_F_WATERMARK;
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

int threadlet_flush_current(struct pt_regs *regs)
{
	struct nod_proc_info *p;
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
	rc = nod_load_monitor_regs(p, regs);
	if(rc == NOD_SUCCESS_LOAD) {
		p->bpf_flush_flags = 0;
		p->monitor_work_queued = false;
		runtime_note_flush(NOD_THREADLET_FLUSH_BUFFER_WATERMARK);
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

	p->bpf_flush_flags |= NOD_BPF_FLUSH_F_FROM_EXIT;
	rc = nod_load_monitor(p);
	if(rc == NOD_SUCCESS_LOAD) {
		p->bpf_flush_flags = 0;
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
		p->bpf_flush_flags = 0;
		runtime_note_flush(
			(flush_flags & NOD_BPF_FLUSH_F_FROM_EXIT) ?
				NOD_THREADLET_FLUSH_EVENT_EXIT :
				NOD_THREADLET_FLUSH_BUFFER_WATERMARK);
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

static int __proc_queue_stop_flush(struct nod_proc_info *p, unsigned long *ret, va_list args)
{
	(void)ret;
	(void)args;
	if(!p->buffer.info ||
	   p->status == NOD_IN ||
	   (p->buffer.info->tail == 0 && !p->buffer.overflow.filled)) {
		return 0;
	}

	p->bpf_flush_flags |= NOD_BPF_FLUSH_F_WATERMARK;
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
	struct nodrop_bpf_policy policy;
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
	case NOD_IOCTL_NODROP_BPF_POLICY_QUERY:
		ret = runtime_query_policy(&policy);
		if(ret == 0 && copy_to_user((void __user *)arg, &policy, sizeof(policy))) {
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
	WRITE_ONCE(g_recording, true);
	return 0;
}

void threadlet_stop(void)
{
	nod_proc_traverse(__proc_queue_stop_flush);
	WRITE_ONCE(g_recording, false);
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
		hash_del(&p->rcu);
		call_rcu(&p->rcu_head, nod_bpf_free_procinfo_rcu);
	}
	spin_unlock(&g_proc_table_lock);
	rcu_barrier();
	if(g_proc_cache) {
		kmem_cache_destroy(g_proc_cache);
		g_proc_cache = NULL;
	}
}
