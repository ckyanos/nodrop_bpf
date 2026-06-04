#ifndef NODROP_H_
#define NODROP

#include <linux/ptrace.h>
#include <linux/elf.h>
#include <linux/sched.h>
#include <linux/types.h>

#include "common.h"
#include "events.h"
#include "procinfo.h"
#include "ioctl.h"
#include "nodrop_bpf_abi.h"
#include "threadlet_abi.h"

#define vpr_log(xxx, fmt, ...) pr_##xxx("(%d)%s[%d][%s:%d]: " fmt, smp_processor_id(), current->comm, current->pid, __func__, __LINE__, ##__VA_ARGS__)
#define vpr_err(fmt, ...) vpr_log(err, fmt, ##__VA_ARGS__)
#define vpr_info(fmt, ...) vpr_log(info, fmt, ##__VA_ARGS__)
#define vpr_warn(fmt, ...) vpr_log(warn, fmt, ##__VA_ARGS__)
#define vpr_dbg(fmt, ...)
// #define vpr_dbg(fmt, ...) vpr_log(info, fmt, ##__VA_ARGS__)

#define NOD_TEST(task) if (!(task->cred->uid.val == 1000))
#define ASSERT(expr) BUG_ON(!(expr))

#define NOD_SUCCESS 0
#define NOD_SUCCESS_LOAD 1
#define NOD_FAILURE_BUG -1
#define NOD_FAILURE_BUFFER_FULL -2
#define NOD_FAILURE_INVALID_EVENT -3
#define NOD_FAILURE_INVALID_USER_MEMORY -4
#define NOD_EVENT_FROM_MONITOR 1
#define NOD_EVENT_FROM_APPLICATION 2

#define NOD_INIT_INFO  (1 << 1)
#define NOD_INIT_COUNT (1 << 2)

#ifdef CONFIG_X86_64
#define FSBASE fsbase
#define GSBASE gsbase
#else
#define FSBASE fs
#define GSBASE gs
#endif

#ifndef MIN
#define MIN(a, b)   ((a) < (b) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b)   ((a) < (b) ? (b) : (a))
#endif

typedef unsigned long syscall_arg_t;

// proc.c
int  proc_init(void);
void proc_destroy(void);

// runtime.c
int runtime_enable(const struct nodrop_bpf_enable_req *req);
int runtime_disable(void);
int runtime_query(struct nodrop_bpf_status *status);
void runtime_fill_resource_snapshot(struct nodrop_bpf_resource_snapshot_req *req);
int runtime_start_recording(void);
int runtime_stop_recording(void);
bool runtime_is_recording(void);
bool runtime_resource_aware_enabled(void);
bool runtime_should_trace_task(const struct task_struct *task);
bool runtime_should_trace_ids(nodrop_bpf_u32 tgid, nodrop_bpf_u32 tid);
bool runtime_tracepoint_debug_enabled(void);
nodrop_bpf_u32 runtime_target_pid(void);
nodrop_bpf_u32 runtime_mode(void);
void runtime_note_seen(void);
void runtime_note_emitted(void);
void runtime_note_dropped_ring_full(void);
void runtime_note_dropped_not_ready(void);
void runtime_note_skipped(void);
void runtime_note_filtered(void);
void runtime_set_active_threads(nodrop_bpf_u32 active_threads);
void runtime_note_flush(enum nod_threadlet_flush_reason reason);
void runtime_note_hint_generated(void);
void runtime_note_hint_seen(void);
void runtime_note_hint_dropped(void);
void runtime_note_hint_applied(void);
void runtime_note_hint_expired(void);
void runtime_note_sched_hint_seen(void);
void runtime_note_sched_hint_dropped(void);
void runtime_note_stall_hint_seen(void);
void runtime_note_stall_hint_dropped(void);
void runtime_note_pressure_normal(void);
void runtime_note_pressure_high(void);
void runtime_resource_pressure_thread_inc(void);
void runtime_resource_pressure_thread_dec(void);
void runtime_note_resource_pressure_cgroup(void);
void runtime_set_resource_watermark(nodrop_bpf_u64 bytes);
void runtime_set_last_error(int err);
void runtime_set_invariant_violation(bool violated);

// trace.c
int trace_start(void);
int trace_prepare_start(void);
void trace_stop(void);
void trace_flush_all(void);

// exit_hook.c
int exit_hook_start(void);
void exit_hook_stop(void);

// kfunc.c
int kfunc_register(void);
void kfunc_unregister(void);
int nod_bpf_event_begin(u16 type, u64 flags);
int nod_bpf_event_append_param(u16 idx, u16 param_type,
			       const void *data, u32 data__sz);
int nod_bpf_event_append_scalar(u16 idx, s64 value);
int nod_bpf_event_commit(void);
int nod_bpf_event_abort(u32 reason);
int nod_bpf_resource_hint(u32 tid, u64 cgroup_id, u64 rates, u64 meta);
int nod_bpf_resource_sched_hint(u32 tid, u64 oncpu_ns, u64 offcpu_ns, u64 meta);
int nod_bpf_resource_stall_hint(u32 tid, u32 family, u64 latency_ns, u64 meta);

// threadlet.c
#define THREADLET_RAW_MAX_EVENT_SIZE 4096U

struct threadlet_raw_submit {
	const void *data;
	u32 len;
	u64 flags;
};

int threadlet_init(void);
void threadlet_destroy(void);
int threadlet_start(void);
void threadlet_stop(void);
int threadlet_seed_current(void);
int threadlet_prepare_current(struct pt_regs *regs);
void threadlet_release_task(struct task_struct *task);
int threadlet_submit_raw(const struct threadlet_raw_submit *submit);
int threadlet_event_begin(u16 type, u64 flags);
int threadlet_event_append_param(u16 idx, u16 param_type,
				 const void *data, u32 len);
int threadlet_event_append_scalar(u16 idx, s64 value);
int threadlet_event_commit(void);
int threadlet_event_abort(u32 reason);
int threadlet_resource_hint(u32 tid, u64 cgroup_id, u64 rates, u64 meta);
int threadlet_resource_sched_hint(u32 tid, u64 oncpu_ns, u64 offcpu_ns, u64 meta);
int threadlet_resource_stall_hint(u32 tid, u32 family, u64 latency_ns, u64 meta);
int threadlet_resource_snapshot(struct nodrop_bpf_resource_snapshot_entry *entries,
				u32 max_entries,
				u32 filter_tgid,
				u32 filter_tid,
				u32 *count,
				u32 *total,
				u32 *flags);
void threadlet_expire_resource_states(void);
void threadlet_reset_resource_states(void);
bool threadlet_needs_flush_current(void);
int threadlet_flush_current(struct pt_regs *regs);
int threadlet_force_exit_flush_current(struct pt_regs *regs);

// privil.c
unsigned int nod_get_seccomp(void);
void nod_prepare_context(struct nod_proc_info *p, struct pt_regs *regs);
void nod_prepare_security(struct nod_proc_info *p);
void nod_restore_context(struct nod_proc_info *p, struct pt_regs *regs);
void nod_restore_security(struct nod_proc_info *p);

// procinfo.c
struct nod_proc_info * 
nod_proc_acquire(enum nod_proc_status status, enum nod_proc_status *pre, 
					int ioctl_fd, struct task_struct *task);
enum nod_proc_status nod_proc_release(struct task_struct *task);
void nod_init_procinfo(struct task_struct *task, struct nod_proc_info *p);
int nod_copy_procinfo(struct task_struct *task, struct nod_proc_info *p);
int nod_share_procinfo(struct task_struct *task, struct nod_proc_info *p);
int nod_proc_check_mm(struct nod_proc_info *p, unsigned long addr, unsigned long length);
unsigned long nod_proc_traverse(int (*func)(struct nod_proc_info *, unsigned long *, va_list), ...);
void nod_free_procinfo(struct nod_proc_info *p);
// loader.c
int loader_init(void);
void loader_destory(void);
int nod_load_monitor(struct nod_proc_info *p);
int nod_load_monitor_regs(struct nod_proc_info *p, struct pt_regs *regs);
int nod_mmap_check(unsigned long addr, unsigned long length);

int init_buffer(struct nod_buffer *buffer);
void free_buffer(struct nod_buffer *buffer);
void reset_buffer(struct nod_buffer *buffer, int flags);

// elf.c
#define BAD_ADDR(x) ((unsigned long)(x) >= TASK_SIZE)

int elf_load_phdrs(struct elfhdr *elf_ex, struct file *elf_file, struct elf_phdr **elf_phdrs);
int elf_load_shdrs(struct elfhdr *elf_ex, struct file *elf_file, struct elf_shdr **elf_shdrs);
int elf_load_shstrtab(struct elfhdr *elf_ex, struct elf_shdr *elf_shdrs, struct file *elf_file, char **elf_shstrtab);
unsigned long elf_load_binary(struct elfhdr *elf_ex, struct file *binary, uint64_t *map_addr, unsigned long no_base, struct elf_phdr *elf_phdrs);
unsigned long elf_load_binary_anon(struct elfhdr *elf_ex, struct file *binary, uint64_t *map_addr, unsigned long no_base, struct elf_phdr *elf_phdrs);
void elf_reg_init(struct thread_struct *t, struct pt_regs *regs, const u16 ds);

// kernel_hacks
#include <linux/version.h>

/* probe_kernel_read() only added in kernel 2.6.26, name changed in 5.8.0 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(2, 6, 26)
static inline long copy_from_kernel_nofault(void *dst, const void *src, size_t size)
{
	long ret;
	mm_segment_t old_fs = get_fs();

	set_fs(KERNEL_DS);
	pagefault_disable();
	ret = __copy_from_user_inatomic(dst, (__force const void __user *)src, size);
	pagefault_enable();
	set_fs(old_fs);

	return ret ? -EFAULT : 0;
}
#elif LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#define copy_from_kernel_nofault probe_kernel_read
#endif


/*
 * Linux 5.6 kernels no longer include the old 32-bit timeval
 * structures. But the syscalls (might) still use them.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
#include <linux/time64.h>
struct compat_timespec {
	int32_t tv_sec;
	int32_t tv_nsec;
};

struct timespec {
	int32_t tv_sec;
	int32_t tv_nsec;
};

struct timeval {
	int32_t tv_sec;
	int32_t tv_usec;
};
#else
#define timeval64 timeval
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 9, 0)
static inline struct inode *file_inode(struct file *f)
{
	return f->f_path.dentry->d_inode;
}
#endif

/*
 * Linux 5.1 kernels modify the syscall_get_arguments function to always
 * return all arguments rather than allowing the caller to select which
 * arguments are desired. This wrapper replicates the original
 * functionality.
 */
#if (LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0))
#define syscall_get_arguments_deprecated syscall_get_arguments
#else
#define syscall_get_arguments_deprecated(_task, _reg, _start, _len, _args) \
	do { \
	    unsigned long _sga_args[6] = {}; \
	    syscall_get_arguments(_task, _reg, _sga_args); \
	    memcpy(_args, &_sga_args[_start], _len * sizeof(unsigned long)); \
	} while(0)
#endif

#endif // NODROP_H_
