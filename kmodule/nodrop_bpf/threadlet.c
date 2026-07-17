#include <linux/errno.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/percpu.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/timekeeping.h>
#include <linux/tracepoint.h>
#include <linux/uidgid.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

#include "config.h"
#include "nodrop.h"

#define NOD_BPF_FLUSH_F_WATERMARK	(1UL << 0)
#define NOD_BPF_FLUSH_F_FROM_EXIT	(1UL << 1)
#define NOD_BPF_SUBMIT_F_FORCE_FLUSH	(1ULL << 0)
#define NOD_BPF_SUBMIT_F_FROM_EXIT	(1ULL << 1)
#define NOD_BPF_FLUSH_WATERMARK_BYTES	(BUFFER_SIZE * 3 / 4)
#define NOD_BPF_KFUNC_MAX_EVENT_SIZE	PAGE_SIZE
#define NOD_BPF_MAPPING_CLEANUP_TIMEOUT_MS 5000
#define NOD_BPF_PROC_POOL_SIZE 32U

static DEFINE_HASHTABLE(g_proc_table, 10);
static DEFINE_SPINLOCK(g_proc_table_lock);
static struct kmem_cache *g_proc_cache;
static LIST_HEAD(g_proc_free);
static unsigned int g_proc_pool_total;
static bool g_proc_pool_ready;
static struct proc_dir_entry *g_nodrop_proc;
static bool g_data_proc_accepting;
static struct workqueue_struct *g_monitor_cleanup_wq;
static bool g_recording;
static bool g_accept_new_monitors;
static atomic_t g_active_monitors = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_active_monitor_waitq);
static atomic_t g_inflight_builders = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_drain_waitq);
static atomic64_t g_monitor_vma_cookie = ATOMIC64_INIT(1);
static atomic_t g_procinfo_live = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_procinfo_waitq);
static nodrop_bpf_u64 g_lua_generation;
static struct nodrop_bpf_lua_status g_lua_retired;
static struct file *g_output_store_dir;
static const struct cred *g_output_store_cred;

static void nod_bpf_monitor_task_work(struct callback_head *work);
static void nod_bpf_monitor_cleanup_work(struct work_struct *work);
static void nod_bpf_storage_free_work(struct work_struct *work);
static void nod_bpf_forget_user_mapping(struct nod_user_mapping *mapping);
static bool nod_bpf_buffer_has_data(const struct nod_buffer *buffer);
static int nod_bpf_publish_handoff(struct nod_proc_info *p);
static void nod_bpf_note_handoff_result(struct nod_proc_info *p);
static void nod_bpf_complete_handoff(struct nod_proc_info *p);
static int nod_bpf_queue_monitor_work(struct nod_proc_info *p);
static void nod_bpf_monitor_work_ref_put(struct nod_proc_info *p);
static int nod_bpf_reap_monitor_output(struct nod_proc_info *p,
					bool require_closed);
static int nod_bpf_close_exact_fd(int fd, struct file *expected,
				  bool *closed);

static void nod_bpf_procinfo_put(struct nod_proc_info *p)
{
	if(!p || !refcount_dec_and_test(&p->refs)) {
		return;
	}
	if(WARN_ON_ONCE(!g_monitor_cleanup_wq)) {
		nod_bpf_storage_free_work(&p->storage_free_work);
		return;
	}
	queue_work(g_monitor_cleanup_wq, &p->storage_free_work);
}

static int nod_bpf_monitor_ref_acquire(struct nod_proc_info *p)
{
	unsigned long flags;

	if(!p) {
		return -EINVAL;
	}
	if(!try_module_get(THIS_MODULE)) {
		return -ENODEV;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(p->monitor_module_ref_held) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		module_put(THIS_MODULE);
		return 0;
	}
	if(p->retired || !g_accept_new_monitors) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		module_put(THIS_MODULE);
		return -ESHUTDOWN;
	}
	p->monitor_module_ref_held = true;
	atomic_inc(&g_active_monitors);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return 1;
}

static bool nod_bpf_monitor_ref_detach(struct nod_proc_info *p)
{
	unsigned long flags;
	bool held = false;

	if(!p) {
		return false;
	}
	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(p->monitor_module_ref_held) {
		p->monitor_module_ref_held = false;
		atomic_dec(&g_active_monitors);
		held = true;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	if(held) {
		wake_up_all(&g_active_monitor_waitq);
		wake_up_all(&g_drain_waitq);
	}
	return held;
}

static void nod_bpf_monitor_ref_release(struct nod_proc_info *p)
{
	if(nod_bpf_monitor_ref_detach(p)) {
		module_put(THIS_MODULE);
	}
}

int threadlet_wait_active_monitors(unsigned int timeout_ms)
{
	long waited;

	if(atomic_read(&g_active_monitors) == 0) {
		return 0;
	}
	waited = wait_event_timeout(g_active_monitor_waitq,
				    atomic_read(&g_active_monitors) == 0,
				    msecs_to_jiffies(timeout_ms));
	return waited != 0 ? 0 : -EBUSY;
}

static bool nod_bpf_fd_matches_file(struct files_struct *files, int fd,
				    struct file *file)
{
	struct file *found;
	bool matches;

	if(!files || fd < 0 || !file) {
		return false;
	}
	spin_lock(&files->file_lock);
	found = files_lookup_fd_locked(files, (unsigned int)fd);
	matches = found == file;
	spin_unlock(&files->file_lock);
	return matches;
}

static int nod_bpf_bind_monitor_fd(struct nod_proc_info *p, struct file *file)
{
	struct nod_stack_info __user *user_stack;
	struct files_struct *files = current->files;
	struct file *found;
	int fd;
	int ret = 0;

	if(!p || !file || !files || !p->stack_info_addr) {
		return -EINVAL;
	}
	user_stack = (struct nod_stack_info __user *)(unsigned long)p->stack_info_addr;
	if(get_user(fd, &user_stack->ioctl_fd)) {
		return -EFAULT;
	}
	if(fd < 0) {
		return -EBADF;
	}

	spin_lock(&files->file_lock);
	found = files_lookup_fd_locked(files, (unsigned int)fd);
	if(found != file) {
		ret = -ESTALE;
	} else if(p->active_ioctl_file || p->ioctl_fd >= 0) {
		ret = -EBUSY;
	} else {
		get_file(file);
		p->active_ioctl_file = file;
		p->ioctl_fd = fd;
	}
	spin_unlock(&files->file_lock);
	return ret;
}

static int nod_bpf_reap_monitor_ioctl(struct nod_proc_info *p)
{
	struct file *expected;
	bool closed = false;
	int fd;
	int ret;

	if(!p) {
		return -EINVAL;
	}
	expected = p->active_ioctl_file;
	fd = p->ioctl_fd;
	p->active_ioctl_file = NULL;
	p->ioctl_fd = -1;
	if(!expected) {
		return fd < 0 ? 0 : -ESTALE;
	}
	if(fd < 0) {
		fput(expected);
		return -ESTALE;
	}
	ret = nod_bpf_close_exact_fd(fd, expected, &closed);
	fput(expected);
	if(ret != 0) {
		return ret;
	}
	return closed ? 0 : -EBADF;
}

static int nod_bpf_close_exact_fd(int fd, struct file *expected,
				  bool *closed)
{
	struct files_struct *files = current->files;
	struct fdtable *fdt;
	struct file *file;
	int ret;

	if(closed) {
		*closed = false;
	}
	if(!files || fd < 0 || !expected) {
		return -EINVAL;
	}
	spin_lock(&files->file_lock);
	fdt = files_fdtable(files);
	if((unsigned int)fd >= fdt->max_fds) {
		spin_unlock(&files->file_lock);
		return -EBADF;
	}
	fd = array_index_nospec(fd, fdt->max_fds);
	file = rcu_dereference_protected(fdt->fd[fd],
					 lockdep_is_held(&files->file_lock));
	if(!file) {
		spin_unlock(&files->file_lock);
		return 0;
	}
	if(file != expected) {
		spin_unlock(&files->file_lock);
		return -ESTALE;
	}
	rcu_assign_pointer(fdt->fd[fd], NULL);
	__clear_bit(fd, fdt->open_fds);
	__clear_bit(fd, fdt->close_on_exec);
	__clear_bit(fd / BITS_PER_LONG, fdt->full_fds_bits);
	if((unsigned int)fd < files->next_fd) {
		files->next_fd = (unsigned int)fd;
	}
	spin_unlock(&files->file_lock);
	if(closed) {
		*closed = true;
	}
	ret = filp_close(file, files);
	return ret;
}

static int nod_bpf_validate_output_store(struct file *file)
{
	struct inode *inode;
	umode_t mode;

	if(!file) {
		return -EINVAL;
	}
	inode = file_inode(file);
	mode = READ_ONCE(inode->i_mode);
	if(!S_ISDIR(mode)) {
		return -ENOTDIR;
	}
	if(i_uid_read(inode) != __kuid_val(GLOBAL_ROOT_UID)) {
		return -EPERM;
	}
	if((mode & (S_IWGRP | S_IWOTH)) && !(mode & S_ISVTX)) {
		return -EPERM;
	}
	return 0;
}

static int nod_bpf_open_output_store(void)
{
	const struct cred *cred;
	struct file *file;
	int ret;

	if(g_output_store_dir && g_output_store_cred) {
		return 0;
	}
	if(!uid_eq(current_fsuid(), GLOBAL_ROOT_UID)) {
		return -EPERM;
	}
	file = filp_open(STORE_PATH,
			 O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
	if(IS_ERR(file)) {
		return PTR_ERR(file);
	}
	ret = nod_bpf_validate_output_store(file);
	if(ret != 0) {
		fput(file);
		return ret;
	}
	cred = get_current_cred();
	if(!uid_eq(cred->fsuid, GLOBAL_ROOT_UID)) {
		put_cred(cred);
		fput(file);
		return -EPERM;
	}
	g_output_store_dir = file;
	g_output_store_cred = cred;
	return 0;
}

static void nod_bpf_close_output_store(void)
{
	struct file *file = g_output_store_dir;
	const struct cred *cred = g_output_store_cred;

	g_output_store_dir = NULL;
	g_output_store_cred = NULL;
	if(file) {
		fput(file);
	}
	if(cred) {
		put_cred(cred);
	}
}

static int nod_bpf_set_created_output_mode(struct file *file)
{
	struct iattr attrs = {};
	struct inode *inode;
	int ret;

	if(!file) {
		return -EINVAL;
	}
	inode = file_inode(file);
	attrs.ia_valid = ATTR_MODE | ATTR_CTIME;
	attrs.ia_mode = (READ_ONCE(inode->i_mode) & S_IFMT) | 0600;
	inode_lock(inode);
	ret = notify_change(file_mnt_idmap(file), file->f_path.dentry,
			    &attrs, NULL);
	inode_unlock(inode);
	return ret;
}

static void nod_bpf_unlink_created_output(struct file *file)
{
	struct dentry *parent;
	struct inode *dir;
	int ret;

	if(!file) {
		return;
	}
	ret = mnt_want_write_file(file);
	if(ret != 0) {
		return;
	}
	parent = dget_parent(file->f_path.dentry);
	dir = d_inode(parent);
	inode_lock_nested(dir, I_MUTEX_PARENT);
	(void)vfs_unlink(file_mnt_idmap(file), dir, file->f_path.dentry, NULL);
	inode_unlock(dir);
	dput(parent);
	mnt_drop_write_file(file);
}

static int nod_bpf_validate_raw_output(struct nod_proc_info *p,
				       struct file *file)
{
	struct inode *inode;
	dev_t device;
	unsigned long ino;
	umode_t mode;

	if(!p || !file || !g_output_store_cred) {
		return -EINVAL;
	}
	inode = file_inode(file);
	mode = READ_ONCE(inode->i_mode);
	device = inode->i_sb->s_dev;
	ino = inode->i_ino;
	if(!S_ISREG(mode) || READ_ONCE(inode->i_nlink) != 1) {
		return -EINVAL;
	}
	if(i_uid_read(inode) != __kuid_val(g_output_store_cred->fsuid) ||
	   (mode & 0777) != 0600) {
		return -EPERM;
	}
	if(p->raw_output_initialized) {
		if(device != p->raw_output_device || ino != p->raw_output_inode) {
			return -ESTALE;
		}
	} else {
		p->raw_output_device = device;
		p->raw_output_inode = ino;
		p->raw_output_initialized = true;
	}
	return 0;
}

static struct file *nod_bpf_open_raw_output(struct nod_proc_info *p)
{
	const struct cred *old_cred;
	struct file *file;
	char name[64];
	bool created;
	int flags;
	int ret;

	if(!p || !g_output_store_dir || !g_output_store_cred ||
	   !p->output_start_us) {
		return ERR_PTR(-EINVAL);
	}
	if(snprintf(name, sizeof(name), "%d-%llu.buf", p->pid,
		    (unsigned long long)p->output_start_us) >= sizeof(name)) {
		return ERR_PTR(-ENAMETOOLONG);
	}
	created = !p->raw_output_initialized;
	flags = O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_LARGEFILE;
	if(created) {
		flags |= O_CREAT | O_EXCL;
	}
	old_cred = override_creds(g_output_store_cred);
	file = file_open_root(&g_output_store_dir->f_path, name, flags, 0600);
	if(IS_ERR(file)) {
		revert_creds(old_cred);
		return file;
	}
	if(created) {
		ret = nod_bpf_set_created_output_mode(file);
		if(ret != 0) {
			nod_bpf_unlink_created_output(file);
			fput(file);
			revert_creds(old_cred);
			return ERR_PTR(ret);
		}
	}
	ret = nod_bpf_validate_raw_output(p, file);
	if(ret != 0) {
		if(created) {
			nod_bpf_unlink_created_output(file);
		}
		fput(file);
		revert_creds(old_cred);
		return ERR_PTR(ret);
	}
	revert_creds(old_cred);
	return file;
}

static int nod_bpf_install_output_file(struct file *file, int *fd_out)
{
	int fd;

	if(!file || !fd_out) {
		return -EINVAL;
	}
	fd = get_unused_fd_flags(O_CLOEXEC);
	if(fd < 0) {
		return fd;
	}
	fd_install((unsigned int)fd, file);
	*fd_out = fd;
	return 0;
}

int threadlet_install_monitor_output(struct nod_proc_info *p)
{
	struct file *raw_file;
	struct file *store_file;
	int raw_fd = -1;
	int store_fd = -1;
	int ret;

	if(!p || p->active_raw_output_file || p->active_store_dir_file ||
	   p->stack.raw_output_fd >= 0 || p->stack.store_dir_fd >= 0) {
		return -EBUSY;
	}
	raw_file = nod_bpf_open_raw_output(p);
	if(IS_ERR(raw_file)) {
		return PTR_ERR(raw_file);
	}
	/* Keep a module-owned reference until restore/do_exit so a sibling using
	 * the shared files_struct cannot turn a closed fd plus recycled struct file
	 * address into an ABA identity match. */
	get_file(raw_file);
	ret = nod_bpf_install_output_file(raw_file, &raw_fd);
	if(ret != 0) {
		fput(raw_file);
		fput(raw_file);
		return ret;
	}
	p->active_raw_output_file = raw_file;
	p->stack.raw_output_fd = raw_fd;

	store_file = g_output_store_dir;
	if(!store_file) {
		ret = -ENODEV;
		goto fail;
	}
	/* One reference is owned by active_store_dir_file and one is transferred
	 * to the installed fd; the global trusted-root reference remains separate. */
	get_file(store_file);
	get_file(store_file);
	ret = nod_bpf_install_output_file(store_file, &store_fd);
	if(ret != 0) {
		fput(store_file);
		fput(store_file);
		goto fail;
	}
	p->active_store_dir_file = store_file;
	p->stack.store_dir_fd = store_fd;
	return 0;

fail:
	threadlet_abort_monitor_output(p);
	return ret;
}

static int nod_bpf_reap_output_fd(struct file **active_file, int fd,
				  const char *name, bool require_closed)
{
	struct file *expected;
	bool closed = false;
	int ret;

	if(!active_file) {
		return -EINVAL;
	}
	expected = *active_file;
	*active_file = NULL;
	if(!expected) {
		return 0;
	}
	if(fd < 0) {
		fput(expected);
		return -EINVAL;
	}
	ret = nod_bpf_close_exact_fd(fd, expected, &closed);
	/* The monitor closes its injected output descriptors before returning.
	 * A sibling sharing files_struct can reuse the fd slot before exit-family
	 * cleanup runs.  The active get_file() reference prevents file-pointer ABA,
	 * so an identity mismatch proves that the original output fd is already
	 * closed; leave the replacement file untouched. */
	if(require_closed && ret == -ESTALE) {
		fput(expected);
		return 0;
	}
	if(ret != 0) {
		pr_warn_ratelimited("nodrop_bpf: monitor %s fd identity cleanup failed pid=%d fd=%d (%d)\n",
				    name, current->pid, fd, ret);
		fput(expected);
		return ret;
	}
	if(require_closed && closed) {
		pr_warn_ratelimited("nodrop_bpf: monitor left %s fd open pid=%d fd=%d\n",
				    name, current->pid, fd);
		fput(expected);
		return -EIO;
	}
	fput(expected);
	return 0;
}

static int nod_bpf_reap_monitor_output(struct nod_proc_info *p,
					bool require_closed)
{
	int first_ret = 0;
	int ret;

	if(!p) {
		return -EINVAL;
	}
	ret = nod_bpf_reap_output_fd(&p->active_raw_output_file,
				     p->stack.raw_output_fd, "raw-output",
				     require_closed);
	if(ret != 0) {
		first_ret = ret;
	}
	ret = nod_bpf_reap_output_fd(&p->active_store_dir_file,
				     p->stack.store_dir_fd, "store-directory",
				     require_closed);
	if(ret != 0 && first_ret == 0) {
		first_ret = ret;
	}
	p->stack.raw_output_fd = -1;
	p->stack.store_dir_fd = -1;
	if(first_ret != 0 && require_closed) {
		runtime_set_last_error(-EIO);
		runtime_set_invariant_violation(true);
	}
	return first_ret;
}

void threadlet_abort_monitor_output(struct nod_proc_info *p)
{
	(void)nod_bpf_reap_monitor_output(p, false);
}

static int nod_bpf_reap_monitor_files(struct nod_proc_info *p,
				      const char *reason,
				      bool require_output_closed)
{
	int first_ret = 0;
	int ret;

	if(!p) {
		return -EINVAL;
	}
	ret = nod_bpf_reap_monitor_output(p, require_output_closed);
	if(ret != 0) {
		first_ret = ret;
	}
	ret = nod_bpf_reap_monitor_ioctl(p);
	if(ret != 0 && first_ret == 0) {
		first_ret = ret;
	}
	if(ret != 0) {
		pr_warn_ratelimited("nodrop_bpf: monitor ioctl fd reap failed pid=%d reason=%s (%d)\n",
				    current->pid, reason, ret);
	}
	if(first_ret != 0 && require_output_closed) {
		runtime_set_last_error(-EIO);
		runtime_set_invariant_violation(true);
	}
	return first_ret;
}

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
	bool inflight_held;
	u16 type;
	u32 nargs;
	u32 curarg;
	u32 data_off;
	u64 flags;
	u8 data[NOD_BPF_KFUNC_MAX_EVENT_SIZE];
};

static struct nod_bpf_event_builder __percpu *g_bpf_event_builder;

static void nod_bpf_builder_finish(struct nod_bpf_event_builder *builder)
{
	bool inflight_held;

	if(!builder) {
		return;
	}
	inflight_held = builder->inflight_held;
	memset(builder, 0, sizeof(*builder));
	if(inflight_held && atomic_dec_and_test(&g_inflight_builders)) {
		wake_up_all(&g_drain_waitq);
	}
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
	struct mm_struct *old_mm;
	u64 next_output_start_us;

	if(!p || !current || (current->flags & PF_KTHREAD)) {
		return;
	}
	mm = READ_ONCE(current->mm);
	if(!mm || p->mm == mm) {
		return;
	}
	if(p->active_ioctl_file || p->ioctl_fd >= 0 ||
	   p->active_raw_output_file || p->active_store_dir_file) {
		(void)nod_bpf_reap_monitor_files(p, "exec-mm-refresh", true);
	}
	next_output_start_us = div_u64(ktime_get_real_ns(), NSEC_PER_USEC);
	if(next_output_start_us <= p->output_start_us) {
		next_output_start_us = p->output_start_us + 1;
	}
	p->output_start_us = next_output_start_us;
	p->stack.output_start_us = next_output_start_us;
	p->raw_output_device = 0;
	p->raw_output_inode = 0;
	p->raw_output_initialized = false;
	/* exec has already torn down the old address space; only release our
	 * structural reference and forget addresses that belonged to it. */
	old_mm = p->mm;
	mmgrab(mm);
	p->mm = mm;
	if(old_mm) {
		mmdrop(old_mm);
	}
	p->monitor_image_addr = 0;
	p->monitor_image_len = 0;
	p->monitor_interp_addr = 0;
	p->monitor_interp_len = 0;
	p->monitor_stack_addr = 0;
	p->monitor_stack_len = 0;
	p->entry_addr = 0;
	p->load_addr = 0;
	p->interp_load_addr = 0;
	p->stack_addr = 0;
	p->stack_info_addr = 0;
	p->stack.stack_start = 0;
	p->stack.stack_end = 0;
	p->stack.stack_addr = 0;
	p->stack.stack_info_addr = 0;
	p->stack.buffer = NULL;
	p->stack.buffer_info = NULL;
	p->stack.fsbase = 0;
	p->stack.ioctl_fd = -1;
	nod_bpf_forget_user_mapping(&p->buffer_mapping);
	nod_bpf_forget_user_mapping(&p->buffer_info_mapping);
	p->stack.pkey = -1;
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

static struct nod_proc_info *nod_bpf_find_proc_info_get(pid_t pid)
{
	struct nod_proc_info *p;
	unsigned long flags;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	p = __find_proc_info_locked(pid);
	if(p && (p->retired || !refcount_inc_not_zero(&p->refs))) {
		p = NULL;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return p;
}

void reset_buffer(struct nod_buffer *buffer, int flags)
{
	if(!buffer || !buffer->info) {
		return;
	}
	if(flags & NOD_INIT_INFO) {
		buffer->producer_nevents = 0;
		buffer->producer_tail = 0;
		WRITE_ONCE(buffer->info->nevents, 0);
		WRITE_ONCE(buffer->info->tail, 0);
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
	buffer->capture_generation = runtime_capture_generation();
	WRITE_ONCE(buffer->info->capture_generation,
		   buffer->capture_generation);
	nod_bpf_lua_status_reset(&buffer->info->lua,
				   runtime_lua_policy_enabled());
	reset_buffer(buffer, NOD_INIT_INFO | NOD_INIT_COUNT);
	return 0;

err:
	free_buffer(buffer);
	return ret;
}

static bool nod_bpf_has_monitor_mappings(const struct nod_proc_info *p)
{
	return p->monitor_image_addr || p->monitor_interp_addr ||
	       p->monitor_stack_addr || p->buffer_mapping.registered ||
	       p->buffer_info_mapping.registered;
}

static void nod_bpf_free_procinfo_storage(struct nod_proc_info *p)
{
	unsigned long flags;
	bool return_to_pool;

	WARN_ON_ONCE(p->monitor_module_ref_held);
	WARN_ON_ONCE(p->active_ioctl_file || p->active_raw_output_file ||
		     p->active_store_dir_file);
	WARN_ON_ONCE(p->buffer_mapping.registered ||
		     p->buffer_info_mapping.registered);
	if(p->mm) {
		mmdrop(p->mm);
		p->mm = NULL;
	}
	if(p->task) {
		put_task_struct(p->task);
		p->task = NULL;
	}
	reset_buffer(&p->buffer, NOD_INIT_INFO | NOD_INIT_COUNT);
	p->buffer.capture_generation = runtime_capture_generation();
	WRITE_ONCE(p->buffer.info->capture_generation,
		   p->buffer.capture_generation);
	nod_bpf_lua_status_reset(&p->buffer.info->lua,
				   runtime_lua_policy_enabled());
	spin_lock_irqsave(&g_proc_table_lock, flags);
	return_to_pool = g_proc_pool_ready;
	if(return_to_pool) {
		INIT_LIST_HEAD(&p->daemon_node);
		list_add_tail(&p->daemon_node, &g_proc_free);
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	if(!return_to_pool) {
		free_buffer(&p->buffer);
		kmem_cache_free(g_proc_cache, p);
	}
	atomic_dec(&g_procinfo_live);
	wake_up_all(&g_procinfo_waitq);
}

static void nod_bpf_storage_free_work(struct work_struct *work)
{
	struct nod_proc_info *p = container_of(work, struct nod_proc_info,
						 storage_free_work);

	nod_bpf_free_procinfo_storage(p);
}

static bool nod_bpf_vma_matches_mapping(const struct vm_area_struct *vma,
					const struct nod_user_mapping *mapping)
{
	unsigned long pages;
	unsigned long end_pgoff;

	if(!mapping->registered || !mapping->cookie_pages) {
		return false;
	}
	if(vma->vm_private_data != mapping) {
		return false;
	}
	pages = (vma->vm_end - vma->vm_start) >> PAGE_SHIFT;
	if(!pages || vma->vm_pgoff < mapping->cookie_pgoff) {
		return false;
	}
	if(check_add_overflow(vma->vm_pgoff, pages, &end_pgoff)) {
		return false;
	}
	return end_pgoff <= mapping->cookie_pgoff + mapping->cookie_pages;
}

static bool nod_bpf_mapping_present(struct mm_struct *mm,
				    const struct nod_user_mapping *mapping)
{
	struct vm_area_struct *vma;
	unsigned long addr = 0;
	bool present = false;

	if(!mm || !mapping->registered) {
		return false;
	}
	mmap_read_lock(mm);
	while((vma = find_vma(mm, addr)) != NULL) {
		if(nod_bpf_vma_matches_mapping(vma, mapping)) {
			present = true;
			break;
		}
		if(vma->vm_end <= addr) {
			break;
		}
		addr = vma->vm_end;
	}
	mmap_read_unlock(mm);
	return present;
}

static void nod_bpf_forget_user_mapping(struct nod_user_mapping *mapping)
{
	mapping->registered = false;
	mapping->addr = 0;
	mapping->len = 0;
	mapping->cookie_pgoff = 0;
	mapping->cookie_pages = 0;
}

static int nod_bpf_unmap_user_mapping(struct mm_struct *mm,
				      struct nod_user_mapping *mapping,
				      const char *name)
{
	struct vm_area_struct *vma;
	unsigned long addr;
	unsigned long len;
	unsigned long deadline;
	int ret;

	if(!mapping->registered) {
		return 0;
	}
	deadline = jiffies + msecs_to_jiffies(NOD_BPF_MAPPING_CLEANUP_TIMEOUT_MS);
	for(;;) {
		addr = 0;
		len = 0;
		mmap_read_lock(mm);
		while((vma = find_vma(mm, addr)) != NULL) {
			if(nod_bpf_vma_matches_mapping(vma, mapping)) {
				addr = vma->vm_start;
				len = vma->vm_end - vma->vm_start;
				break;
			}
			if(vma->vm_end <= addr) {
				break;
			}
			addr = vma->vm_end;
		}
		mmap_read_unlock(mm);
		if(!len) {
			nod_bpf_forget_user_mapping(mapping);
			return 0;
		}
		if(time_after_eq(jiffies, deadline)) {
			pr_err("nodrop_bpf: timed out unmapping %s cookie=%lx\n",
			       name, mapping->cookie_pgoff);
			return -ETIMEDOUT;
		}
		ret = vm_munmap(addr, len);
		if(ret) {
			pr_warn_ratelimited("nodrop_bpf: cannot unmap %s cookie=%lx address=%lx+%lx (%d); retrying\n",
					    name, mapping->cookie_pgoff,
					    addr, len, ret);
			msleep(1);
		}
	}
}

static void nod_bpf_prepare_monitor_cleanup(struct nod_proc_info *p)
{
	if(!p || p->monitor_cleanup_mm_held ||
	   !nod_bpf_has_monitor_mappings(p) || !p->mm) {
		return;
	}

	/* Keep one mm user until an unbound worker can enter this address space.
	 * If this fails, the worker still waits for exit_mmap to remove every
	 * kernel-cookie mapping before the vmalloc backing can be released. */
	if(mmget_not_zero(p->mm)) {
		p->monitor_cleanup_mm_held = true;
	}
}

static void nod_bpf_monitor_cleanup_work(struct work_struct *work)
{
	struct nod_proc_info *p = container_of(work, struct nod_proc_info,
						 monitor_cleanup_work);
	struct mm_struct *mm = p->mm;
	int ret = 0;
	int mapping_ret;

	if(WARN_ON_ONCE(!mm)) {
		nod_bpf_procinfo_put(p);
		return;
	}

	if(p->monitor_cleanup_mm_held) {
		kthread_use_mm(mm);
		mapping_ret = nod_bpf_unmap_user_mapping(mm, &p->buffer_info_mapping,
						       "buffer-info");
		if(mapping_ret && !ret) {
			ret = mapping_ret;
		}
		mapping_ret = nod_bpf_unmap_user_mapping(mm, &p->buffer_mapping,
						       "buffer");
		if(mapping_ret && !ret) {
			ret = mapping_ret;
		}
		mapping_ret = nod_unmap_monitor_mappings(p);
		if(mapping_ret && !ret) {
			ret = mapping_ret;
		}
		kthread_unuse_mm(mm);
	} else {
		unsigned long deadline = jiffies +
			msecs_to_jiffies(NOD_BPF_MAPPING_CLEANUP_TIMEOUT_MS);

		while(nod_bpf_mapping_present(mm, &p->buffer_mapping) ||
		      nod_bpf_mapping_present(mm, &p->buffer_info_mapping)) {
			if(time_after_eq(jiffies, deadline)) {
				ret = -ETIMEDOUT;
				break;
			}
			msleep(1);
		}
		if(!ret) {
			nod_bpf_forget_user_mapping(&p->buffer_mapping);
			nod_bpf_forget_user_mapping(&p->buffer_info_mapping);
		}
	}
	if(ret) {
		pr_warn("nodrop_bpf: deferred monitor VMA cleanup failed pid=%d ret=%d\n",
			p->pid, ret);
	}
	if(p->monitor_cleanup_mm_held) {
		p->monitor_cleanup_mm_held = false;
		mmput(mm);
	}
	if(ret && (p->buffer_mapping.registered ||
		   p->buffer_info_mapping.registered)) {
		/* Keep the table-owner reference and vmalloc backing alive.  There
		 * are no module callbacks in these VMAs, so unload can report and
		 * leak safely instead of freeing pages still mapped by the target. */
		return;
	}
	nod_bpf_procinfo_put(p);
}

static void nod_bpf_free_procinfo_rcu(struct rcu_head *rcu)
{
	struct nod_proc_info *p = container_of(rcu, struct nod_proc_info, rcu_head);

	if(nod_bpf_has_monitor_mappings(p)) {
		if(WARN_ON_ONCE(!g_monitor_cleanup_wq)) {
			if(p->monitor_cleanup_mm_held) {
				p->monitor_cleanup_mm_held = false;
				mmput(p->mm);
			}
			nod_bpf_procinfo_put(p);
			return;
		}
		/* A false return means the embedded work is already pending. */
		queue_work(g_monitor_cleanup_wq, &p->monitor_cleanup_work);
		return;
	}
	nod_bpf_procinfo_put(p);
}

static int nod_bpf_prepare_proc_pool(void)
{
	LIST_HEAD(new_slots);
	struct nod_proc_info *p;
	struct nod_proc_info *tmp;
	unsigned long flags;
	unsigned int count = 0;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(g_proc_pool_ready) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return 0;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	while(count < NOD_BPF_PROC_POOL_SIZE) {
		p = kmem_cache_zalloc(g_proc_cache, GFP_KERNEL);
		if(!p || init_buffer(&p->buffer) != 0) {
			if(p) {
				kmem_cache_free(g_proc_cache, p);
			}
			list_for_each_entry_safe(p, tmp, &new_slots, daemon_node) {
				list_del(&p->daemon_node);
				free_buffer(&p->buffer);
				kmem_cache_free(g_proc_cache, p);
			}
			return -ENOMEM;
		}
		INIT_LIST_HEAD(&p->daemon_node);
		list_add_tail(&p->daemon_node, &new_slots);
		count++;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(g_proc_pool_ready) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		list_for_each_entry_safe(p, tmp, &new_slots, daemon_node) {
			list_del(&p->daemon_node);
			free_buffer(&p->buffer);
			kmem_cache_free(g_proc_cache, p);
		}
		return 0;
	}
	list_splice_tail_init(&new_slots, &g_proc_free);
	g_proc_pool_total = count;
	g_proc_pool_ready = true;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return 0;
}

static void nod_bpf_release_proc_pool(void)
{
	LIST_HEAD(free_slots);
	struct nod_proc_info *p;
	struct nod_proc_info *tmp;
	unsigned long flags;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	g_proc_pool_ready = false;
	list_splice_init(&g_proc_free, &free_slots);
	g_proc_pool_total = 0;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	list_for_each_entry_safe(p, tmp, &free_slots, daemon_node) {
		list_del(&p->daemon_node);
		free_buffer(&p->buffer);
		kmem_cache_free(g_proc_cache, p);
	}
}

static struct nod_proc_info *nod_bpf_alloc_procinfo(struct task_struct *task)
{
	struct nod_proc_info *p;
	unsigned long flags;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(!g_proc_pool_ready || list_empty(&g_proc_free)) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return NULL;
	}
	p = list_first_entry(&g_proc_free, struct nod_proc_info, daemon_node);
	list_del_init(&p->daemon_node);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	nod_init_procinfo(task, p);
	atomic_inc(&g_procinfo_live);
	p->ioctl_fd = -1;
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
		nod_bpf_procinfo_put(newp);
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
	if(p->retired) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return;
	}
	p->retired = true;
	if(p->buffer.info &&
	   READ_ONCE(p->buffer.capture_generation) == g_lua_generation) {
		nod_bpf_lua_status_add_buffer(&g_lua_retired, &p->buffer.info->lua);
	}
	hash_del(&p->rcu);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	nod_bpf_prepare_monitor_cleanup(p);
	call_rcu(&p->rcu_head, nod_bpf_free_procinfo_rcu);
	wake_up_all(&g_drain_waitq);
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
			WRITE_ONCE(p->buffer.capture_generation, generation);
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
			   READ_ONCE(p->buffer.capture_generation) != generation) {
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
		nod_bpf_note_handoff_result(p);
		nod_bpf_complete_handoff(p);
		nod_restore_security(p);
		nod_restore_context(p, regs);
		nod_proc_set_out(p);
		nod_bpf_monitor_ref_release(p);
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
	bool put_module;

	if(!task) {
		return;
	}
	p = nod_bpf_find_proc_info_get(task->pid);
	if(p) {
		/* sched_process_exit runs in the exiting task, including fatal-signal
		 * exits that never re-enter the explicit exit syscall hook. */
		nod_restore_security(p);
		if(nod_bpf_buffer_has_data(&p->buffer)) {
			runtime_set_last_error(-ECANCELED);
			runtime_set_invariant_violation(true);
		}
		put_module = nod_bpf_monitor_ref_detach(p);
		nod_bpf_remove_procinfo(p);
		nod_bpf_procinfo_put(p);
		if(put_module) {
			module_put(THIS_MODULE);
		}
	}
}

static bool nod_bpf_buffer_has_data(const struct nod_buffer *buffer)
{
	return buffer &&
		(READ_ONCE(buffer->producer_tail) != 0 ||
		 READ_ONCE(buffer->overflow.filled) != 0);
}

static int nod_bpf_publish_handoff(struct nod_proc_info *p)
{
	struct nod_buffer *buffer;
	u32 tail;

	if(!p || !p->buffer.info) {
		return -EINVAL;
	}
	buffer = &p->buffer;
	tail = READ_ONCE(buffer->producer_tail);
	if(tail > BUFFER_SIZE) {
		runtime_set_invariant_violation(true);
		runtime_set_last_error(-EOVERFLOW);
		return -EOVERFLOW;
	}
	WRITE_ONCE(buffer->info->capture_generation,
		   READ_ONCE(buffer->capture_generation));
	WRITE_ONCE(buffer->info->nevents,
		   READ_ONCE(buffer->producer_nevents));
	WRITE_ONCE(buffer->info->tail, tail);
	return 0;
}

static void nod_bpf_note_handoff_result(struct nod_proc_info *p)
{
	u32 tail;
	u64 nevents;

	if(!p || !p->buffer.info) {
		return;
	}
	tail = READ_ONCE(p->buffer.info->tail);
	nevents = READ_ONCE(p->buffer.info->nevents);
	if(tail == 0 && nevents == 0) {
		return;
	}
	runtime_set_last_error(-EIO);
	runtime_set_invariant_violation(true);
	pr_warn_ratelimited("nodrop_bpf: monitor output handoff was not acknowledged pid=%d tail=%u nevents=%llu\n",
			    p->pid, tail, (unsigned long long)nevents);
}

static void nod_bpf_complete_handoff(struct nod_proc_info *p)
{
	unsigned long flags;

	if(!p || !p->buffer.info) {
		return;
	}
	spin_lock_irqsave(&g_proc_table_lock, flags);
	p->buffer.producer_nevents = 0;
	p->buffer.producer_tail = 0;
	p->buffer.overflow.filled = 0;
	WRITE_ONCE(p->buffer.info->nevents, 0);
	WRITE_ONCE(p->buffer.info->tail, 0);
	WRITE_ONCE(p->buffer.info->capture_generation,
		   p->buffer.capture_generation);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	wake_up_all(&g_drain_waitq);
}

static void nod_bpf_monitor_work_ref_put(struct nod_proc_info *p)
{
	unsigned long flags;
	bool put = false;

	if(!p) {
		return;
	}
	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(p->monitor_work_ref_held) {
		p->monitor_work_ref_held = false;
		put = true;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	if(put) {
		nod_bpf_procinfo_put(p);
	}
	wake_up_all(&g_drain_waitq);
}

static int nod_bpf_queue_monitor_work(struct nod_proc_info *p)
{
	unsigned long flags;
	bool put = false;
	int rc;

	if(!p || !p->task) {
		return -EINVAL;
	}
	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(p->retired || p->status == NOD_IN ||
	   (!p->mm_refresh_pending &&
	    (!p->bpf_flush_flags || !nod_bpf_buffer_has_data(&p->buffer)))) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return 0;
	}
	if(p->monitor_work_queued || p->monitor_work_ref_held) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return 0;
	}
	if(!refcount_inc_not_zero(&p->refs)) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return -ENODEV;
	}
	p->monitor_work_queued = true;
	p->monitor_work_ref_held = true;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	rc = task_work_add(p->task, &p->monitor_work,
			   TWA_RESUME | TWAF_NO_ALLOC);
	if(rc == 0) {
		return 0;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(p->monitor_work_queued) {
		p->monitor_work_queued = false;
	}
	if(p->monitor_work_ref_held) {
		p->monitor_work_ref_held = false;
		put = true;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	if(put) {
		nod_bpf_procinfo_put(p);
	}
	wake_up_all(&g_drain_waitq);
	return rc;
}

int threadlet_submit_raw(const struct threadlet_raw_submit *submit)
{
	const struct nod_event_hdr *src;
	struct nod_proc_info *p;
	struct nod_buffer *buffer;
	struct nod_event_hdr *dst;
	unsigned long flags;
	bool need_queue = false;
	bool mm_refresh;
	u32 tail;
	u32 freespace;

	if(!submit || !submit->data ||
	   submit->len < sizeof(struct nod_event_hdr) ||
	   submit->len > THREADLET_RAW_MAX_EVENT_SIZE) {
		return -EINVAL;
	}
	/* A builder that began before STOP owns an in-flight token and must be
	 * allowed to commit while STOP waits. runtime_stop_recording() runs only
	 * after the in-flight/drain barrier completes. */
	if(!runtime_is_recording()) {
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

	p = nod_bpf_find_proc_info(current->pid);
	/* The top-level BPF entry program excludes monitor and restore syscalls
	 * before it reaches a filler. Keep this as a defensive race/version guard,
	 * but reject visibly and before runtime accounting if one reaches commit. */
	if(p && (p->status == NOD_IN ||
		 p->status == NOD_RESTORE_CONTEXT ||
		 p->status == NOD_RESTORE_SECURITY)) {
		return -EAGAIN;
	}
	runtime_note_seen();
	if(!p) {
		p = nod_bpf_get_or_create_current();
		if(!p) {
			runtime_note_dropped_not_ready();
			runtime_set_last_error(-ENOMEM);
			return -ENOMEM;
		}
	}
	buffer = &p->buffer;
	mm_refresh = p->mm != current->mm;
	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(mm_refresh) {
		p->mm_refresh_pending = true;
		need_queue = true;
	}
	tail = buffer->producer_tail;
	if(unlikely(tail > BUFFER_SIZE)) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		runtime_note_dropped_ring_full();
		runtime_set_invariant_violation(true);
		runtime_set_last_error(-EOVERFLOW);
		return -EOVERFLOW;
	}
	freespace = BUFFER_SIZE - tail;
	if(freespace < submit->len) {
		p->bpf_flush_flags |= NOD_BPF_FLUSH_F_WATERMARK;
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		runtime_note_dropped_ring_full();
		runtime_set_invariant_violation(true);
		runtime_set_last_error(-ENOSPC);
		return -ENOSPC;
	}
	dst = (struct nod_event_hdr *)(buffer->buffer + tail);

	memcpy(dst, submit->data, submit->len);
	dst->tid = current->pid;
	dst->cpuid = raw_smp_processor_id();
	if(dst->type >= NODE_EVENT_MAX) {
		dst->type = NODE_GENERIC;
	}
	buffer->producer_tail = tail + submit->len;
	buffer->producer_nevents++;
	buffer->event_count++;
	if(buffer->producer_tail >= NOD_BPF_FLUSH_WATERMARK_BYTES) {
		p->bpf_flush_flags |= NOD_BPF_FLUSH_F_WATERMARK;
		need_queue = true;
	}
	if((submit->flags & (NOD_BPF_SUBMIT_F_FORCE_FLUSH |
			     NOD_BPF_SUBMIT_F_FROM_EXIT)) != 0ULL) {
		p->bpf_flush_flags |= (submit->flags & NOD_BPF_SUBMIT_F_FROM_EXIT) ?
			NOD_BPF_FLUSH_F_FROM_EXIT : NOD_BPF_FLUSH_F_WATERMARK;
		need_queue = true;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	if(need_queue) {
		int queue_rc = nod_bpf_queue_monitor_work(p);

		if(queue_rc != 0) {
			runtime_set_last_error(queue_rc);
			runtime_set_invariant_violation(true);
		}
	}

	runtime_note_emitted();
	return 0;
}

bool threadlet_current_is_monitor_internal(void)
{
	struct nod_proc_info *p;
	unsigned long flags;
	bool internal = false;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(!g_recording) {
		internal = true;
		goto out;
	}
	p = __find_proc_info_locked(current->pid);
	if(p && (p->status == NOD_IN ||
		 p->status == NOD_RESTORE_CONTEXT ||
		 p->status == NOD_RESTORE_SECURITY)) {
		internal = true;
	}
out:
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return internal;
}

int threadlet_event_begin(u16 type, u64 flags)
{
	struct nod_bpf_event_builder *builder;
	struct nod_event_hdr *hdr;
	unsigned long irq_flags;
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

	builder = this_cpu_ptr(g_bpf_event_builder);
	if(builder->active) {
		return -EBUSY;
	}
	spin_lock_irqsave(&g_proc_table_lock, irq_flags);
	if(!g_recording) {
		spin_unlock_irqrestore(&g_proc_table_lock, irq_flags);
		return -EAGAIN;
	}
	atomic_inc(&g_inflight_builders);
	spin_unlock_irqrestore(&g_proc_table_lock, irq_flags);

	memset(builder, 0, sizeof(*builder));
	builder->active = true;
	builder->inflight_held = true;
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

	builder = this_cpu_ptr(g_bpf_event_builder);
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

	builder = this_cpu_ptr(g_bpf_event_builder);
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

	builder = this_cpu_ptr(g_bpf_event_builder);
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
	nod_bpf_builder_finish(builder);
	return ret;
}

int threadlet_event_abort(u32 reason)
{
	struct nod_bpf_event_builder *builder;

	(void)reason;
	builder = this_cpu_ptr(g_bpf_event_builder);
	nod_bpf_builder_finish(builder);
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
	if(!p->bpf_flush_flags || !nod_bpf_buffer_has_data(&p->buffer)) {
		return 0;
	}
	rc = nod_bpf_monitor_ref_acquire(p);
	if(rc <= 0) {
		if(rc == 0) {
			rc = -EBUSY;
		}
		runtime_set_last_error(rc);
		return rc;
	}
	rc = nod_bpf_publish_handoff(p);
	if(rc != 0) {
		nod_bpf_monitor_ref_release(p);
		return rc;
	}
	rc = nod_load_monitor_regs(p, regs);
	if(rc == NOD_SUCCESS_LOAD) {
		p->bpf_flush_flags = 0;
		p->monitor_work_queued = false;
		runtime_note_flush(NOD_THREADLET_FLUSH_BUFFER_WATERMARK);
		return NOD_SUCCESS_LOAD;
	}
	runtime_set_last_error(rc);
	nod_bpf_monitor_ref_release(p);
	return rc;
}

bool threadlet_prepare_exit_hook(void)
{
	struct nod_proc_info *p;
	bool prepared = false;

	p = nod_bpf_find_proc_info_get(current->pid);
	if(!p) {
		return false;
	}
	if(p->status == NOD_IN) {
		prepared = READ_ONCE(p->monitor_module_ref_held);
		goto out;
	}
	if(!READ_ONCE(g_recording) || !runtime_is_recording() ||
	   !runtime_should_trace_task(current)) {
		goto out;
	}
	if(p->status == NOD_RESTORE_CONTEXT ||
	   p->status == NOD_RESTORE_SECURITY ||
	   !p->buffer.info || !nod_bpf_buffer_has_data(&p->buffer)) {
		goto out;
	}
	prepared = nod_bpf_monitor_ref_acquire(p) > 0;
out:
	nod_bpf_procinfo_put(p);
	return prepared;
}

void threadlet_prepare_do_exit_current(void)
{
	struct nod_proc_info *p = nod_bpf_find_proc_info_get(current->pid);

	if(p && p->status == NOD_IN) {
		(void)nod_bpf_reap_monitor_files(p, "do_exit", true);
		nod_bpf_note_handoff_result(p);
		nod_restore_security(p);
		nod_bpf_complete_handoff(p);
	}
	if(p) {
		nod_bpf_procinfo_put(p);
	}
}

int threadlet_force_exit_flush_current(struct pt_regs *regs)
{
	struct nod_proc_info *p;
	int rc = 0;

	(void)regs;
	p = nod_bpf_find_proc_info_get(current->pid);
	if(!p) {
		return 0;
	}
	if(p->status == NOD_IN) {
		/*
		 * Match nodrop-kmod exit_filter(): when the monitor re-enters
		 * exit/exit_group, detach the monitor's exact data-plane fd before
		 * allowing the real exit syscall to continue. Pthreads share one
		 * files_struct, so thread exit alone would otherwise leak this fd
		 * into surviving siblings. Then restore security so clear_child_tid
		 * still produces the pthread_join futex wake from do_exit().
		 */
		(void)nod_bpf_reap_monitor_files(p, "exit-family", true);
		nod_bpf_note_handoff_result(p);
		nod_restore_security(p);
		nod_bpf_complete_handoff(p);
		goto out;
	}
	if(!READ_ONCE(g_recording) || !runtime_is_recording()) {
		goto out;
	}
	if(!nod_bpf_task_can_run_monitor(current, p)) {
		runtime_set_last_error(-ESRCH);
		goto out;
	}
	if(!nod_bpf_buffer_has_data(&p->buffer)) {
		goto out;
	}

	p->bpf_flush_flags |= NOD_BPF_FLUSH_F_FROM_EXIT;
	rc = nod_bpf_publish_handoff(p);
	if(rc != 0) {
		goto out;
	}
	rc = nod_load_monitor(p);
	if(rc == NOD_SUCCESS_LOAD) {
		p->bpf_flush_flags = 0;
		p->monitor_work_queued = false;
		runtime_note_flush(NOD_THREADLET_FLUSH_EVENT_EXIT);
		rc = NOD_SUCCESS_LOAD;
		goto out;
	}
	/* The exit hook acquired this reference before redirecting execution.
	 * On load failure the original exit still follows, so sched_process_exit
	 * remains the only safe release point. */
	runtime_set_last_error(rc);
out:
	nod_bpf_procinfo_put(p);
	return rc;
}

static void nod_bpf_monitor_task_work(struct callback_head *work)
{
	struct nod_proc_info *p = container_of(work, struct nod_proc_info, monitor_work);
	unsigned long flush_flags;
	unsigned long flags;
	int rc;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	p->monitor_work_queued = false;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	if(current != p->task || current->pid != p->pid ||
	   !user_mode(current_pt_regs()) || (current->flags & PF_EXITING)) {
		runtime_set_last_error(-ESRCH);
		goto out;
	}
	if(p->mm_refresh_pending || p->mm != current->mm) {
		nod_bpf_refresh_proc_mm(p);
		spin_lock_irqsave(&g_proc_table_lock, flags);
		p->mm_refresh_pending = false;
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
	}
	if(p->status == NOD_IN ||
	   !nod_bpf_task_can_run_monitor(current, p) ||
	   !p->bpf_flush_flags || !nod_bpf_buffer_has_data(&p->buffer)) {
		goto out;
	}

	flush_flags = p->bpf_flush_flags;
	rc = nod_bpf_monitor_ref_acquire(p);
	if(rc <= 0) {
		if(rc == 0) {
			rc = -EBUSY;
		}
		runtime_set_last_error(rc);
		goto out;
	}
	rc = nod_bpf_publish_handoff(p);
	if(rc != 0) {
		nod_bpf_monitor_ref_release(p);
		goto out;
	}
	rc = nod_load_monitor(p);
	if(rc == NOD_SUCCESS_LOAD) {
		p->bpf_flush_flags = 0;
		runtime_note_flush(
			(flush_flags & NOD_BPF_FLUSH_F_FROM_EXIT) ?
				NOD_THREADLET_FLUSH_EVENT_EXIT :
				NOD_THREADLET_FLUSH_BUFFER_WATERMARK);
	} else {
		runtime_set_last_error(rc);
		nod_bpf_monitor_ref_release(p);
	}
out:
	nod_bpf_monitor_work_ref_put(p);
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
	if(!p->bpf_flush_flags || !nod_bpf_buffer_has_data(&p->buffer)) {
		return false;
	}
	return true;
}

static int __proc_queue_stop_flush(struct nod_proc_info *p, unsigned long *ret, va_list args)
{
	int rc;

	(void)args;
	if(!p->buffer.info ||
	   p->status == NOD_IN || !nod_bpf_buffer_has_data(&p->buffer)) {
		return 0;
	}

	p->bpf_flush_flags |= NOD_BPF_FLUSH_F_WATERMARK;
	rc = nod_bpf_queue_monitor_work(p);
	if(rc != 0 && *ret == 0) {
		*ret = (unsigned long)(long)rc;
	}
	return 0;
}

static bool nod_bpf_drain_complete(void)
{
	struct nod_proc_info *p;
	unsigned long flags;
	bool complete = true;
	int bkt;

	if(atomic_read(&g_inflight_builders) != 0 ||
	   atomic_read(&g_active_monitors) != 0) {
		return false;
	}
	spin_lock_irqsave(&g_proc_table_lock, flags);
	hash_for_each(g_proc_table, bkt, p, rcu) {
		if(nod_bpf_buffer_has_data(&p->buffer) ||
		   p->monitor_work_queued || p->monitor_work_ref_held ||
		   p->status == NOD_IN) {
			complete = false;
			break;
		}
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return complete;
}

static bool nod_bpf_current_work_must_resume(void)
{
	struct nod_proc_info *p;
	unsigned long flags;
	bool pending = false;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	p = __find_proc_info_locked(current->pid);
	if(p && p->task == current &&
	   (p->monitor_work_queued || nod_bpf_buffer_has_data(&p->buffer) ||
	    p->status == NOD_IN)) {
		pending = true;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return pending;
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

void nod_init_procinfo(struct task_struct *task, struct nod_proc_info *p)
{
	struct nod_buffer buffer = p->buffer;

	memset(p, 0, sizeof(*p));
	p->buffer = buffer;
	reset_buffer(&p->buffer, NOD_INIT_INFO | NOD_INIT_COUNT);
	p->buffer.capture_generation = runtime_capture_generation();
	WRITE_ONCE(p->buffer.info->capture_generation,
		   p->buffer.capture_generation);
	nod_bpf_lua_status_reset(&p->buffer.info->lua,
				   runtime_lua_policy_enabled());
	refcount_set(&p->refs, 1);
	INIT_LIST_HEAD(&p->daemon_node);
	p->pid = task->pid;
	p->task = task;
	get_task_struct(task);
	p->mm = task->mm;
	if(p->mm) {
		mmgrab(p->mm);
	}
	p->ioctl_fd = -1;
	p->stack.raw_output_fd = -1;
	p->stack.store_dir_fd = -1;
	p->output_start_us = div_u64(ktime_get_real_ns(), NSEC_PER_USEC);
	p->stack.output_start_us = p->output_start_us;
	p->status = NOD_OUT;
	INIT_WORK(&p->monitor_cleanup_work, nod_bpf_monitor_cleanup_work);
	INIT_WORK(&p->storage_free_work, nod_bpf_storage_free_work);
	init_task_work(&p->monitor_work, nod_bpf_monitor_task_work);
	p->stack.pkey = -1;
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

static int nod_bpf_proc_open(struct inode *inode, struct file *filp)
{
	struct nod_proc_info *p;
	unsigned long flags;

	(void)inode;
	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(!g_data_proc_accepting) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return -ESHUTDOWN;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	p = nod_bpf_find_proc_info_get(current->pid);
	if(!p) {
		return -ENODEV;
	}
	if(p->retired || p->pid != current->pid || p->mm != current->mm ||
	   p->status != NOD_IN || !p->ctx.available ||
	   !p->monitor_module_ref_held) {
		nod_bpf_procinfo_put(p);
		return -EPERM;
	}
	filp->private_data = p;
	return 0;
}

static ssize_t nod_bpf_proc_read(struct file *filp, char __user *buf, size_t count, loff_t *off)
{
	(void)buf;
	(void)count;
	(void)filp;
	(void)off;
	return -EOPNOTSUPP;
}

static long nod_bpf_proc_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct nod_proc_info *p = filp->private_data;
	struct nodrop_bpf_policy policy;
	struct nod_stack_info stack;
	long ret = 0;
	unsigned long flags;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(!g_data_proc_accepting) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return -ESHUTDOWN;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	switch(cmd) {
	case NOD_IOCTL_CLEAR_BUFFER:
	case NOD_IOCTL_READ_BUFFER_COUNT_INFO:
		/* Global control and diagnostics belong to /proc/nodrop_bpf.  A
		 * monitor data-plane fd is bound to exactly one current TID. */
		ret = -EOPNOTSUPP;
		break;
	case NOD_IOCTL_NODROP_BPF_POLICY_QUERY:
		if(!p || p->status != NOD_IN || p->retired) {
			ret = -ENODEV;
			break;
		}
		ret = nod_bpf_bind_monitor_fd(p, filp);
		if(ret != 0) {
			pr_warn_ratelimited("nodrop_bpf: cannot bind monitor fd pid=%d (%ld)\n",
					    current->pid, ret);
			break;
		}
		ret = runtime_query_policy(&policy);
		if(ret == 0 && copy_to_user((void __user *)arg, &policy, sizeof(policy))) {
			ret = -EFAULT;
		}
		break;
	case NOD_IOCTL_START_RECORDING:
	case NOD_IOCTL_STOP_RECORDING:
		/* Capture lifecycle is serialized by /proc/nodrop_bpf.  The monitor
		 * data-plane fd must never reopen the transfer gate while disable or
		 * trace cleanup is in progress. */
		ret = -EOPNOTSUPP;
		break;
	case NOD_IOCTL_RESTORE_SECURITY:
		ret = -EOPNOTSUPP;
		break;
	case NOD_IOCTL_RESTORE_CONTEXT:
			if(!p || p->retired || p->pid != current->pid ||
			   p->mm != current->mm || p->status != NOD_IN ||
			   !p->ctx.available || !p->monitor_module_ref_held) {
				pr_warn_ratelimited("nodrop_bpf: restore ioctl no proc current=%d p=%px\n",
						    current->pid, p);
				if(p) {
					(void)nod_bpf_reap_monitor_files(
						p, "restore-state-mismatch", true);
				}
				ret = -ENODEV;
				break;
			}
			if(copy_from_user(&stack, (void __user *)arg, sizeof(stack))) {
				pr_warn_ratelimited("nodrop_bpf: restore ioctl copy stack failed pid=%d\n",
						    current->pid);
				(void)nod_bpf_reap_monitor_files(
					p, "restore-copy-failure", true);
				ret = -EFAULT;
				break;
			}
			if(p->active_ioctl_file != filp ||
			   stack.ioctl_fd != p->ioctl_fd ||
			   !nod_bpf_fd_matches_file(current->files,
						     stack.ioctl_fd, filp) ||
			   stack.pkey != p->stack.pkey) {
				pr_warn_ratelimited("nodrop_bpf: restore ioctl file identity mismatch pid=%d fd=%d expected=%d\n",
						    current->pid, stack.ioctl_fd,
						    stack.ioctl_fd);
				(void)nod_bpf_reap_monitor_files(
					p, "restore-file-mismatch", true);
				ret = -EBADF;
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
				(void)nod_bpf_reap_monitor_files(
					p, "restore-hash-mismatch", true);
				ret = -EINVAL;
				break;
			}
			if(stack.stack_start != p->stack.stack_start ||
			   stack.stack_end != p->stack.stack_end ||
			   stack.stack_addr != p->stack_addr ||
			   stack.stack_info_addr != p->stack_info_addr ||
			   stack.raw_output_fd != p->stack.raw_output_fd ||
			   stack.store_dir_fd != p->stack.store_dir_fd ||
			   stack.output_start_us != p->stack.output_start_us ||
			   stack.buffer != (char *)(unsigned long)p->buffer_mapping.addr ||
			   stack.buffer_info != (struct nod_buffer_info *)(unsigned long)
				p->buffer_info_mapping.addr ||
			   stack.fsbase == 0) {
				pr_warn_ratelimited(
					"nodrop_bpf: restore ioctl mapping identity mismatch pid=%d "
					"stack=%llx-%llx/%llx/%llx expected=%llx-%llx/%llx/%llx "
					"buffer=%llx expected=%lx info=%llx expected=%lx fsbase=%lx\n",
					current->pid,
					(unsigned long long)stack.stack_start,
					(unsigned long long)stack.stack_end,
					(unsigned long long)stack.stack_addr,
					(unsigned long long)stack.stack_info_addr,
					(unsigned long long)p->stack.stack_start,
					(unsigned long long)p->stack.stack_end,
					(unsigned long long)p->stack_addr,
					(unsigned long long)p->stack_info_addr,
					(unsigned long long)(unsigned long)stack.buffer,
					p->buffer_mapping.addr,
					(unsigned long long)(unsigned long)stack.buffer_info,
					p->buffer_info_mapping.addr,
					stack.fsbase);
				(void)nod_bpf_reap_monitor_files(
					p, "restore-mapping-mismatch", true);
				ret = -ESTALE;
				break;
			}
		p->stack.fsbase = stack.fsbase;
		p->stack.buffer = (char *)(unsigned long)p->buffer_mapping.addr;
		p->stack.buffer_info = (struct nod_buffer_info *)(unsigned long)
			p->buffer_info_mapping.addr;
		ret = p->ctx.available ? (long)p->ctx.regs.ax : 0;
		(void)nod_bpf_reap_monitor_files(p, "restore", true);
			p->stack.ioctl_fd = -1;
			nod_bpf_note_handoff_result(p);
			nod_bpf_complete_handoff(p);
		nod_restore_security(p);
		nod_restore_context(p, current_pt_regs());
		nod_proc_set_out(p);
		nod_bpf_monitor_ref_release(p);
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
	struct nod_user_mapping *mapping;
	void *backing;
	unsigned long pages;
	u64 cookie;
	bool raw_mapping = false;
	int ret;
	long length = vma->vm_end - vma->vm_start;
	unsigned long flags;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	if(!g_data_proc_accepting) {
		spin_unlock_irqrestore(&g_proc_table_lock, flags);
		return -ESHUTDOWN;
	}
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	if(!p || p->retired || p->pid != current->pid || p->mm != current->mm ||
	   p->status != NOD_IN) {
		return -ENODEV;
	}
	if(vma->vm_pgoff != 0) {
		return -EIO;
	}
	if(!(vma->vm_flags & VM_SHARED) || (vma->vm_flags & VM_EXEC)) {
		return -EINVAL;
	}
	if(p->active_ioctl_file != filp || p->ioctl_fd < 0 ||
	   !nod_bpf_fd_matches_file(current->files, p->ioctl_fd, filp)) {
		return -EBADF;
	}
	if(length == PAGE_SIZE) {
		mapping = &p->buffer_info_mapping;
		backing = p->buffer.info;
	} else if(length == BUFFER_SIZE) {
		if(vma->vm_flags & VM_WRITE) {
			return -EINVAL;
		}
		raw_mapping = true;
		mapping = &p->buffer_mapping;
		backing = p->buffer.buffer;
	} else {
		return -EIO;
	}
	if(mapping->registered || !backing) {
		return -EBUSY;
	}
	pages = (unsigned long)length >> PAGE_SHIFT;
	cookie = (u64)atomic64_fetch_add((s64)pages + 1,
					     &g_monitor_vma_cookie);
	if(cookie > ULONG_MAX || pages > ULONG_MAX - (unsigned long)cookie) {
		return -EOVERFLOW;
	}
	ret = remap_vmalloc_range(vma, backing, 0);
	if(ret) {
		return ret;
	}
	vm_flags_set(vma, VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP);
	vm_flags_clear(vma, VM_MAYEXEC);
	if(raw_mapping) {
		vm_flags_clear(vma, VM_MAYWRITE);
	}
	vma->vm_pgoff = (unsigned long)cookie;
	/* The non-owning token survives VMA splits/mremap but disappears when the
	 * target replaces the range.  No extra proc inode reference may outlive
	 * exit_mmap and block teardown of a private proc mount. */
	vma->vm_private_data = mapping;
	mapping->addr = vma->vm_start;
	mapping->len = (unsigned long)length;
	mapping->cookie_pgoff = (unsigned long)cookie;
	mapping->cookie_pages = pages;
	mapping->registered = true;
	return 0;
}

static int nod_bpf_proc_release(struct inode *inode, struct file *filp)
{
	struct nod_proc_info *p = filp->private_data;

	(void)inode;
	filp->private_data = NULL;
	if(p) {
		/* Binding owns an extra file reference, so release cannot be the path
		 * that breaks the p -> file -> private_data cycle.  Every valid close,
		 * mismatch and do_exit path must detach that owned reference first. */
		if(WARN_ON_ONCE(p->active_ioctl_file == filp)) {
			p->active_ioctl_file = NULL;
			p->ioctl_fd = -1;
		}
		nod_bpf_procinfo_put(p);
	}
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
	unsigned long flags;
	int rc;

	rc = nod_bpf_open_output_store();
	if(rc != 0) {
		runtime_set_last_error(rc);
		pr_err("nodrop_bpf: cannot open trusted output store %s (%d)\n",
		       STORE_PATH, rc);
		return rc;
	}
	rc = nod_bpf_prepare_proc_pool();
	if(rc != 0) {
		nod_bpf_close_output_store();
		runtime_set_last_error(rc);
		return rc;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	g_accept_new_monitors = true;
	WRITE_ONCE(g_recording, true);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return 0;
}

static int nod_bpf_stop(bool drain_timeout_is_progress)
{
	unsigned long flags;
	unsigned long queued_rc;
	long waited;

	/* The userspace owner detaches both raw tracepoint links before STOP.
	 * Link close removes the probes but does not wait for callbacks that already
	 * entered. Complete that grace period while commits are still admitted. */
	tracepoint_synchronize_unregister();

	spin_lock_irqsave(&g_proc_table_lock, flags);
	WRITE_ONCE(g_recording, false);
	spin_unlock_irqrestore(&g_proc_table_lock, flags);

	waited = wait_event_timeout(
		g_drain_waitq,
		atomic_read(&g_inflight_builders) == 0,
		msecs_to_jiffies(NOD_BPF_MAPPING_CLEANUP_TIMEOUT_MS));
	if(waited == 0 && atomic_read(&g_inflight_builders) != 0) {
		runtime_set_last_error(-ETIMEDOUT);
		return -ETIMEDOUT;
	}

	queued_rc = nod_proc_traverse(__proc_queue_stop_flush);
	if((long)queued_rc != 0) {
		runtime_set_last_error((int)(long)queued_rc);
		return (int)(long)queued_rc;
	}
	if(nod_bpf_current_work_must_resume()) {
		return -EINPROGRESS;
	}
	waited = wait_event_timeout(
		g_drain_waitq,
		nod_bpf_drain_complete(),
		msecs_to_jiffies(NOD_BPF_MAPPING_CLEANUP_TIMEOUT_MS));
	if(waited == 0 && !nod_bpf_drain_complete()) {
		/* A control-plane STOP is pollable: a sleeping owner may need an
		 * external event before its queued same-thread task work can run.
		 * Keep that bounded wait visible as progress without poisoning the
		 * runtime error state.  Teardown and unload callers remain strict. */
		if(drain_timeout_is_progress) {
			return -EINPROGRESS;
		}
		runtime_set_last_error(-ETIMEDOUT);
		return -ETIMEDOUT;
	}

	spin_lock_irqsave(&g_proc_table_lock, flags);
	g_accept_new_monitors = false;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	return 0;
}

int threadlet_stop(void)
{
	return nod_bpf_stop(false);
}

int threadlet_stop_recording_poll(void)
{
	return nod_bpf_stop(true);
}

int threadlet_quiesce(void)
{
	struct nod_proc_info *p;
	struct hlist_node *tmp;
	long drained;
	int bkt;

	if(threadlet_stop() != 0) {
		return -EBUSY;
	}
	if(threadlet_wait_active_monitors(
		   NOD_BPF_MAPPING_CLEANUP_TIMEOUT_MS) != 0) {
		/* threadlet_stop() has already disabled new monitors.  Existing
		 * per-proc fd references keep their files alive; the global trusted
		 * directory and credential references are no longer needed. */
		nod_bpf_close_output_store();
		return -EBUSY;
	}
	spin_lock(&g_proc_table_lock);
	hash_for_each_safe(g_proc_table, bkt, tmp, p, rcu) {
		p->retired = true;
		if(p->buffer.info &&
		   READ_ONCE(p->buffer.capture_generation) == g_lua_generation) {
			nod_bpf_lua_status_add_buffer(&g_lua_retired,
						  &p->buffer.info->lua);
		}
		nod_bpf_prepare_monitor_cleanup(p);
		hash_del(&p->rcu);
		call_rcu(&p->rcu_head, nod_bpf_free_procinfo_rcu);
	}
	spin_unlock(&g_proc_table_lock);
	rcu_barrier();
	if(g_monitor_cleanup_wq) {
		flush_workqueue(g_monitor_cleanup_wq);
	}
	drained = wait_event_timeout(
		g_procinfo_waitq,
		atomic_read(&g_procinfo_live) == 0,
		msecs_to_jiffies(NOD_BPF_MAPPING_CLEANUP_TIMEOUT_MS));
	if(drained == 0) {
		/* Timed-out procinfo objects intentionally retain their owned file and
		 * mapping references.  They must not also pin global store state after
		 * monitor admission has stopped. */
		nod_bpf_close_output_store();
		return -ETIMEDOUT;
	}
	nod_bpf_release_proc_pool();
	nod_bpf_close_output_store();
	return 0;
}

int threadlet_init(void)
{
	int rc;

	g_bpf_event_builder = alloc_percpu(struct nod_bpf_event_builder);
	if(!g_bpf_event_builder) {
		return -ENOMEM;
	}
	g_proc_cache = kmem_cache_create("nod_bpf_proc_info_cache",
					 sizeof(struct nod_proc_info), 0, 0, NULL);
	if(!g_proc_cache) {
		rc = -ENOMEM;
		goto free_builder;
	}
	g_monitor_cleanup_wq = alloc_workqueue("nod_bpf_monitor_cleanup",
						WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if(!g_monitor_cleanup_wq) {
		rc = -ENOMEM;
		goto destroy_cache;
	}
	g_nodrop_proc = proc_create(NOD_IOCTL_NAME, 0666, NULL, &g_nod_bpf_proc_ops);
	if(!g_nodrop_proc) {
		rc = -EFAULT;
		goto destroy_workqueue;
	}
	g_data_proc_accepting = true;
	return 0;

destroy_workqueue:
	destroy_workqueue(g_monitor_cleanup_wq);
	g_monitor_cleanup_wq = NULL;
destroy_cache:
	kmem_cache_destroy(g_proc_cache);
	g_proc_cache = NULL;
free_builder:
	free_percpu(g_bpf_event_builder);
	g_bpf_event_builder = NULL;
	return rc;
}

void threadlet_proc_destroy(void)
{
	struct proc_dir_entry *entry;
	unsigned long flags;

	spin_lock_irqsave(&g_proc_table_lock, flags);
	g_data_proc_accepting = false;
	entry = g_nodrop_proc;
	g_nodrop_proc = NULL;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	if(entry) {
		proc_remove(entry);
	}
}

void threadlet_destroy(void)
{
	unsigned long flags;
	bool procinfo_drained = true;
	int quiesce_rc;

	quiesce_rc = threadlet_quiesce();
	WRITE_ONCE(g_recording, false);
	/* Module teardown must not retain a mount or credential reference merely
	 * because a per-proc mapping cleanup timed out.  Stop admission first;
	 * remaining proc-owned file references are self-contained and deliberately
	 * retained with their procinfo backing. */
	spin_lock_irqsave(&g_proc_table_lock, flags);
	g_accept_new_monitors = false;
	spin_unlock_irqrestore(&g_proc_table_lock, flags);
	nod_bpf_close_output_store();
	WARN_ON_ONCE(atomic_read(&g_active_monitors) != 0);
	threadlet_proc_destroy();
	rcu_barrier();
	if(g_monitor_cleanup_wq) {
		flush_workqueue(g_monitor_cleanup_wq);
		procinfo_drained = wait_event_timeout(
			g_procinfo_waitq,
			atomic_read(&g_procinfo_live) == 0,
			msecs_to_jiffies(NOD_BPF_MAPPING_CLEANUP_TIMEOUT_MS)) != 0;
		if(!procinfo_drained || quiesce_rc != 0) {
			pr_err("nodrop_bpf: procinfo cleanup timed out live=%d; retaining backing and slab cache\n",
			       atomic_read(&g_procinfo_live));
		}
		flush_workqueue(g_monitor_cleanup_wq);
		destroy_workqueue(g_monitor_cleanup_wq);
		g_monitor_cleanup_wq = NULL;
	}
	if(g_proc_cache && procinfo_drained) {
		nod_bpf_release_proc_pool();
		kmem_cache_destroy(g_proc_cache);
		g_proc_cache = NULL;
	}
	if(g_bpf_event_builder) {
		if(WARN_ON_ONCE(atomic_read(&g_inflight_builders) != 0)) {
			pr_err("nodrop_bpf: retaining per-cpu builder backing with %d inflight builders\n",
			       atomic_read(&g_inflight_builders));
		} else {
			free_percpu(g_bpf_event_builder);
			g_bpf_event_builder = NULL;
		}
	}
}
