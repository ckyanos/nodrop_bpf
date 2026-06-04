#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/proc_fs.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

#include "nodrop.h"

#define NODROP_BPF_IOCTL_NAME "nodrop_bpf"

static struct proc_dir_entry *g_proc_ent;

static int nodrop_bpf_open(struct inode *inode, struct file *filp)
{
	(void)inode;
	(void)filp;
	return 0;
}

static ssize_t nodrop_bpf_read(struct file *filp, char __user *buf, size_t count, loff_t *off)
{
	static const char msg[] = "nodrop_bpf\n";
	size_t len = sizeof(msg) - 1;

	(void)filp;
	if(*off > 0 || count < len) {
		return 0;
	}
	if(copy_to_user(buf, msg, len)) {
		return -EFAULT;
	}
	*off = (loff_t)len;
	return (ssize_t)len;
}

static long nodrop_bpf_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct nodrop_bpf_enable_req req;
	struct nodrop_bpf_resource_snapshot_entry *snapshot_entries = NULL;
	struct nodrop_bpf_resource_snapshot_req snapshot_req;
	struct nodrop_bpf_status st;
	int rc = 0;

	(void)filp;

	switch(cmd) {
	case NOD_IOCTL_NODROP_BPF_ENABLE:
		if(copy_from_user(&req, (void __user *)arg, sizeof(req))) {
			return -EFAULT;
		}
		rc = runtime_enable(&req);
		if(rc == 0) {
			rc = trace_prepare_start();
			if(rc != 0) {
				runtime_disable();
			}
		}
		break;
	case NOD_IOCTL_NODROP_BPF_DISABLE:
		rc = runtime_disable();
		break;
	case NOD_IOCTL_NODROP_BPF_QUERY:
		rc = runtime_query(&st);
		if(rc != 0) {
			return rc;
		}
		if(copy_to_user((void __user *)arg, &st, sizeof(st))) {
			return -EFAULT;
		}
		break;
	case NOD_IOCTL_NODROP_BPF_RESOURCE_SNAPSHOT:
		if(copy_from_user(&snapshot_req, (void __user *)arg, sizeof(snapshot_req))) {
			return -EFAULT;
		}
		if(snapshot_req.version != NODROP_BPF_RESOURCE_SNAPSHOT_VERSION ||
		   snapshot_req.entry_size != sizeof(*snapshot_entries)) {
			return -EINVAL;
		}
		if(snapshot_req.max_entries > NODROP_BPF_RESOURCE_SNAPSHOT_MAX) {
			return -E2BIG;
		}
		if(snapshot_req.max_entries != 0) {
			if(snapshot_req.entries_ptr == 0) {
				return -EINVAL;
			}
			snapshot_entries = kvcalloc(snapshot_req.max_entries,
						    sizeof(*snapshot_entries),
						    GFP_KERNEL);
			if(!snapshot_entries) {
				return -ENOMEM;
			}
		}
		rc = threadlet_resource_snapshot(snapshot_entries,
						 snapshot_req.max_entries,
						 snapshot_req.filter_tgid,
						 snapshot_req.filter_tid,
						 &snapshot_req.count,
						 &snapshot_req.total,
						 &snapshot_req.flags);
		if(rc != 0) {
			kvfree(snapshot_entries);
			return rc;
		}
		runtime_fill_resource_snapshot(&snapshot_req);
		if(snapshot_req.count != 0 &&
		   copy_to_user((void __user *)(unsigned long)snapshot_req.entries_ptr,
				snapshot_entries,
				sizeof(*snapshot_entries) * snapshot_req.count)) {
			kvfree(snapshot_entries);
			return -EFAULT;
		}
		kvfree(snapshot_entries);
		if(copy_to_user((void __user *)arg, &snapshot_req, sizeof(snapshot_req))) {
			return -EFAULT;
		}
		break;
	case NOD_IOCTL_START_RECORDING:
		rc = trace_start();
		if(rc == 0) {
			threadlet_start();
			rc = threadlet_seed_current();
			if(rc == 0) {
				rc = runtime_start_recording();
			}
			if(rc != 0) {
				threadlet_stop();
				trace_stop();
			}
		}
		break;
	case NOD_IOCTL_STOP_RECORDING:
		threadlet_stop();
		runtime_stop_recording();
		trace_flush_all();
		rc = 0;
		break;
	default:
		rc = -EINVAL;
		break;
	}

	return rc;
}

static int nodrop_bpf_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	(void)filp;
	return 0;
}

static const struct proc_ops g_nodrop_bpf_fops = {
	.proc_open = nodrop_bpf_open,
	.proc_read = nodrop_bpf_read,
	.proc_ioctl = nodrop_bpf_ioctl,
	.proc_release = nodrop_bpf_release,
};

int proc_init(void)
{
	g_proc_ent = proc_create(NODROP_BPF_IOCTL_NAME, 0666, NULL, &g_nodrop_bpf_fops);
	if(!g_proc_ent) {
		return -EFAULT;
	}
	return 0;
}

void proc_destroy(void)
{
	if(g_proc_ent) {
		proc_remove(g_proc_ent);
		g_proc_ent = NULL;
	}
}
