#include <linux/module.h>
#include <linux/capability.h>
#include <linux/uaccess.h>
#include <linux/proc_fs.h>
#include <linux/kernel.h>
#include <linux/mutex.h>

#include "nodrop.h"

#define NODROP_BPF_IOCTL_NAME "nodrop_bpf"

static struct proc_dir_entry *g_proc_ent;
static DEFINE_MUTEX(g_lifecycle_lock);
static bool g_control_accepting;

static int nodrop_bpf_open(struct inode *inode, struct file *filp)
{
	int rc = 0;

	(void)inode;
	(void)filp;
	if(!capable(CAP_SYS_ADMIN)) {
		return -EPERM;
	}
	mutex_lock(&g_lifecycle_lock);
	if(!g_control_accepting) {
		rc = -ESHUTDOWN;
	}
	mutex_unlock(&g_lifecycle_lock);
	return rc;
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
	union {
		struct nodrop_bpf_enable_req req;
		struct nodrop_bpf_status status;
		struct nodrop_bpf_policy policy;
		struct nodrop_bpf_lua_status lua_status;
	} payload;
	int rc = 0;

	(void)filp;
	if(!capable(CAP_SYS_ADMIN)) {
		return -EPERM;
	}
	mutex_lock(&g_lifecycle_lock);
	if(!g_control_accepting) {
		rc = -ESHUTDOWN;
		goto out;
	}

	switch(cmd) {
	case NOD_IOCTL_NODROP_BPF_ENABLE:
		if(copy_from_user(&payload.req, (void __user *)arg, sizeof(payload.req))) {
			rc = -EFAULT;
			break;
		}
		rc = runtime_enable(&payload.req);
		if(rc == 0) {
			rc = trace_prepare_start();
			if(rc != 0) {
				runtime_disable();
			}
		}
		break;
	case NOD_IOCTL_NODROP_BPF_DISABLE:
		rc = threadlet_stop();
		if(rc != 0) {
			break;
		}
		rc = runtime_stop_recording();
		if(rc != 0) {
			break;
		}
		trace_flush_all();
		rc = threadlet_wait_active_monitors(5000);
		if(rc == 0) {
			rc = threadlet_quiesce();
		}
		if(rc == 0) {
			rc = trace_stop();
		}
		if(rc == 0) {
			rc = runtime_disable();
		}
		break;
	case NOD_IOCTL_NODROP_BPF_QUERY:
		rc = runtime_query(&payload.status);
		if(rc != 0) {
			break;
		}
		if(copy_to_user((void __user *)arg, &payload.status, sizeof(payload.status))) {
			rc = -EFAULT;
		}
		break;
	case NOD_IOCTL_NODROP_BPF_POLICY_QUERY:
		rc = runtime_query_policy(&payload.policy);
		if(rc != 0) {
			break;
		}
		if(copy_to_user((void __user *)arg, &payload.policy, sizeof(payload.policy))) {
			rc = -EFAULT;
		}
		break;
	case NOD_IOCTL_NODROP_BPF_LUA_QUERY:
		rc = runtime_query_lua(&payload.lua_status);
		if(rc != 0) {
			break;
		}
		if(copy_to_user((void __user *)arg, &payload.lua_status,
				sizeof(payload.lua_status))) {
			rc = -EFAULT;
		}
		break;
	case NOD_IOCTL_START_RECORDING:
		rc = trace_start();
		if(rc == 0) {
			rc = threadlet_start();
			if(rc == 0) {
				rc = threadlet_seed_current();
			}
			if(rc == 0) {
				rc = runtime_start_recording();
			}
			if(rc != 0) {
					(void)threadlet_stop();
				(void)trace_stop();
			}
		}
		break;
	case NOD_IOCTL_STOP_RECORDING:
		rc = threadlet_stop_recording_poll();
		if(rc == 0) {
			rc = runtime_stop_recording();
			if(rc == 0) {
				trace_flush_all();
			}
		}
		break;
	default:
		rc = -EINVAL;
		break;
	}

out:
	mutex_unlock(&g_lifecycle_lock);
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
	int rc = 0;

	mutex_lock(&g_lifecycle_lock);
	if(g_proc_ent) {
		rc = -EBUSY;
		goto out;
	}
	g_control_accepting = false;
	g_proc_ent = proc_create(NODROP_BPF_IOCTL_NAME, 0600, NULL,
				 &g_nodrop_bpf_fops);
	if(!g_proc_ent) {
		rc = -EFAULT;
		goto out;
	}
	g_control_accepting = true;
out:
	mutex_unlock(&g_lifecycle_lock);
	return rc;
}

void proc_destroy(void)
{
	struct proc_dir_entry *entry;

	/* Do not hold the lifecycle lock across proc_remove(): procfs rundown may
	 * wait for an open callback that is itself waiting for this lock. */
	mutex_lock(&g_lifecycle_lock);
	g_control_accepting = false;
	entry = g_proc_ent;
	g_proc_ent = NULL;
	mutex_unlock(&g_lifecycle_lock);

	if(entry) {
		proc_remove(entry);
	}
}
