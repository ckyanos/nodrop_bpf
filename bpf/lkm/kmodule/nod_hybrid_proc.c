#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/proc_fs.h>
#include <linux/kernel.h>

#include "ioctl.h"
#include "hybrid_abi.h"
#include "nod_hybrid_runtime.h"

#define NOD_HYBRID_IOCTL_NAME "nodrop_hybrid"

static struct proc_dir_entry *g_hybrid_ent;

static int nod_hybrid_open(struct inode *inode, struct file *filp)
{
	(void)inode;
	(void)filp;
	return 0;
}

static ssize_t nod_hybrid_read(struct file *filp, char __user *buf, size_t count, loff_t *off)
{
	static const char msg[] = "nodrop_hybrid\n";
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

static long nod_hybrid_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct nod_hybrid_enable_req req;
	struct nod_hybrid_status st;
	int rc = 0;

	(void)filp;

	switch(cmd) {
	case NOD_IOCTL_HYBRID_ENABLE:
		if(copy_from_user(&req, (void __user *)arg, sizeof(req))) {
			return -EFAULT;
		}
		rc = nod_hybrid_runtime_enable(&req);
		break;
	case NOD_IOCTL_HYBRID_DISABLE:
		rc = nod_hybrid_runtime_disable();
		break;
	case NOD_IOCTL_HYBRID_QUERY:
		rc = nod_hybrid_runtime_query(&st);
		if(rc != 0) {
			return rc;
		}
		if(copy_to_user((void __user *)arg, &st, sizeof(st))) {
			return -EFAULT;
		}
		break;
	case NOD_IOCTL_START_RECORDING:
	case NOD_IOCTL_STOP_RECORDING:
		/* Reserved for future hybrid data-plane lifecycle. */
		rc = 0;
		break;
	default:
		rc = -EINVAL;
		break;
	}

	return rc;
}

static int nod_hybrid_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	(void)filp;
	return 0;
}

static const struct proc_ops g_nod_hybrid_fops = {
	.proc_open = nod_hybrid_open,
	.proc_read = nod_hybrid_read,
	.proc_ioctl = nod_hybrid_ioctl,
	.proc_release = nod_hybrid_release,
};

int nod_hybrid_proc_init(void)
{
	g_hybrid_ent = proc_create(NOD_HYBRID_IOCTL_NAME, 0666, NULL, &g_nod_hybrid_fops);
	if(!g_hybrid_ent) {
		return -EFAULT;
	}
	return 0;
}

void nod_hybrid_proc_destroy(void)
{
	if(g_hybrid_ent) {
		proc_remove(g_hybrid_ent);
		g_hybrid_ent = NULL;
	}
}
