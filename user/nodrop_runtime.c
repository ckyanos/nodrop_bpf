#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "../include/ioctl.h"
#include "../include/nodrop_bpf/nodrop_bpf_abi.h"
#include "../include/nodrop_bpf/threadlet_abi.h"
#include "nodrop_runtime.h"

static int g_hybrid_ctl_fd = -1;

int enable_nodrop_bpf_threadlet_runtime(const struct nod_runtime_config *runtime,
					const struct nod_filter_config *filter)
{
	struct nodrop_bpf_enable_req req = {};
	int fd;

	if(!runtime || !filter) {
		return -EINVAL;
	}

	fd = open(runtime->nodrop_bpf_ioctl_path, O_RDWR);
	if(fd < 0) {
		fprintf(stderr,
			"failed to open nodrop_bpf control path %s: %s\n",
			runtime->nodrop_bpf_ioctl_path,
			strerror(errno));
		return -errno;
	}

	req.mode = filter->comm[0] != '\0' ? NODROP_BPF_MODE_COMM :
		   (filter->pid == NOD_BPF_BOOTSTRAP_PID_UNSET ? NODROP_BPF_MODE_GLOBAL
							       : NODROP_BPF_MODE_TARGETED);
	req.target_pid = filter->pid == NOD_BPF_BOOTSTRAP_PID_UNSET ? 0 : filter->pid;
	snprintf(req.target_comm, sizeof(req.target_comm), "%s", filter->comm);
	req.ring_size_mb = runtime->thread_ring_size_mb;
	req.max_channels = runtime->isolation_channels ? runtime->isolation_channels : 1;
	req.threadlet_mode = NODROP_BPF_THREADLET_MODE_FULL;
	req.nodrop_bpf_threadlet_enable = 1;
	req.flags = NODROP_BPF_FLAG_THREADLET_FULL | NODROP_BPF_FLAG_NO_FALLBACK |
		    NODROP_BPF_FLAG_NO_DUAL_WRITE;
	snprintf(req.bpffs_dir, sizeof(req.bpffs_dir), "%s", "/sys/fs/bpf/nodrop_bpf");

	if(ioctl(fd, NOD_IOCTL_NODROP_BPF_ENABLE, &req) != 0) {
		int saved = errno;
		fprintf(stderr, "failed to enable nodrop_bpf runtime: %s\n", strerror(saved));
		close(fd);
		return -saved;
	}
	g_hybrid_ctl_fd = fd;
	return 0;
}

int start_nodrop_bpf_threadlet_recording(void)
{
	if(g_hybrid_ctl_fd < 0) {
		return -EINVAL;
	}
	if(ioctl(g_hybrid_ctl_fd, NOD_IOCTL_START_RECORDING) != 0) {
		int saved = errno;
		fprintf(stderr, "failed to start nodrop_bpf recording: %s\n", strerror(saved));
		return -saved;
	}
	return 0;
}

void stop_nodrop_bpf_threadlet_runtime(void)
{
	if(g_hybrid_ctl_fd < 0) {
		return;
	}
	(void)ioctl(g_hybrid_ctl_fd, NOD_IOCTL_STOP_RECORDING);
	(void)ioctl(g_hybrid_ctl_fd, NOD_IOCTL_NODROP_BPF_DISABLE);
	close(g_hybrid_ctl_fd);
	g_hybrid_ctl_fd = -1;
}
