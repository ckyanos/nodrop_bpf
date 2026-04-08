// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpf/libbpf.h>

#include "monitor_compat.h"
#include "nodrop.skel.h"
#include "shared_defs.h"

static volatile sig_atomic_t g_stop;

struct nod_filter_config {
	uint32_t pid;
	uint32_t uid;
};

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if(level == LIBBPF_DEBUG) {
		return 0;
	}

	return vfprintf(stderr, format, args);
}

static void handle_signal(int signo)
{
	(void)signo;
	g_stop = 1;
}

static uint32_t parse_env_u32(const char *name, uint32_t fallback)
{
	const char *value = getenv(name);
	char *endptr = NULL;
	unsigned long parsed;

	if(!value || value[0] == '\0') {
		return fallback;
	}

	errno = 0;
	parsed = strtoul(value, &endptr, 10);
	if(errno != 0 || endptr == value || *endptr != '\0') {
		fprintf(stderr, "invalid %s value: %s\n", name, value);
		return fallback;
	}

	return (uint32_t)parsed;
}

static struct nod_filter_config resolve_filter_config(void)
{
	struct nod_filter_config config = {
		.pid = (uint32_t)getpid(),
		.uid = NOD_BPF_BOOTSTRAP_UID_UNSET,
	};

	config.pid = parse_env_u32("NODROP_TARGET_PID", config.pid);
	config.uid = parse_env_u32("NODROP_TARGET_UID", config.uid);
	return config;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	(void)ctx;
	return nod_monitor_compat_print_event(stdout, data, data_sz);
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [--live]\n"
		"  --live   load/attach eBPF and start ringbuf consumer\n"
		"\n"
		"Safe default: without --live, this tool does not touch kernel eBPF state.\n",
		prog);
}

int main(int argc, char **argv)
{
	struct ring_buffer *rb = NULL;
	struct nodrop_bpf *skel = NULL;
	struct nod_filter_config filter;
	bool live = false;
	int err;

	if(argc > 1) {
		if(strcmp(argv[1], "--live") == 0) {
			live = true;
		} else if(strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
			print_usage(argv[0]);
			return 0;
		} else {
			print_usage(argv[0]);
			return 2;
		}
	}

	if(!live) {
		print_usage(argv[0]);
		fprintf(stderr, "No action taken.\n");
		return 0;
	}

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	skel = nodrop_bpf__open();
	if(!skel) {
		fprintf(stderr, "failed to open nodrop skeleton\n");
		return 1;
	}

	filter = resolve_filter_config();
	skel->rodata->target_pid = filter.pid;
	skel->rodata->target_uid = filter.uid;

	err = nodrop_bpf__load(skel);
	if(err) {
		fprintf(stderr, "failed to load nodrop skeleton: %d\n", err);
		goto cleanup;
	}

	err = nodrop_bpf__attach(skel);
	if(err) {
		fprintf(stderr, "failed to attach nodrop skeleton: %d\n", err);
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if(!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer: %d\n", err);
		goto cleanup;
	}

	printf("nodrop eBPF framework running, pid filter=%u uid filter=%u\n", filter.pid, filter.uid);
	while(!g_stop) {
		err = ring_buffer__poll(rb, 250);
		if(err == -EINTR) {
			err = 0;
			break;
		}
		if(err < 0) {
			fprintf(stderr, "ring buffer poll failed: %d\n", err);
			break;
		}
	}

cleanup:
	ring_buffer__free(rb);
	nodrop_bpf__destroy(skel);
	return err < 0 ? -err : 0;
}
