// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "coop_self_consume.h"

static volatile sig_atomic_t g_stop = 0;

struct demo_worker_ctx {
	const char *pin_path;
	unsigned int duration_sec;
	enum nod_monitor_output_format format;
};

static void handle_signal(int signo)
{
	(void)signo;
	g_stop = 1;
}

static int parse_u32(const char *s, unsigned int *out)
{
	char *end = NULL;
	unsigned long val;

	errno = 0;
	val = strtoul(s, &end, 10);
	if(errno != 0 || end == s || *end != '\0') {
		return -1;
	}
	*out = (unsigned int)val;
	return 0;
}

static void generate_sample_syscalls(void)
{
	int fd = open("/dev/null", O_RDONLY);
	char ch = 0;
	ssize_t rc;

	if(fd >= 0) {
		rc = read(fd, &ch, 0);
		(void)rc;
		(void)close(fd);
	}
	(void)syscall(SYS_getpid);
}

static void *worker_main(void *arg)
{
	struct demo_worker_ctx *ctx = arg;
	struct nod_coop_consumer consumer = {};
	time_t end_at = time(NULL) + (time_t)ctx->duration_sec;

	while(!g_stop) {
		if(nod_coop_consumer_open(&consumer, ctx->pin_path, stdout, ctx->format) == 0) {
			break;
		}
		if(errno != ENOENT) {
			fprintf(stderr,
				"tid=%u waiting for pin path %s (errno=%d)\n",
				(unsigned int)syscall(SYS_gettid),
				ctx->pin_path,
				errno);
		}
		usleep(100000);
		if(time(NULL) >= end_at) {
			return NULL;
		}
	}

	while(!g_stop && time(NULL) < end_at) {
		generate_sample_syscalls();
		if(nod_coop_consumer_poll(&consumer, 20) < 0 && errno != EINTR) {
			break;
		}
	}

	nod_coop_consumer_close(&consumer);
	return NULL;
}

int main(int argc, char **argv)
{
	unsigned int workers = 4;
	unsigned int duration_sec = 6;
	const char *pin_path = "/sys/fs/bpf/nodrop_thread_rings";
	enum nod_monitor_output_format format = NOD_MONITOR_FMT_TEXT;
	pthread_t *threads = NULL;
	struct demo_worker_ctx ctx = {};

	for(int i = 1; i < argc; ++i) {
		if(strcmp(argv[i], "--workers") == 0) {
			if(i + 1 >= argc || parse_u32(argv[++i], &workers) != 0 || workers == 0) {
				fprintf(stderr, "invalid --workers\n");
				return 2;
			}
		} else if(strcmp(argv[i], "--duration-sec") == 0) {
			if(i + 1 >= argc || parse_u32(argv[++i], &duration_sec) != 0 || duration_sec == 0) {
				fprintf(stderr, "invalid --duration-sec\n");
				return 2;
			}
		} else if(strcmp(argv[i], "--pin-path") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --pin-path\n");
				return 2;
			}
			pin_path = argv[++i];
		} else if(strcmp(argv[i], "--format") == 0) {
			if(i + 1 >= argc) {
				fprintf(stderr, "missing value for --format\n");
				return 2;
			}
			++i;
			if(strcmp(argv[i], "text") == 0) {
				format = NOD_MONITOR_FMT_TEXT;
			} else if(strcmp(argv[i], "jsonl") == 0) {
				format = NOD_MONITOR_FMT_JSONL;
			} else {
				fprintf(stderr, "invalid --format, expected text|jsonl\n");
				return 2;
			}
		} else if(strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			fprintf(stderr,
				"Usage: %s [--workers N] [--duration-sec N] [--pin-path PATH] [--format text|jsonl]\n",
				argv[0]);
			return 0;
		} else {
			fprintf(stderr, "unknown argument: %s\n", argv[i]);
			return 2;
		}
	}

	signal(SIGINT, handle_signal);
	signal(SIGTERM, handle_signal);

	ctx.pin_path = pin_path;
	ctx.duration_sec = duration_sec;
	ctx.format = format;

	threads = calloc(workers, sizeof(*threads));
	if(!threads) {
		return 1;
	}

	printf("coop_self_consume_demo start pid=%u workers=%u duration=%u pin=%s\n",
	       (unsigned int)getpid(),
	       workers,
	       duration_sec,
	       pin_path);

	for(unsigned int i = 0; i < workers; ++i) {
		if(pthread_create(&threads[i], NULL, worker_main, &ctx) != 0) {
			g_stop = 1;
			workers = i;
			break;
		}
	}
	for(unsigned int i = 0; i < workers; ++i) {
		(void)pthread_join(threads[i], NULL);
	}

	free(threads);
	printf("coop_self_consume_demo done pid=%u\n", (unsigned int)getpid());
	return 0;
}
