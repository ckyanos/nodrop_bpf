#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

static unsigned long long now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000000000ULL +
	       (unsigned long long)ts.tv_nsec;
}

static unsigned long parse_ulong(const char *name, const char *value)
{
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(value, &end, 10);
	if(errno != 0 || end == value || *end != '\0') {
		fprintf(stderr, "invalid %s: %s\n", name, value);
		exit(2);
	}
	return parsed;
}

int main(int argc, char **argv)
{
	const char byte = 'o';
	unsigned long iterations;
	unsigned long pause_us;
	unsigned long long started;
	unsigned long long elapsed;
	int fd;

	if(argc != 3) {
		fprintf(stderr, "usage: %s ITERATIONS PAUSE_US\n", argv[0]);
		return 2;
	}
	iterations = parse_ulong("iterations", argv[1]);
	pause_us = parse_ulong("pause_us", argv[2]);

	(void)prctl(PR_SET_NAME, "ndoh_resource", 0, 0, 0);
	raise(SIGSTOP);

	fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(fd < 0) {
		perror("open /dev/null");
		return 1;
	}

	started = now_ns();
	for(unsigned long i = 0; i < iterations; ++i) {
		if(write(fd, &byte, sizeof(byte)) < 0 && errno != EINTR) {
			perror("write /dev/null");
			close(fd);
			return 1;
		}
		if(pause_us != 0) {
			usleep((useconds_t)pause_us);
		}
	}
	elapsed = now_ns() - started;
	close(fd);

	printf("elapsed_ns=%llu iterations=%lu pause_us=%lu\n",
	       elapsed,
	       iterations,
	       pause_us);
	return 0;
}
