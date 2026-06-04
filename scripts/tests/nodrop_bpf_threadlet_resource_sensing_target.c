#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

static long elapsed_ms(const struct timespec *start)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (long)((now.tv_sec - start->tv_sec) * 1000L +
		      (now.tv_nsec - start->tv_nsec) / 1000000L);
}

static int write_loop(int fd, const void *buf, size_t len, long duration_ms)
{
	struct timespec start;
	ssize_t rc;

	clock_gettime(CLOCK_MONOTONIC, &start);
	while(elapsed_ms(&start) < duration_ms) {
		rc = write(fd, buf, len);
		if(rc < 0 && errno != EINTR) {
			return -1;
		}
	}
	return 0;
}

static int low_write_loop(int fd, const void *buf, size_t len, long duration_ms)
{
	struct timespec start;
	ssize_t rc;

	clock_gettime(CLOCK_MONOTONIC, &start);
	while(elapsed_ms(&start) < duration_ms) {
		rc = write(fd, buf, len);
		if(rc < 0 && errno != EINTR) {
			return -1;
		}
		usleep(50000);
	}
	return 0;
}

int main(int argc, char **argv)
{
	static char big[4096];
	const char tiny = 'x';
	const char *mode = argc > 1 ? argv[1] : "storm";
	int fd;

	(void)prctl(PR_SET_NAME, "ndcg_resource", 0, 0, 0);
	memset(big, 'R', sizeof(big));
	raise(SIGSTOP);

	fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(fd < 0) {
		perror("open /dev/null");
		return 1;
	}

	if(strcmp(mode, "storm") == 0) {
		if(write_loop(fd, &tiny, sizeof(tiny), 1600) != 0) {
			perror("storm write");
			return 1;
		}
		sleep(2);
	} else if(strcmp(mode, "storm_long") == 0) {
		if(write_loop(fd, &tiny, sizeof(tiny), 5000) != 0) {
			perror("storm_long write");
			return 1;
		}
		sleep(2);
	} else if(strcmp(mode, "cost") == 0) {
		if(write_loop(fd, big, sizeof(big), 1200) != 0) {
			perror("cost write");
			return 1;
		}
		sleep(2);
	} else if(strcmp(mode, "decay") == 0) {
		if(write_loop(fd, &tiny, sizeof(tiny), 1000) != 0) {
			perror("decay write");
			return 1;
		}
		sleep(4);
	} else if(strcmp(mode, "low") == 0) {
		if(low_write_loop(fd, &tiny, sizeof(tiny), 1800) != 0) {
			perror("low write");
			return 1;
		}
		sleep(2);
	} else if(strcmp(mode, "low_long") == 0) {
		if(low_write_loop(fd, &tiny, sizeof(tiny), 5000) != 0) {
			perror("low_long write");
			return 1;
		}
		sleep(2);
	} else if(strcmp(mode, "idle") == 0) {
		sleep(4);
	} else {
		fprintf(stderr, "unknown mode: %s\n", mode);
		return 2;
	}

	close(fd);
	return 0;
}
