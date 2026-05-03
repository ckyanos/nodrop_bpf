#define _GNU_SOURCE

#include <errno.h>
#include <inttypes.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void pin_cpu(int cpu) {
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	(void)sched_setaffinity(0, sizeof(set), &set);
}

static uint64_t run_worker(int worker_id, int duration_sec) {
	const uint64_t end = now_ns() + (uint64_t)duration_sec * 1000000000ULL;
	uint64_t loops = 0;

	pin_cpu(worker_id);
	while (now_ns() < end) {
		(void)syscall(SYS_getpid);
		loops++;
	}
	return loops;
}

int main(int argc, char **argv) {
	int duration_sec = argc > 1 ? atoi(argv[1]) : 3;
	int workers = argc > 2 ? atoi(argv[2]) : 4;
	int pipes[256][2];
	pid_t pids[256];
	uint64_t total = 0;

	if (duration_sec < 1 || workers < 1 || workers > 256) {
		fprintf(stderr, "usage: %s [duration_sec>=1] [workers 1..256]\n", argv[0]);
		return 2;
	}

	for (int i = 0; i < workers; i++) {
		if (pipe(pipes[i]) != 0) {
			perror("pipe");
			return 1;
		}
		pids[i] = fork();
		if (pids[i] < 0) {
			perror("fork");
			return 1;
		}
		if (pids[i] == 0) {
			uint64_t loops;
			close(pipes[i][0]);
			loops = run_worker(i, duration_sec);
			if (write(pipes[i][1], &loops, sizeof(loops)) != sizeof(loops)) {
				_exit(1);
			}
			_exit(0);
		}
		close(pipes[i][1]);
	}

	for (int i = 0; i < workers; i++) {
		uint64_t loops = 0;
		int status = 0;
		ssize_t got = read(pipes[i][0], &loops, sizeof(loops));
		close(pipes[i][0]);
		waitpid(pids[i], &status, 0);
		if (got == sizeof(loops) && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
			total += loops;
		}
	}

	printf("storm_workers=%d\n", workers);
	printf("storm_duration_sec=%d\n", duration_sec);
	printf("storm_syscalls=%" PRIu64 "\n", total);
	printf("storm_syscalls_per_sec=%.2f\n", (double)total / (double)duration_sec);
	return 0;
}
