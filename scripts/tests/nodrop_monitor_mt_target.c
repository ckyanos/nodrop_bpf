// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define NODROP_PKEY_SLOTS 16U

struct worker_args {
	int cpu;
	int sink_fd;
	unsigned int writes;
	pthread_barrier_t *start;
	pthread_barrier_t *finish;
	atomic_int *failed;
	pid_t tid;
	int observed_cpu;
};

static int parse_positive_u32(const char *name, const char *value,
			      unsigned int *result)
{
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(value, &end, 10);
	if(errno != 0 || end == value || *end != '\0' || parsed == 0 ||
	   parsed > UINT_MAX) {
		fprintf(stderr, "invalid %s: %s\n", name, value);
		return -1;
	}
	*result = (unsigned int)parsed;
	return 0;
}

static int select_two_cpus(int *cpu_a, int *cpu_b)
{
	cpu_set_t allowed;
	int found = 0;

	if(sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
		perror("sched_getaffinity");
		return -1;
	}
	for(int cpu = 0; cpu < CPU_SETSIZE && found < 2; ++cpu) {
		if(!CPU_ISSET(cpu, &allowed)) {
			continue;
		}
		if(found == 0) {
			*cpu_a = cpu;
		} else {
			*cpu_b = cpu;
		}
		found++;
	}
	if(found != 2) {
		fprintf(stderr, "monitor multi-thread regression requires two allowed CPUs\n");
		return -1;
	}
	return 0;
}

static void wait_barrier(pthread_barrier_t *barrier, atomic_int *failed)
{
	int rc = pthread_barrier_wait(barrier);

	if(rc != 0 && rc != PTHREAD_BARRIER_SERIAL_THREAD) {
		atomic_store_explicit(failed, 1, memory_order_release);
	}
}

static void *worker_main(void *opaque)
{
	struct worker_args *args = opaque;
	cpu_set_t cpus;
	const char byte = 'm';

	args->tid = (pid_t)syscall(SYS_gettid);
	CPU_ZERO(&cpus);
	CPU_SET(args->cpu, &cpus);
	if(pthread_setaffinity_np(pthread_self(), sizeof(cpus), &cpus) != 0) {
		atomic_store_explicit(args->failed, 1, memory_order_release);
	}
	args->observed_cpu = sched_getcpu();
	if(args->observed_cpu != args->cpu) {
		atomic_store_explicit(args->failed, 1, memory_order_release);
	}

	wait_barrier(args->start, args->failed);
	if(!atomic_load_explicit(args->failed, memory_order_acquire)) {
		for(unsigned int i = 0; i < args->writes; ++i) {
			if(write(args->sink_fd, &byte, sizeof(byte)) != sizeof(byte)) {
				atomic_store_explicit(args->failed, 1,
						      memory_order_release);
				break;
			}
		}
	}
	wait_barrier(args->finish, args->failed);
	return NULL;
}

static void usage(const char *program)
{
	fprintf(stderr, "Usage: %s [--rounds N] [--writes N]\n", program);
}

static int run_single_worker(unsigned int churn_index, int cpu, int sink_fd,
			     unsigned int writes, pid_t *tid)
{
	pthread_barrier_t start;
	pthread_barrier_t finish;
	pthread_t worker;
	atomic_int failed = ATOMIC_VAR_INIT(0);
	struct worker_args args = {
		.cpu = cpu,
		.sink_fd = sink_fd,
		.writes = writes,
		.start = &start,
		.finish = &finish,
		.failed = &failed,
		.tid = -1,
		.observed_cpu = -1,
	};
	int result = -1;

	if(pthread_barrier_init(&start, NULL, 1) != 0) {
		fprintf(stderr, "pthread_barrier_init churn start failed\n");
		return -1;
	}
	if(pthread_barrier_init(&finish, NULL, 1) != 0) {
		fprintf(stderr, "pthread_barrier_init churn finish failed\n");
		pthread_barrier_destroy(&start);
		return -1;
	}
	if(pthread_create(&worker, NULL, worker_main, &args) != 0) {
		fprintf(stderr, "pthread_create churn worker failed\n");
		goto out;
	}
	if(pthread_join(worker, NULL) != 0) {
		fprintf(stderr, "pthread_join churn worker failed\n");
		goto out;
	}
	if(atomic_load_explicit(&failed, memory_order_acquire)) {
		fprintf(stderr, "churn worker %u failed\n", churn_index);
		goto out;
	}
	*tid = args.tid;
	printf("churn=%u tid=%ld cpu=%d writes=%u\n", churn_index,
	       (long)args.tid, args.observed_cpu, writes);
	fflush(stdout);
	result = 0;

out:
	pthread_barrier_destroy(&finish);
	pthread_barrier_destroy(&start);
	return result;
}

int main(int argc, char **argv)
{
	unsigned int rounds = 8;
	unsigned int writes = 128;
	unsigned int paired_worker_threads;
	unsigned int churn_worker_threads;
	unsigned int worker_threads;
	int cpu_a = -1;
	int cpu_b = -1;
	int sink_fd = -1;
	int result = 1;

	for(int i = 1; i < argc; ++i) {
		if(strcmp(argv[i], "--rounds") == 0 && i + 1 < argc) {
			if(parse_positive_u32("--rounds", argv[++i], &rounds) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--writes") == 0 && i + 1 < argc) {
			if(parse_positive_u32("--writes", argv[++i], &writes) != 0) {
				return 2;
			}
		} else if(strcmp(argv[i], "--help") == 0 ||
			  strcmp(argv[i], "-h") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			usage(argv[0]);
			return 2;
		}
	}

	if(select_two_cpus(&cpu_a, &cpu_b) != 0) {
		return 1;
	}
	if(rounds > UINT_MAX / 2U) {
		fprintf(stderr, "--rounds is too large\n");
		return 2;
	}
	paired_worker_threads = rounds * 2U;
	churn_worker_threads = paired_worker_threads > NODROP_PKEY_SLOTS ?
		0U : NODROP_PKEY_SLOTS + 1U - paired_worker_threads;
	worker_threads = paired_worker_threads + churn_worker_threads;
	printf("ready pid=%ld cpu_a=%d cpu_b=%d rounds=%u writes=%u "
	       "pkey_slots=%u worker_threads=%u\n",
	       (long)getpid(), cpu_a, cpu_b, rounds, writes,
	       NODROP_PKEY_SLOTS, worker_threads);
	fflush(stdout);
	raise(SIGSTOP);

	sink_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(sink_fd < 0) {
		perror("open /dev/null");
		return 1;
	}
	for(unsigned int round = 1; round <= rounds; ++round) {
		pthread_barrier_t start;
		pthread_barrier_t finish;
		pthread_t workers[2];
		atomic_int failed = ATOMIC_VAR_INIT(0);
		struct worker_args args[2] = {
			{
				.cpu = cpu_a,
				.sink_fd = sink_fd,
				.writes = writes,
				.start = &start,
				.finish = &finish,
				.failed = &failed,
				.tid = -1,
				.observed_cpu = -1,
			},
			{
				.cpu = cpu_b,
				.sink_fd = sink_fd,
				.writes = writes,
				.start = &start,
				.finish = &finish,
				.failed = &failed,
				.tid = -1,
				.observed_cpu = -1,
			},
		};

		if(pthread_barrier_init(&start, NULL, 2) != 0 ||
		   pthread_barrier_init(&finish, NULL, 2) != 0) {
			fprintf(stderr, "pthread_barrier_init failed\n");
			goto out;
		}
		if(pthread_create(&workers[0], NULL, worker_main, &args[0]) != 0) {
			fprintf(stderr, "pthread_create worker 0 failed\n");
			pthread_barrier_destroy(&finish);
			pthread_barrier_destroy(&start);
			goto out;
		}
		if(pthread_create(&workers[1], NULL, worker_main, &args[1]) != 0) {
			fprintf(stderr, "pthread_create worker 1 failed\n");
			pthread_cancel(workers[0]);
			pthread_join(workers[0], NULL);
			pthread_barrier_destroy(&finish);
			pthread_barrier_destroy(&start);
			goto out;
		}
		if(pthread_join(workers[0], NULL) != 0 ||
		   pthread_join(workers[1], NULL) != 0) {
			fprintf(stderr, "pthread_join failed\n");
			pthread_barrier_destroy(&finish);
			pthread_barrier_destroy(&start);
			goto out;
		}
		pthread_barrier_destroy(&finish);
		pthread_barrier_destroy(&start);
		if(atomic_load_explicit(&failed, memory_order_acquire)) {
			fprintf(stderr, "worker failed in round %u\n", round);
			goto out;
		}
		printf("round=%u tid_a=%ld cpu_a=%d tid_b=%ld cpu_b=%d writes=%u\n",
		       round, (long)args[0].tid, args[0].observed_cpu,
		       (long)args[1].tid, args[1].observed_cpu, writes);
		fflush(stdout);
	}
	for(unsigned int churn = 1; churn <= churn_worker_threads; ++churn) {
		pid_t tid = -1;
		int cpu = churn % 2U ? cpu_a : cpu_b;

		if(run_single_worker(churn, cpu, sink_fd, writes, &tid) != 0 ||
		   tid <= 0) {
			goto out;
		}
	}

	printf("complete rounds=%u paired_worker_threads=%u "
	       "churn_worker_threads=%u worker_threads=%u "
	       "writes_per_thread=%u pkey_slots=%u\n",
	       rounds, paired_worker_threads, churn_worker_threads,
	       worker_threads, writes, NODROP_PKEY_SLOTS);
	fflush(stdout);
	raise(SIGSTOP);
	result = 0;

out:
	close(sink_fd);
	return result;
}
