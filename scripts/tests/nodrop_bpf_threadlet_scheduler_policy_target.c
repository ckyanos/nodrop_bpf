#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define BURNER_COUNT 4

struct worker_arg {
	const char *name;
	bool burner;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static bool g_go;
static volatile bool g_stop;
static int g_ready;
static FILE *g_tid_file;

static long elapsed_ms(const struct timespec *start)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (long)((now.tv_sec - start->tv_sec) * 1000L +
		      (now.tv_nsec - start->tv_nsec) / 1000000L);
}

static void set_one_allowed_cpu(void)
{
	cpu_set_t allowed;
	cpu_set_t one;
	int cpu = -1;

	if(sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
		return;
	}
	for(int i = 0; i < CPU_SETSIZE; ++i) {
		if(CPU_ISSET(i, &allowed)) {
			cpu = i;
			break;
		}
	}
	if(cpu < 0) {
		return;
	}
	CPU_ZERO(&one);
	CPU_SET(cpu, &one);
	(void)sched_setaffinity(0, sizeof(one), &one);
}

static void publish_and_wait(const struct worker_arg *arg)
{
	long tid = syscall(SYS_gettid);

	pthread_mutex_lock(&g_lock);
	fprintf(g_tid_file, "%s %ld\n", arg->name, tid);
	fflush(g_tid_file);
	g_ready++;
	pthread_cond_broadcast(&g_cond);
	while(!g_go) {
		pthread_cond_wait(&g_cond, &g_lock);
	}
	pthread_mutex_unlock(&g_lock);
}

static void *worker_main(void *opaque)
{
	const char byte = 's';
	struct worker_arg *arg = opaque;
	struct timespec start;
	int fd;

	publish_and_wait(arg);
	clock_gettime(CLOCK_MONOTONIC, &start);
	if(arg->burner) {
		while(!g_stop && elapsed_ms(&start) < 2200) {
			for(unsigned int i = 0; i < 100000U; ++i) {
				asm volatile("" ::: "memory");
			}
		}
		return NULL;
	}

	fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(fd < 0) {
		perror("open /dev/null");
		g_stop = true;
		return (void *)1;
	}
	while(elapsed_ms(&start) < 1800) {
		if(write(fd, &byte, sizeof(byte)) < 0 && errno != EINTR) {
			perror("write /dev/null");
			close(fd);
			g_stop = true;
			return (void *)1;
		}
		usleep(5000);
	}
	close(fd);
	g_stop = true;
	return NULL;
}

int main(int argc, char **argv)
{
	struct worker_arg args[BURNER_COUNT + 1] = {
		{ "sched", false },
		{ "burn0", true },
		{ "burn1", true },
		{ "burn2", true },
		{ "burn3", true },
	};
	pthread_t threads[BURNER_COUNT + 1];
	const char *tid_path;
	int rc = 0;

	if(argc != 2) {
		fprintf(stderr, "usage: %s TID_FILE\n", argv[0]);
		return 2;
	}
	tid_path = argv[1];
	set_one_allowed_cpu();

	g_tid_file = fopen(tid_path, "w");
	if(!g_tid_file) {
		perror("open tid file");
		return 1;
	}

	for(size_t i = 0; i < sizeof(threads) / sizeof(threads[0]); ++i) {
		if(pthread_create(&threads[i], NULL, worker_main, &args[i]) != 0) {
			perror("pthread_create");
			return 1;
		}
	}

	pthread_mutex_lock(&g_lock);
	while(g_ready < (int)(sizeof(threads) / sizeof(threads[0]))) {
		pthread_cond_wait(&g_cond, &g_lock);
	}
	fflush(g_tid_file);
	pthread_mutex_unlock(&g_lock);

	raise(SIGSTOP);

	pthread_mutex_lock(&g_lock);
	g_go = true;
	pthread_cond_broadcast(&g_cond);
	pthread_mutex_unlock(&g_lock);

	for(size_t i = 0; i < sizeof(threads) / sizeof(threads[0]); ++i) {
		void *ret = NULL;

		if(pthread_join(threads[i], &ret) != 0 || ret != NULL) {
			rc = 1;
		}
	}
	fclose(g_tid_file);
	return rc;
}
