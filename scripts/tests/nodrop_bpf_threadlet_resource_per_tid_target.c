#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum worker_role {
	ROLE_HIGH = 0,
	ROLE_LOW,
	ROLE_COST,
	ROLE_IDLE,
	ROLE_COUNT,
};

struct worker_arg {
	enum worker_role role;
	const char *name;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static int g_ready;
static bool g_go;
static FILE *g_tid_file;

static long elapsed_ms(const struct timespec *start)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (long)((now.tv_sec - start->tv_sec) * 1000L +
		      (now.tv_nsec - start->tv_nsec) / 1000000L);
}

static int write_loop(int fd, const void *buf, size_t len, long duration_ms, long pause_us)
{
	struct timespec start;
	ssize_t rc;

	clock_gettime(CLOCK_MONOTONIC, &start);
	while(elapsed_ms(&start) < duration_ms) {
		rc = write(fd, buf, len);
		if(rc < 0 && errno != EINTR) {
			return -1;
		}
		if(pause_us > 0) {
			usleep((useconds_t)pause_us);
		}
	}
	return 0;
}

static void publish_tid(const struct worker_arg *arg)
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
	static char big[4096];
	const char tiny = 'x';
	struct worker_arg *arg = opaque;
	int fd;

	memset(big, 'T', sizeof(big));
	publish_tid(arg);

	fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(fd < 0) {
		perror("open /dev/null");
		return (void *)1;
	}

	switch(arg->role) {
	case ROLE_HIGH:
		if(write_loop(fd, &tiny, sizeof(tiny), 1600, 0) != 0) {
			perror("high write");
			close(fd);
			return (void *)1;
		}
		break;
	case ROLE_LOW:
		if(write_loop(fd, &tiny, sizeof(tiny), 1800, 50000) != 0) {
			perror("low write");
			close(fd);
			return (void *)1;
		}
		break;
	case ROLE_COST:
		if(write_loop(fd, big, sizeof(big), 1200, 0) != 0) {
			perror("cost write");
			close(fd);
			return (void *)1;
		}
		break;
	case ROLE_IDLE:
		sleep(2);
		break;
	default:
		close(fd);
		return (void *)1;
	}

	close(fd);
	return NULL;
}

int main(int argc, char **argv)
{
	struct worker_arg args[ROLE_COUNT] = {
		{ ROLE_HIGH, "high" },
		{ ROLE_LOW, "low" },
		{ ROLE_COST, "cost" },
		{ ROLE_IDLE, "idle" },
	};
	pthread_t threads[ROLE_COUNT];
	const char *tid_path;
	int rc = 0;

	if(argc != 2) {
		fprintf(stderr, "usage: %s TID_FILE\n", argv[0]);
		return 2;
	}
	tid_path = argv[1];

	g_tid_file = fopen(tid_path, "w");
	if(!g_tid_file) {
		perror("open tid file");
		return 1;
	}

	for(int i = 0; i < ROLE_COUNT; ++i) {
		if(pthread_create(&threads[i], NULL, worker_main, &args[i]) != 0) {
			perror("pthread_create");
			return 1;
		}
	}

	pthread_mutex_lock(&g_lock);
	while(g_ready < ROLE_COUNT) {
		pthread_cond_wait(&g_cond, &g_lock);
	}
	fflush(g_tid_file);
	pthread_mutex_unlock(&g_lock);

	raise(SIGSTOP);

	pthread_mutex_lock(&g_lock);
	g_go = true;
	pthread_cond_broadcast(&g_cond);
	pthread_mutex_unlock(&g_lock);

	for(int i = 0; i < ROLE_COUNT; ++i) {
		void *ret = NULL;

		if(pthread_join(threads[i], &ret) != 0 || ret != NULL) {
			rc = 1;
		}
	}
	fclose(g_tid_file);
	return rc;
}
