#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int pipe_fds[2];
static const char *tid_path;
static atomic_int reader_ready;

static pid_t gettid_cached(void)
{
	return (pid_t)syscall(SYS_gettid);
}

static void write_tid(const char *role)
{
	FILE *file = fopen(tid_path, "a");

	if(!file) {
		perror("fopen tid file");
		_exit(2);
	}
	fprintf(file, "%s %d\n", role, (int)gettid_cached());
	fclose(file);
}

static void sleep_ms(long ms)
{
	struct timespec ts = {
		.tv_sec = ms / 1000,
		.tv_nsec = (ms % 1000) * 1000000L,
	};

	while(nanosleep(&ts, &ts) != 0 && errno == EINTR) {
	}
}

static void *reader_main(void *arg)
{
	char byte;
	int null_fd;

	(void)arg;
	prctl(PR_SET_NAME, "ndstall_reader", 0, 0, 0);
	write_tid("stall");
	atomic_store_explicit(&reader_ready, 1, memory_order_release);

	null_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(null_fd < 0) {
		perror("open /dev/null");
		return (void *)1;
	}

	for(int i = 0; i < 96; ++i) {
		ssize_t rc = read(pipe_fds[0], &byte, sizeof(byte));

		if(rc < 0) {
			if(errno == EINTR) {
				--i;
				continue;
			}
			perror("read pipe");
			close(null_fd);
			return (void *)1;
		}
		if(rc == 0) {
			fprintf(stderr, "pipe closed\n");
			close(null_fd);
			return (void *)1;
		}
		if(write(null_fd, &byte, sizeof(byte)) < 0 && errno != EINTR) {
			perror("write /dev/null");
			close(null_fd);
			return (void *)1;
		}
	}

	close(null_fd);
	return NULL;
}

int main(int argc, char **argv)
{
	pthread_t reader;
	const char byte = 's';
	void *ret = NULL;

	if(argc != 2) {
		fprintf(stderr, "usage: %s <tid-file>\n", argv[0]);
		return 2;
	}
	tid_path = argv[1];
	(void)unlink(tid_path);
	(void)prctl(PR_SET_NAME, "ndstall_main", 0, 0, 0);
	write_tid("main");

	if(pipe(pipe_fds) != 0) {
		perror("pipe");
		return 1;
	}
	if(pthread_create(&reader, NULL, reader_main, NULL) != 0) {
		perror("pthread_create");
		return 1;
	}
	for(int i = 0; i < 100; ++i) {
		if(atomic_load_explicit(&reader_ready, memory_order_acquire)) {
			break;
		}
		sleep_ms(10);
	}
	if(!atomic_load_explicit(&reader_ready, memory_order_acquire)) {
		fprintf(stderr, "reader did not become ready\n");
		return 1;
	}

	raise(SIGSTOP);

	for(int i = 0; i < 96; ++i) {
		sleep_ms(30);
		if(write(pipe_fds[1], &byte, sizeof(byte)) != sizeof(byte)) {
			perror("write pipe");
			return 1;
		}
	}

	if(pthread_join(reader, &ret) != 0) {
		perror("pthread_join");
		return 1;
	}
	close(pipe_fds[0]);
	close(pipe_fds[1]);
	sleep(2);
	return ret == NULL ? 0 : 1;
}
