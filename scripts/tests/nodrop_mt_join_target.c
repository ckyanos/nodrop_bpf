#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

struct worker_args {
	int id;
	uint64_t loops;
};

static void *worker_main(void *opaque)
{
	struct worker_args *args = opaque;
	char path[128];
	char buf[64];
	int fd;

	snprintf(path, sizeof(path), "/tmp/nodrop-mt-join-%d.bin", args->id);
	memset(buf, '0' + args->id, sizeof(buf));
	fd = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if(fd < 0) {
		return NULL;
	}
	for(uint64_t i = 0; i < args->loops; i++) {
		if(pwrite(fd, buf, sizeof(buf), 0) < 0 && errno != EINTR) {
			break;
		}
		if(pread(fd, buf, sizeof(buf), 0) < 0 && errno != EINTR) {
			break;
		}
	}
	close(fd);
	return NULL;
}

int main(int argc, char **argv)
{
	uint64_t loops = argc > 1 ? strtoull(argv[1], NULL, 10) : 2000;
	pthread_t threads[2];
	struct worker_args args[2] = {
		{ .id = 0, .loops = loops },
		{ .id = 1, .loops = loops },
	};

	printf("ready pid=%ld\n", syscall(SYS_getpid));
	fflush(stdout);
	raise(SIGSTOP);

	if(pthread_create(&threads[0], NULL, worker_main, &args[0]) != 0) {
		return 2;
	}
	if(pthread_create(&threads[1], NULL, worker_main, &args[1]) != 0) {
		return 3;
	}
	pthread_join(threads[0], NULL);
	pthread_join(threads[1], NULL);
	printf("joined loops=%llu\n", (unsigned long long)(args[0].loops + args[1].loops));
	return 0;
}
