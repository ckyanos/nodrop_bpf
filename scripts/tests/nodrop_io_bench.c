#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

struct worker_args {
	int id;
	int duration_sec;
	uint64_t max_loops;
	size_t block_size;
	char dir[256];
	uint64_t loops;
};

static double now_sec(void)
{
	struct timeval tv;

	gettimeofday(&tv, NULL);
	return (double)tv.tv_sec + (double)tv.tv_usec / 1000000.0;
}

static void *worker_main(void *opaque)
{
	struct worker_args *args = opaque;
	char path[320];
	char *buf;
	double end;
	int fd;

	snprintf(path, sizeof(path), "%s/payload_%d.bin", args->dir, args->id);
	buf = malloc(args->block_size);
	if(!buf) {
		return NULL;
	}
	memset(buf, 'A' + (args->id % 26), args->block_size);

	fd = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if(fd < 0) {
		free(buf);
		return NULL;
	}

	end = now_sec() + args->duration_sec;
	while(now_sec() < end && (args->max_loops == 0 || args->loops < args->max_loops)) {
		ssize_t written = pwrite(fd, buf, args->block_size, 0);
		if(written < 0 && errno == EINTR) {
			continue;
		}
		if(written < 0) {
			break;
		}
		if(pread(fd, buf, args->block_size, 0) < 0 && errno != EINTR) {
			break;
		}
		args->loops++;
	}

	close(fd);
	free(buf);
	return NULL;
}

int main(int argc, char **argv)
{
	int duration_sec = argc > 1 ? atoi(argv[1]) : 6;
	int workers = argc > 2 ? atoi(argv[2]) : 4;
	size_t block_size = argc > 3 ? (size_t)strtoul(argv[3], NULL, 10) : 4096;
	uint64_t max_loops = argc > 4 ? strtoull(argv[4], NULL, 10) : 0;
	const char *dir = argc > 5 ? argv[5] : "/tmp/nodrop_io_bench";
	pthread_t *threads;
	struct worker_args *args;
	uint64_t total = 0;
	int i;

	if(duration_sec <= 0 || workers <= 0 || block_size == 0) {
		fprintf(stderr, "usage: %s [duration_sec] [workers] [block_size] [dir]\n", argv[0]);
		return 2;
	}

	if(mkdir(dir, 0700) < 0 && errno != EEXIST) {
		perror("mkdir");
		return 1;
	}

	args = calloc((size_t)workers, sizeof(*args));
	if(!args) {
		free(args);
		return 1;
	}

	if(workers == 1) {
		args[0].id = 0;
		args[0].duration_sec = duration_sec;
		args[0].max_loops = max_loops;
		args[0].block_size = block_size;
		snprintf(args[0].dir, sizeof(args[0].dir), "%s", dir);
		worker_main(&args[0]);
		printf("producer_workers=1\n");
		printf("producer_loops=%llu\n", (unsigned long long)args[0].loops);
		free(args);
		return 0;
	}

	threads = calloc((size_t)workers, sizeof(*threads));
	if(!threads) {
		free(args);
		return 1;
	}

	for(i = 0; i < workers; i++) {
		args[i].id = i;
		args[i].duration_sec = duration_sec;
		args[i].max_loops = max_loops;
		args[i].block_size = block_size;
		snprintf(args[i].dir, sizeof(args[i].dir), "%s", dir);
		if(pthread_create(&threads[i], NULL, worker_main, &args[i]) != 0) {
			workers = i;
			break;
		}
	}

	for(i = 0; i < workers; i++) {
		pthread_join(threads[i], NULL);
		total += args[i].loops;
	}

	printf("producer_workers=%d\n", workers);
	printf("producer_loops=%llu\n", (unsigned long long)total);

	free(threads);
	free(args);
	return 0;
}
