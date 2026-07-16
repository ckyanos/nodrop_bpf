#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

struct start_control {
	atomic_uint ready;
	atomic_bool release;
	atomic_bool abort;
	uint64_t deadline_ns;
};

struct worker {
	unsigned int index;
	size_t size;
	const char *directory;
	struct start_control *start;
	uint64_t calls;
	int failed;
};

static uint64_t monotonic_ns(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return 0;
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
	       (uint64_t)now.tv_nsec;
}

static int parse_positive(const char *name, const char *text, uint64_t *value)
{
	char *end = NULL;
	unsigned long long parsed;

	errno = 0;
	parsed = strtoull(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0' || parsed == 0) {
		fprintf(stderr, "invalid %s: %s\n", name, text);
		return -1;
	}
	*value = parsed;
	return 0;
}

static void *worker_main(void *opaque)
{
	struct worker *worker = opaque;
	char path[4096];
	char *buffer = NULL;
	int fd = -1;

	if (snprintf(path, sizeof(path), "%s/pwrite-%u.bin",
		     worker->directory, worker->index) >= (int)sizeof(path)) {
		worker->failed = 1;
		goto ready;
	}
	buffer = malloc(worker->size);
	if (buffer == NULL) {
		worker->failed = 1;
		goto ready;
	}
	memset(buffer, 'A' + (worker->index % 26), worker->size);
	fd = open(path, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0600);
	if (fd < 0)
		worker->failed = 1;

ready:
	if (worker->failed)
		atomic_store_explicit(&worker->start->abort, true, memory_order_release);
	atomic_fetch_add_explicit(&worker->start->ready, 1, memory_order_acq_rel);
	while (!atomic_load_explicit(&worker->start->release, memory_order_acquire))
		sched_yield();
	if (atomic_load_explicit(&worker->start->abort, memory_order_relaxed))
		goto out;

	for (;;) {
		uint64_t now = monotonic_ns();
		ssize_t written;

		if (now == 0 || now >= worker->start->deadline_ns)
			break;
		do {
			written = syscall(SYS_pwrite64, fd, buffer, worker->size, 0);
		} while (written < 0 && errno == EINTR);
		if (written != (ssize_t)worker->size) {
			worker->failed = 1;
			break;
		}
		worker->calls++;
	}

out:
	if (fd >= 0 && close(fd) != 0)
		worker->failed = 1;
	free(buffer);
	return NULL;
}

static void usage(const char *program)
{
	fprintf(stderr,
		"usage: %s DURATION_SEC WORKERS BLOCK_SIZE BLOCK_COUNT DIRECTORY\n",
		program);
}

int main(int argc, char **argv)
{
	uint64_t duration_sec;
	uint64_t workers_value;
	uint64_t block_size;
	uint64_t block_count;
	uint64_t duration_ns;
	size_t io_size;
	unsigned int workers;
	pthread_t *threads = NULL;
	struct worker *contexts = NULL;
	struct start_control start;
	uint64_t started_ns;
	uint64_t elapsed_ns;
	uint64_t calls = 0;
	unsigned int created = 0;
	unsigned int completed = 0;
	unsigned int failed_workers = 0;
	int result = EXIT_FAILURE;

	if (argc != 6 || parse_positive("duration", argv[1], &duration_sec) != 0 ||
	    parse_positive("workers", argv[2], &workers_value) != 0 ||
	    parse_positive("block_size", argv[3], &block_size) != 0 ||
	    parse_positive("block_count", argv[4], &block_count) != 0) {
		usage(argv[0]);
		return 2;
	}
	if (workers_value > UINT32_MAX || block_size > SIZE_MAX ||
	    block_count > SIZE_MAX || block_count > SIZE_MAX / block_size ||
	    duration_sec > UINT64_MAX / UINT64_C(1000000000)) {
		fprintf(stderr, "workload parameter overflow\n");
		return 2;
	}
	workers = (unsigned int)workers_value;
	io_size = (size_t)(block_size * block_count);
	if (io_size > (size_t)SSIZE_MAX) {
		fprintf(stderr, "I/O size exceeds SSIZE_MAX\n");
		return 2;
	}
	duration_ns = duration_sec * UINT64_C(1000000000);
	if (mkdir(argv[5], 0700) != 0 && errno != EEXIST) {
		perror("mkdir");
		return 1;
	}

	threads = calloc(workers, sizeof(*threads));
	contexts = calloc(workers, sizeof(*contexts));
	if (threads == NULL || contexts == NULL) {
		perror("calloc");
		goto out;
	}
	atomic_init(&start.ready, 0);
	atomic_init(&start.release, false);
	atomic_init(&start.abort, false);
	start.deadline_ns = 0;

	for (unsigned int i = 0; i < workers; i++) {
		contexts[i] = (struct worker) {
			.index = i,
			.size = io_size,
			.directory = argv[5],
			.start = &start,
		};
		if (pthread_create(&threads[i], NULL, worker_main, &contexts[i]) != 0) {
			atomic_store_explicit(&start.abort, true, memory_order_release);
			break;
		}
		created++;
	}
	while (atomic_load_explicit(&start.ready, memory_order_acquire) < created)
		sched_yield();
	started_ns = monotonic_ns();
	if (started_ns == 0 || duration_ns > UINT64_MAX - started_ns)
		atomic_store_explicit(&start.abort, true, memory_order_release);
	else
		start.deadline_ns = started_ns + duration_ns;
	atomic_store_explicit(&start.release, true, memory_order_release);

	for (unsigned int i = 0; i < created; i++) {
		pthread_join(threads[i], NULL);
		calls += contexts[i].calls;
		if (contexts[i].failed)
			failed_workers++;
		else
			completed++;
	}
	if (started_ns == 0) {
		elapsed_ns = 0;
	} else {
		uint64_t finished_ns = monotonic_ns();
		elapsed_ns = finished_ns >= started_ns ? finished_ns - started_ns : 0;
	}

	printf("producer_workers_requested=%u\n", workers);
	printf("producer_workers=%u\n", created);
	printf("producer_workers_completed=%u\n", completed);
	printf("producer_failures=%u\n", failed_workers);
	printf("producer_loops=%" PRIu64 "\n", calls);
	printf("producer_pwrite_calls=%" PRIu64 "\n", calls);
	printf("producer_elapsed_ns=%" PRIu64 "\n", elapsed_ns);
	printf("producer_block_size=%" PRIu64 "\n", block_size);
	printf("producer_block_count=%" PRIu64 "\n", block_count);
	printf("producer_read_calls=0\n");

	if (created == workers && completed == workers && failed_workers == 0 &&
	    calls > 0 && elapsed_ns > 0)
		result = EXIT_SUCCESS;

out:
	free(contexts);
	free(threads);
	return result;
}
