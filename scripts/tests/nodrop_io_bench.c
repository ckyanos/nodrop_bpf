#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

struct start_control {
	atomic_int ready_workers;
	atomic_int setup_failed;
	atomic_int start_released;
	uint64_t deadline_ns;
};

struct worker_args {
	int id;
	size_t io_size;
	uint64_t operations_limit;
	const char *dir;
	struct start_control *control;
	uint64_t loops;
	int deadline_hit;
	int failed;
};

static uint64_t now_ns(void)
{
	struct timespec ts;

	if(clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0;
	}
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int parse_u64(const char *name, const char *value, int allow_zero,
		     uint64_t *out)
{
	char *end = NULL;
	unsigned long long parsed;

	if(!value || *value == '\0') {
		fprintf(stderr, "invalid %s: empty value\n", name);
		return -1;
	}
	for(const char *cursor = value; *cursor; ++cursor) {
		if(*cursor < '0' || *cursor > '9') {
			fprintf(stderr, "invalid %s: %s\n", name, value);
			return -1;
		}
	}
	errno = 0;
	parsed = strtoull(value, &end, 10);
	if(errno != 0 || !end || *end != '\0' || (!allow_zero && parsed == 0)) {
		fprintf(stderr, "invalid %s: %s\n", name, value);
		return -1;
	}
	*out = (uint64_t)parsed;
	return 0;
}

static ssize_t retry_pwrite(int fd, const void *buffer, size_t size)
{
	ssize_t written;

	do {
		written = pwrite(fd, buffer, size, 0);
	} while(written < 0 && errno == EINTR);
	return written;
}

static ssize_t retry_pread(int fd, void *buffer, size_t size)
{
	ssize_t read_size;

	do {
		read_size = pread(fd, buffer, size, 0);
	} while(read_size < 0 && errno == EINTR);
	return read_size;
}

static void worker_setup_failed(struct worker_args *args)
{
	args->failed = 1;
	atomic_store_explicit(&args->control->setup_failed, 1,
			      memory_order_release);
}

static void *worker_main(void *opaque)
{
	struct worker_args *args = opaque;
	char path[4096];
	char *buffer = NULL;
	int fd = -1;
	int path_size;

	path_size = snprintf(path, sizeof(path), "%s/payload_%d.bin",
			     args->dir, args->id);
	if(path_size < 0 || (size_t)path_size >= sizeof(path)) {
		fprintf(stderr, "worker %d output path is too long\n", args->id);
		worker_setup_failed(args);
		return NULL;
	}
	buffer = malloc(args->io_size);
	if(!buffer) {
		fprintf(stderr, "worker %d allocation failed: %s\n",
			args->id, strerror(errno));
		worker_setup_failed(args);
		return NULL;
	}
	memset(buffer, 'A' + (args->id % 26), args->io_size);

	fd = open(path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if(fd < 0) {
		fprintf(stderr, "worker %d open failed: %s\n",
			args->id, strerror(errno));
		worker_setup_failed(args);
		free(buffer);
		return NULL;
	}

	atomic_fetch_add_explicit(&args->control->ready_workers, 1,
				  memory_order_acq_rel);
	while(!atomic_load_explicit(&args->control->start_released,
				   memory_order_acquire))
		sched_yield();

	while(args->operations_limit == 0 ||
	      args->loops < args->operations_limit) {
		uint64_t current_ns = now_ns();

		if(current_ns == 0) {
			fprintf(stderr, "worker %d clock_gettime failed: %s\n",
				args->id, strerror(errno));
			args->failed = 1;
			break;
		}
		if(current_ns >= args->control->deadline_ns) {
			args->deadline_hit = 1;
			if(args->operations_limit != 0)
				args->failed = 1;
			break;
		}
		if(retry_pwrite(fd, buffer, args->io_size) !=
		   (ssize_t)args->io_size) {
			fprintf(stderr, "worker %d write failed: %s\n",
				args->id, strerror(errno));
			args->failed = 1;
			break;
		}
		if(retry_pread(fd, buffer, args->io_size) !=
		   (ssize_t)args->io_size) {
			fprintf(stderr, "worker %d read failed: %s\n",
				args->id, strerror(errno));
			args->failed = 1;
			break;
		}
		args->loops++;
	}
	if(args->operations_limit != 0 && !args->failed &&
	   args->loops == args->operations_limit) {
		uint64_t finish_ns = now_ns();

		if(finish_ns == 0) {
			fprintf(stderr, "worker %d clock_gettime failed: %s\n",
				args->id, strerror(errno));
			args->failed = 1;
		} else if(finish_ns > args->control->deadline_ns) {
			args->deadline_hit = 1;
			args->failed = 1;
		}
	}

	if(close(fd) != 0 && errno != EINTR) {
		fprintf(stderr, "worker %d close failed: %s\n",
			args->id, strerror(errno));
		args->failed = 1;
	}
	free(buffer);
	return NULL;
}

static void usage(const char *program)
{
	fprintf(stderr,
		"Usage: %s [duration_sec] [workers] [block_size] [block_count] "
		"[dir] [--operations-per-worker N]\n",
		program);
}

int main(int argc, char **argv)
{
	uint64_t duration_sec = 6;
	uint64_t workers_value = 4;
	uint64_t block_size_value = 4096;
	uint64_t block_count_value = 1;
	uint64_t operations_per_worker = 0;
	const char *dir = "/tmp/nodrop_io_bench";
	struct start_control control;
	pthread_t *threads = NULL;
	struct worker_args *args = NULL;
	struct stat dir_status;
	uint64_t duration_ns;
	uint64_t operations_budget = 0;
	uint64_t total = 0;
	uint64_t start_ns = 0;
	uint64_t elapsed_ns = 0;
	size_t io_size;
	int positional = 0;
	int requested_workers;
	int started_workers = 0;
	int completed_workers = 0;
	int deadline_workers = 0;
	int failed = 0;

	for(int i = 1; i < argc; ++i) {
		if(strcmp(argv[i], "--operations-per-worker") == 0) {
			if(i + 1 >= argc ||
			   parse_u64("--operations-per-worker", argv[++i], 0,
				     &operations_per_worker) != 0)
				return 2;
			continue;
		}
		if(strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			usage(argv[0]);
			return 0;
		}
		if(strncmp(argv[i], "--", 2) == 0) {
			fprintf(stderr, "unknown option: %s\n", argv[i]);
			usage(argv[0]);
			return 2;
		}
		switch(positional++) {
		case 0:
			if(parse_u64("duration_sec", argv[i], 0, &duration_sec) != 0)
				return 2;
			break;
		case 1:
			if(parse_u64("workers", argv[i], 0, &workers_value) != 0)
				return 2;
			break;
		case 2:
			if(parse_u64("block_size", argv[i], 0,
				     &block_size_value) != 0)
				return 2;
			break;
		case 3:
			if(parse_u64("block_count", argv[i], 0,
				     &block_count_value) != 0)
				return 2;
			break;
		case 4:
			dir = argv[i];
			break;
		default:
			usage(argv[0]);
			return 2;
		}
	}

	if(workers_value > (uint64_t)INT_MAX ||
	   workers_value > SIZE_MAX / sizeof(*threads) ||
	   workers_value > SIZE_MAX / sizeof(*args)) {
		fprintf(stderr, "workers value is too large\n");
		return 2;
	}
	if(block_size_value > SIZE_MAX || block_count_value > SIZE_MAX ||
	   block_count_value > SIZE_MAX / block_size_value) {
		fprintf(stderr, "block_size multiplied by block_count overflows\n");
		return 2;
	}
	io_size = (size_t)(block_size_value * block_count_value);
	if(io_size > (size_t)SSIZE_MAX) {
		fprintf(stderr, "I/O size exceeds SSIZE_MAX\n");
		return 2;
	}
	if(duration_sec > UINT64_MAX / 1000000000ULL) {
		fprintf(stderr, "duration_sec converted to nanoseconds overflows\n");
		return 2;
	}
	duration_ns = duration_sec * 1000000000ULL;
	if(operations_per_worker != 0 &&
	   workers_value > UINT64_MAX / operations_per_worker) {
		fprintf(stderr, "worker operation budget overflows\n");
		return 2;
	}
	operations_budget = workers_value * operations_per_worker;
	requested_workers = (int)workers_value;

	if(mkdir(dir, 0700) < 0 && errno != EEXIST) {
		perror("mkdir");
		return 1;
	}
	if(stat(dir, &dir_status) != 0 || !S_ISDIR(dir_status.st_mode)) {
		fprintf(stderr, "output path is not a directory: %s\n", dir);
		return 1;
	}

	threads = calloc((size_t)requested_workers, sizeof(*threads));
	args = calloc((size_t)requested_workers, sizeof(*args));
	if(!threads || !args) {
		perror("calloc");
		failed = 1;
		goto out;
	}
	atomic_init(&control.ready_workers, 0);
	atomic_init(&control.setup_failed, 0);
	atomic_init(&control.start_released, 0);
	control.deadline_ns = 0;

	for(int i = 0; i < requested_workers; ++i) {
		args[i].id = i;
		args[i].io_size = io_size;
		args[i].operations_limit = operations_per_worker;
		args[i].dir = dir;
		args[i].control = &control;
		if(pthread_create(&threads[i], NULL, worker_main, &args[i]) != 0) {
			fprintf(stderr, "pthread_create failed for worker %d\n", i);
			failed = 1;
			break;
		}
		started_workers++;
	}
	while(atomic_load_explicit(&control.ready_workers, memory_order_acquire) <
		started_workers &&
	      !atomic_load_explicit(&control.setup_failed, memory_order_acquire))
		sched_yield();
	if(atomic_load_explicit(&control.setup_failed, memory_order_acquire))
		failed = 1;
	start_ns = now_ns();
	if(start_ns == 0 || duration_ns > UINT64_MAX - start_ns) {
		fprintf(stderr, "benchmark deadline overflows monotonic clock\n");
		failed = 1;
		control.deadline_ns = UINT64_MAX;
	} else {
		control.deadline_ns = start_ns + duration_ns;
	}
	atomic_store_explicit(&control.start_released, 1, memory_order_release);

	for(int i = 0; i < started_workers; ++i) {
		if(pthread_join(threads[i], NULL) != 0) {
			fprintf(stderr, "pthread_join failed for worker %d\n", i);
			failed = 1;
			continue;
		}
		if(UINT64_MAX - total < args[i].loops) {
			fprintf(stderr, "completed operation count overflows\n");
			failed = 1;
		} else {
			total += args[i].loops;
		}
		if(args[i].deadline_hit)
			deadline_workers++;
		if(args[i].failed)
			failed = 1;
		if(operations_per_worker != 0 && !args[i].failed &&
		   args[i].loops == operations_per_worker)
			completed_workers++;
	}
	if(start_ns != 0) {
		uint64_t finish_ns = now_ns();
		if(finish_ns == 0 || finish_ns < start_ns) {
			fprintf(stderr, "invalid monotonic elapsed time\n");
			failed = 1;
		} else {
			elapsed_ns = finish_ns - start_ns;
		}
	}

out:
	printf("producer_workers_requested=%d\n", requested_workers);
	printf("producer_workers=%d\n", started_workers);
	printf("producer_workers_completed=%d\n", completed_workers);
	printf("producer_operations_per_worker_limit=%llu\n",
	       (unsigned long long)operations_per_worker);
	printf("producer_operations_budget=%llu\n",
	       (unsigned long long)operations_budget);
	printf("producer_loops=%llu\n", (unsigned long long)total);
	printf("producer_operations_completed=%d\n",
	       operations_per_worker != 0 && !failed &&
	       started_workers == requested_workers &&
	       completed_workers == requested_workers &&
	       total == operations_budget);
	printf("producer_workers_deadline_hit=%d\n", deadline_workers);
	printf("producer_elapsed_ns=%llu\n", (unsigned long long)elapsed_ns);
	printf("producer_block_size=%llu\n",
	       (unsigned long long)block_size_value);
	printf("producer_block_count=%llu\n",
	       (unsigned long long)block_count_value);
	free(threads);
	free(args);
	return failed ? 1 : 0;
}
