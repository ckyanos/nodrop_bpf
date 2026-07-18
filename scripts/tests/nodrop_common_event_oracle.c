#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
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

#define ORACLE_MARKER_SIZE 48
#define ORACLE_SLOT_SIZE 64

struct oracle_config {
	unsigned int threads;
	unsigned int events_per_thread;
	unsigned int interval_us;
	const char *expected_path;
	const char *data_path;
};

struct worker_context {
	const struct oracle_config *config;
	unsigned int index;
	int data_fd;
	FILE *expected;
	pthread_mutex_t *expected_lock;
	atomic_bool *start_released;
	atomic_bool *start_aborted;
	atomic_uint_fast64_t *completed;
	atomic_uint_fast64_t *failures;
};

static void usage(const char *program)
{
	fprintf(stderr,
		"usage: %s --threads N --events-per-thread N --expected PATH "
		"--data-file PATH [--interval-us N]\n",
		program);
}

static int parse_positive(const char *text, unsigned int *value)
{
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0' || parsed == 0 ||
	    parsed > UINT32_MAX)
		return -1;
	*value = (unsigned int)parsed;
	return 0;
}

static int parse_nonnegative(const char *text, unsigned int *value)
{
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(text, &end, 10);
	if (errno != 0 || end == text || *end != '\0' || parsed > UINT32_MAX)
		return -1;
	*value = (unsigned int)parsed;
	return 0;
}

static int timespec_compare(const struct timespec *left,
				    const struct timespec *right)
{
	if (left->tv_sec < right->tv_sec)
		return -1;
	if (left->tv_sec > right->tv_sec)
		return 1;
	if (left->tv_nsec < right->tv_nsec)
		return -1;
	if (left->tv_nsec > right->tv_nsec)
		return 1;
	return 0;
}

static void timespec_add_ns(struct timespec *value, uint64_t delta_ns)
{
	value->tv_sec += (time_t)(delta_ns / UINT64_C(1000000000));
	value->tv_nsec += (long)(delta_ns % UINT64_C(1000000000));
	if (value->tv_nsec >= 1000000000L) {
		value->tv_sec++;
		value->tv_nsec -= 1000000000L;
	}
}

/*
 * Wait for one absolute interval.  If work or scheduling made the prior
 * deadline stale, move the next deadline one full interval from now.  That
 * deliberately drops missed ticks instead of issuing a catch-up burst.
 */
static int wait_for_interval(unsigned int interval_us,
				     struct timespec *next_deadline)
{
	struct timespec now;
	uint64_t interval_ns;
	int error;

	if (interval_us == 0)
		return 0;
	interval_ns = (uint64_t)interval_us * UINT64_C(1000);
	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return -1;
	if (timespec_compare(next_deadline, &now) <= 0) {
		*next_deadline = now;
		timespec_add_ns(next_deadline, interval_ns);
	}
	do {
		error = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME,
					 next_deadline, NULL);
	} while (error == EINTR);
	if (error != 0) {
		errno = error;
		return -1;
	}
	return 0;
}

static uint64_t monotonic_ns(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
		return 0;
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
	       (uint64_t)now.tv_nsec;
}

static void *worker_main(void *opaque)
{
	struct worker_context *ctx = opaque;
	pid_t tgid = getpid();
	pid_t tid = (pid_t)syscall(SYS_gettid);
	struct timespec next_deadline = {0};
	uint64_t interval_ns = (uint64_t)ctx->config->interval_us * UINT64_C(1000);
	unsigned int sequence;

	while (!atomic_load_explicit(ctx->start_released, memory_order_acquire))
		sched_yield();
	if (atomic_load_explicit(ctx->start_aborted, memory_order_relaxed))
		return NULL;

	for (sequence = 0; sequence < ctx->config->events_per_thread; sequence++) {
		char marker[ORACLE_MARKER_SIZE + 1];
		off_t offset = (off_t)(((uint64_t)ctx->index *
			ctx->config->events_per_thread + sequence) * ORACLE_SLOT_SIZE);
		ssize_t written;
		int marker_len;

		if (wait_for_interval(ctx->config->interval_us, &next_deadline) != 0) {
			atomic_fetch_add_explicit(ctx->failures, 1, memory_order_relaxed);
			break;
		}

		marker_len = snprintf(marker, sizeof(marker),
			"NODROP_ORACLE_%08x_%08x_%04x_%08x___",
			(unsigned int)tgid, (unsigned int)tid, ctx->index, sequence);
		if (marker_len != ORACLE_MARKER_SIZE) {
			atomic_fetch_add_explicit(ctx->failures, 1, memory_order_relaxed);
		} else {
			written = syscall(SYS_pwrite64, ctx->data_fd, marker,
				ORACLE_MARKER_SIZE, offset);
			if (written != ORACLE_MARKER_SIZE) {
				atomic_fetch_add_explicit(ctx->failures, 1, memory_order_relaxed);
			} else {
				pthread_mutex_lock(ctx->expected_lock);
				fprintf(ctx->expected,
					"{\"tgid\":%d,\"tid\":%d,\"syscall\":\"pwrite\","
					"\"fd\":%d,\"size\":%d,\"offset\":%" PRIu64 ","
					"\"marker\":\"%s\"}\n",
					tgid, tid, ctx->data_fd, ORACLE_MARKER_SIZE,
					(uint64_t)offset, marker);
				if (ferror(ctx->expected))
					atomic_fetch_add_explicit(ctx->failures, 1, memory_order_relaxed);
				else
					atomic_fetch_add_explicit(ctx->completed, 1, memory_order_relaxed);
				pthread_mutex_unlock(ctx->expected_lock);
			}
		}
		if (interval_ns != 0)
			timespec_add_ns(&next_deadline, interval_ns);
	}
	return NULL;
}

int main(int argc, char **argv)
{
	struct oracle_config config = {0};
	pthread_t *workers = NULL;
	struct worker_context *contexts = NULL;
	pthread_mutex_t expected_lock = PTHREAD_MUTEX_INITIALIZER;
	atomic_bool start_released = false;
	atomic_bool start_aborted = false;
	atomic_uint_fast64_t completed = 0;
	atomic_uint_fast64_t failures = 0;
	FILE *expected = NULL;
	int data_fd = -1;
	uint64_t started_ns;
	uint64_t elapsed_ns;
	unsigned int created = 0;
	unsigned int i;
	int rc = EXIT_FAILURE;

	for (i = 1; i < (unsigned int)argc; i++) {
		if (strcmp(argv[i], "--threads") == 0 && i + 1 < (unsigned int)argc) {
			if (parse_positive(argv[++i], &config.threads) != 0)
				goto out;
		} else if (strcmp(argv[i], "--events-per-thread") == 0 &&
			   i + 1 < (unsigned int)argc) {
			if (parse_positive(argv[++i], &config.events_per_thread) != 0)
				goto out;
		} else if (strcmp(argv[i], "--interval-us") == 0 &&
			   i + 1 < (unsigned int)argc) {
			if (parse_nonnegative(argv[++i], &config.interval_us) != 0)
				goto out;
		} else if (strcmp(argv[i], "--expected") == 0 &&
			   i + 1 < (unsigned int)argc) {
			config.expected_path = argv[++i];
		} else if (strcmp(argv[i], "--data-file") == 0 &&
			   i + 1 < (unsigned int)argc) {
			config.data_path = argv[++i];
		} else {
			usage(argv[0]);
			goto out;
		}
	}

	if (config.threads == 0 || config.events_per_thread == 0 ||
	    config.expected_path == NULL || config.data_path == NULL) {
		usage(argv[0]);
		goto out;
	}

	expected = fopen(config.expected_path, "wx");
	if (expected == NULL) {
		perror("fopen expected");
		goto out;
	}
	setvbuf(expected, NULL, _IOFBF, 1024 * 1024);

	data_fd = open(config.data_path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
	if (data_fd < 0) {
		perror("open data file");
		goto out;
	}

	workers = calloc(config.threads, sizeof(*workers));
	contexts = calloc(config.threads, sizeof(*contexts));
	if (workers == NULL || contexts == NULL) {
		perror("calloc");
		goto out;
	}
	started_ns = monotonic_ns();
	for (i = 0; i < config.threads; i++) {
		contexts[i] = (struct worker_context) {
			.config = &config,
			.index = i,
			.data_fd = data_fd,
			.expected = expected,
			.expected_lock = &expected_lock,
			.start_released = &start_released,
			.start_aborted = &start_aborted,
			.completed = &completed,
			.failures = &failures,
		};
		if (pthread_create(&workers[i], NULL, worker_main, &contexts[i]) != 0) {
			fprintf(stderr, "pthread_create failed for worker %u\n", i);
			atomic_store_explicit(&start_aborted, true, memory_order_relaxed);
			atomic_store_explicit(&start_released, true, memory_order_release);
			goto join;
		}
		created++;
	}
	atomic_store_explicit(&start_released, true, memory_order_release);

join:
	if (!atomic_load_explicit(&start_released, memory_order_relaxed))
		atomic_store_explicit(&start_released, true, memory_order_release);
	for (i = 0; i < created; i++)
		pthread_join(workers[i], NULL);
	elapsed_ns = monotonic_ns() - started_ns;

	if (fflush(expected) != 0 || fsync(fileno(expected)) != 0) {
		perror("flush expected");
		atomic_fetch_add_explicit(&failures, 1, memory_order_relaxed);
	}
	if (fsync(data_fd) != 0) {
		perror("fsync data");
		atomic_fetch_add_explicit(&failures, 1, memory_order_relaxed);
	}

	printf("oracle_tgid=%d\n", getpid());
	printf("oracle_threads=%u\n", config.threads);
	printf("oracle_events_per_thread=%u\n", config.events_per_thread);
	printf("oracle_interval_us=%u\n", config.interval_us);
	printf("oracle_target_events_per_sec=%.6f\n",
		config.interval_us == 0 ? 0.0 :
		(double)config.threads * 1000000.0 / (double)config.interval_us);
	printf("oracle_expected=%" PRIuFAST64 "\n", atomic_load(&completed));
	printf("oracle_failures=%" PRIuFAST64 "\n", atomic_load(&failures));
	printf("oracle_elapsed_ns=%" PRIu64 "\n", elapsed_ns);
	printf("oracle_events_per_sec=%.6f\n",
		elapsed_ns == 0 ? 0.0 :
		(double)atomic_load(&completed) * 1000000000.0 / (double)elapsed_ns);
	printf("oracle_expected_path=%s\n", config.expected_path);
	printf("oracle_data_path=%s\n", config.data_path);

	if (created == config.threads && atomic_load(&failures) == 0 &&
	    atomic_load(&completed) ==
		(uint64_t)config.threads * config.events_per_thread)
		rc = EXIT_SUCCESS;

out:
	if (data_fd >= 0)
		close(data_fd);
	if (expected != NULL)
		fclose(expected);
	free(contexts);
	free(workers);
	return rc;
}
