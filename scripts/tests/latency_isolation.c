#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MAX_WRITE_SIZE 80U

static volatile sig_atomic_t g_terminate_signal;

static void request_graceful_termination(int signal_number)
{
	if(g_terminate_signal == 0)
		g_terminate_signal = signal_number;
}

static int install_termination_handlers(void)
{
	struct sigaction action;

	memset(&action, 0, sizeof(action));
	action.sa_handler = request_graceful_termination;
	sigemptyset(&action.sa_mask);
	if(sigaction(SIGTERM, &action, NULL) != 0 ||
	   sigaction(SIGINT, &action, NULL) != 0 ||
	   sigaction(SIGHUP, &action, NULL) != 0) {
		perror("sigaction");
		return -1;
	}
	return 0;
}

struct config {
	uint64_t samples;
	uint64_t rounds;
	uint64_t interval_ns;
	int latency_cpu;
	int producer_cpu;
	int producer_enabled;
	int latency_write_enabled;
	uint64_t producer_interval_ns;
	uint64_t error_every;
	uint64_t write_size;
	const char *samples_path;
};

struct shared_state {
	struct config cfg;
	atomic_int start_released;
	atomic_int worker_ready_count;
	atomic_int stop;
	atomic_int failed;
	uint64_t *lateness_ns;
	uint64_t sample_offset;
	uint64_t producer_syscalls;
	uint64_t producer_error_syscalls;
	uint64_t producer_start_ns;
	uint64_t producer_end_ns;
	uint64_t start_ns;
	uint64_t end_ns;
	int wake_fd;
	int sink_fd;
};

static uint64_t timespec_to_ns(const struct timespec *ts)
{
	return (uint64_t)ts->tv_sec * 1000000000ULL + (uint64_t)ts->tv_nsec;
}

static struct timespec ns_to_timespec(uint64_t value)
{
	struct timespec ts;

	ts.tv_sec = (time_t)(value / 1000000000ULL);
	ts.tv_nsec = (long)(value % 1000000000ULL);
	return ts;
}

static uint64_t monotonic_ns(void)
{
	struct timespec ts;

	if(clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		perror("clock_gettime");
		exit(1);
	}
	return timespec_to_ns(&ts);
}

static int pin_current_thread(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

static void wake_stopped_producer(struct shared_state *state)
{
	uint64_t wake = 1;
	ssize_t size;

	if(state->cfg.producer_enabled || state->wake_fd < 0)
		return;
	do {
		size = write(state->wake_fd, &wake, sizeof(wake));
	} while(size < 0 && errno == EINTR);
	if(size != (ssize_t)sizeof(wake)) {
		fprintf(stderr, "producer wake failed: %s\n", strerror(errno));
	}
}

static void request_stop(struct shared_state *state)
{
	atomic_store_explicit(&state->stop, 1, memory_order_release);
	wake_stopped_producer(state);
}

static void fail_round(struct shared_state *state)
{
	atomic_store_explicit(&state->failed, 1, memory_order_release);
	request_stop(state);
}

static void wait_for_round_start(struct shared_state *state)
{
	while(!atomic_load_explicit(&state->start_released, memory_order_acquire))
		sched_yield();
}

static void release_round_start(struct shared_state *state)
{
	atomic_store_explicit(&state->start_released, 1, memory_order_release);
}

static void mark_worker_ready(struct shared_state *state)
{
	atomic_fetch_add_explicit(&state->worker_ready_count, 1,
				  memory_order_acq_rel);
}

static void release_when_workers_ready(struct shared_state *state)
{
	while(atomic_load_explicit(&state->worker_ready_count,
				  memory_order_acquire) < 2 &&
	      !atomic_load_explicit(&state->failed, memory_order_acquire))
		sched_yield();
	release_round_start(state);
}

static void *producer_main(void *opaque)
{
	struct shared_state *state = opaque;
	char payload[MAX_WRITE_SIZE];
	uint64_t calls = 0;
	uint64_t next_ns = 0;

	memset(payload, 'p', sizeof(payload));

	if(pin_current_thread(state->cfg.producer_cpu) != 0) {
		fprintf(stderr, "failed to pin producer to CPU %d\n",
			state->cfg.producer_cpu);
		fail_round(state);
		return NULL;
	}
	mark_worker_ready(state);
	wait_for_round_start(state);
	if(atomic_load_explicit(&state->failed, memory_order_acquire)) {
		return NULL;
	}
	state->producer_start_ns = monotonic_ns();
	if(state->cfg.producer_interval_ns != 0) {
		next_ns = monotonic_ns();
	}
	while(!atomic_load_explicit(&state->stop, memory_order_acquire)) {
		if(state->cfg.producer_enabled) {
			int fd;

			if(write(state->sink_fd, payload,
				 state->cfg.write_size) != (ssize_t)state->cfg.write_size) {
				fprintf(stderr, "producer write failed: %s\n", strerror(errno));
				fail_round(state);
				return NULL;
			}
			calls++;
			if(state->cfg.error_every != 0 &&
			   calls % state->cfg.error_every == 0) {
				fd = open("/proc/self/nodrop-benchmark-intentional-missing",
					  O_RDONLY | O_CLOEXEC);
				if(fd >= 0)
					close(fd);
				(void)close(-1);
				state->producer_error_syscalls++;
			}
			if(state->cfg.producer_interval_ns != 0) {
				struct timespec deadline;
				int rc;

				if(next_ns > UINT64_MAX -
				   state->cfg.producer_interval_ns) {
					fprintf(stderr, "producer deadline overflows\n");
					fail_round(state);
					return NULL;
				}
				next_ns += state->cfg.producer_interval_ns;
				deadline = ns_to_timespec(next_ns);
				do {
					rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME,
							     &deadline, NULL);
				} while(rc == EINTR);
				if(rc != 0) {
					fprintf(stderr, "producer clock_nanosleep failed: %s\n",
						strerror(rc));
					fail_round(state);
					return NULL;
				}
			}
		} else {
			uint64_t wake;
			ssize_t size;

			do {
				size = read(state->wake_fd, &wake, sizeof(wake));
			} while(size < 0 && errno == EINTR);
			if(size != (ssize_t)sizeof(wake)) {
				fprintf(stderr, "producer wait failed: %s\n",
					strerror(errno));
				fail_round(state);
			}
			break;
		}
	}
	state->producer_syscalls = calls;
	state->producer_end_ns = monotonic_ns();
	return NULL;
}

static void *latency_main(void *opaque)
{
	struct shared_state *state = opaque;
	char payload[MAX_WRITE_SIZE];
	uint64_t target;

	memset(payload, 'l', sizeof(payload));

	if(pin_current_thread(state->cfg.latency_cpu) != 0) {
		fprintf(stderr, "failed to pin latency thread to CPU %d\n",
			state->cfg.latency_cpu);
		fail_round(state);
		return NULL;
	}
	mark_worker_ready(state);
	wait_for_round_start(state);
	if(atomic_load_explicit(&state->failed, memory_order_acquire)) {
		return NULL;
	}
	target = monotonic_ns();
	state->start_ns = target;
	for(uint64_t i = 0; i < state->cfg.samples; ++i) {
		struct timespec deadline;
		uint64_t now;
		int rc;

		if(atomic_load_explicit(&state->stop, memory_order_acquire))
			return NULL;
		if(target > UINT64_MAX - state->cfg.interval_ns) {
			fprintf(stderr, "latency deadline overflows\n");
			fail_round(state);
			return NULL;
		}
		target += state->cfg.interval_ns;
		deadline = ns_to_timespec(target);
		do {
			rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME,
					     &deadline, NULL);
		} while(rc == EINTR);
		if(rc != 0) {
			fprintf(stderr, "clock_nanosleep failed: %s\n", strerror(rc));
			fail_round(state);
			return NULL;
		}
		now = monotonic_ns();
		state->lateness_ns[state->sample_offset + i] =
			now > target ? now - target : 0;
		if(state->cfg.latency_write_enabled &&
		   write(state->sink_fd, payload,
			 state->cfg.write_size) != (ssize_t)state->cfg.write_size) {
			fprintf(stderr, "latency write failed: %s\n", strerror(errno));
			fail_round(state);
			return NULL;
		}
	}
	state->end_ns = monotonic_ns();
	request_stop(state);
	return NULL;
}

static int run_round(struct shared_state *state)
{
	pthread_t producer;
	pthread_t latency;
	int producer_created = 0;
	int latency_created = 0;
	int rc = -1;

	atomic_store_explicit(&state->start_released, 0, memory_order_release);
	atomic_store_explicit(&state->worker_ready_count, 0, memory_order_release);
	atomic_store_explicit(&state->stop, 0, memory_order_release);
	atomic_store_explicit(&state->failed, 0, memory_order_release);
	state->producer_syscalls = 0;
	state->producer_error_syscalls = 0;
	state->producer_start_ns = 0;
	state->producer_end_ns = 0;
	state->start_ns = 0;
	state->end_ns = 0;
	state->wake_fd = eventfd(0, EFD_CLOEXEC);
	if(state->wake_fd < 0) {
		perror("eventfd");
		return -1;
	}

	if(pthread_create(&producer, NULL, producer_main, state) != 0) {
		fprintf(stderr, "pthread_create producer failed\n");
		goto out;
	}
	producer_created = 1;
	if(pthread_create(&latency, NULL, latency_main, state) != 0) {
		fprintf(stderr, "pthread_create latency failed\n");
		fail_round(state);
		release_round_start(state);
		goto join;
	}
	latency_created = 1;
	release_when_workers_ready(state);

join:
	if(latency_created)
		pthread_join(latency, NULL);
	if(producer_created)
		pthread_join(producer, NULL);
	if(atomic_load_explicit(&state->failed, memory_order_acquire))
		goto out;
	if(atomic_load_explicit(&state->worker_ready_count,
				memory_order_acquire) != 2) {
		fprintf(stderr, "latency workers did not both become ready\n");
		goto out;
	}
	if(state->end_ns <= state->start_ns) {
		fprintf(stderr, "latency thread did not complete\n");
		goto out;
	}
	rc = 0;
out:
	close(state->wake_fd);
	state->wake_fd = -1;
	return rc;
}

static int compare_u64(const void *left, const void *right)
{
	const uint64_t a = *(const uint64_t *)left;
	const uint64_t b = *(const uint64_t *)right;

	return (a > b) - (a < b);
}

static uint64_t nearest_rank(const uint64_t *values, uint64_t count,
			     unsigned int percentile)
{
	uint64_t rank;

	if(count == 0) {
		return 0;
	}
	rank = (count / 100U) * percentile;
	rank += ((count % 100U) * percentile + 99U) / 100U;
	if(rank == 0) {
		rank = 1;
	}
	return values[rank - 1];
}

static int add_u64(uint64_t *total, uint64_t value)
{
	if(UINT64_MAX - *total < value)
		return -1;
	*total += value;
	return 0;
}

static int parse_u64(const char *name, const char *value, uint64_t *out)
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
	if(errno != 0 || !end || *end != '\0' || parsed == 0) {
		fprintf(stderr, "invalid %s: %s\n", name, value);
		return -1;
	}
	*out = (uint64_t)parsed;
	return 0;
}

static int parse_u64_allow_zero(const char *name, const char *value, uint64_t *out)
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
	if(errno != 0 || !end || *end != '\0') {
		fprintf(stderr, "invalid %s: %s\n", name, value);
		return -1;
	}
	*out = (uint64_t)parsed;
	return 0;
}

static int parse_int(const char *name, const char *value, int *out)
{
	char *end = NULL;
	long parsed;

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
	parsed = strtol(value, &end, 10);
	if(errno != 0 || !end || *end != '\0' || parsed < 0 || parsed > 4095) {
		fprintf(stderr, "invalid %s: %s\n", name, value);
		return -1;
	}
	*out = (int)parsed;
	return 0;
}

static void usage(const char *program)
{
	fprintf(stderr,
		"Usage: %s [--samples N] [--rounds N] [--interval-us N] "
		"[--latency-cpu N] [--producer-cpu N] "
		"[--producer off|on] [--producer-interval-us N] "
		"[--latency-write off|on] [--write-size N] "
		"[--error-every N] [--samples-file PATH]\n",
		program);
}

int main(int argc, char **argv)
{
	struct shared_state state = {
		.cfg = {
			.samples = 20000,
			.rounds = 1,
			.interval_ns = 1000000,
			.latency_cpu = 1,
			.producer_cpu = 0,
			.producer_enabled = 1,
			.latency_write_enabled = 0,
			.producer_interval_ns = 0,
			.error_every = 0,
			.write_size = 1,
			.samples_path = NULL,
		},
		.wake_fd = -1,
		.sink_fd = -1,
	};
	uint64_t *ordered = NULL;
	uint64_t allocated_samples;
	uint64_t latency_round_duration_ns;
	uint64_t worker_ready_expected;
	uint64_t completed_samples = 0;
	uint64_t completed_rounds = 0;
	uint64_t total_worker_ready_observed = 0;
	uint64_t total_latency_elapsed_ns = 0;
	uint64_t total_producer_syscalls = 0;
	uint64_t total_producer_error_syscalls = 0;
	uint64_t total_producer_elapsed_ns = 0;
	FILE *samples = NULL;
	int rc = 1;

	for(int i = 1; i < argc; ++i) {
		if(strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
			if(parse_u64("--samples", argv[++i], &state.cfg.samples) != 0)
				return 2;
		} else if(strcmp(argv[i], "--rounds") == 0 && i + 1 < argc) {
			if(parse_u64("--rounds", argv[++i], &state.cfg.rounds) != 0)
				return 2;
		} else if(strcmp(argv[i], "--interval-us") == 0 && i + 1 < argc) {
			uint64_t interval_us;
			if(parse_u64("--interval-us", argv[++i], &interval_us) != 0 ||
			   interval_us > UINT64_MAX / 1000ULL)
				return 2;
			state.cfg.interval_ns = interval_us * 1000ULL;
		} else if(strcmp(argv[i], "--latency-cpu") == 0 && i + 1 < argc) {
			if(parse_int("--latency-cpu", argv[++i], &state.cfg.latency_cpu) != 0)
				return 2;
		} else if(strcmp(argv[i], "--producer-cpu") == 0 && i + 1 < argc) {
			if(parse_int("--producer-cpu", argv[++i], &state.cfg.producer_cpu) != 0)
				return 2;
		} else if(strcmp(argv[i], "--producer") == 0 && i + 1 < argc) {
			const char *value = argv[++i];
			if(strcmp(value, "on") == 0) {
				state.cfg.producer_enabled = 1;
			} else if(strcmp(value, "off") == 0) {
				state.cfg.producer_enabled = 0;
			} else {
				fprintf(stderr, "invalid --producer: %s\n", value);
				return 2;
			}
		} else if(strcmp(argv[i], "--producer-interval-us") == 0 &&
			  i + 1 < argc) {
			uint64_t interval_us;
			if(parse_u64_allow_zero("--producer-interval-us", argv[++i],
						&interval_us) != 0 ||
			   interval_us > UINT64_MAX / 1000ULL)
				return 2;
			state.cfg.producer_interval_ns = interval_us * 1000ULL;
		} else if(strcmp(argv[i], "--latency-write") == 0 && i + 1 < argc) {
			const char *value = argv[++i];
			if(strcmp(value, "on") == 0) {
				state.cfg.latency_write_enabled = 1;
			} else if(strcmp(value, "off") == 0) {
				state.cfg.latency_write_enabled = 0;
			} else {
				fprintf(stderr, "invalid --latency-write: %s\n", value);
				return 2;
			}
		} else if(strcmp(argv[i], "--error-every") == 0 && i + 1 < argc) {
			if(parse_u64_allow_zero("--error-every", argv[++i],
						&state.cfg.error_every) != 0)
				return 2;
		} else if(strcmp(argv[i], "--write-size") == 0 && i + 1 < argc) {
			if(parse_u64("--write-size", argv[++i], &state.cfg.write_size) != 0 ||
			   state.cfg.write_size > MAX_WRITE_SIZE) {
				fprintf(stderr, "--write-size must be between 1 and %u\n",
					MAX_WRITE_SIZE);
				return 2;
			}
		} else if(strcmp(argv[i], "--samples-file") == 0 && i + 1 < argc) {
			state.cfg.samples_path = argv[++i];
		} else if(strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			usage(argv[0]);
			return 2;
		}
	}
	if(state.cfg.latency_cpu == state.cfg.producer_cpu) {
		fprintf(stderr, "latency and producer CPUs must differ\n");
		return 2;
	}
	if(state.cfg.latency_cpu >= CPU_SETSIZE || state.cfg.producer_cpu >= CPU_SETSIZE) {
		fprintf(stderr, "CPU index exceeds CPU_SETSIZE\n");
		return 2;
	}
	if(state.cfg.samples > UINT64_MAX / state.cfg.rounds) {
		fprintf(stderr, "samples multiplied by rounds overflows\n");
		return 2;
	}
	allocated_samples = state.cfg.samples * state.cfg.rounds;
	if(state.cfg.rounds > UINT64_MAX / 2U) {
		fprintf(stderr, "round worker-ready budget overflows\n");
		return 2;
	}
	worker_ready_expected = state.cfg.rounds * 2U;
	if(state.cfg.samples > UINT64_MAX / state.cfg.interval_ns) {
		fprintf(stderr, "samples multiplied by interval overflows\n");
		return 2;
	}
	latency_round_duration_ns = state.cfg.samples * state.cfg.interval_ns;
	if(state.cfg.producer_enabled && state.cfg.producer_interval_ns != 0 &&
	   state.cfg.producer_interval_ns > latency_round_duration_ns) {
		fprintf(stderr,
			"producer interval exceeds one latency-round duration\n");
		return 2;
	}
	if(allocated_samples > SIZE_MAX / sizeof(*state.lateness_ns)) {
		fprintf(stderr, "latency sample allocation is too large\n");
		return 2;
	}

	state.lateness_ns = calloc((size_t)allocated_samples, sizeof(*state.lateness_ns));
	ordered = calloc((size_t)allocated_samples, sizeof(*ordered));
	if(!state.lateness_ns || !ordered) {
		perror("calloc");
		goto out;
	}
	state.sink_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(state.sink_fd < 0) {
		perror("open /dev/null");
		goto out;
	}
	if(install_termination_handlers() != 0)
		goto out;
	for(uint64_t round = 0; round < state.cfg.rounds; ++round) {
		if(g_terminate_signal != 0)
			break;
		state.sample_offset = round * state.cfg.samples;
		if(run_round(&state) != 0)
			goto out;
		completed_rounds++;
		if(add_u64(&total_worker_ready_observed,
			   (uint64_t)atomic_load_explicit(&state.worker_ready_count,
							  memory_order_acquire)) != 0 ||
		   add_u64(&total_latency_elapsed_ns,
			   state.end_ns - state.start_ns) != 0 ||
		   add_u64(&total_producer_syscalls,
			   state.producer_syscalls) != 0 ||
		   add_u64(&total_producer_error_syscalls,
			   state.producer_error_syscalls) != 0 ||
		   (state.producer_end_ns > state.producer_start_ns &&
		    add_u64(&total_producer_elapsed_ns,
			    state.producer_end_ns - state.producer_start_ns) != 0)) {
			fprintf(stderr, "round metric aggregation overflows\n");
			goto out;
		}
		if(g_terminate_signal != 0)
			break;
	}
	if(completed_rounds == 0) {
		fprintf(stderr, "terminated before completing a latency round\n");
		goto out;
	}
	completed_samples = state.cfg.samples * completed_rounds;

	memcpy(ordered, state.lateness_ns,
	       (size_t)completed_samples * sizeof(*ordered));
	qsort(ordered, (size_t)completed_samples, sizeof(*ordered), compare_u64);
	if(state.cfg.samples_path) {
		samples = fopen(state.cfg.samples_path, "w");
		if(!samples) {
			perror("fopen samples file");
			goto out;
		}
		for(uint64_t i = 0; i < completed_samples; ++i)
			fprintf(samples, "%" PRIu64 "\n", state.lateness_ns[i]);
		if(fclose(samples) != 0) {
			samples = NULL;
			perror("fclose samples file");
			goto out;
		}
		samples = NULL;
	}

	printf("latency_samples=%" PRIu64 "\n", completed_samples);
	printf("latency_samples_per_round=%" PRIu64 "\n", state.cfg.samples);
	printf("latency_rounds=%" PRIu64 "\n", completed_rounds);
	printf("latency_rounds_requested=%" PRIu64 "\n", state.cfg.rounds);
	printf("latency_budget_samples=%" PRIu64 "\n", allocated_samples);
	printf("latency_budget_completed=%d\n",
	       completed_rounds == state.cfg.rounds &&
	       completed_samples == allocated_samples);
	printf("worker_ready_expected=%" PRIu64 "\n", worker_ready_expected);
	printf("worker_ready_observed=%" PRIu64 "\n",
	       total_worker_ready_observed);
	printf("worker_ready_completed=%d\n",
	       completed_rounds == state.cfg.rounds &&
	       total_worker_ready_observed == worker_ready_expected);
	printf("latency_interval_ns=%" PRIu64 "\n", state.cfg.interval_ns);
	printf("latency_elapsed_ns=%" PRIu64 "\n", total_latency_elapsed_ns);
	printf("latency_min_ns=%" PRIu64 "\n", ordered[0]);
	printf("latency_p50_ns=%" PRIu64 "\n",
	       nearest_rank(ordered, completed_samples, 50));
	printf("latency_p95_ns=%" PRIu64 "\n",
	       nearest_rank(ordered, completed_samples, 95));
	printf("latency_p99_ns=%" PRIu64 "\n",
	       nearest_rank(ordered, completed_samples, 99));
	printf("latency_max_ns=%" PRIu64 "\n", ordered[completed_samples - 1]);
	printf("producer_enabled=%d\n", state.cfg.producer_enabled);
	printf("latency_write_enabled=%d\n", state.cfg.latency_write_enabled);
	printf("producer_interval_ns=%" PRIu64 "\n",
	       state.cfg.producer_interval_ns);
	printf("producer_syscalls=%" PRIu64 "\n", total_producer_syscalls);
	printf("producer_error_syscalls=%" PRIu64 "\n",
	       total_producer_error_syscalls);
	printf("write_size=%" PRIu64 "\n", state.cfg.write_size);
	printf("producer_syscalls_per_sec=%.6f\n",
	       total_producer_elapsed_ns > 0
	       ? (double)total_producer_syscalls * 1000000000.0 /
		 (double)total_producer_elapsed_ns
	       : 0.0);
	printf("latency_cpu=%d\n", state.cfg.latency_cpu);
	printf("producer_cpu=%d\n", state.cfg.producer_cpu);
	rc = 0;
out:
	if(state.wake_fd >= 0)
		close(state.wake_fd);
	if(state.sink_fd >= 0)
		close(state.sink_fd);
	if(samples)
		fclose(samples);
	free(ordered);
	free(state.lateness_ns);
	return rc;
}
