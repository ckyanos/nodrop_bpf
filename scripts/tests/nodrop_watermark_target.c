// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "config.h"
#include "events.h"
#include "nodrop_xstate_sentinel.h"

#define NODROP_WATERMARK_PHASES 2U
#define NODROP_WATERMARK_WRITE_MARGIN 4096ULL
#define NODROP_WATERMARK_PAYLOAD_BYTES 80U
#define NODROP_WRITE_EVENT_BYTES \
	(sizeof(struct nod_event_hdr) + 4U * sizeof(uint16_t) + \
	 sizeof(int64_t) + sizeof(uint32_t) + sizeof(int64_t) + \
	 NODROP_WATERMARK_PAYLOAD_BYTES)

_Static_assert(sizeof(struct nod_event_hdr) == 28,
	       "nod_event_hdr size changed; update the watermark workload contract");
_Static_assert(NODROP_WRITE_EVENT_BYTES == 136,
	       "write event size changed; update the watermark workload contract");

struct phase_control {
	pthread_mutex_t mutex;
	pthread_cond_t condition;
	unsigned int threads;
	unsigned int ready;
	unsigned int completed[NODROP_WATERMARK_PHASES];
	unsigned int released_phase;
	atomic_int failed;
};

struct worker_args {
	struct phase_control *control;
	struct nodrop_xstate_capabilities capabilities;
	unsigned int index;
	int sink_fd;
	uint64_t writes_per_phase;
	uint64_t writes_completed[NODROP_WATERMARK_PHASES];
	struct nodrop_xstate_case xstate[NODROP_WATERMARK_PHASES];
	pid_t tid;
};

static void usage(const char *program)
{
	fprintf(stderr, "Usage: %s --threads 1|2\n", program);
}

static int parse_threads(const char *value, unsigned int *threads)
{
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(value, &end, 10);
	if(errno != 0 || end == value || *end != '\0' ||
	   (parsed != 1UL && parsed != 2UL)) {
		fprintf(stderr, "invalid --threads value: %s (expected 1 or 2)\n",
			value ? value : "");
		return -1;
	}
	*threads = (unsigned int)parsed;
	return 0;
}

static void control_fail(struct phase_control *control)
{
	int rc = pthread_mutex_lock(&control->mutex);

	if(rc != 0) {
		return;
	}
	atomic_store_explicit(&control->failed, 1, memory_order_release);
	(void)pthread_cond_broadcast(&control->condition);
	(void)pthread_mutex_unlock(&control->mutex);
}

static void *worker_main(void *opaque)
{
	struct worker_args *args = opaque;
	struct phase_control *control = args->control;
	char payload[NODROP_WATERMARK_PAYLOAD_BYTES];
	int rc;

	memset(payload, 'w', sizeof(payload));
	args->tid = (pid_t)syscall(SYS_gettid);

	rc = pthread_mutex_lock(&control->mutex);
	if(rc != 0) {
		return (void *)(uintptr_t)1;
	}
	control->ready++;
	(void)pthread_cond_broadcast(&control->condition);
	while(!atomic_load_explicit(&control->failed, memory_order_acquire) &&
	      control->released_phase == 0) {
		rc = pthread_cond_wait(&control->condition, &control->mutex);
		if(rc != 0) {
			atomic_store_explicit(&control->failed, 1,
					      memory_order_release);
			(void)pthread_cond_broadcast(&control->condition);
			break;
		}
	}
	rc = pthread_mutex_unlock(&control->mutex);
	if(rc != 0 ||
	   atomic_load_explicit(&control->failed, memory_order_acquire)) {
		return (void *)(uintptr_t)1;
	}

	for(unsigned int phase = 0; phase < NODROP_WATERMARK_PHASES; ++phase) {
		char phase_name[32];
		struct nodrop_xstate_case *test_case = &args->xstate[phase];

		nodrop_xstate_case_prepare(test_case, SYS_write, args->sink_fd,
					   payload, sizeof(payload),
					   args->writes_per_phase, args->index,
					   &args->capabilities);
		(void)nodrop_xstate_syscall_case(test_case);
		args->writes_completed[phase] = test_case->calls_completed;
		(void)snprintf(phase_name, sizeof(phase_name), "watermark-%u",
			       phase + 1U);
		nodrop_xstate_report(stdout, phase_name, args->index, args->tid,
				     test_case);
		if(!nodrop_xstate_case_valid(test_case)) {
			fprintf(stderr,
				"worker=%u phase=%u xstate sentinel failed: "
				"result=%" PRId64 " completed=%" PRIu64
				" expected=%" PRIu64 "\n",
				args->index, phase + 1U, test_case->last_result,
				test_case->calls_completed, args->writes_per_phase);
			control_fail(control);
			return (void *)(uintptr_t)1;
		}

		rc = pthread_mutex_lock(&control->mutex);
		if(rc != 0) {
			control_fail(control);
			return (void *)(uintptr_t)1;
		}
		control->completed[phase]++;
		(void)pthread_cond_broadcast(&control->condition);
		while(!atomic_load_explicit(&control->failed, memory_order_acquire) &&
		      control->released_phase <= phase + 1U) {
			rc = pthread_cond_wait(&control->condition, &control->mutex);
			if(rc != 0) {
				atomic_store_explicit(&control->failed, 1,
						      memory_order_release);
				(void)pthread_cond_broadcast(&control->condition);
				break;
			}
		}
		rc = pthread_mutex_unlock(&control->mutex);
		if(rc != 0 ||
		   atomic_load_explicit(&control->failed, memory_order_acquire)) {
			return (void *)(uintptr_t)1;
		}
	}

	return NULL;
}

static int wait_for_count(struct phase_control *control,
			  const unsigned int *value, unsigned int expected)
{
	int result;
	int rc = pthread_mutex_lock(&control->mutex);

	if(rc != 0) {
		return -1;
	}
	while(!atomic_load_explicit(&control->failed, memory_order_acquire) &&
	      *value < expected) {
		rc = pthread_cond_wait(&control->condition, &control->mutex);
		if(rc != 0) {
			atomic_store_explicit(&control->failed, 1,
					      memory_order_release);
			(void)pthread_cond_broadcast(&control->condition);
			break;
		}
	}
	result = atomic_load_explicit(&control->failed, memory_order_acquire) ? -1 : 0;
	if(pthread_mutex_unlock(&control->mutex) != 0) {
		result = -1;
	}
	return result;
}

static int release_phase(struct phase_control *control, unsigned int phase)
{
	int rc = pthread_mutex_lock(&control->mutex);

	if(rc != 0) {
		return -1;
	}
	control->released_phase = phase;
	rc = pthread_cond_broadcast(&control->condition);
	if(pthread_mutex_unlock(&control->mutex) != 0) {
		return -1;
	}
	return rc == 0 ? 0 : -1;
}

static int stop_at_checkpoint(void)
{
	if(fflush(stdout) != 0) {
		perror("fflush stdout");
		return -1;
	}
	if(raise(SIGSTOP) != 0) {
		perror("raise SIGSTOP");
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const uint64_t buffer_size = (uint64_t)BUFFER_SIZE;
	const uint64_t write_event_bytes = (uint64_t)NODROP_WRITE_EVENT_BYTES;
	uint64_t writes_per_phase;
	uint64_t total_writes;
	struct phase_control control;
	struct nodrop_xstate_capabilities capabilities;
	struct worker_args args[2] = {};
	pthread_t workers[2] = {};
	unsigned int threads = 0;
	unsigned int started = 0;
	int sink_fd = -1;
	int result = 1;
	int rc;

	if(argc != 3 || strcmp(argv[1], "--threads") != 0 ||
	   parse_threads(argv[2], &threads) != 0) {
		usage(argv[0]);
		return 2;
	}
	if(nodrop_xstate_detect(&capabilities) != 0 || !capabilities.fxsave) {
		fprintf(stderr, "xstate sentinel requires x86-64 FXSAVE support\n");
		return 1;
	}
	printf("xstate-capability fxsave=supported avx=%s\n",
	       capabilities.avx ? "supported" : "unsupported");
	if(buffer_size == 0 || write_event_bytes == 0 ||
	   buffer_size > UINT64_MAX -
		NODROP_WATERMARK_WRITE_MARGIN * write_event_bytes) {
		fprintf(stderr, "invalid buffer/event size contract\n");
		return 2;
	}
	writes_per_phase = buffer_size / write_event_bytes +
		NODROP_WATERMARK_WRITE_MARGIN;
	if(writes_per_phase > UINT64_MAX / write_event_bytes ||
	   writes_per_phase * write_event_bytes <= buffer_size ||
	   writes_per_phase > UINT64_MAX / NODROP_WATERMARK_PHASES ||
	   writes_per_phase * NODROP_WATERMARK_PHASES > UINT64_MAX / threads) {
		fprintf(stderr, "watermark workload budget overflows\n");
		return 2;
	}
	total_writes = writes_per_phase * NODROP_WATERMARK_PHASES * threads;

	memset(&control, 0, sizeof(control));
	control.threads = threads;
	atomic_init(&control.failed, 0);
	rc = pthread_mutex_init(&control.mutex, NULL);
	if(rc != 0) {
		fprintf(stderr, "pthread_mutex_init failed: %s\n", strerror(rc));
		return 1;
	}
	rc = pthread_cond_init(&control.condition, NULL);
	if(rc != 0) {
		fprintf(stderr, "pthread_cond_init failed: %s\n", strerror(rc));
		(void)pthread_mutex_destroy(&control.mutex);
		return 1;
	}

	sink_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(sink_fd < 0) {
		perror("open /dev/null");
		goto out;
	}
	for(unsigned int index = 0; index < threads; ++index) {
		args[index].control = &control;
		args[index].capabilities = capabilities;
		args[index].index = index;
		args[index].sink_fd = sink_fd;
		args[index].writes_per_phase = writes_per_phase;
		args[index].tid = -1;
		rc = pthread_create(&workers[index], NULL, worker_main, &args[index]);
		if(rc != 0) {
			fprintf(stderr, "pthread_create worker %u failed: %s\n",
				index, strerror(rc));
			control_fail(&control);
			goto join;
		}
		started++;
	}
	if(wait_for_count(&control, &control.ready, threads) != 0) {
		fprintf(stderr, "workers failed before the initial checkpoint\n");
		goto join;
	}

	printf("ready pid=%ld threads=%u phases=%u buffer_size=%" PRIu64
	       " write_event_bytes=%" PRIu64 " writes_per_phase=%" PRIu64
	       " payload_bytes=%u tids=",
	       (long)getpid(), threads, NODROP_WATERMARK_PHASES, buffer_size,
	       write_event_bytes, writes_per_phase,
	       NODROP_WATERMARK_PAYLOAD_BYTES);
	for(unsigned int index = 0; index < threads; ++index) {
		printf("%s%ld", index == 0 ? "" : ",", (long)args[index].tid);
	}
	putchar('\n');
	if(stop_at_checkpoint() != 0 || release_phase(&control, 1U) != 0) {
		control_fail(&control);
		goto join;
	}

	for(unsigned int phase = 0; phase < NODROP_WATERMARK_PHASES; ++phase) {
		if(wait_for_count(&control, &control.completed[phase], threads) != 0) {
			fprintf(stderr, "workers failed in phase %u\n", phase + 1U);
			goto join;
		}
		printf("checkpoint phase=%u pid=%ld threads=%u completed=%u "
		       "writes_per_thread=%" PRIu64 " total_phase_writes=%" PRIu64
		       "\n",
		       phase + 1U, (long)getpid(), threads,
		       control.completed[phase], writes_per_phase,
		       writes_per_phase * threads);
		if(stop_at_checkpoint() != 0 ||
		   release_phase(&control, phase + 2U) != 0) {
			control_fail(&control);
			goto join;
		}
	}

	result = 0;

join:
	if(result != 0) {
		control_fail(&control);
		(void)release_phase(&control, NODROP_WATERMARK_PHASES + 1U);
	}
	for(unsigned int index = 0; index < started; ++index) {
		void *worker_result = NULL;

		rc = pthread_join(workers[index], &worker_result);
		if(rc != 0 || worker_result != NULL) {
			fprintf(stderr, "pthread_join worker %u failed: %s\n", index,
				rc == 0 ? "worker failure" : strerror(rc));
			result = 1;
		}
		for(unsigned int phase = 0; phase < NODROP_WATERMARK_PHASES;
		    ++phase) {
			if(args[index].writes_completed[phase] != writes_per_phase) {
				fprintf(stderr,
					"worker %u phase %u completed %" PRIu64
					" writes, expected %" PRIu64 "\n",
					index, phase + 1U,
					args[index].writes_completed[phase],
					writes_per_phase);
				result = 1;
			}
		}
	}
	if(result == 0) {
		printf("complete pid=%ld threads=%u phases=%u writes_per_phase=%" PRIu64
		       " total_writes=%" PRIu64 "\n",
		       (long)getpid(), threads, NODROP_WATERMARK_PHASES,
		       writes_per_phase, total_writes);
		if(fflush(stdout) != 0) {
			perror("fflush stdout");
			result = 1;
		}
	}

out:
	if(sink_fd >= 0 && close(sink_fd) != 0) {
		perror("close /dev/null");
		result = 1;
	}
	(void)pthread_cond_destroy(&control.condition);
	(void)pthread_mutex_destroy(&control.mutex);
	return result;
}
