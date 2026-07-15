// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CAPTURE_COMM "nodrop-arm"
#define CONTROL_COMM "nodrop-armctl"
#define DEFAULT_PROBE_CALLS 256U

struct blocker_state {
	int gate_fd;
	int release_fd;
	atomic_int tid;
	atomic_int ready;
	ssize_t read_rc;
	char byte;
};

struct probe_state {
	int gate_fd;
	int sink_fd;
	unsigned int calls;
	atomic_int tid;
	atomic_int ready;
	atomic_int done;
	atomic_int failures;
};

static int parse_positive_u32(const char *value, unsigned int *result)
{
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(value, &end, 10);
	if(errno != 0 || end == value || *end != '\0' || parsed == 0 ||
	   parsed > UINT32_MAX) {
		return -1;
	}
	*result = (unsigned int)parsed;
	return 0;
}

static int set_thread_name(const char *name)
{
	return prctl(PR_SET_NAME, name, 0UL, 0UL, 0UL);
}

static ssize_t read_one(int fd, char *byte)
{
	ssize_t rc;

	do {
		rc = syscall(SYS_read, fd, byte, 1UL);
	} while(rc < 0 && errno == EINTR);
	return rc;
}

static void *blocker_main(void *opaque)
{
	struct blocker_state *state = opaque;
	char gate = '\0';

	if(set_thread_name(CAPTURE_COMM) != 0) {
		state->read_rc = -1;
		atomic_store_explicit(&state->ready, -1, memory_order_release);
		return NULL;
	}
	atomic_store_explicit(&state->tid, (int)syscall(SYS_gettid),
			      memory_order_release);
	atomic_store_explicit(&state->ready, 1, memory_order_release);
	if(read_one(state->gate_fd, &gate) != 1 || gate != 'B') {
		state->read_rc = -1;
		return NULL;
	}
	state->read_rc = read_one(state->release_fd, &state->byte);
	return NULL;
}

static void *probe_main(void *opaque)
{
	struct probe_state *state = opaque;
	const char byte = 'p';
	char gate = '\0';

	if(set_thread_name(CAPTURE_COMM) != 0) {
		atomic_store_explicit(&state->ready, -1, memory_order_release);
		return NULL;
	}
	atomic_store_explicit(&state->tid, (int)syscall(SYS_gettid),
			      memory_order_release);
	atomic_store_explicit(&state->ready, 1, memory_order_release);
	if(read_one(state->gate_fd, &gate) != 1 || gate != 'P') {
		atomic_store_explicit(&state->failures, 1, memory_order_release);
		atomic_store_explicit(&state->done, 1, memory_order_release);
		return NULL;
	}

	for(unsigned int i = 0; i < state->calls; ++i) {
		ssize_t rc;

		do {
			rc = syscall(SYS_write, state->sink_fd, &byte, 1UL);
		} while(rc < 0 && errno == EINTR);
		if(rc != 1) {
			atomic_fetch_add_explicit(&state->failures, 1,
						 memory_order_relaxed);
		}
	}
	atomic_store_explicit(&state->done, 1, memory_order_release);
	return NULL;
}

static int write_gate(int fd, char byte)
{
	ssize_t rc;

	do {
		rc = write(fd, &byte, 1);
	} while(rc < 0 && errno == EINTR);
	return rc == 1 ? 0 : -1;
}

static void wait_worker_ready(const atomic_int *ready)
{
	while(atomic_load_explicit(ready, memory_order_acquire) == 0) {
		(void)sched_yield();
	}
}

static int wait_for_signal(const sigset_t *signals, int expected)
{
	int signo = 0;
	int rc;

	do {
		rc = sigwait(signals, &signo);
	} while(rc == EINTR);
	if(rc != 0 || signo != expected) {
		fprintf(stderr, "expected signal %d, received %d (rc=%d)\n",
			expected, signo, rc);
		return -1;
	}
	return 0;
}

static void usage(const char *program)
{
	fprintf(stderr, "Usage: %s [--probe-calls N]\n", program);
}

int main(int argc, char **argv)
{
	unsigned int probe_calls = DEFAULT_PROBE_CALLS;
	int blocker_gate[2] = {-1, -1};
	int blocker_release[2] = {-1, -1};
	int probe_gate[2] = {-1, -1};
	int sink_fd = -1;
	pthread_t blocker_thread;
	pthread_t probe_thread;
	int blocker_created = 0;
	int probe_created = 0;
	sigset_t signals;
	struct blocker_state blocker = {
		.gate_fd = -1,
		.release_fd = -1,
		.tid = ATOMIC_VAR_INIT(0),
		.ready = ATOMIC_VAR_INIT(0),
		.read_rc = -1,
		.byte = '\0',
	};
	struct probe_state probe = {
		.gate_fd = -1,
		.sink_fd = -1,
		.calls = 0,
		.tid = ATOMIC_VAR_INIT(0),
		.ready = ATOMIC_VAR_INIT(0),
		.done = ATOMIC_VAR_INIT(0),
		.failures = ATOMIC_VAR_INIT(0),
	};
	int result = 1;

	for(int i = 1; i < argc; ++i) {
		if(strcmp(argv[i], "--probe-calls") == 0 && i + 1 < argc) {
			if(parse_positive_u32(argv[++i], &probe_calls) != 0) {
				usage(argv[0]);
				return 2;
			}
		} else if(strcmp(argv[i], "--help") == 0 ||
			  strcmp(argv[i], "-h") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			usage(argv[0]);
			return 2;
		}
	}

	(void)setvbuf(stdout, NULL, _IOLBF, 0);
	if(set_thread_name(CONTROL_COMM) != 0) {
		perror("PR_SET_NAME control");
		return 1;
	}
	sigemptyset(&signals);
	sigaddset(&signals, SIGUSR1);
	sigaddset(&signals, SIGUSR2);
	sigaddset(&signals, SIGHUP);
	if(pthread_sigmask(SIG_BLOCK, &signals, NULL) != 0) {
		fprintf(stderr, "pthread_sigmask failed\n");
		return 1;
	}

	if(pipe2(blocker_gate, O_CLOEXEC) != 0 ||
	   pipe2(blocker_release, O_CLOEXEC) != 0 ||
	   pipe2(probe_gate, O_CLOEXEC) != 0) {
		perror("pipe2");
		goto out;
	}
	sink_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if(sink_fd < 0) {
		perror("open /dev/null");
		goto out;
	}

	blocker.gate_fd = blocker_gate[0];
	blocker.release_fd = blocker_release[0];
	probe.gate_fd = probe_gate[0];
	probe.sink_fd = sink_fd;
	probe.calls = probe_calls;
	if(pthread_create(&blocker_thread, NULL, blocker_main, &blocker) != 0) {
		fprintf(stderr, "pthread_create blocker failed\n");
		goto out;
	}
	blocker_created = 1;
	if(pthread_create(&probe_thread, NULL, probe_main, &probe) != 0) {
		fprintf(stderr, "pthread_create probe failed\n");
		goto out;
	}
	probe_created = 1;

	wait_worker_ready(&blocker.ready);
	wait_worker_ready(&probe.ready);
	if(atomic_load_explicit(&blocker.ready, memory_order_acquire) < 0 ||
	   atomic_load_explicit(&probe.ready, memory_order_acquire) < 0) {
		fprintf(stderr, "worker setup failed\n");
		goto out;
	}

	printf("ready pid=%ld blocker_tid=%d probe_tid=%d "
	       "blocker_gate_fd=%d blocker_release_fd=%d probe_gate_fd=%d "
	       "read_syscall=%ld probe_calls=%u comm=%s\n",
	       (long)getpid(),
	       atomic_load_explicit(&blocker.tid, memory_order_acquire),
	       atomic_load_explicit(&probe.tid, memory_order_acquire),
	       blocker.gate_fd, blocker.release_fd, probe.gate_fd,
	       (long)SYS_read, probe_calls, CAPTURE_COMM);

	if(wait_for_signal(&signals, SIGUSR1) != 0 ||
	   write_gate(blocker_gate[1], 'B') != 0) {
		goto out;
	}
	printf("blocker-started tid=%d\n",
	       atomic_load_explicit(&blocker.tid, memory_order_acquire));

	if(wait_for_signal(&signals, SIGUSR2) != 0 ||
	   write_gate(probe_gate[1], 'P') != 0) {
		goto out;
	}
	while(!atomic_load_explicit(&probe.done, memory_order_acquire)) {
		(void)sched_yield();
	}
	printf("probe-complete tid=%d calls=%u failures=%d\n",
	       atomic_load_explicit(&probe.tid, memory_order_acquire),
	       probe.calls,
	       atomic_load_explicit(&probe.failures, memory_order_acquire));

	if(wait_for_signal(&signals, SIGHUP) != 0 ||
	   write_gate(blocker_release[1], 'R') != 0) {
		goto out;
	}
	if(pthread_join(blocker_thread, NULL) != 0) {
		fprintf(stderr, "pthread_join blocker failed\n");
		goto out;
	}
	blocker_created = 0;
	if(pthread_join(probe_thread, NULL) != 0) {
		fprintf(stderr, "pthread_join probe failed\n");
		goto out;
	}
	probe_created = 0;

	printf("blocker-complete tid=%d read_rc=%ld byte=%c\n",
	       atomic_load_explicit(&blocker.tid, memory_order_acquire),
	       (long)blocker.read_rc,
	       blocker.byte ? blocker.byte : '?');
	if(blocker.read_rc != 1 || blocker.byte != 'R' ||
	   atomic_load_explicit(&probe.failures, memory_order_acquire) != 0) {
		goto out;
	}
	printf("complete probe_calls=%u\n", probe.calls);
	result = 0;

out:
	if(blocker_created) {
		(void)write_gate(blocker_gate[1], 'B');
		(void)write_gate(blocker_release[1], 'R');
		(void)pthread_join(blocker_thread, NULL);
	}
	if(probe_created) {
		(void)write_gate(probe_gate[1], 'P');
		(void)pthread_join(probe_thread, NULL);
	}
	for(size_t i = 0; i < 2; ++i) {
		if(blocker_gate[i] >= 0) {
			close(blocker_gate[i]);
		}
		if(blocker_release[i] >= 0) {
			close(blocker_release[i]);
		}
		if(probe_gate[i] >= 0) {
			close(probe_gate[i]);
		}
	}
	if(sink_fd >= 0) {
		close(sink_fd);
	}
	return result;
}
