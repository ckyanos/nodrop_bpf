// SPDX-License-Identifier: MIT

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

struct worker_args {
	int fd;
	unsigned int count;
};

static void *worker_main(void *opaque)
{
	const char byte = 'x';
	const struct worker_args *args = opaque;

	for(unsigned int i = 0; i < args->count; ++i) {
		if(write(args->fd, &byte, 1) != 1) {
			return (void *)(uintptr_t)1;
		}
	}
	return NULL;
}

static void *lua_probe_main(void *opaque)
{
	static const char msg[] = "helloworld\n";

	(void)opaque;
	if(write(STDOUT_FILENO, msg, sizeof(msg) - 1) !=
	   (ssize_t)(sizeof(msg) - 1)) {
		return (void *)(uintptr_t)1;
	}
	return NULL;
}

static unsigned int env_u32(const char *name)
{
	const char *value = getenv(name);
	char *end = NULL;
	unsigned long parsed;

	if(!value || value[0] == '\0') {
		return 0;
	}
	parsed = strtoul(value, &end, 10);
	if(end == value || *end != '\0' || parsed > UINT32_MAX) {
		return 0;
	}
	return (unsigned int)parsed;
}

int main(void)
{
	const char msg[] = "helloworld\n";
	unsigned int hold_after_write_sec;
	unsigned int rate_events;
	int devnull = -1;

	raise(SIGSTOP);
	rate_events = env_u32("NODROP_LUA_RATE_EVENTS");
	hold_after_write_sec = env_u32("NODROP_HOLD_AFTER_WRITE_SEC");
	if(getenv("NODROP_LUA_HOLD_AFTER_WRITE")) {
		pthread_t probe;
		void *result = NULL;

		if(pthread_create(&probe, NULL, lua_probe_main, NULL) != 0 ||
		   pthread_join(probe, &result) != 0 || result != NULL) {
			_exit(1);
		}
	}
	if(getenv("NODROP_LUA_THREADS") || rate_events != 0) {
		devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
		if(devnull < 0) {
			_exit(1);
		}
	}

	if(getenv("NODROP_LUA_THREADS")) {
		pthread_t workers[2];
		struct worker_args args[2] = {
			{ .fd = devnull, .count = 2 },
			{ .fd = devnull, .count = 3 },
		};

		for(unsigned int i = 0; i < 2; ++i) {
			if(pthread_create(&workers[i], NULL, worker_main, &args[i]) != 0) {
				_exit(1);
			}
		}
		for(unsigned int i = 0; i < 2; ++i) {
			void *result = NULL;

			if(pthread_join(workers[i], &result) != 0 || result != NULL) {
				_exit(1);
			}
		}
	}

	if(rate_events != 0) {
		struct worker_args args = { .fd = devnull, .count = rate_events };

		if(worker_main(&args) != NULL) {
			_exit(1);
		}
	}
	if(getenv("NODROP_LUA_ERROR_EVENT")) {
		int missing = open("/tmp/nodrop-bpf-lua-missing-file", O_RDONLY | O_CLOEXEC);

		if(missing >= 0) {
			close(missing);
			_exit(1);
		}
		if(close(-1) >= 0) {
			_exit(1);
		}
	}
	if(devnull >= 0) {
		close(devnull);
	}
	if(write(STDOUT_FILENO, msg, sizeof(msg) - 1) != (ssize_t)(sizeof(msg) - 1)) {
		_exit(1);
	}
	if(hold_after_write_sec != 0) {
		sleep(hold_after_write_sec);
	}
	if(getenv("NODROP_LUA_HOLD_AFTER_WRITE")) {
		raise(SIGSTOP);
	}
	_exit(0);
}
