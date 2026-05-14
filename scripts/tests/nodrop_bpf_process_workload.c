// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void wait_for_trigger(const char *trigger)
{
	if(!trigger)
		return;
	for(;;) {
		if(access(trigger, F_OK) == 0)
			return;
		usleep(20000);
	}
}

static void ignore_int(int ret)
{
	(void)ret;
}

static void run_once(void)
{
	struct rlimit rl;
	pid_t child;
	pid_t pid = getpid();
	long tid = syscall(SYS_gettid);

	ignore_int(getppid());
	ignore_int(getuid());
	ignore_int(geteuid());
	ignore_int(getgid());
	ignore_int(getegid());
	ignore_int((int)syscall(SYS_gettid));
	ignore_int(setpgid(0, 0));
	ignore_int(kill(pid, 0));
	ignore_int((int)syscall(SYS_tkill, (pid_t)tid, 0));
	ignore_int((int)syscall(SYS_tgkill, pid, (pid_t)tid, 0));
	ignore_int(getrlimit(RLIMIT_NOFILE, &rl));
	ignore_int((int)syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, NULL, &rl));

	child = fork();
	if(child == 0) {
		_exit(0);
	}
	if(child > 0) {
		ignore_int(waitpid(child, NULL, 0));
	}
}

int main(int argc, char **argv)
{
	const char *trigger = NULL;

	if(argc > 1)
		trigger = argv[1];
	wait_for_trigger(trigger);
	run_once();
	return 0;
}
