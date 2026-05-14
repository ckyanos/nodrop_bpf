// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_fork_like(long syscall_nr, const char *name)
{
	char line[128];
	long child;
	int status = 0;
	int len;

	child = syscall(syscall_nr);
	if(child == 0) {
		_exit(7);
	}
	if(child < 0) {
		len = snprintf(line, sizeof(line), "%s errno=%d\n", name, errno);
		if(len > 0) {
			(void)write(STDOUT_FILENO, line, (size_t)len);
		}
		_exit(10);
	}
	if(waitpid((pid_t)child, &status, 0) < 0) {
		_exit(11);
	}
	len = snprintf(line,
		       sizeof(line),
		       "%s child=%ld status=%d\n",
		       name,
		       child,
		       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}
	return 0;
}

static int run_clone3(void)
{
#ifdef SYS_clone3
	struct clone_args args;
	char line[128];
	long child;
	int status = 0;
	int len;

	memset(&args, 0, sizeof(args));
	args.exit_signal = SIGCHLD;

	child = syscall(SYS_clone3, &args, sizeof(args));
	if(child == 0) {
		_exit(7);
	}
	if(child < 0) {
		len = snprintf(line, sizeof(line), "clone3 errno=%d\n", errno);
		if(len > 0) {
			(void)write(STDOUT_FILENO, line, (size_t)len);
		}
		return 77;
	}
	if(waitpid((pid_t)child, &status, 0) < 0) {
		_exit(12);
	}
	len = snprintf(line,
		       sizeof(line),
		       "clone3 child=%ld status=%d\n",
		       child,
		       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}
	return 0;
#else
	(void)write(STDOUT_FILENO, "clone3 errno=38\n", 16);
	return 77;
#endif
}

static int run_vfork(void)
{
	char line[128];
	pid_t child;
	int status = 0;
	int len;

	child = vfork();
	if(child == 0) {
		_exit(7);
	}
	if(child < 0) {
		len = snprintf(line, sizeof(line), "vfork errno=%d\n", errno);
		if(len > 0) {
			(void)write(STDOUT_FILENO, line, (size_t)len);
		}
		_exit(10);
	}
	if(waitpid(child, &status, 0) < 0) {
		_exit(11);
	}
	len = snprintf(line,
		       sizeof(line),
		       "vfork child=%ld status=%d\n",
		       (long)child,
		       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *mode;
	int rc;

	if(argc != 2) {
		_exit(64);
	}
	mode = argv[1];

	raise(SIGSTOP);

	if(strcmp(mode, "fork") == 0) {
#ifdef SYS_fork
		rc = run_fork_like(SYS_fork, "fork");
#else
		(void)write(STDOUT_FILENO, "fork errno=38\n", 14);
		rc = 77;
#endif
	} else if(strcmp(mode, "vfork") == 0) {
#ifdef SYS_vfork
		rc = run_vfork();
#else
		(void)write(STDOUT_FILENO, "vfork errno=38\n", 15);
		rc = 77;
#endif
	} else if(strcmp(mode, "clone3") == 0) {
		rc = run_clone3();
	} else {
		rc = 64;
	}

	_exit(rc);
}
