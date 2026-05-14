// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <signal.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
	char line[96];
	pid_t child;
	int status = 0;
	int len;

	raise(SIGSTOP);

	child = fork();
	if(child == 0) {
		_exit(7);
	}
	if(child < 0) {
		_exit(2);
	}
	if(waitpid(child, &status, 0) < 0) {
		_exit(3);
	}

	len = snprintf(line,
		       sizeof(line),
		       "child=%ld status=%d\n",
		       (long)child,
		       WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}
	_exit(0);
}
