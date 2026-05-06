// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

extern char **environ;

int main(void)
{
	char *const argv[] = {
		"echo",
		"nodrop-execveat-payload",
		NULL,
	};
	char *const envp[] = {
		"NODROP_EXECVEAT_SMOKE=1",
		NULL,
	};

	raise(SIGSTOP);
	syscall(SYS_execveat, AT_FDCWD, "/bin/echo", argv, envp, 0);
	perror("execveat");
	return 1;
}
