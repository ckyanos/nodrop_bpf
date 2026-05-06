// SPDX-License-Identifier: MIT

#include <signal.h>
#include <unistd.h>

int main(void)
{
	char *const argv[] = {"/bin/echo", "nodrop-execve-payload", NULL};
	char *const envp[] = {"NODROP_EXECVE_SMOKE=1", NULL};

	raise(SIGSTOP);
	execve(argv[0], argv, envp);
	_exit(127);
}
