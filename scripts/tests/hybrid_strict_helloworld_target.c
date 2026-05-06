// SPDX-License-Identifier: MIT

#include <signal.h>
#include <unistd.h>

int main(void)
{
	const char msg[] = "helloworld\n";

	raise(SIGSTOP);
	if(write(STDOUT_FILENO, msg, sizeof(msg) - 1) != (ssize_t)(sizeof(msg) - 1)) {
		_exit(1);
	}
	_exit(0);
}
