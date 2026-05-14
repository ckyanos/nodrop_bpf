// SPDX-License-Identifier: MIT

#include <signal.h>
#include <unistd.h>

int main(void)
{
	raise(SIGSTOP);
	_exit(42);
}
