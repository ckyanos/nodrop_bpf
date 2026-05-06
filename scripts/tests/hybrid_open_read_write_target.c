// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char buf[32] = {};
	int fd;
	ssize_t n;

	if(argc != 2) {
		_exit(2);
	}

	raise(SIGSTOP);

	fd = (int)syscall(SYS_open, argv[1], O_RDONLY, 0);
	if(fd < 0) {
		_exit(3);
	}

	n = syscall(SYS_read, fd, buf, sizeof(buf));
	if(n <= 0) {
		_exit(4);
	}

	if(syscall(SYS_write, STDOUT_FILENO, buf, (unsigned long)n) != n) {
		_exit(5);
	}

	(void)syscall(SYS_close, fd);
	_exit(0);
}
