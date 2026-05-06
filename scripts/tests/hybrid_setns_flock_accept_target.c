// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <netinet/in.h>

struct accept_case {
	int srv;
	int cli;
};

static int prepare_accept_case(struct accept_case *c)
{
	struct sockaddr_in addr;
	socklen_t addrlen = sizeof(addr);
	int one = 1;

	c->srv = -1;
	c->cli = -1;

	c->srv = socket(AF_INET, SOCK_STREAM, 0);
	if(c->srv < 0) {
		return 20;
	}
	(void)setsockopt(c->srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	if(bind(c->srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	   listen(c->srv, 4) < 0 ||
	   getsockname(c->srv, (struct sockaddr *)&addr, &addrlen) < 0) {
		return 21;
	}

	c->cli = socket(AF_INET, SOCK_STREAM, 0);
	if(c->cli < 0) {
		return 22;
	}
	if(connect(c->cli, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		return 23;
	}
	return 0;
}

static int run_accept_case(struct accept_case *c, int use_accept4)
{
	int acc;

	if(use_accept4) {
#ifdef SYS_accept4
		acc = (int)syscall(SYS_accept4, c->srv, NULL, NULL, SOCK_CLOEXEC);
#else
		acc = -1;
		errno = ENOSYS;
#endif
	} else {
		acc = accept(c->srv, NULL, NULL);
	}
	if(acc < 0) {
		return use_accept4 ? 24 : 25;
	}
	close(acc);
	return 0;
}

static void close_accept_case(struct accept_case *c)
{
	if(c->cli >= 0) {
		close(c->cli);
		c->cli = -1;
	}
	if(c->srv >= 0) {
		close(c->srv);
		c->srv = -1;
	}
}

int main(int argc, char **argv)
{
	struct accept_case accept_case;
	struct accept_case accept4_case;
	const char *lock_path;
	char line[128];
	int lock_fd;
	int prepare_res;
	int setns_res;
	int flock_res;
	int accept_res;
	int accept4_res;
	int len;

	if(argc != 2) {
		_exit(64);
	}
	lock_path = argv[1];

	lock_fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if(lock_fd < 0) {
		_exit(65);
	}
	prepare_res = prepare_accept_case(&accept_case);
	if(prepare_res != 0) {
		_exit(prepare_res);
	}
	prepare_res = prepare_accept_case(&accept4_case);
	if(prepare_res != 0) {
		close_accept_case(&accept_case);
		_exit(prepare_res);
	}

	raise(SIGSTOP);

#ifdef SYS_setns
	setns_res = (int)syscall(SYS_setns, -1, CLONE_NEWNS);
#else
	errno = ENOSYS;
	setns_res = -1;
#endif
	flock_res = flock(lock_fd, LOCK_EX | LOCK_NB);

	accept_res = run_accept_case(&accept_case, 0);
	accept4_res = run_accept_case(&accept4_case, 1);

	len = snprintf(line,
		       sizeof(line),
		       "setns=%d flock=%d accept=%d accept4=%d\n",
		       setns_res,
		       flock_res,
		       accept_res,
		       accept4_res);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}

	close_accept_case(&accept4_case);
	close_accept_case(&accept_case);
	close(lock_fd);
	_exit((flock_res == 0 && accept_res == 0 && accept4_res == 0) ? 0 : 1);
}
