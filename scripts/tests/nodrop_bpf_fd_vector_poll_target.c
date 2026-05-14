// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static void die(const char *what)
{
	perror(what);
	_exit(1);
}

static long call_eventfd(unsigned int initval, int flags)
{
#ifdef SYS_eventfd2
	return syscall(SYS_eventfd2, initval, flags);
#elif defined(SYS_eventfd)
	return syscall(SYS_eventfd, initval);
#else
	errno = ENOSYS;
	return -1;
#endif
}

static long call_setrlimit(int resource, const struct rlimit *rlim)
{
#ifdef SYS_setrlimit
	return syscall(SYS_setrlimit, resource, rlim);
#else
	errno = ENOSYS;
	return -1;
#endif
}

int main(int argc, char **argv)
{
	char creat_path[512];
	char data_path[512];
	char buf[64] = {};
	const char *base_dir;
	struct iovec iov[2];
	struct pollfd pfd;
	struct rlimit rlim;
	struct timespec ts;
	int pipefd[2] = {-1, -1};
	int futex_word = 1;
	int creat_fd;
	int data_fd;
	int event_fd;
	long ret_creat;
	long ret_pipe;
	long ret_eventfd;
	long ret_futex;
	long ret_poll;
	long ret_lseek;
	long ret_pread;
	long ret_pwrite;
	long ret_readv;
	long ret_writev;
	long ret_preadv;
	long ret_pwritev;
	long ret_nanosleep;
	long ret_getrlimit;
	long ret_setrlimit;
	long ret_prlimit;
	long ret_fcntl;

	if(argc != 2) {
		fprintf(stderr, "usage: %s <base-dir>\n", argv[0]);
		return 2;
	}
	base_dir = argv[1];

	snprintf(creat_path, sizeof(creat_path), "%s/creat-file", base_dir);
	snprintf(data_path, sizeof(data_path), "%s/vector-file", base_dir);

	raise(SIGSTOP);

	ret_creat = syscall(SYS_creat, creat_path, 0600);
	if(ret_creat < 0)
		die("creat");
	creat_fd = (int)ret_creat;
	(void)write(creat_fd, "creat-data\n", 11);
	close(creat_fd);

	data_fd = open(data_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if(data_fd < 0)
		die("open data");
	if(write(data_fd, "0123456789abcdef", 16) != 16)
		die("write seed");

	ret_pipe = syscall(SYS_pipe, pipefd);
	if(ret_pipe < 0)
		die("pipe");
	if(write(pipefd[1], "P", 1) != 1)
		die("pipe write");

	ret_eventfd = call_eventfd(3, EFD_CLOEXEC);
	event_fd = (int)ret_eventfd;
	if(event_fd >= 0)
		close(event_fd);

	ret_futex = syscall(SYS_futex, &futex_word, FUTEX_WAKE, 1, NULL, NULL, 0);

	pfd.fd = pipefd[0];
	pfd.events = POLLIN;
	pfd.revents = 0;
	ret_poll = syscall(SYS_poll, &pfd, 1, 0);

	ret_lseek = syscall(SYS_lseek, data_fd, 4, SEEK_SET);
	ret_pread = syscall(SYS_pread64, data_fd, buf, 5, 0);
	ret_pwrite = syscall(SYS_pwrite64, data_fd, "PW", 2, 6);

	memset(buf, 0, sizeof(buf));
	iov[0].iov_base = buf;
	iov[0].iov_len = 3;
	iov[1].iov_base = buf + 3;
	iov[1].iov_len = 3;
	ret_lseek = syscall(SYS_lseek, data_fd, 0, SEEK_SET);
	ret_readv = syscall(SYS_readv, data_fd, iov, 2);

	iov[0].iov_base = (void *)"WV";
	iov[0].iov_len = 2;
	iov[1].iov_base = (void *)"EC";
	iov[1].iov_len = 2;
	ret_writev = syscall(SYS_writev, data_fd, iov, 2);

	memset(buf, 0, sizeof(buf));
	iov[0].iov_base = buf;
	iov[0].iov_len = 2;
	iov[1].iov_base = buf + 2;
	iov[1].iov_len = 2;
	ret_preadv = syscall(SYS_preadv, data_fd, iov, 2, 0);

	iov[0].iov_base = (void *)"PV";
	iov[0].iov_len = 2;
	iov[1].iov_base = (void *)"EC";
	iov[1].iov_len = 2;
	ret_pwritev = syscall(SYS_pwritev, data_fd, iov, 2, 8);

	ts.tv_sec = 0;
	ts.tv_nsec = 1000000;
	ret_nanosleep = syscall(SYS_nanosleep, &ts, NULL);

	ret_getrlimit = syscall(SYS_getrlimit, RLIMIT_NOFILE, &rlim);
	if(ret_getrlimit == 0) {
		ret_setrlimit = call_setrlimit(RLIMIT_NOFILE, &rlim);
	} else {
		ret_setrlimit = -1;
	}
	ret_prlimit = syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, NULL, &rlim);
	ret_fcntl = syscall(SYS_fcntl, data_fd, F_GETFD, 0);

	close(pipefd[0]);
	close(pipefd[1]);
	close(data_fd);

	printf("creat=%ld pipe=%ld eventfd=%ld futex=%ld poll=%ld lseek=%ld pread=%ld pwrite=%ld readv=%ld writev=%ld preadv=%ld pwritev=%ld nanosleep=%ld getrlimit=%ld setrlimit=%ld prlimit=%ld fcntl=%ld\n",
	       ret_creat >= 0 ? 0L : ret_creat,
	       ret_pipe,
	       ret_eventfd >= 0 ? 0L : ret_eventfd,
	       ret_futex,
	       ret_poll,
	       ret_lseek,
	       ret_pread,
	       ret_pwrite,
	       ret_readv,
	       ret_writev,
	       ret_preadv,
	       ret_pwritev,
	       ret_nanosleep,
	       ret_getrlimit,
	       ret_setrlimit,
	       ret_prlimit,
	       ret_fcntl);
	return 0;
}
