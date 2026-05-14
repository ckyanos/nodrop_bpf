// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	const char *base;
	char access_path[256];
	char victim_path[256];
	char line[192];
	int dirfd;
	int fd;
	int access_res;
	int unshare_res;
	int bpf_res;
	int mkdirat_res;
	int unlinkat_res;
	int len;

	if(argc != 2) {
		_exit(64);
	}
	base = argv[1];

	len = snprintf(access_path, sizeof(access_path), "%s/access-file", base);
	if(len <= 0 || len >= (int)sizeof(access_path)) {
		_exit(65);
	}
	len = snprintf(victim_path, sizeof(victim_path), "%s/victim", base);
	if(len <= 0 || len >= (int)sizeof(victim_path)) {
		_exit(66);
	}

	fd = open(access_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if(fd < 0) {
		_exit(67);
	}
	close(fd);
	fd = open(victim_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if(fd < 0) {
		_exit(68);
	}
	close(fd);
	dirfd = open(base, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if(dirfd < 0) {
		_exit(69);
	}

	raise(SIGSTOP);

	access_res = access(access_path, R_OK | W_OK);
#ifdef SYS_unshare
	unshare_res = (int)syscall(SYS_unshare, CLONE_NEWNS);
#else
	unshare_res = -1;
#endif
#ifdef SYS_bpf
	bpf_res = (int)syscall(SYS_bpf, -1, NULL, 0);
#else
	bpf_res = -1;
#endif
	mkdirat_res = mkdirat(dirfd, "newdir", 0755);
	unlinkat_res = unlinkat(dirfd, "victim", 0);

	len = snprintf(line,
		       sizeof(line),
		       "access=%d unshare=%d bpf=%d mkdirat=%d unlinkat=%d\n",
		       access_res,
		       unshare_res,
		       bpf_res,
		       mkdirat_res,
		       unlinkat_res);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}

	close(dirfd);
	_exit((access_res == 0 && mkdirat_res == 0 && unlinkat_res == 0) ? 0 : 1);
}
