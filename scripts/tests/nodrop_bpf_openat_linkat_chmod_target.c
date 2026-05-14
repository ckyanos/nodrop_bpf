// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	const char *base;
	char source_path[256];
	char chmod_path[256];
	char line[192];
	int dirfd;
	int fd;
	int prep_fd;
	int openat_res;
	int linkat_res;
	int fchmodat_res;
	int chmod_res;
	int fchmod_res;
	int len;

	if(argc != 2) {
		_exit(64);
	}
	base = argv[1];

	len = snprintf(source_path, sizeof(source_path), "%s/source", base);
	if(len <= 0 || len >= (int)sizeof(source_path)) {
		_exit(65);
	}
	len = snprintf(chmod_path, sizeof(chmod_path), "%s/chmod-file", base);
	if(len <= 0 || len >= (int)sizeof(chmod_path)) {
		_exit(66);
	}

	prep_fd = open(source_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if(prep_fd < 0) {
		_exit(67);
	}
	close(prep_fd);
	prep_fd = open(chmod_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if(prep_fd < 0) {
		_exit(68);
	}
	close(prep_fd);

	dirfd = open(base, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if(dirfd < 0) {
		_exit(69);
	}

	raise(SIGSTOP);

#ifdef SYS_openat
	openat_res = (int)syscall(SYS_openat,
				  dirfd,
				  "open-created",
				  O_CREAT | O_RDWR | O_CLOEXEC,
				  0644);
#else
	openat_res = openat(dirfd, "open-created", O_CREAT | O_RDWR | O_CLOEXEC, 0644);
#endif
	fd = openat_res;

#ifdef SYS_linkat
	linkat_res = (int)syscall(SYS_linkat, dirfd, "source", dirfd, "hardlink", 0);
#else
	linkat_res = linkat(dirfd, "source", dirfd, "hardlink", 0);
#endif

#ifdef SYS_fchmodat
	fchmodat_res = (int)syscall(SYS_fchmodat, dirfd, "source", 0640);
#else
	fchmodat_res = fchmodat(dirfd, "source", 0640, 0);
#endif

	chmod_res = chmod(chmod_path, 0600);
	fchmod_res = fd >= 0 ? fchmod(fd, 0666) : -1;

	len = snprintf(line,
		       sizeof(line),
		       "openat=%d linkat=%d fchmodat=%d chmod=%d fchmod=%d\n",
		       openat_res >= 0 ? 0 : -1,
		       linkat_res,
		       fchmodat_res,
		       chmod_res,
		       fchmod_res);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}

	if(fd >= 0) {
		close(fd);
	}
	close(dirfd);
	_exit((openat_res >= 0 && linkat_res == 0 && fchmodat_res == 0 &&
	       chmod_res == 0 && fchmod_res == 0) ? 0 : 1);
}
