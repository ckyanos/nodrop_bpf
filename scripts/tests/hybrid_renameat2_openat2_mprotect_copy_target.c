// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif

int main(int argc, char **argv)
{
	const char *base;
	char old_path[256];
	char src_path[256];
	char dst_path[256];
	char line[224];
	struct open_how how;
	void *page;
	int dirfd;
	int fd;
	int in_fd;
	int out_fd;
	int renameat2_res;
	int openat2_res;
	int mprotect_res;
	ssize_t copy_res;
	int len;

	if(argc != 2) {
		_exit(64);
	}
	base = argv[1];

	len = snprintf(old_path, sizeof(old_path), "%s/oldname", base);
	if(len <= 0 || len >= (int)sizeof(old_path)) {
		_exit(65);
	}
	len = snprintf(src_path, sizeof(src_path), "%s/copy-src", base);
	if(len <= 0 || len >= (int)sizeof(src_path)) {
		_exit(66);
	}
	len = snprintf(dst_path, sizeof(dst_path), "%s/copy-dst", base);
	if(len <= 0 || len >= (int)sizeof(dst_path)) {
		_exit(67);
	}

	fd = open(old_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
	if(fd < 0) {
		_exit(68);
	}
	close(fd);
	in_fd = open(src_path, O_CREAT | O_RDWR | O_CLOEXEC | O_TRUNC, 0600);
	if(in_fd < 0) {
		_exit(69);
	}
	if(write(in_fd, "copy-range-payload", 18) != 18) {
		_exit(70);
	}
	if(lseek(in_fd, 0, SEEK_SET) < 0) {
		_exit(71);
	}
	out_fd = open(dst_path, O_CREAT | O_RDWR | O_CLOEXEC | O_TRUNC, 0600);
	if(out_fd < 0) {
		_exit(72);
	}
	dirfd = open(base, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if(dirfd < 0) {
		_exit(73);
	}
	page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if(page == MAP_FAILED) {
		_exit(74);
	}

	raise(SIGSTOP);

#ifdef SYS_renameat2
	renameat2_res = (int)syscall(SYS_renameat2,
				     dirfd,
				     "oldname",
				     dirfd,
				     "newname",
				     RENAME_NOREPLACE);
#else
	renameat2_res = -1;
#endif

	memset(&how, 0, sizeof(how));
	how.flags = O_CREAT | O_RDWR | O_CLOEXEC;
	how.mode = 0644;
	how.resolve = RESOLVE_BENEATH;
#ifdef SYS_openat2
	openat2_res = (int)syscall(SYS_openat2, dirfd, "openat2-created", &how, sizeof(how));
#else
	openat2_res = -1;
#endif
	if(openat2_res >= 0) {
		close(openat2_res);
	}

	mprotect_res = mprotect(page, 4096, PROT_READ);
#ifdef SYS_copy_file_range
	copy_res = (ssize_t)syscall(SYS_copy_file_range, in_fd, NULL, out_fd, NULL, 4, 0);
#else
	copy_res = -1;
#endif

	len = snprintf(line,
		       sizeof(line),
		       "renameat2=%d openat2=%d mprotect=%d copy=%ld page=%p\n",
		       renameat2_res,
		       openat2_res >= 0 ? 0 : -1,
		       mprotect_res,
		       (long)copy_res,
		       page);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}

	munmap(page, 4096);
	close(dirfd);
	close(out_fd);
	close(in_fd);
	_exit((renameat2_res == 0 && openat2_res >= 0 && mprotect_res == 0 && copy_res == 4) ? 0 : 1);
}
