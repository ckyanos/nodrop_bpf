// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/quota.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static void die(const char *what)
{
	perror(what);
	_exit(1);
}

int main(int argc, char **argv)
{
	char old_path[512];
	char in_path[512];
	char out_path[512];
	const char *base_dir;
	uid_t ruid = 0, euid = 0, suid = 0;
	gid_t rgid = 0, egid = 0, sgid = 0;
	off_t off = 0;
	void *map_addr;
	int dirfd;
	int fd;
	int in_fd;
	int out_fd;
	int quota_fmt = 0;
	long ret_getresuid;
	long ret_getresgid;
	long ret_brk;
	long ret_mmap;
	long ret_munmap;
	long ret_ptrace;
	long ret_renameat;
	long ret_symlinkat;
	long ret_sendfile;
	long ret_quotactl;

	if(argc != 2) {
		fprintf(stderr, "usage: %s <base-dir>\n", argv[0]);
		return 2;
	}
	base_dir = argv[1];

	snprintf(old_path, sizeof(old_path), "%s/oldname", base_dir);
	snprintf(in_path, sizeof(in_path), "%s/sendfile-in", base_dir);
	snprintf(out_path, sizeof(out_path), "%s/sendfile-out", base_dir);

	dirfd = open(base_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if(dirfd < 0)
		die("open base");
	fd = open(old_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if(fd < 0)
		die("open old");
	if(write(fd, "rename-data", 11) != 11)
		die("write old");
	close(fd);

	in_fd = open(in_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if(in_fd < 0)
		die("open in");
	if(write(in_fd, "sendfile-data", 13) != 13)
		die("write in");
	if(lseek(in_fd, 0, SEEK_SET) < 0)
		die("lseek in");
	out_fd = open(out_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if(out_fd < 0)
		die("open out");

	raise(SIGSTOP);

	ret_getresuid = syscall(SYS_getresuid, &ruid, &euid, &suid);
	ret_getresgid = syscall(SYS_getresgid, &rgid, &egid, &sgid);
	ret_brk = syscall(SYS_brk, 0);

	map_addr = (void *)syscall(SYS_mmap, NULL, 4096, PROT_READ | PROT_WRITE,
				   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	ret_mmap = (map_addr == MAP_FAILED) ? -1 : 0;
	if(map_addr != MAP_FAILED) {
		memset(map_addr, 0x41, 16);
		ret_munmap = syscall(SYS_munmap, map_addr, 4096);
	} else {
		ret_munmap = -1;
	}

	ret_ptrace = syscall(SYS_ptrace, PTRACE_PEEKDATA, -1, NULL, NULL);
	ret_renameat = syscall(SYS_renameat, dirfd, "oldname", dirfd, "newname");
	ret_symlinkat = syscall(SYS_symlinkat, "target-value", dirfd, "linkname");
	ret_sendfile = syscall(SYS_sendfile, out_fd, in_fd, &off, 4);
	ret_quotactl = syscall(SYS_quotactl, QCMD(Q_GETFMT, USRQUOTA), "/", 0, &quota_fmt);

	close(out_fd);
	close(in_fd);
	close(dirfd);

	printf("getresuid=%ld getresgid=%ld brk=%ld mmap=%ld munmap=%ld ptrace=%ld renameat=%ld symlinkat=%ld sendfile=%ld quotactl=%ld uid=%u gid=%u off=%lld\n",
	       ret_getresuid,
	       ret_getresgid,
	       ret_brk > 0 ? 0L : ret_brk,
	       ret_mmap,
	       ret_munmap,
	       ret_ptrace,
	       ret_renameat,
	       ret_symlinkat,
	       ret_sendfile,
	       ret_quotactl,
	       (unsigned int)ruid,
	       (unsigned int)rgid,
	       (long long)off);
	return 0;
}
