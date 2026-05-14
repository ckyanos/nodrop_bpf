#define _GNU_SOURCE

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

static void die(const char *what)
{
	perror(what);
	exit(1);
}

static void ignore_int(int ret)
{
	(void)ret;
}

static void ignore_ssize(ssize_t ret)
{
	(void)ret;
}

static void wait_for_trigger(const char *trigger)
{
	if(!trigger)
		return;
	for(;;) {
		if(access(trigger, F_OK) == 0)
			return;
		usleep(20000);
	}
}

static void run_fs_once(const char *root)
{
	char dir[512];
	char path[512];
	char linkpath[512];
	char renamepath[512];
	char buf[64];
	int fd;
	int dupfd;
	int nread;

	snprintf(dir, sizeof(dir), "%s/dir", root);
	snprintf(path, sizeof(path), "%s/file.txt", dir);
	snprintf(linkpath, sizeof(linkpath), "%s/link.txt", dir);
	snprintf(renamepath, sizeof(renamepath), "%s/file.renamed", dir);

	(void)mkdir(root, 0700);
	(void)mkdirat(AT_FDCWD, dir, 0700);
	fd = openat(AT_FDCWD, path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
	if(fd < 0)
		die("openat");

	ignore_ssize(write(fd, "fs-smoke-write\n", 15));
	ignore_ssize(pwrite(fd, "PW", 2, 3));
	(void)lseek(fd, 0, SEEK_SET);
	memset(buf, 0, sizeof(buf));
	ignore_ssize(read(fd, buf, sizeof(buf)));
	ignore_ssize(pread(fd, buf, sizeof(buf), 0));

	dupfd = dup(fd);
	if(dupfd >= 0) {
		(void)fcntl(dupfd, F_GETFD);
		(void)ioctl(dupfd, FIONREAD, &nread);
		close(dupfd);
	}

	(void)fchmod(fd, 0600);
	close(fd);

	(void)chmod(path, 0600);
	ignore_int(linkat(AT_FDCWD, path, AT_FDCWD, linkpath, 0));
	(void)renameat(AT_FDCWD, path, AT_FDCWD, renamepath);
	(void)unlinkat(AT_FDCWD, linkpath, 0);
	(void)unlinkat(AT_FDCWD, renamepath, 0);
	(void)unlinkat(AT_FDCWD, dir, AT_REMOVEDIR);
	(void)unlinkat(AT_FDCWD, root, AT_REMOVEDIR);
}

static void run_net_once(void)
{
	struct sockaddr_in addr;
	struct sockaddr_in peer;
	socklen_t len;
	int srv;
	int client;
	int accepted;
	int sv[2];
	char buf[64];

	if(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0) {
		ignore_ssize(send(sv[0], "pair-ping\n", 10, 0));
		ignore_ssize(recv(sv[1], buf, sizeof(buf), 0));
		close(sv[0]);
		close(sv[1]);
	}

	srv = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if(srv < 0)
		return;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;

	if(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0)
		goto out_srv;
	if(listen(srv, 4) < 0)
		goto out_srv;

	len = sizeof(addr);
	if(getsockname(srv, (struct sockaddr *)&addr, &len) < 0)
		goto out_srv;

	client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if(client < 0)
		goto out_srv;

	if(connect(client, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
		len = sizeof(peer);
		accepted = accept4(srv, (struct sockaddr *)&peer, &len, SOCK_CLOEXEC);
		if(accepted >= 0) {
			ignore_ssize(send(client, "client-ping\n", 12, 0));
			ignore_ssize(recv(accepted, buf, sizeof(buf), 0));
			ignore_ssize(send(accepted, "server-pong\n", 12, 0));
			ignore_ssize(recv(client, buf, sizeof(buf), 0));
			(void)shutdown(client, SHUT_RDWR);
			(void)shutdown(accepted, SHUT_RDWR);
			close(accepted);
		}
	}
	close(client);

out_srv:
	close(srv);
}

int main(int argc, char **argv)
{
	int loops = 8;
	const char *trigger = NULL;
	char root[256];

	if(argc > 1)
		loops = atoi(argv[1]);
	if(loops <= 0)
		loops = 1;
	if(argc > 2)
		trigger = argv[2];

	wait_for_trigger(trigger);
	snprintf(root, sizeof(root), "/tmp/nodrop-fs-net-%ld", (long)getpid());
	for(int i = 0; i < loops; ++i) {
		run_fs_once(root);
		run_net_once();
		usleep(100000);
	}

	return 0;
}
