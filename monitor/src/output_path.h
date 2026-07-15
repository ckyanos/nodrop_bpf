#ifndef NODROP_OUTPUT_PATH_H
#define NODROP_OUTPUT_PATH_H

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "config.h"

#ifndef NODROP_OUTPUT_STORE_PATH
#define NODROP_OUTPUT_STORE_PATH STORE_PATH
#endif

#ifndef NODROP_FALCO_FIFO_PATH
#define NODROP_FALCO_FIFO_PATH "/tmp/nodrop.fifo"
#endif

struct nod_output_identity {
	dev_t device;
	ino_t inode;
	int initialized;
};

static inline int nod_output_basename_is_safe(const char *name)
{
	const char *cursor;

	if(!name || name[0] == '\0' ||
	   (name[0] == '.' && name[1] == '\0') ||
	   (name[0] == '.' && name[1] == '.' && name[2] == '\0')) {
		errno = EINVAL;
		return 0;
	}
	for(cursor = name; *cursor; ++cursor) {
		if(*cursor == '/') {
			errno = EINVAL;
			return 0;
		}
	}
	return 1;
}

static inline int nod_output_open_store_directory(void)
{
	struct stat status;
	int fd;
	int saved_errno;

	fd = open(NODROP_OUTPUT_STORE_PATH,
		  O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if(fd < 0) {
		return -1;
	}
	if(fstat(fd, &status) != 0) {
		saved_errno = errno;
		(void)close(fd);
		errno = saved_errno;
		return -1;
	}
	if(!S_ISDIR(status.st_mode)) {
		(void)close(fd);
		errno = ENOTDIR;
		return -1;
	}
	if(status.st_uid != 0 ||
	   (((status.st_mode & (S_IWGRP | S_IWOTH)) != 0) &&
	    (status.st_mode & S_ISVTX) == 0)) {
		(void)close(fd);
		errno = EPERM;
		return -1;
	}
	return fd;
}

static inline int nod_output_validate_regular(
	int fd, const struct nod_output_identity *identity)
{
	struct stat status;

	if(fstat(fd, &status) != 0) {
		return -1;
	}
	if(!S_ISREG(status.st_mode)) {
		errno = EINVAL;
		return -1;
	}
	if(status.st_nlink != 1) {
		errno = EMLINK;
		return -1;
	}
	if(status.st_uid != geteuid() || (status.st_mode & 0777) != 0600) {
		errno = EPERM;
		return -1;
	}
	if(identity && identity->initialized &&
	   (status.st_dev != identity->device ||
	    status.st_ino != identity->inode)) {
		errno = ESTALE;
		return -1;
	}
	return 0;
}

static inline int nod_output_open_regular(
	const char *name, int append, int truncate,
	struct nod_output_identity *identity)
{
	struct stat status;
	int created = 0;
	int dir_fd;
	int fd;
	int flags;
	int saved_errno;

	if(!identity || !nod_output_basename_is_safe(name)) {
		return -1;
	}
	dir_fd = nod_output_open_store_directory();
	if(dir_fd < 0) {
		return -1;
	}
	flags = O_WRONLY | O_CLOEXEC | O_NOFOLLOW;
	if(append) {
		flags |= O_APPEND;
	}
	if(!identity->initialized) {
		flags |= O_CREAT | O_EXCL;
		created = 1;
	}
	fd = openat(dir_fd, name, flags, 0600);
	if(fd < 0) {
		saved_errno = errno;
		(void)close(dir_fd);
		errno = saved_errno;
		return -1;
	}

	if(created) {
		if(fstat(fd, &status) != 0) {
			saved_errno = errno;
			goto remove_created;
		}
		if(!S_ISREG(status.st_mode)) {
			saved_errno = EINVAL;
			goto remove_created;
		}
		if(status.st_nlink != 1) {
			saved_errno = EMLINK;
			goto remove_created;
		}
		if(fchmod(fd, 0600) != 0 ||
		   nod_output_validate_regular(fd, NULL) != 0 ||
		   fstat(fd, &status) != 0) {
			saved_errno = errno;
			goto remove_created;
		}
		identity->device = status.st_dev;
		identity->inode = status.st_ino;
		identity->initialized = 1;
	} else if(nod_output_validate_regular(fd, identity) != 0) {
		saved_errno = errno;
		(void)close(fd);
		(void)close(dir_fd);
		errno = saved_errno;
		return -1;
	}

	if(truncate && ftruncate(fd, 0) != 0) {
		saved_errno = errno;
		(void)close(fd);
		(void)close(dir_fd);
		errno = saved_errno;
		return -1;
	}
	(void)close(dir_fd);
	return fd;

remove_created:
	(void)close(fd);
	(void)unlinkat(dir_fd, name, 0);
	(void)close(dir_fd);
	errno = saved_errno;
	return -1;
}

static inline int nod_output_open_falco_fifo(void)
{
	struct stat status;
	int fd;
	int saved_errno;

	fd = open(NODROP_FALCO_FIFO_PATH,
		  O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
	if(fd < 0) {
		return -1;
	}
	if(fstat(fd, &status) != 0) {
		saved_errno = errno;
		(void)close(fd);
		errno = saved_errno;
		return -1;
	}
	if(!S_ISFIFO(status.st_mode)) {
		saved_errno = EINVAL;
	} else if(status.st_nlink != 1) {
		saved_errno = EMLINK;
	} else if(status.st_uid != geteuid() ||
		  (status.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
		saved_errno = EPERM;
	} else {
		return fd;
	}
	(void)close(fd);
	errno = saved_errno;
	return -1;
}

#endif
