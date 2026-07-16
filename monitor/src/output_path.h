#ifndef NODROP_OUTPUT_PATH_H
#define NODROP_OUTPUT_PATH_H

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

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

static inline int nod_output_validate_store_directory(int fd)
{
	struct stat status;

	if(fd < 0) {
		errno = EBADF;
		return -1;
	}
	if(fstat(fd, &status) != 0) {
		return -1;
	}
	if(!S_ISDIR(status.st_mode)) {
		errno = ENOTDIR;
		return -1;
	}
	if(status.st_uid != 0 ||
	   (((status.st_mode & (S_IWGRP | S_IWOTH)) != 0) &&
	    (status.st_mode & S_ISVTX) == 0)) {
		errno = EPERM;
		return -1;
	}
	return 0;
}

static inline int nod_output_bind_regular(
	int fd, uid_t expected_uid, struct nod_output_identity *identity)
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
	if(status.st_uid != expected_uid || (status.st_mode & 0777) != 0600) {
		errno = EPERM;
		return -1;
	}
	if(identity && identity->initialized &&
	   (status.st_dev != identity->device ||
	    status.st_ino != identity->inode)) {
		errno = ESTALE;
		return -1;
	}
	if(identity && !identity->initialized) {
		identity->device = status.st_dev;
		identity->inode = status.st_ino;
		identity->initialized = 1;
	}
	return 0;
}

static inline int nod_output_open_regular_at(
	int dir_fd, const char *name, int append, int truncate,
	struct nod_output_identity *identity)
{
	struct stat status;
	int created = 0;
	int fd;
	int flags;
	int saved_errno;

	if(!identity || !nod_output_basename_is_safe(name) ||
	   nod_output_validate_store_directory(dir_fd) != 0) {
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
		   nod_output_bind_regular(fd, geteuid(), NULL) != 0 ||
		   fstat(fd, &status) != 0) {
			saved_errno = errno;
			goto remove_created;
		}
		identity->device = status.st_dev;
		identity->inode = status.st_ino;
		identity->initialized = 1;
	} else if(nod_output_bind_regular(fd, geteuid(), identity) != 0) {
		saved_errno = errno;
		(void)close(fd);
		errno = saved_errno;
		return -1;
	}

	if(truncate && ftruncate(fd, 0) != 0) {
		saved_errno = errno;
		(void)close(fd);
		errno = saved_errno;
		return -1;
	}
	return fd;

remove_created:
	(void)close(fd);
	(void)unlinkat(dir_fd, name, 0);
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
