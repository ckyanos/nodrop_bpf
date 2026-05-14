// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/sem.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

union semun {
	int val;
	struct semid_ds *buf;
	unsigned short *array;
	struct seminfo *__buf;
};

int main(int argc, char **argv)
{
	struct sembuf ops[2];
	struct pollfd pfd;
	struct timespec timeout;
	sigset_t sigmask;
	union semun arg;
	const char *mount_dir;
	char byte = 'x';
	char line[160];
	int pipefds[2];
	int semid;
	int semctl_set;
	int semop_res;
	int ppoll_res;
	int mount_res;
	int semctl_rm;
	int len;

	if(argc != 2) {
		_exit(64);
	}
	mount_dir = argv[1];

	if(pipe(pipefds) < 0) {
		_exit(65);
	}
	if(write(pipefds[1], &byte, sizeof(byte)) != sizeof(byte)) {
		_exit(66);
	}

	raise(SIGSTOP);

	semid = semget(IPC_PRIVATE, 1, IPC_CREAT | IPC_EXCL | 0600);
	if(semid < 0) {
		_exit(67);
	}
	arg.val = 1;
	semctl_set = semctl(semid, 0, SETVAL, arg);

	memset(ops, 0, sizeof(ops));
	ops[0].sem_num = 0;
	ops[0].sem_op = -1;
	ops[0].sem_flg = SEM_UNDO | IPC_NOWAIT;
	ops[1].sem_num = 0;
	ops[1].sem_op = 1;
	ops[1].sem_flg = 0;
#ifdef SYS_semop
	semop_res = (int)syscall(SYS_semop, semid, ops, 2);
#else
	semop_res = semop(semid, ops, 2);
#endif

	pfd.fd = pipefds[0];
	pfd.events = POLLIN;
	pfd.revents = 0;
	timeout.tv_sec = 0;
	timeout.tv_nsec = 5000000;
	sigemptyset(&sigmask);
	ppoll_res = ppoll(&pfd, 1, &timeout, &sigmask);

	mount_res = mount("none", mount_dir, "tmpfs", MS_RDONLY | MS_NOSUID, NULL);

	semctl_rm = semctl(semid, 0, IPC_RMID, arg);

	len = snprintf(line,
		       sizeof(line),
		       "semid=%d semctl_set=%d semop=%d ppoll=%d mount=%d semctl_rm=%d\n",
		       semid,
		       semctl_set,
		       semop_res,
		       ppoll_res,
		       mount_res,
		       semctl_rm);
	if(len > 0) {
		(void)write(STDOUT_FILENO, line, (size_t)len);
	}

	close(pipefds[0]);
	close(pipefds[1]);
	_exit((semctl_set == 0 && semop_res == 0 && ppoll_res == 1 && semctl_rm == 0) ? 0 : 1);
}
