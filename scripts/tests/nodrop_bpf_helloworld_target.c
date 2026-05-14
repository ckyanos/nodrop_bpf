// SPDX-License-Identifier: MIT

#include <errno.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	const char msg[] = "helloworld\n";
	const char *trigger;

	if(argc != 2) {
		return 2;
	}
	trigger = argv[1];
	for(;;) {
		if(access(trigger, F_OK) == 0) {
			break;
		}
		if(errno != ENOENT) {
			return 3;
		}
		usleep(20000);
	}
	if(write(STDOUT_FILENO, msg, sizeof(msg) - 1) != (ssize_t)(sizeof(msg) - 1)) {
		return 4;
	}
	for(int i = 0; i < 250; i++) {
		(void)getpid();
		(void)access(trigger, F_OK);
		usleep(20000);
	}
	_exit(0);
}
