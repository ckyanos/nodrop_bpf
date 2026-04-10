#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "ioctl.h"

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [start|stop|clean|fetch [file]|count|stat|clear-stat]\n",
		prog);
}

int main(int argc, char *argv[])
{
	int fd;
	int ret = 0;
	FILE *file;
	struct buffer_count_info cinfo;
	struct fetch_buffer_struct fetch;
	struct nod_event_statistic stat;
	const char *cmd;
	const char *prog;

	prog = argv[0] ? argv[0] : "nodrop_kmod_ctl";
	if(argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
		print_usage(prog);
		return argc < 2 ? 2 : 0;
	}
	cmd = argv[1];

	fd = open(NOD_IOCTL_PATH, O_RDWR);
	if(fd < 0) {
		fprintf(stderr,
			"Cannot open %s: %s\n"
			"Hint: ensure nodrop kernel module is loaded before using ioctl control.\n",
			NOD_IOCTL_PATH,
			strerror(errno));
		return 127;
	}

	if(!strcmp(cmd, "clean")) {
		if(!ioctl(fd, NOD_IOCTL_CLEAR_BUFFER, 0))
			fprintf(stderr, "Success\n");
	} else if(!strcmp(cmd, "fetch")) {
		if((ret = ioctl(fd, NOD_IOCTL_READ_BUFFER_COUNT_INFO, &cinfo))) {
			fprintf(stderr, "Get Buffer Count Info failed, reason %d\n", ret);
			ret = -1;
			goto out;
		}

		fetch.len = cinfo.unflushed_len;
		if(!fetch.len) {
			fprintf(stderr, "No unflushed events available\n");
			goto out;
		}
		fetch.buf = malloc(fetch.len);
		if(!fetch.buf) {
			fprintf(stderr, "Allocate memory failed\n");
			ret = -1;
			goto out;
		}

		if((ret = ioctl(fd, NOD_IOCTL_FETCH_BUFFER, &fetch))) {
			fprintf(stderr, "Fetch Buffer failed, reason %d\n", ret);
			free(fetch.buf);
			ret = -1;
			goto out;
		}

		if(argc <= 2) {
			file = stdout;
		} else {
			file = fopen(argv[2], "wb");
		}
		if(!file) {
			fprintf(stderr, "Cannot open file\n");
			free(fetch.buf);
			ret = -1;
			goto out;
		}

		if(fwrite(fetch.buf, 1, fetch.len, file) == fetch.len) {
			fprintf(stderr,
				"Write %lu bytes to file %s\n",
				fetch.len,
				argc <= 2 ? "stdout" : argv[2]);
		} else {
			fprintf(stderr,
				"Write to file %s failed\n",
				argc <= 2 ? "stdout" : argv[2]);
			ret = -1;
		}

		if(file != stdout)
			fclose(file);
		free(fetch.buf);
	} else if(!strcmp(cmd, "count")) {
		if(!ioctl(fd, NOD_IOCTL_READ_BUFFER_COUNT_INFO, &cinfo)) {
			printf("event_count=%lu,unflushed_count=%lu,unflushed_len=%lu\n",
			       cinfo.event_count,
			       cinfo.unflushed_count,
			       cinfo.unflushed_len);
		}
	} else if(!strcmp(cmd, "stat")) {
		if(!ioctl(fd, NOD_IOCTL_READ_STATISTICS, &stat)) {
			printf("n_evts\tdrop_evts\tdrop_unsolved\n%ld\t%ld\t%ld\n",
			       stat.n_evts,
			       stat.n_drop_evts,
			       stat.n_drop_evts_unsolved);
		}
	} else if(!strcmp(cmd, "clear-stat")) {
		if(!ioctl(fd, NOD_IOCTL_CLEAR_STATISTICS, 0))
			fprintf(stderr, "Statistics cleared\n");
	} else if(!strcmp(cmd, "stop")) {
		if(!ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0))
			fprintf(stderr, "Stopped\n");
	} else if(!strcmp(cmd, "start")) {
		if(!ioctl(fd, NOD_IOCTL_START_RECORDING, 0))
			fprintf(stderr, "Start\n");
	} else {
		fprintf(stderr, "Unknown cmd %s\n", cmd);
		print_usage(prog);
		ret = 2;
	}

out:
	close(fd);
	return ret;
}
