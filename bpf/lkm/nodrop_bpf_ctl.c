#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <unistd.h>

#include "ioctl.h"
#include "nodrop_bpf_abi.h"

#define NODROP_BPF_DEFAULT_BPFFS_DIR "/sys/fs/bpf/nodrop_bpf"
#define NODROP_BPF_DEFAULT_STATE_FILE "/tmp/nodrop_bpf/nodrop_bpf_ctl.state"
#define NODROP_BPF_DEFAULT_STATS_FILE "/tmp/nodrop_bpf/nodrop_bpf_stats.env"
#define NODROP_BPF_DEFAULT_LOG_FILE "/tmp/nodrop_bpf/nodrop_bpf_collector.log"
#define NODROP_BPF_DEFAULT_OUTPUT_DIR "/tmp/nodrop_bpf/user"

struct ctl_config {
	uint32_t mode;
	uint32_t target_pid;
	uint32_t ring_size_mb;
	uint32_t max_channels;
	uint32_t thread_sync_interval_ms;
	uint32_t threadlet_mode;
	uint32_t nodrop_bpf_threadlet_enable;
	uint32_t flags;
	bool status_json;
	char target_comm[NODROP_BPF_COMM_LEN];
	char bpffs_dir[NODROP_BPF_BPFFS_DIR_MAX];
	char nodrop_bin[PATH_MAX];
	char state_file[PATH_MAX];
	char stats_file[PATH_MAX];
	char log_file[PATH_MAX];
	char output_dir[PATH_MAX];
};

struct ctl_state_file {
	pid_t collector_pid;
	uint32_t mode;
	uint32_t target_pid;
	uint32_t ring_size_mb;
	uint32_t max_channels;
	uint32_t thread_sync_interval_ms;
	uint32_t threadlet_mode;
	uint32_t nodrop_bpf_threadlet_enable;
	uint32_t flags;
	char target_comm[NODROP_BPF_COMM_LEN];
	char stats_file[PATH_MAX];
	char bpffs_dir[NODROP_BPF_BPFFS_DIR_MAX];
	char nodrop_bin[PATH_MAX];
	char output_dir[PATH_MAX];
};

struct ctl_stats_file {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
	uint64_t dropped_ring_full;
	uint64_t dropped_not_ready;
	uint64_t skipped;
	uint64_t isolated;
	uint64_t attach_ok;
	uint64_t attach_fail;
	uint64_t active_threads;
};

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage:\n"
		"  %s start [--mode targeted|global] [--pid N] [--name COMM] [--ring-size-mb N]\n"
		"           [--max-channels N] [--thread-sync-interval-ms N] [--nodrop-bpf-threadlet 0|1]\n"
		"           [--bpffs-dir PATH] [--nodrop-bin PATH]\n"
		"           [--state-file PATH] [--stats-file PATH] [--log-file PATH] [--output-dir PATH]\n"
		"  %s stop  [--state-file PATH]\n"
		"  %s status [--state-file PATH] [--json]\n",
		prog,
		prog,
		prog);
}

static int parse_u32(const char *flag, const char *value, uint32_t *out)
{
	unsigned long parsed;
	char *end = NULL;

	if(!value || !out) {
		return -1;
	}
	errno = 0;
	parsed = strtoul(value, &end, 10);
	if(errno != 0 || end == value || *end != '\0' || parsed > UINT32_MAX) {
		fprintf(stderr, "invalid %s value: %s\n", flag, value);
		return -1;
	}
	*out = (uint32_t)parsed;
	return 0;
}

static int ensure_dir(const char *dir)
{
	if(mkdir(dir, 0755) == 0 || errno == EEXIST) {
		return 0;
	}
	return -1;
}

static int ensure_parent_dir(const char *path)
{
	char tmp[PATH_MAX];
	char *slash;

	if(!path || path[0] == '\0') {
		return -1;
	}
	if(strlen(path) >= sizeof(tmp)) {
		return -1;
	}
	snprintf(tmp, sizeof(tmp), "%s", path);
	slash = strrchr(tmp, '/');
	if(!slash) {
		return 0;
	}
	if(slash == tmp) {
		return 0;
	}
	*slash = '\0';
	return ensure_dir(tmp);
}

static int detect_default_nodrop_bin(char *buf, size_t buf_sz)
{
	char exe_path[PATH_MAX];
	ssize_t n;
	char *slash;

	if(!buf || buf_sz == 0) {
		return -1;
	}

	n = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
	if(n <= 0) {
		snprintf(buf, buf_sz, "nodrop");
		return 0;
	}
	exe_path[n] = '\0';
	slash = strrchr(exe_path, '/');
	if(!slash) {
		snprintf(buf, buf_sz, "nodrop");
		return 0;
	}
	*slash = '\0';
	if(snprintf(buf, buf_sz, "%s/nodrop", exe_path) >= (int)buf_sz) {
		return -1;
	}
	if(access(buf, X_OK) == 0) {
		return 0;
	}
	snprintf(buf, buf_sz, "nodrop");
	return 0;
}

static void init_default_config(struct ctl_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->mode = NODROP_BPF_MODE_TARGETED;
	cfg->ring_size_mb = 1;
	cfg->max_channels = 1;
	cfg->thread_sync_interval_ms = 100;
	cfg->threadlet_mode = NODROP_BPF_THREADLET_MODE_FULL;
	cfg->nodrop_bpf_threadlet_enable = 1;
	cfg->flags = NODROP_BPF_FLAG_THREADLET_FULL | NODROP_BPF_FLAG_NO_FALLBACK |
		     NODROP_BPF_FLAG_NO_DUAL_WRITE;
	cfg->status_json = false;
	snprintf(cfg->bpffs_dir, sizeof(cfg->bpffs_dir), "%s", NODROP_BPF_DEFAULT_BPFFS_DIR);
	snprintf(cfg->state_file, sizeof(cfg->state_file), "%s", NODROP_BPF_DEFAULT_STATE_FILE);
	snprintf(cfg->stats_file, sizeof(cfg->stats_file), "%s", NODROP_BPF_DEFAULT_STATS_FILE);
	snprintf(cfg->log_file, sizeof(cfg->log_file), "%s", NODROP_BPF_DEFAULT_LOG_FILE);
	snprintf(cfg->output_dir, sizeof(cfg->output_dir), "%s", NODROP_BPF_DEFAULT_OUTPUT_DIR);
	(void)detect_default_nodrop_bin(cfg->nodrop_bin, sizeof(cfg->nodrop_bin));
}

static bool pid_alive(pid_t pid)
{
	if(pid <= 0) {
		return false;
	}
	if(kill(pid, 0) == 0 || errno == EPERM) {
		return true;
	}
	return false;
}

static void try_raise_memlock(void)
{
	struct rlimit rlim = {
		.rlim_cur = RLIM_INFINITY,
		.rlim_max = RLIM_INFINITY,
	};

	(void)setrlimit(RLIMIT_MEMLOCK, &rlim);
}

static int write_state_file(const char *path, const struct ctl_state_file *state)
{
	FILE *fp;

	if(!path || !state) {
		return -1;
	}
	if(ensure_parent_dir(path) != 0) {
		return -1;
	}

	fp = fopen(path, "w");
	if(!fp) {
		return -1;
	}

	fprintf(fp, "collector_pid=%d\n", (int)state->collector_pid);
	fprintf(fp, "mode=%u\n", state->mode);
	fprintf(fp, "target_pid=%u\n", state->target_pid);
	fprintf(fp, "ring_size_mb=%u\n", state->ring_size_mb);
	fprintf(fp, "max_channels=%u\n", state->max_channels);
	fprintf(fp, "thread_sync_interval_ms=%u\n", state->thread_sync_interval_ms);
	fprintf(fp, "threadlet_mode=%u\n", state->threadlet_mode);
	fprintf(fp, "nodrop_bpf_threadlet_enable=%u\n", state->nodrop_bpf_threadlet_enable);
	fprintf(fp, "flags=%u\n", state->flags);
	fprintf(fp, "target_comm=%s\n", state->target_comm);
	fprintf(fp, "stats_file=%s\n", state->stats_file);
	fprintf(fp, "bpffs_dir=%s\n", state->bpffs_dir);
	fprintf(fp, "nodrop_bin=%s\n", state->nodrop_bin);
	fprintf(fp, "output_dir=%s\n", state->output_dir);
	fclose(fp);
	return 0;
}

static int read_state_file(const char *path, struct ctl_state_file *state)
{
	FILE *fp;
	char line[1024];

	if(!path || !state) {
		return -1;
	}
	memset(state, 0, sizeof(*state));

	fp = fopen(path, "r");
	if(!fp) {
		return -1;
	}

	while(fgets(line, sizeof(line), fp)) {
		char key[64] = {};
		char value[PATH_MAX] = {};

		if(sscanf(line, "%63[^=]=%1023[^\n]", key, value) != 2) {
			continue;
		}
		if(strcmp(key, "collector_pid") == 0) {
			state->collector_pid = (pid_t)strtol(value, NULL, 10);
		} else if(strcmp(key, "mode") == 0) {
			state->mode = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "target_pid") == 0) {
			state->target_pid = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "ring_size_mb") == 0) {
			state->ring_size_mb = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "max_channels") == 0) {
			state->max_channels = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "thread_sync_interval_ms") == 0) {
			state->thread_sync_interval_ms = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "threadlet_mode") == 0) {
			state->threadlet_mode = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "nodrop_bpf_threadlet_enable") == 0) {
			state->nodrop_bpf_threadlet_enable = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "flags") == 0) {
			state->flags = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "target_comm") == 0) {
			snprintf(state->target_comm, sizeof(state->target_comm), "%s", value);
		} else if(strcmp(key, "stats_file") == 0) {
			snprintf(state->stats_file, sizeof(state->stats_file), "%s", value);
		} else if(strcmp(key, "bpffs_dir") == 0) {
			strncpy(state->bpffs_dir, value, sizeof(state->bpffs_dir) - 1);
			state->bpffs_dir[sizeof(state->bpffs_dir) - 1] = '\0';
		} else if(strcmp(key, "nodrop_bin") == 0) {
			snprintf(state->nodrop_bin, sizeof(state->nodrop_bin), "%s", value);
		} else if(strcmp(key, "output_dir") == 0) {
			snprintf(state->output_dir, sizeof(state->output_dir), "%s", value);
		}
	}

	fclose(fp);
	return 0;
}

static int read_stats_file(const char *path, struct ctl_stats_file *stats)
{
	FILE *fp;
	char line[512];

	if(!path || !stats) {
		return -1;
	}
	memset(stats, 0, sizeof(*stats));

	fp = fopen(path, "r");
	if(!fp) {
		return -1;
	}

	while(fgets(line, sizeof(line), fp)) {
		char key[64] = {};
		unsigned long long val = 0;

		if(sscanf(line, "%63[^=]=%llu", key, &val) != 2) {
			continue;
		}
		if(strcmp(key, "seen") == 0) {
			stats->seen = val;
		} else if(strcmp(key, "emitted") == 0) {
			stats->emitted = val;
		} else if(strcmp(key, "dropped") == 0) {
			stats->dropped = val;
		} else if(strcmp(key, "dropped_ring_full") == 0) {
			stats->dropped_ring_full = val;
		} else if(strcmp(key, "dropped_not_ready") == 0) {
			stats->dropped_not_ready = val;
		} else if(strcmp(key, "skipped") == 0) {
			stats->skipped = val;
		} else if(strcmp(key, "isolated") == 0) {
			stats->isolated = val;
		} else if(strcmp(key, "attach_ok") == 0) {
			stats->attach_ok = val;
		} else if(strcmp(key, "attach_fail") == 0) {
			stats->attach_fail = val;
		} else if(strcmp(key, "active_threads") == 0) {
			stats->active_threads = val;
		}
	}

	fclose(fp);
	return 0;
}

static int open_ioctl_fd(void)
{
	int fd = open(NODROP_BPF_IOCTL_PATH, O_RDWR);

	if(fd < 0) {
		fprintf(stderr, "cannot open %s: %s\n", NODROP_BPF_IOCTL_PATH, strerror(errno));
	}
	return fd;
}

static int parse_start_args(int argc, char **argv, struct ctl_config *cfg)
{
	for(int i = 2; i < argc; ++i) {
		if(strcmp(argv[i], "--mode") == 0) {
			if(i + 1 >= argc) {
				return -1;
			}
			++i;
			if(strcmp(argv[i], "targeted") == 0) {
				cfg->mode = NODROP_BPF_MODE_TARGETED;
			} else if(strcmp(argv[i], "global") == 0) {
				cfg->mode = NODROP_BPF_MODE_GLOBAL;
			} else {
				return -1;
			}
		} else if(strcmp(argv[i], "--pid") == 0) {
			if(i + 1 >= argc || parse_u32("--pid", argv[++i], &cfg->target_pid) != 0) {
				return -1;
			}
		} else if(strcmp(argv[i], "--name") == 0 ||
			  strcmp(argv[i], "--comm") == 0 ||
			  strcmp(argv[i], "--process-name") == 0) {
			if(i + 1 >= argc || argv[i + 1][0] == '\0') {
				return -1;
			}
			snprintf(cfg->target_comm, sizeof(cfg->target_comm), "%s", argv[++i]);
		} else if(strcmp(argv[i], "--ring-size-mb") == 0) {
			if(i + 1 >= argc ||
			   parse_u32("--ring-size-mb", argv[++i], &cfg->ring_size_mb) != 0) {
				return -1;
			}
		} else if(strcmp(argv[i], "--thread-ring-size-mb") == 0) {
			if(i + 1 >= argc ||
			   parse_u32("--thread-ring-size-mb", argv[++i], &cfg->ring_size_mb) != 0) {
				return -1;
			}
		} else if(strcmp(argv[i], "--max-channels") == 0) {
			if(i + 1 >= argc ||
			   parse_u32("--max-channels", argv[++i], &cfg->max_channels) != 0) {
				return -1;
			}
		} else if(strcmp(argv[i], "--thread-sync-interval-ms") == 0) {
			if(i + 1 >= argc ||
			   parse_u32("--thread-sync-interval-ms",
				     argv[++i],
				     &cfg->thread_sync_interval_ms) != 0) {
				return -1;
			}
		} else if(strcmp(argv[i], "--nodrop-bpf-threadlet") == 0) {
			if(i + 1 >= argc ||
			   parse_u32("--nodrop-bpf-threadlet",
				     argv[++i],
				     &cfg->nodrop_bpf_threadlet_enable) != 0) {
				return -1;
			}
		} else if(strcmp(argv[i], "--bpffs-dir") == 0) {
			if(i + 1 >= argc) {
				return -1;
			}
			snprintf(cfg->bpffs_dir, sizeof(cfg->bpffs_dir), "%s", argv[++i]);
		} else if(strcmp(argv[i], "--nodrop-bin") == 0) {
			if(i + 1 >= argc) {
				return -1;
			}
			snprintf(cfg->nodrop_bin, sizeof(cfg->nodrop_bin), "%s", argv[++i]);
		} else if(strcmp(argv[i], "--state-file") == 0) {
			if(i + 1 >= argc) {
				return -1;
			}
			snprintf(cfg->state_file, sizeof(cfg->state_file), "%s", argv[++i]);
		} else if(strcmp(argv[i], "--stats-file") == 0) {
			if(i + 1 >= argc) {
				return -1;
			}
			snprintf(cfg->stats_file, sizeof(cfg->stats_file), "%s", argv[++i]);
		} else if(strcmp(argv[i], "--log-file") == 0) {
			if(i + 1 >= argc) {
				return -1;
			}
			snprintf(cfg->log_file, sizeof(cfg->log_file), "%s", argv[++i]);
		} else if(strcmp(argv[i], "--output-dir") == 0) {
			if(i + 1 >= argc) {
				return -1;
			}
			snprintf(cfg->output_dir, sizeof(cfg->output_dir), "%s", argv[++i]);
		} else {
			return -1;
		}
	}

	if(cfg->target_comm[0] != '\0') {
		cfg->mode = NODROP_BPF_MODE_COMM;
		cfg->target_pid = 0;
	} else if(cfg->mode == NODROP_BPF_MODE_TARGETED && cfg->target_pid == 0) {
		fprintf(stderr, "--mode targeted requires --pid or --name\n");
		return -1;
	}
	if(cfg->ring_size_mb == 0 || cfg->max_channels == 0 || cfg->thread_sync_interval_ms == 0) {
		return -1;
	}
	if(cfg->nodrop_bpf_threadlet_enable > 1) {
		return -1;
	}
	if(cfg->nodrop_bpf_threadlet_enable) {
		cfg->threadlet_mode = NODROP_BPF_THREADLET_MODE_FULL;
		cfg->flags |= NODROP_BPF_FLAG_THREADLET_FULL | NODROP_BPF_FLAG_NO_FALLBACK |
			      NODROP_BPF_FLAG_NO_DUAL_WRITE;
	} else {
		cfg->threadlet_mode = NODROP_BPF_THREADLET_MODE_NONE;
		cfg->flags = 0;
	}
	return 0;
}

static int parse_state_file_arg(int argc,
				char **argv,
				char *out,
				size_t out_sz,
				bool *status_json)
{
	for(int i = 2; i < argc; ++i) {
		if(strcmp(argv[i], "--state-file") == 0) {
			if(i + 1 >= argc) {
				return -1;
			}
			snprintf(out, out_sz, "%s", argv[++i]);
		} else if(strcmp(argv[i], "--json") == 0) {
			if(status_json) {
				*status_json = true;
			} else {
				return -1;
			}
		} else {
			return -1;
		}
	}
	return 0;
}

static int daemon_spawn_collector(const struct ctl_config *cfg)
{
	char pid_buf[32];
	char channel_buf[32];
	char ring_size_buf[32];
	char sync_interval_buf[32];
	char comm_buf[NODROP_BPF_COMM_LEN];
	char *args[32];
	size_t idx = 0;
	pid_t child;
	int fd;

	if(access(cfg->nodrop_bin, X_OK) != 0) {
		fprintf(stderr, "nodrop binary is not executable: %s\n", cfg->nodrop_bin);
		return -1;
	}

	snprintf(channel_buf, sizeof(channel_buf), "%u", cfg->max_channels);
	snprintf(pid_buf, sizeof(pid_buf), "%u", cfg->target_pid);
	snprintf(ring_size_buf, sizeof(ring_size_buf), "%u", cfg->ring_size_mb);
	snprintf(sync_interval_buf, sizeof(sync_interval_buf), "%u", cfg->thread_sync_interval_ms);
	snprintf(comm_buf, sizeof(comm_buf), "%s", cfg->target_comm);

	child = fork();
	if(child < 0) {
		return -1;
	}
	if(child > 0) {
		return child;
	}

	if(setsid() < 0) {
		_exit(127);
	}

	fd = open(cfg->log_file, O_CREAT | O_WRONLY | O_APPEND, 0644);
	if(fd >= 0) {
		(void)dup2(fd, STDOUT_FILENO);
		(void)dup2(fd, STDERR_FILENO);
		if(fd > STDERR_FILENO) {
			close(fd);
		}
	}

	try_raise_memlock();

	args[idx++] = (char *)cfg->nodrop_bin;
	args[idx++] = "--live";
	args[idx++] = "--thread-isolation-enable";
	args[idx++] = cfg->nodrop_bpf_threadlet_enable ? "0" : "1";
	args[idx++] = "--strict-thread-isolation-enable";
	args[idx++] = cfg->nodrop_bpf_threadlet_enable ? "0" : "1";
	args[idx++] = "--nodrop-bpf-threadlet-enable";
	args[idx++] = cfg->nodrop_bpf_threadlet_enable ? "1" : "0";
	if(!cfg->nodrop_bpf_threadlet_enable) {
		args[idx++] = "--isolation-channels";
		args[idx++] = channel_buf;
	}
	args[idx++] = "--nodrop-bpf-ioctl";
	args[idx++] = NODROP_BPF_IOCTL_PATH;
	args[idx++] = "--thread-ring-size-mb";
	args[idx++] = ring_size_buf;
	args[idx++] = "--thread-sync-interval-ms";
	args[idx++] = sync_interval_buf;
	args[idx++] = "--stats-interval-sec";
	args[idx++] = "1";
	args[idx++] = "--stats-file";
	args[idx++] = (char *)cfg->stats_file;
	if(cfg->mode == NODROP_BPF_MODE_TARGETED) {
		args[idx++] = "--pid";
		args[idx++] = pid_buf;
	} else if(cfg->mode == NODROP_BPF_MODE_COMM) {
		args[idx++] = "--comm";
		args[idx++] = comm_buf;
	}
	args[idx] = NULL;

	execv(cfg->nodrop_bin, args);
	_exit(127);
}

static int do_start(const struct ctl_config *cfg)
{
	struct ctl_state_file state = {};
	struct nodrop_bpf_enable_req req = {};
	struct nodrop_bpf_status gate_status = {};
	struct ctl_state_file existing = {};
	int fd;
	int rc;
	int child_status;
	pid_t wr;
	pid_t collector_pid;

	if(ensure_dir("/tmp/nodrop_bpf") != 0) {
		fprintf(stderr, "failed to prepare /tmp/nodrop_bpf\n");
		return 1;
	}

	if(read_state_file(cfg->state_file, &existing) == 0) {
		if(pid_alive(existing.collector_pid)) {
			printf("nodrop_bpf_ctl already running (pid=%d)\n",
			       (int)existing.collector_pid);
			return 0;
		}
		(void)unlink(cfg->state_file);
	}

	fd = open_ioctl_fd();
	if(fd < 0) {
		return 1;
	}

	/* Best-effort stale cleanup so start is idempotent across crashes. */
	(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
	(void)ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0);

	memset(&req, 0, sizeof(req));
	req.mode = cfg->mode;
	req.target_pid = cfg->target_pid;
	snprintf(req.target_comm, sizeof(req.target_comm), "%s", cfg->target_comm);
	req.ring_size_mb = cfg->ring_size_mb;
	req.max_channels = cfg->max_channels;
	req.threadlet_mode = cfg->threadlet_mode;
	req.nodrop_bpf_threadlet_enable = cfg->nodrop_bpf_threadlet_enable;
	req.flags = cfg->flags;
	snprintf(req.bpffs_dir, sizeof(req.bpffs_dir), "%s", cfg->bpffs_dir);

	rc = ioctl(fd, NOD_IOCTL_NODROP_BPF_ENABLE, &req);
	if(rc != 0) {
		fprintf(stderr, "NODROP_BPF_ENABLE failed: %s\n", strerror(errno));
		close(fd);
		return 1;
	}

	rc = ioctl(fd, NOD_IOCTL_START_RECORDING, 0);
	if(rc != 0) {
		fprintf(stderr, "START_RECORDING failed: %s\n", strerror(errno));
		(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
		close(fd);
		return 1;
	}
	close(fd);

	if(ensure_parent_dir(cfg->log_file) != 0 || ensure_parent_dir(cfg->stats_file) != 0 ||
	   ensure_parent_dir(cfg->state_file) != 0 || ensure_dir(cfg->output_dir) != 0) {
		fprintf(stderr, "failed to prepare output directories\n");
		return 1;
	}

	collector_pid = daemon_spawn_collector(cfg);
	if(collector_pid < 0) {
		fd = open_ioctl_fd();
		if(fd >= 0) {
			(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
			(void)ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0);
			close(fd);
		}
		return 1;
	}
	for(int i = 0; i < 50; ++i) {
		wr = waitpid(collector_pid, &child_status, WNOHANG);
		if(wr == collector_pid) {
			break;
		}
		if(!pid_alive(collector_pid)) {
			break;
		}
		usleep(100000);
	}
	wr = waitpid(collector_pid, &child_status, WNOHANG);
	if(wr == collector_pid || !pid_alive(collector_pid)) {
		bool target_gone = false;
		int qfd = -1;
		struct nodrop_bpf_status quick_status = {};

		if(cfg->mode == NODROP_BPF_MODE_TARGETED &&
		   cfg->target_pid > 0 &&
		   !pid_alive((pid_t)cfg->target_pid)) {
			target_gone = true;
		}
		qfd = open_ioctl_fd();
		if(qfd >= 0) {
			(void)ioctl(qfd, NOD_IOCTL_NODROP_BPF_QUERY, &quick_status);
			close(qfd);
		}
		if(target_gone) {
			fd = open_ioctl_fd();
			if(fd >= 0) {
				(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
				(void)ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0);
				close(fd);
			}
			(void)unlink(cfg->state_file);
			printf("nodrop_bpf_ctl start completed: target pid=%u exited quickly "
			       "(seen=%llu emitted=%llu dropped=%llu), runtime cleaned up\n",
			       cfg->target_pid,
			       (unsigned long long)quick_status.seen,
			       (unsigned long long)quick_status.emitted,
			       (unsigned long long)quick_status.dropped_total);
			return 0;
		}
		if(wr == collector_pid) {
			if(WIFEXITED(child_status)) {
				fprintf(stderr,
					"collector exited too early (pid=%d exit_code=%d), see log: %s\n",
					(int)collector_pid,
					WEXITSTATUS(child_status),
					cfg->log_file);
			} else if(WIFSIGNALED(child_status)) {
				fprintf(stderr,
					"collector exited too early (pid=%d signal=%d), see log: %s\n",
					(int)collector_pid,
					WTERMSIG(child_status),
					cfg->log_file);
			} else {
				fprintf(stderr,
					"collector exited too early (pid=%d), see log: %s\n",
					(int)collector_pid,
					cfg->log_file);
			}
		} else {
			fprintf(stderr,
				"collector exited too early (pid=%d), see log: %s\n",
				(int)collector_pid,
				cfg->log_file);
		}
		fd = open_ioctl_fd();
		if(fd >= 0) {
			(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
			(void)ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0);
			close(fd);
		}
		return 1;
	}
	fd = open_ioctl_fd();
	if(fd >= 0) {
		if(ioctl(fd, NOD_IOCTL_NODROP_BPF_QUERY, &gate_status) != 0) {
			fprintf(stderr, "NODROP_BPF_QUERY failed after start: %s\n", strerror(errno));
		}
		close(fd);
	}
	if(cfg->nodrop_bpf_threadlet_enable &&
	   (!gate_status.nodrop_bpf_gate || gate_status.dual_write_detected ||
	    gate_status.runtime_state != NODROP_BPF_RUNTIME_RECORDING ||
	    gate_status.invariant_violation != 0U)) {
		fprintf(stderr,
			"nodrop_bpf gate check failed (nodrop_bpf_gate=%u dual_write_detected=%u runtime_state=%u invariant_violation=%u)\n",
			gate_status.nodrop_bpf_gate,
			gate_status.dual_write_detected,
			gate_status.runtime_state,
			gate_status.invariant_violation);
		(void)kill(collector_pid, SIGTERM);
		fd = open_ioctl_fd();
		if(fd >= 0) {
			(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
			(void)ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0);
			close(fd);
		}
		return 1;
	}
	if(!pid_alive(collector_pid)) {
		fprintf(stderr, "collector health check failed (pid=%d)\n", (int)collector_pid);
		(void)kill(collector_pid, SIGTERM);
		fd = open_ioctl_fd();
		if(fd >= 0) {
			(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
			(void)ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0);
			close(fd);
		}
		return 1;
	}

	state.collector_pid = collector_pid;
	state.mode = cfg->mode;
	state.target_pid = cfg->target_pid;
	state.ring_size_mb = cfg->ring_size_mb;
	state.max_channels = cfg->max_channels;
	state.thread_sync_interval_ms = cfg->thread_sync_interval_ms;
	state.threadlet_mode = cfg->threadlet_mode;
	state.nodrop_bpf_threadlet_enable = cfg->nodrop_bpf_threadlet_enable;
	state.flags = cfg->flags;
	snprintf(state.target_comm, sizeof(state.target_comm), "%s", cfg->target_comm);
	snprintf(state.stats_file, sizeof(state.stats_file), "%s", cfg->stats_file);
	snprintf(state.bpffs_dir, sizeof(state.bpffs_dir), "%s", cfg->bpffs_dir);
	snprintf(state.nodrop_bin, sizeof(state.nodrop_bin), "%s", cfg->nodrop_bin);
	snprintf(state.output_dir, sizeof(state.output_dir), "%s", cfg->output_dir);
	if(write_state_file(cfg->state_file, &state) != 0) {
		fprintf(stderr, "failed to write state file %s\n", cfg->state_file);
		(void)kill(collector_pid, SIGTERM);
		fd = open_ioctl_fd();
		if(fd >= 0) {
			(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
			(void)ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0);
			close(fd);
		}
		return 1;
	}

	printf("nodrop_bpf_ctl started: mode=%s target_pid=%u target_comm=%s collector_pid=%d nodrop_bpf_threadlet=%u\n",
	       cfg->mode == NODROP_BPF_MODE_GLOBAL ? "global" :
		       (cfg->mode == NODROP_BPF_MODE_COMM ? "comm" : "targeted"),
	       cfg->target_pid,
	       cfg->target_comm,
	       (int)collector_pid,
	       cfg->nodrop_bpf_threadlet_enable);
	return 0;
}

static int do_stop(const char *state_file)
{
	struct ctl_state_file state = {};
	int status = 0;
	int fd;

	fd = open_ioctl_fd();
	if(fd >= 0) {
		/* Stop inject first, then stop recording. */
		(void)ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0);
		(void)ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0);
		close(fd);
	}

	if(read_state_file(state_file, &state) == 0 && state.collector_pid > 0) {
		(void)kill(state.collector_pid, SIGTERM);
		for(int i = 0; i < 20; ++i) {
			pid_t wr = waitpid(state.collector_pid, &status, WNOHANG);
			if(wr == state.collector_pid || !pid_alive(state.collector_pid)) {
				break;
			}
			usleep(100000);
		}
		if(pid_alive(state.collector_pid)) {
			(void)kill(state.collector_pid, SIGKILL);
			(void)waitpid(state.collector_pid, &status, 0);
		}
	}

	(void)unlink(state_file);
	printf("nodrop_bpf_ctl stopped\n");
	return 0;
}

static int do_status(const char *state_file, bool as_json)
{
	struct ctl_state_file state = {};
	struct ctl_stats_file stats = {};
	struct nodrop_bpf_status kstatus = {};
	unsigned long long out_active_threads;
	unsigned long long out_seen;
	unsigned long long out_emitted;
	unsigned long long out_dropped;
	unsigned long long out_dropped_ring_full;
	unsigned long long out_dropped_not_ready;
	unsigned long long out_skipped;
	unsigned long long out_isolated;
	unsigned long long out_attach_ok;
	unsigned long long out_attach_fail;
	unsigned long long out_ebpf_seen = 0;
	unsigned long long out_ebpf_emitted = 0;
	unsigned long long out_ebpf_dropped = 0;
	unsigned long long out_threadlet_seen = 0;
	unsigned long long out_threadlet_emitted = 0;
	unsigned long long out_threadlet_dropped = 0;
	int fd;
	bool has_state = false;
	bool has_stats = false;
	const char *note = "ok";
	const char *status_label = "running";
	unsigned int collector_alive = 0;
	bool target_alive = false;

	if(read_state_file(state_file, &state) == 0) {
		has_state = true;
		if(state.stats_file[0] != '\0') {
			has_stats = (read_stats_file(state.stats_file, &stats) == 0);
		}
		collector_alive = pid_alive(state.collector_pid) ? 1U : 0U;
		target_alive = state.target_pid > 0 ? pid_alive((pid_t)state.target_pid) : false;
	}

	fd = open_ioctl_fd();
	if(fd >= 0) {
		if(ioctl(fd, NOD_IOCTL_NODROP_BPF_QUERY, &kstatus) != 0) {
			fprintf(stderr, "NODROP_BPF_QUERY failed: %s\n", strerror(errno));
		}
		close(fd);
	}

	if(!has_state) {
		status_label = kstatus.enabled ? "running" : "stopped";
		out_threadlet_seen = (unsigned long long)kstatus.seen;
		out_threadlet_emitted = (unsigned long long)kstatus.emitted;
		out_threadlet_dropped = (unsigned long long)kstatus.dropped_total;
		if(kstatus.nodrop_bpf_threadlet_enable && out_threadlet_seen > 0) {
			out_ebpf_seen = out_threadlet_seen;
			out_ebpf_emitted = out_threadlet_emitted;
			out_ebpf_dropped = out_threadlet_dropped;
		}
		note = kstatus.enabled ? "live_no_state" : "state_missing";
		if(as_json) {
			printf("{\"status\":\"%s\",\"enabled\":%u,\"mode\":%u,\"target_pid\":%u,\"target_comm\":\"%s\","
			       "\"active_threads\":%u,\"seen\":%llu,\"emitted\":%llu,\"dropped\":%llu,"
			       "\"ebpf_seen\":%llu,\"ebpf_emitted\":%llu,\"ebpf_dropped\":%llu,"
			       "\"threadlet_seen\":%llu,\"threadlet_emitted\":%llu,\"threadlet_dropped\":%llu,"
			       "\"dropped_ring_full\":%llu,\"dropped_not_ready\":%llu,"
			       "\"skipped\":%llu,\"isolated\":%llu,\"attach_ok\":%llu,\"attach_fail\":%llu,"
			       "\"threadlet_mode\":%u,\"nodrop_bpf_threadlet_enable\":%u,\"kfunc_ready\":%u,"
			       "\"threadlet_ready\":%u,\"collector_alive\":%u,\"threadlet_active_threads\":%u,"
			       "\"dual_write_detected\":%u,\"nodrop_bpf_gate\":%u,"
			       "\"flush_event_exit\":%llu,\"flush_process_exit\":%llu,"
			       "\"flush_stop\":%llu,\"flush_watermark\":%llu,"
			       "\"last_error_code\":%d,\"invariant_violation\":%u,"
			       "\"notes\":\"%s\"}\n",
			       status_label,
			       kstatus.enabled,
			       kstatus.mode,
			       kstatus.target_pid,
			       kstatus.target_comm,
			       kstatus.active_threads,
			       (unsigned long long)kstatus.seen,
			       (unsigned long long)kstatus.emitted,
			       (unsigned long long)kstatus.dropped_total,
			       out_ebpf_seen,
			       out_ebpf_emitted,
			       out_ebpf_dropped,
			       out_threadlet_seen,
			       out_threadlet_emitted,
			       out_threadlet_dropped,
			       (unsigned long long)kstatus.dropped_ring_full,
			       (unsigned long long)kstatus.dropped_not_ready,
			       (unsigned long long)kstatus.skipped,
			       (unsigned long long)kstatus.isolated,
			       (unsigned long long)kstatus.attach_ok,
			       (unsigned long long)kstatus.attach_fail,
			       kstatus.threadlet_mode,
			       kstatus.nodrop_bpf_threadlet_enable,
			       kstatus.kfunc_ready,
			       kstatus.threadlet_ready,
			       collector_alive,
			       kstatus.threadlet_active_threads,
			       kstatus.dual_write_detected,
			       kstatus.nodrop_bpf_gate,
			       (unsigned long long)kstatus.flush_event_exit,
			       (unsigned long long)kstatus.flush_process_exit,
			       (unsigned long long)kstatus.flush_stop,
			       (unsigned long long)kstatus.flush_watermark,
			       (int)kstatus.last_error_code,
			       kstatus.invariant_violation,
			       note);
		} else {
			printf("status=%s enabled=%u mode=%u target_pid=%u active_threads=%u seen=%llu emitted=%llu dropped=%llu dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu isolated=%llu attach_ok=%llu attach_fail=%llu threadlet_mode=%u nodrop_bpf_threadlet=%u kfunc_ready=%u threadlet_ready=%u collector_alive=%u threadlet_active_threads=%u dual_write_detected=%u nodrop_bpf_gate=%u flush_event_exit=%llu flush_process_exit=%llu flush_stop=%llu flush_watermark=%llu last_error_code=%d invariant_violation=%u notes=%s\n",
			       status_label,
			       kstatus.enabled,
			       kstatus.mode,
			       kstatus.target_pid,
			       kstatus.active_threads,
			       (unsigned long long)kstatus.seen,
			       (unsigned long long)kstatus.emitted,
			       (unsigned long long)kstatus.dropped_total,
			       (unsigned long long)kstatus.dropped_ring_full,
			       (unsigned long long)kstatus.dropped_not_ready,
			       (unsigned long long)kstatus.skipped,
			       (unsigned long long)kstatus.isolated,
			       (unsigned long long)kstatus.attach_ok,
			       (unsigned long long)kstatus.attach_fail,
			       kstatus.threadlet_mode,
			       kstatus.nodrop_bpf_threadlet_enable,
			       kstatus.kfunc_ready,
			       kstatus.threadlet_ready,
			       collector_alive,
			       kstatus.threadlet_active_threads,
			       kstatus.dual_write_detected,
			       kstatus.nodrop_bpf_gate,
			       (unsigned long long)kstatus.flush_event_exit,
			       (unsigned long long)kstatus.flush_process_exit,
			       (unsigned long long)kstatus.flush_stop,
			       (unsigned long long)kstatus.flush_watermark,
			       (int)kstatus.last_error_code,
			       kstatus.invariant_violation,
			       note);
		}
		return 0;
	}

	if(!collector_alive) {
		if(state.mode == NODROP_BPF_MODE_TARGETED && !target_alive) {
			note = "target_exited";
			status_label = "target-exited";
		} else {
			note = "collector_dead";
			status_label = "collector-dead";
		}
	} else if(!has_stats && !kstatus.nodrop_bpf_threadlet_enable) {
		note = "stats_unavailable";
	} else if(!has_stats && kstatus.nodrop_bpf_threadlet_enable) {
		note = "ok_threadlet_full";
	}

	out_active_threads = (unsigned long long)kstatus.threadlet_active_threads;
	out_seen = (unsigned long long)kstatus.seen;
	out_emitted = (unsigned long long)kstatus.emitted;
	out_dropped = (unsigned long long)kstatus.dropped_total;
	out_dropped_ring_full = (unsigned long long)kstatus.dropped_ring_full;
	out_dropped_not_ready = (unsigned long long)kstatus.dropped_not_ready;
	out_skipped = (unsigned long long)kstatus.skipped;
	out_isolated = (unsigned long long)kstatus.isolated;
	out_attach_ok = (unsigned long long)kstatus.attach_ok;
	out_attach_fail = (unsigned long long)kstatus.attach_fail;
	out_threadlet_seen = (unsigned long long)kstatus.seen;
	out_threadlet_emitted = (unsigned long long)kstatus.emitted;
	out_threadlet_dropped = (unsigned long long)kstatus.dropped_total;
	if(has_stats) {
		out_ebpf_seen = (unsigned long long)stats.seen;
		out_ebpf_emitted = (unsigned long long)stats.emitted;
		out_ebpf_dropped = (unsigned long long)stats.dropped;
	}
	if(out_ebpf_seen == 0 && kstatus.nodrop_bpf_threadlet_enable && out_threadlet_seen > 0) {
		/* In full threadlet mode, use threadlet counters as eBPF source-seen proxy. */
		out_ebpf_seen = out_threadlet_seen;
		out_ebpf_emitted = out_threadlet_emitted;
		out_ebpf_dropped = out_threadlet_dropped;
	}

	if(out_seen == 0 && has_stats && !kstatus.nodrop_bpf_threadlet_enable) {
		out_active_threads = stats.active_threads;
		out_seen = stats.seen;
		out_emitted = stats.emitted;
		out_dropped = stats.dropped;
		out_dropped_ring_full = stats.dropped_ring_full;
		out_dropped_not_ready = stats.dropped_not_ready;
		out_skipped = stats.skipped;
		out_isolated = stats.isolated;
		out_attach_ok = stats.attach_ok;
		out_attach_fail = stats.attach_fail;
	}

	if(as_json) {
		printf("{\"status\":\"%s\",\"enabled\":%u,\"mode\":%u,\"target_pid\":%u,\"target_comm\":\"%s\",\"collector_pid\":%d,"
		       "\"active_threads\":%llu,\"seen\":%llu,\"emitted\":%llu,\"dropped\":%llu,"
		       "\"ebpf_seen\":%llu,\"ebpf_emitted\":%llu,\"ebpf_dropped\":%llu,"
		       "\"threadlet_seen\":%llu,\"threadlet_emitted\":%llu,\"threadlet_dropped\":%llu,"
		       "\"dropped_ring_full\":%llu,\"dropped_not_ready\":%llu,"
		       "\"skipped\":%llu,\"isolated\":%llu,\"attach_ok\":%llu,\"attach_fail\":%llu,"
		       "\"threadlet_mode\":%u,\"nodrop_bpf_threadlet_enable\":%u,\"kfunc_ready\":%u,"
		       "\"threadlet_ready\":%u,\"collector_alive\":%u,\"threadlet_active_threads\":%u,"
		       "\"dual_write_detected\":%u,\"nodrop_bpf_gate\":%u,"
		       "\"flush_event_exit\":%llu,\"flush_process_exit\":%llu,"
		       "\"flush_stop\":%llu,\"flush_watermark\":%llu,"
		       "\"last_error_code\":%d,\"invariant_violation\":%u,"
		       "\"notes\":\"%s\"}\n",
		       status_label,
		       kstatus.enabled,
		       state.mode,
		       state.target_pid,
		       state.target_comm,
		       (int)state.collector_pid,
		       out_active_threads,
		       out_seen,
		       out_emitted,
		       out_dropped,
		       out_ebpf_seen,
		       out_ebpf_emitted,
		       out_ebpf_dropped,
		       out_threadlet_seen,
		       out_threadlet_emitted,
		       out_threadlet_dropped,
		       out_dropped_ring_full,
		       out_dropped_not_ready,
		       out_skipped,
		       out_isolated,
		       out_attach_ok,
		       out_attach_fail,
		       kstatus.threadlet_mode,
		       kstatus.nodrop_bpf_threadlet_enable,
		       kstatus.kfunc_ready,
		       kstatus.threadlet_ready,
		       collector_alive,
		       kstatus.threadlet_active_threads,
		       kstatus.dual_write_detected,
		       kstatus.nodrop_bpf_gate,
		       (unsigned long long)kstatus.flush_event_exit,
		       (unsigned long long)kstatus.flush_process_exit,
		       (unsigned long long)kstatus.flush_stop,
		       (unsigned long long)kstatus.flush_watermark,
		       (int)kstatus.last_error_code,
		       kstatus.invariant_violation,
		       note);
	} else {
		printf("status=%s enabled=%u mode=%u target_pid=%u collector_pid=%d active_threads=%llu seen=%llu emitted=%llu dropped=%llu ebpf_seen=%llu ebpf_emitted=%llu ebpf_dropped=%llu threadlet_seen=%llu threadlet_emitted=%llu threadlet_dropped=%llu dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu isolated=%llu attach_ok=%llu attach_fail=%llu threadlet_mode=%u nodrop_bpf_threadlet=%u kfunc_ready=%u threadlet_ready=%u collector_alive=%u threadlet_active_threads=%u dual_write_detected=%u nodrop_bpf_gate=%u flush_event_exit=%llu flush_process_exit=%llu flush_stop=%llu flush_watermark=%llu last_error_code=%d invariant_violation=%u notes=%s\n",
		       status_label,
		       kstatus.enabled,
		       state.mode,
		       state.target_pid,
		       (int)state.collector_pid,
		       out_active_threads,
		       out_seen,
		       out_emitted,
		       out_dropped,
		       out_ebpf_seen,
		       out_ebpf_emitted,
		       out_ebpf_dropped,
		       out_threadlet_seen,
		       out_threadlet_emitted,
		       out_threadlet_dropped,
		       out_dropped_ring_full,
		       out_dropped_not_ready,
		       out_skipped,
		       out_isolated,
		       out_attach_ok,
		       out_attach_fail,
		       kstatus.threadlet_mode,
		       kstatus.nodrop_bpf_threadlet_enable,
		       kstatus.kfunc_ready,
		       kstatus.threadlet_ready,
		       collector_alive,
		       kstatus.threadlet_active_threads,
		       kstatus.dual_write_detected,
		       kstatus.nodrop_bpf_gate,
		       (unsigned long long)kstatus.flush_event_exit,
		       (unsigned long long)kstatus.flush_process_exit,
		       (unsigned long long)kstatus.flush_stop,
		       (unsigned long long)kstatus.flush_watermark,
		       (int)kstatus.last_error_code,
		       kstatus.invariant_violation,
		       note);
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct ctl_config cfg;
	char state_file[PATH_MAX];

	if(argc < 2) {
		print_usage(argv[0]);
		return 2;
	}

	init_default_config(&cfg);
	snprintf(state_file, sizeof(state_file), "%s", NODROP_BPF_DEFAULT_STATE_FILE);

	if(strcmp(argv[1], "start") == 0) {
		if(parse_start_args(argc, argv, &cfg) != 0) {
			print_usage(argv[0]);
			return 2;
		}
		return do_start(&cfg);
	}

	if(parse_state_file_arg(argc, argv, state_file, sizeof(state_file), &cfg.status_json) != 0) {
		print_usage(argv[0]);
		return 2;
	}

	if(strcmp(argv[1], "stop") == 0) {
		if(cfg.status_json) {
			print_usage(argv[0]);
			return 2;
		}
		return do_stop(state_file);
	}
	if(strcmp(argv[1], "status") == 0) {
		return do_status(state_file, cfg.status_json);
	}

	print_usage(argv[0]);
	return 2;
}
