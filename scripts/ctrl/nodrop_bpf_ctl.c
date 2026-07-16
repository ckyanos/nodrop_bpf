#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <unistd.h>

#include "ioctl.h"
#include "nodrop_bpf_abi.h"
#include "shared_defs.h"

#define NODROP_BPF_DEFAULT_BPFFS_DIR "/sys/fs/bpf/nodrop_bpf"
#define NODROP_BPF_DEFAULT_STATE_FILE "/tmp/nodrop_bpf/nodrop_bpf_ctl.state"
#define NODROP_BPF_DEFAULT_STATS_FILE "/tmp/nodrop_bpf/nodrop_bpf_stats.env"
#define NODROP_BPF_DEFAULT_LOG_FILE "/tmp/nodrop_bpf/nodrop_bpf_collector.log"
#define NODROP_BPF_DEFAULT_OUTPUT_DIR "/tmp/nodrop_bpf/user"
#define NODROP_BPF_DEFAULT_TARGET_UID 1000U
#define NODROP_BPF_STOP_PENDING 75
#define NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH 76
#define NODROP_BPF_RUN_ID_HEX_LEN 32
#define NODROP_BPF_COMPLETION_SCHEMA "nodrop.collector.completion/v1"

struct ctl_config {
	uint32_t mode;
	uint32_t target_pid;
	uint32_t target_uid;
	bool target_uid_set;
	uint32_t ring_size_mb;
	uint32_t data_snaplen;
	bool data_snaplen_set;
	bool status_json;
	char target_comm[NODROP_BPF_COMM_LEN];
	char bpffs_dir[NODROP_BPF_BPFFS_DIR_MAX];
	char nodrop_bin[PATH_MAX];
	char state_file[PATH_MAX];
	char stats_file[PATH_MAX];
	char log_file[PATH_MAX];
	char output_dir[PATH_MAX];
	char lua_path[NODROP_BPF_POLICY_PATH_MAX];
};

struct ctl_state_file {
	pid_t collector_pid;
	uint64_t collector_start_ticks;
	uint32_t mode;
	uint32_t target_pid;
	uint32_t target_uid;
	uint32_t ring_size_mb;
	char run_id[NODROP_BPF_RUN_ID_HEX_LEN + 1];
	char target_comm[NODROP_BPF_COMM_LEN];
	char stats_file[PATH_MAX];
	char log_file[PATH_MAX];
	char completion_receipt[PATH_MAX];
	char bpffs_dir[NODROP_BPF_BPFFS_DIR_MAX];
	char nodrop_bin[PATH_MAX];
	char output_dir[PATH_MAX];
	char lua_path[NODROP_BPF_POLICY_PATH_MAX];
};

struct ctl_completion_receipt {
	char schema[64];
	char run_id[NODROP_BPF_RUN_ID_HEX_LEN + 1];
	char status[16];
	uint64_t ebpf_seen;
	uint64_t ebpf_emitted;
	uint64_t ebpf_dropped;
	uint64_t ebpf_skipped;
	uint64_t ebpf_filtered;
	uint64_t ebpf_attach_fail;
	uint64_t threadlet_seen;
	uint64_t threadlet_emitted;
	uint64_t threadlet_dropped;
	uint64_t threadlet_skipped;
	uint64_t threadlet_filtered;
	uint64_t threadlet_active_threads;
	uint64_t threadlet_invariant_violation;
	uint64_t threadlet_flush_stop;
	uint32_t enabled;
	uint32_t runtime_state;
	uint32_t nodrop_bpf_gate;
	uint32_t active_threads;
	uint64_t fields_seen;
};

enum ctl_receipt_field {
	CTL_RECEIPT_SCHEMA = 1ULL << 0,
	CTL_RECEIPT_RUN_ID = 1ULL << 1,
	CTL_RECEIPT_STATUS = 1ULL << 2,
	CTL_RECEIPT_EBPF_SEEN = 1ULL << 3,
	CTL_RECEIPT_EBPF_EMITTED = 1ULL << 4,
	CTL_RECEIPT_EBPF_DROPPED = 1ULL << 5,
	CTL_RECEIPT_EBPF_SKIPPED = 1ULL << 6,
	CTL_RECEIPT_EBPF_FILTERED = 1ULL << 7,
	CTL_RECEIPT_EBPF_ATTACH_FAIL = 1ULL << 8,
	CTL_RECEIPT_THREADLET_SEEN = 1ULL << 9,
	CTL_RECEIPT_THREADLET_EMITTED = 1ULL << 10,
	CTL_RECEIPT_THREADLET_DROPPED = 1ULL << 11,
	CTL_RECEIPT_THREADLET_SKIPPED = 1ULL << 12,
	CTL_RECEIPT_THREADLET_FILTERED = 1ULL << 13,
	CTL_RECEIPT_THREADLET_ACTIVE = 1ULL << 14,
	CTL_RECEIPT_THREADLET_INVARIANT = 1ULL << 15,
	CTL_RECEIPT_ENABLED = 1ULL << 16,
	CTL_RECEIPT_RUNTIME_STATE = 1ULL << 17,
	CTL_RECEIPT_GATE = 1ULL << 18,
	CTL_RECEIPT_ACTIVE = 1ULL << 19,
	CTL_RECEIPT_THREADLET_FLUSH_STOP = 1ULL << 20,
};

#define CTL_RECEIPT_REQUIRED_FIELDS ((1ULL << 21) - 1ULL)

struct ctl_stats_file {
	uint64_t seen;
	uint64_t emitted;
	uint64_t dropped;
	uint64_t dropped_ring_full;
	uint64_t dropped_not_ready;
	uint64_t skipped;
	uint64_t filtered;
	uint64_t attach_ok;
	uint64_t attach_fail;
	uint64_t active_threads;
};

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"Usage:\n"
		"  %s start [--mode targeted|global] [--pid N] [--name COMM] [--uid all|N] [--ring-size-mb N]\n"
		"           [--data-snaplen N] [--script PATH]\n"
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

static int parse_uid(const char *value, uint32_t *out)
{
	if(value && strcmp(value, "all") == 0) {
		*out = NOD_BPF_BOOTSTRAP_UID_UNSET;
		return 0;
	}
	return parse_u32("--uid", value, out);
}

static const char *format_uid_scope(uint32_t uid, char *buf, size_t buf_sz)
{
	if(uid == NOD_BPF_BOOTSTRAP_UID_UNSET) {
		return "all";
	}
	(void)snprintf(buf, buf_sz, "%u", uid);
	return buf;
}

static uint32_t effective_target_uid(const struct ctl_config *cfg)
{
	if(cfg->target_uid_set) {
		return cfg->target_uid;
	}
	if(cfg->target_comm[0] != '\0') {
		return NOD_BPF_BOOTSTRAP_UID_UNSET;
	}
	return NODROP_BPF_DEFAULT_TARGET_UID;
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
	cfg->target_uid = NODROP_BPF_DEFAULT_TARGET_UID;
	cfg->ring_size_mb = 1;
	cfg->data_snaplen = NOD_BPF_DEFAULT_DATA_SNAPLEN;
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

static int generate_run_id(char *out, size_t out_sz)
{
	unsigned char random_bytes[NODROP_BPF_RUN_ID_HEX_LEN / 2];
	ssize_t got;

	if(!out || out_sz < NODROP_BPF_RUN_ID_HEX_LEN + 1) {
		return -1;
	}
	got = getrandom(random_bytes, sizeof(random_bytes), 0);
	if(got != (ssize_t)sizeof(random_bytes)) {
		return -1;
	}
	for(size_t i = 0; i < sizeof(random_bytes); ++i) {
		(void)snprintf(out + i * 2, out_sz - i * 2, "%02x", random_bytes[i]);
	}
	out[NODROP_BPF_RUN_ID_HEX_LEN] = '\0';
	return 0;
}

static int read_process_identity(pid_t pid, uint64_t *start_ticks, char *state_out)
{
	char path[64];
	char line[4096];
	char *close_paren;
	char *cursor;
	char *save = NULL;
	char *token;
	FILE *fp;
	unsigned int field = 3;

	if(pid <= 0 || !start_ticks) {
		return -EINVAL;
	}
	if(snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid) >= (int)sizeof(path)) {
		return -ENAMETOOLONG;
	}
	fp = fopen(path, "r");
	if(!fp) {
		return errno == ENOENT ? -ESRCH : -errno;
	}
	if(!fgets(line, sizeof(line), fp)) {
		int saved = errno ? errno : EIO;

		fclose(fp);
		return -saved;
	}
	fclose(fp);
	close_paren = strrchr(line, ')');
	if(!close_paren || close_paren[1] != ' ') {
		return -EINVAL;
	}
	cursor = close_paren + 2;
	for(token = strtok_r(cursor, " \n", &save); token;
	    token = strtok_r(NULL, " \n", &save), ++field) {
		if(field == 3 && state_out) {
			*state_out = token[0];
		}
		if(field == 22) {
			char *end = NULL;
			unsigned long long parsed;

			errno = 0;
			parsed = strtoull(token, &end, 10);
			if(errno != 0 || end == token || *end != '\0') {
				return -EINVAL;
			}
			*start_ticks = (uint64_t)parsed;
			return 0;
		}
	}
	return -EINVAL;
}

static int collector_identity_state(pid_t pid, uint64_t expected_start_ticks)
{
	uint64_t actual_start_ticks = 0;
	char state = '\0';
	int rc;

	if(pid <= 0 || expected_start_ticks == 0) {
		return NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH;
	}
	rc = read_process_identity(pid, &actual_start_ticks, &state);
	if(rc == -ESRCH) {
		return 0;
	}
	if(rc != 0) {
		return NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH;
	}
	if(actual_start_ticks != expected_start_ticks) {
		return NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH;
	}
	return state == 'Z' ? 0 : 1;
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
	char tmp_path[PATH_MAX];
	FILE *fp;

	if(!path || !state) {
		return -1;
	}
	if(ensure_parent_dir(path) != 0) {
		return -1;
	}
	if(snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", path, (int)getpid()) >=
	   (int)sizeof(tmp_path)) {
		return -1;
	}

	fp = fopen(tmp_path, "w");
	if(!fp) {
		return -1;
	}

	fprintf(fp, "collector_pid=%d\n", (int)state->collector_pid);
	fprintf(fp,
		"collector_start_ticks=%llu\n",
		(unsigned long long)state->collector_start_ticks);
	fprintf(fp, "run_id=%s\n", state->run_id);
	fprintf(fp, "mode=%u\n", state->mode);
	fprintf(fp, "target_pid=%u\n", state->target_pid);
	fprintf(fp, "target_uid=%u\n", state->target_uid);
	fprintf(fp, "ring_size_mb=%u\n", state->ring_size_mb);
	fprintf(fp, "target_comm=%s\n", state->target_comm);
	fprintf(fp, "stats_file=%s\n", state->stats_file);
	fprintf(fp, "log_file=%s\n", state->log_file);
	fprintf(fp, "completion_receipt=%s\n", state->completion_receipt);
	fprintf(fp, "bpffs_dir=%s\n", state->bpffs_dir);
	fprintf(fp, "nodrop_bin=%s\n", state->nodrop_bin);
	fprintf(fp, "output_dir=%s\n", state->output_dir);
	fprintf(fp, "lua_path=%s\n", state->lua_path);
	if(fclose(fp) != 0 || rename(tmp_path, path) != 0) {
		(void)unlink(tmp_path);
		return -1;
	}
	return 0;
}

static int read_state_file(const char *path, struct ctl_state_file *state)
{
	FILE *fp;
	char line[PATH_MAX + 128];

	if(!path || !state) {
		return -1;
	}
	memset(state, 0, sizeof(*state));
	state->target_uid = NODROP_BPF_DEFAULT_TARGET_UID;

	fp = fopen(path, "r");
	if(!fp) {
		return -1;
	}

	while(fgets(line, sizeof(line), fp)) {
		char key[64] = {};
		char value[PATH_MAX] = {};

		if(sscanf(line, "%63[^=]=%4095[^\n]", key, value) != 2) {
			continue;
		}
		if(strcmp(key, "collector_pid") == 0) {
			state->collector_pid = (pid_t)strtol(value, NULL, 10);
		} else if(strcmp(key, "collector_start_ticks") == 0) {
			state->collector_start_ticks = (uint64_t)strtoull(value, NULL, 10);
		} else if(strcmp(key, "run_id") == 0) {
			snprintf(state->run_id, sizeof(state->run_id), "%s", value);
		} else if(strcmp(key, "mode") == 0) {
			state->mode = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "target_pid") == 0) {
			state->target_pid = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "target_uid") == 0) {
			state->target_uid = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "ring_size_mb") == 0) {
			state->ring_size_mb = (uint32_t)strtoul(value, NULL, 10);
		} else if(strcmp(key, "target_comm") == 0) {
			snprintf(state->target_comm, sizeof(state->target_comm), "%s", value);
		} else if(strcmp(key, "stats_file") == 0) {
			snprintf(state->stats_file, sizeof(state->stats_file), "%s", value);
		} else if(strcmp(key, "log_file") == 0) {
			snprintf(state->log_file, sizeof(state->log_file), "%s", value);
		} else if(strcmp(key, "completion_receipt") == 0) {
			snprintf(state->completion_receipt,
				 sizeof(state->completion_receipt),
				 "%s",
				 value);
		} else if(strcmp(key, "bpffs_dir") == 0) {
			strncpy(state->bpffs_dir, value, sizeof(state->bpffs_dir) - 1);
			state->bpffs_dir[sizeof(state->bpffs_dir) - 1] = '\0';
		} else if(strcmp(key, "nodrop_bin") == 0) {
			snprintf(state->nodrop_bin, sizeof(state->nodrop_bin), "%s", value);
		} else if(strcmp(key, "output_dir") == 0) {
			snprintf(state->output_dir, sizeof(state->output_dir), "%s", value);
		} else if(strcmp(key, "lua_path") == 0) {
			snprintf(state->lua_path, sizeof(state->lua_path), "%s", value);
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
		} else if(strcmp(key, "filtered") == 0) {
			stats->filtered = val;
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

static int parse_receipt_u64(const char *value, uint64_t *out)
{
	char *end = NULL;
	unsigned long long parsed;

	if(!value || !out || value[0] == '\0') {
		return -1;
	}
	errno = 0;
	parsed = strtoull(value, &end, 10);
	if(errno != 0 || end == value || *end != '\0') {
		return -1;
	}
	*out = (uint64_t)parsed;
	return 0;
}

static int receipt_mark_field(struct ctl_completion_receipt *receipt, uint64_t field)
{
	if(receipt->fields_seen & field) {
		return -1;
	}
	receipt->fields_seen |= field;
	return 0;
}

static int read_completion_receipt(const char *path,
				   struct ctl_completion_receipt *receipt)
{
	char line[2048];
	struct stat st;
	FILE *fp;
	int fd;

	if(!path || path[0] != '/' || !receipt) {
		return -1;
	}
	memset(receipt, 0, sizeof(*receipt));
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if(fd < 0) {
		return -1;
	}
	if(fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
	   st.st_size <= 0 || st.st_size > 16384) {
		close(fd);
		return -1;
	}
	fp = fdopen(fd, "r");
	if(!fp) {
		close(fd);
		return -1;
	}
	while(fgets(line, sizeof(line), fp)) {
		char key[64] = {};
		char value[1024] = {};
		uint64_t parsed = 0;
		uint64_t bit = 0;
		uint64_t *u64_out = NULL;
		uint32_t *u32_out = NULL;

		if(sscanf(line, "%63[^=]=%1023[^\n]", key, value) != 2) {
			fclose(fp);
			return -1;
		}
		if(strcmp(key, "schema") == 0) {
			bit = CTL_RECEIPT_SCHEMA;
			if(receipt_mark_field(receipt, bit) != 0 ||
			   snprintf(receipt->schema, sizeof(receipt->schema), "%s", value) >=
				   (int)sizeof(receipt->schema)) {
				fclose(fp);
				return -1;
			}
			continue;
		}
		if(strcmp(key, "run_id") == 0) {
			bit = CTL_RECEIPT_RUN_ID;
			if(receipt_mark_field(receipt, bit) != 0 ||
			   snprintf(receipt->run_id, sizeof(receipt->run_id), "%s", value) >=
				   (int)sizeof(receipt->run_id)) {
				fclose(fp);
				return -1;
			}
			continue;
		}
		if(strcmp(key, "status") == 0) {
			bit = CTL_RECEIPT_STATUS;
			if(receipt_mark_field(receipt, bit) != 0 ||
			   snprintf(receipt->status, sizeof(receipt->status), "%s", value) >=
				   (int)sizeof(receipt->status)) {
				fclose(fp);
				return -1;
			}
			continue;
		}
		if(strcmp(key, "ebpf_seen") == 0) {
			bit = CTL_RECEIPT_EBPF_SEEN;
			u64_out = &receipt->ebpf_seen;
		} else if(strcmp(key, "ebpf_emitted") == 0) {
			bit = CTL_RECEIPT_EBPF_EMITTED;
			u64_out = &receipt->ebpf_emitted;
		} else if(strcmp(key, "ebpf_dropped") == 0) {
			bit = CTL_RECEIPT_EBPF_DROPPED;
			u64_out = &receipt->ebpf_dropped;
		} else if(strcmp(key, "ebpf_skipped") == 0) {
			bit = CTL_RECEIPT_EBPF_SKIPPED;
			u64_out = &receipt->ebpf_skipped;
		} else if(strcmp(key, "ebpf_filtered") == 0) {
			bit = CTL_RECEIPT_EBPF_FILTERED;
			u64_out = &receipt->ebpf_filtered;
		} else if(strcmp(key, "ebpf_attach_fail") == 0) {
			bit = CTL_RECEIPT_EBPF_ATTACH_FAIL;
			u64_out = &receipt->ebpf_attach_fail;
		} else if(strcmp(key, "threadlet_seen") == 0) {
			bit = CTL_RECEIPT_THREADLET_SEEN;
			u64_out = &receipt->threadlet_seen;
		} else if(strcmp(key, "threadlet_emitted") == 0) {
			bit = CTL_RECEIPT_THREADLET_EMITTED;
			u64_out = &receipt->threadlet_emitted;
		} else if(strcmp(key, "threadlet_dropped") == 0) {
			bit = CTL_RECEIPT_THREADLET_DROPPED;
			u64_out = &receipt->threadlet_dropped;
		} else if(strcmp(key, "threadlet_skipped") == 0) {
			bit = CTL_RECEIPT_THREADLET_SKIPPED;
			u64_out = &receipt->threadlet_skipped;
		} else if(strcmp(key, "threadlet_filtered") == 0) {
			bit = CTL_RECEIPT_THREADLET_FILTERED;
			u64_out = &receipt->threadlet_filtered;
		} else if(strcmp(key, "threadlet_active_threads") == 0) {
			bit = CTL_RECEIPT_THREADLET_ACTIVE;
			u64_out = &receipt->threadlet_active_threads;
		} else if(strcmp(key, "threadlet_invariant_violation") == 0) {
			bit = CTL_RECEIPT_THREADLET_INVARIANT;
			u64_out = &receipt->threadlet_invariant_violation;
		} else if(strcmp(key, "threadlet_flush_stop") == 0) {
			bit = CTL_RECEIPT_THREADLET_FLUSH_STOP;
			u64_out = &receipt->threadlet_flush_stop;
		} else if(strcmp(key, "enabled") == 0) {
			bit = CTL_RECEIPT_ENABLED;
			u32_out = &receipt->enabled;
		} else if(strcmp(key, "runtime_state") == 0) {
			bit = CTL_RECEIPT_RUNTIME_STATE;
			u32_out = &receipt->runtime_state;
		} else if(strcmp(key, "nodrop_bpf_gate") == 0) {
			bit = CTL_RECEIPT_GATE;
			u32_out = &receipt->nodrop_bpf_gate;
		} else if(strcmp(key, "active_threads") == 0) {
			bit = CTL_RECEIPT_ACTIVE;
			u32_out = &receipt->active_threads;
		} else {
			fclose(fp);
			return -1;
		}
		if(receipt_mark_field(receipt, bit) != 0 ||
		   parse_receipt_u64(value, &parsed) != 0 ||
		   (u32_out && parsed > UINT32_MAX)) {
			fclose(fp);
			return -1;
		}
		if(u64_out) {
			*u64_out = parsed;
		} else if(u32_out) {
			*u32_out = (uint32_t)parsed;
		}
	}
	{
		bool read_error = ferror(fp) != 0;
		int close_rc = fclose(fp);

		if(read_error || close_rc != 0) {
			return -1;
		}
	}
	return receipt->fields_seen == CTL_RECEIPT_REQUIRED_FIELDS ? 0 : -1;
}

static int query_runtime_status(struct nodrop_bpf_status *status, bool quiet_missing)
{
	int fd;

	if(!status) {
		return -EINVAL;
	}
	fd = open(NODROP_BPF_IOCTL_PATH, O_RDWR);
	if(fd < 0) {
		if(quiet_missing && errno == ENOENT) {
			return 1;
		}
		fprintf(stderr, "cannot open %s: %s\n", NODROP_BPF_IOCTL_PATH, strerror(errno));
		return -errno;
	}
	memset(status, 0, sizeof(*status));
	if(ioctl(fd, NOD_IOCTL_NODROP_BPF_QUERY, status) != 0) {
		int saved = errno;

		close(fd);
		return -saved;
	}
	close(fd);
	return 0;
}

static int verify_kernel_disabled(void)
{
	struct nodrop_bpf_status status = {};
	int rc = query_runtime_status(&status, true);

	if(rc == 1) {
		return 0;
	}
	if(rc != 0) {
		return rc;
	}
	if(status.enabled != 0 || status.runtime_state != NODROP_BPF_RUNTIME_DISABLED ||
	   status.nodrop_bpf_gate != 0 || status.active_threads != 0 ||
	   status.threadlet_active_threads != 0) {
		fprintf(stderr,
			"nodrop_bpf runtime not disabled: enabled=%u state=%u gate=%u active=%u threadlet_active=%u\n",
			status.enabled,
			status.runtime_state,
			status.nodrop_bpf_gate,
			status.active_threads,
			status.threadlet_active_threads);
		return -EBUSY;
	}
	return 0;
}

static int verify_collector_completion(const struct ctl_state_file *state)
{
	struct ctl_completion_receipt receipt = {};

	if(!state || state->run_id[0] == '\0' || state->completion_receipt[0] != '/' ||
	   read_completion_receipt(state->completion_receipt, &receipt) != 0) {
		fprintf(stderr, "collector completion receipt is missing or invalid\n");
		return -1;
	}
	if(strcmp(receipt.schema, NODROP_BPF_COMPLETION_SCHEMA) != 0 ||
	   strcmp(receipt.run_id, state->run_id) != 0 ||
	   strcmp(receipt.status, "success") != 0) {
		fprintf(stderr, "collector completion receipt identity/status mismatch\n");
		return -1;
	}
	if(receipt.ebpf_seen != receipt.ebpf_emitted || receipt.ebpf_dropped != 0 ||
	   receipt.ebpf_skipped != 0 || receipt.ebpf_attach_fail != 0 ||
	   receipt.threadlet_seen != receipt.threadlet_emitted ||
	   receipt.threadlet_dropped != 0 || receipt.threadlet_skipped != 0 ||
	   receipt.threadlet_active_threads != 0 ||
	   receipt.threadlet_invariant_violation != 0 ||
	   receipt.threadlet_flush_stop != 1 ||
	   receipt.ebpf_emitted != receipt.threadlet_seen) {
		fprintf(stderr, "collector completion receipt violates lossless conservation\n");
		return -1;
	}
	if(receipt.enabled != 0 ||
	   receipt.runtime_state != NODROP_BPF_RUNTIME_DISABLED ||
	   receipt.nodrop_bpf_gate != 0 || receipt.active_threads != 0) {
		fprintf(stderr, "collector completion receipt does not prove disabled runtime\n");
		return -1;
	}
	return verify_kernel_disabled();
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
		} else if(strcmp(argv[i], "--uid") == 0) {
			if(i + 1 >= argc || parse_uid(argv[++i], &cfg->target_uid) != 0) {
				return -1;
			}
			cfg->target_uid_set = true;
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
		} else if(strcmp(argv[i], "--data-snaplen") == 0) {
			if(i + 1 >= argc ||
			   parse_u32("--data-snaplen", argv[++i], &cfg->data_snaplen) != 0) {
				return -1;
			}
			if(cfg->data_snaplen > NOD_BPF_MAX_DATA_SNAPLEN) {
				fprintf(stderr,
					"invalid --data-snaplen value: %u (expected 0..%u)\n",
					cfg->data_snaplen,
					NOD_BPF_MAX_DATA_SNAPLEN);
				return -1;
			}
			cfg->data_snaplen_set = true;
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
		} else if(strcmp(argv[i], "--script") == 0 ||
			  strcmp(argv[i], "--lua") == 0) {
			char resolved[PATH_MAX];
			struct stat st;
			if(i + 1 >= argc || !realpath(argv[++i], resolved) ||
			   stat(resolved, &st) != 0 || !S_ISREG(st.st_mode) || access(resolved, R_OK) != 0 ||
			   strlen(resolved) >= sizeof(cfg->lua_path)) {
				fprintf(stderr, "invalid --script policy path\n");
				return -1;
			}
			snprintf(cfg->lua_path, sizeof(cfg->lua_path), "%s", resolved);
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
	if(cfg->ring_size_mb == 0) {
		return -1;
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

static int sanitize_collector_environment(void)
{
	static const char *const names[] = {
		"NODROP_TARGET_PID",
		"NODROP_TARGET_TID",
		"NODROP_TARGET_UID",
		"NODROP_DATA_SNAPLEN",
		"NODROP_THREAD_RING_SIZE_MB",
		"NODROP_STATS_FILE",
		"NODROP_BPF_IOCTL",
	};

	for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
		if(unsetenv(names[i]) != 0) {
			return -1;
		}
	}
	return 0;
}

static int daemon_spawn_collector(const struct ctl_config *cfg,
				  const char *run_id,
				  const char *completion_receipt)
{
	char pid_buf[32];
	char uid_buf[32];
	char ring_size_buf[32];
	char data_snaplen_buf[32];
	char comm_buf[NODROP_BPF_COMM_LEN];
	char *args[32];
	const char *uid_arg;
	size_t idx = 0;
	pid_t child;
	int fd;

	if(access(cfg->nodrop_bin, X_OK) != 0) {
		fprintf(stderr, "nodrop binary is not executable: %s\n", cfg->nodrop_bin);
		return -1;
	}

	snprintf(pid_buf, sizeof(pid_buf), "%u", cfg->target_pid);
	uid_arg = cfg->target_uid_set ?
		format_uid_scope(cfg->target_uid, uid_buf, sizeof(uid_buf)) : NULL;
	snprintf(ring_size_buf, sizeof(ring_size_buf), "%u", cfg->ring_size_mb);
	snprintf(data_snaplen_buf, sizeof(data_snaplen_buf), "%u", cfg->data_snaplen);
	snprintf(comm_buf, sizeof(comm_buf), "%s", cfg->target_comm);

	child = fork();
	if(child < 0) {
		return -1;
	}
	if(child > 0) {
		return child;
	}

	if(setsid() < 0 || sanitize_collector_environment() != 0) {
		_exit(127);
	}
	if(!run_id || !completion_receipt ||
	   setenv("NODROP_RUN_ID", run_id, 1) != 0 ||
	   setenv("NODROP_COMPLETION_RECEIPT", completion_receipt, 1) != 0) {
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
	args[idx++] = "--nodrop-bpf-ioctl";
	args[idx++] = NODROP_BPF_IOCTL_PATH;
	args[idx++] = "--thread-ring-size-mb";
	args[idx++] = ring_size_buf;
	args[idx++] = "--stats-interval-sec";
	args[idx++] = "1";
	args[idx++] = "--stats-file";
	args[idx++] = (char *)cfg->stats_file;
	if(cfg->data_snaplen_set) {
		args[idx++] = "--data-snaplen";
		args[idx++] = data_snaplen_buf;
	}
	if(cfg->target_uid_set) {
		args[idx++] = "--uid";
		args[idx++] = (char *)uid_arg;
	}
	if(cfg->mode == NODROP_BPF_MODE_TARGETED) {
		args[idx++] = "--pid";
		args[idx++] = pid_buf;
	} else if(cfg->mode == NODROP_BPF_MODE_COMM) {
		args[idx++] = "--comm";
		args[idx++] = comm_buf;
	}
	if(cfg->lua_path[0] != '\0') {
		args[idx++] = "--script";
		args[idx++] = (char *)cfg->lua_path;
	}
	args[idx] = NULL;

	execv(cfg->nodrop_bin, args);
	_exit(127);
}

static int stale_cleanup_runtime(void)
{
	struct nodrop_bpf_status status = {};
	int fd;
	int rc = 0;

	if(access(NODROP_BPF_IOCTL_PATH, F_OK) != 0 && errno == ENOENT) {
		return 0;
	}
	fd = open_ioctl_fd();
	if(fd < 0) {
		return 1;
	}
	if(ioctl(fd, NOD_IOCTL_NODROP_BPF_QUERY, &status) != 0) {
		fprintf(stderr, "NODROP_BPF_QUERY failed during stale cleanup: %s\n",
			strerror(errno));
		close(fd);
		return 1;
	}
	if(status.enabled != 0 || status.runtime_state != NODROP_BPF_RUNTIME_DISABLED) {
		for(int i = 0; i < 5000; ++i) {
			if(ioctl(fd, NOD_IOCTL_STOP_RECORDING, 0) == 0) {
				break;
			}
			if(errno != EINPROGRESS) {
				fprintf(stderr, "STOP_RECORDING failed during stale cleanup: %s\n",
					strerror(errno));
				rc = 1;
				break;
			}
			usleep(1000);
			if(i == 4999) {
				fprintf(stderr, "STOP_RECORDING timed out during stale cleanup\n");
				rc = 1;
			}
		}
	}
	if(rc == 0 && ioctl(fd, NOD_IOCTL_NODROP_BPF_DISABLE, 0) != 0) {
		fprintf(stderr, "NODROP_BPF_DISABLE failed during stale cleanup: %s\n",
			strerror(errno));
		rc = 1;
	}
	if(rc == 0) {
		memset(&status, 0, sizeof(status));
		if(ioctl(fd, NOD_IOCTL_NODROP_BPF_QUERY, &status) != 0) {
			fprintf(stderr, "post-cleanup NODROP_BPF_QUERY failed: %s\n",
				strerror(errno));
			rc = 1;
		} else if(status.enabled != 0 ||
			  status.runtime_state != NODROP_BPF_RUNTIME_DISABLED ||
			  status.nodrop_bpf_gate != 0 || status.active_threads != 0 ||
			  status.threadlet_active_threads != 0) {
			fprintf(stderr,
				"stale cleanup left runtime active: enabled=%u state=%u gate=%u active=%u threadlet_active=%u\n",
				status.enabled,
				status.runtime_state,
				status.nodrop_bpf_gate,
				status.active_threads,
				status.threadlet_active_threads);
			rc = 1;
		}
	}
	close(fd);
	return rc;
}

static int request_collector_stop(pid_t collector_pid,
				  uint64_t collector_start_ticks,
				  const char *reason)
{
	int identity;
	int status = 0;

	identity = collector_identity_state(collector_pid, collector_start_ticks);
	if(identity == 0) {
		return 0;
	}
	if(identity != 1) {
		fprintf(stderr,
			"refusing to signal collector pid=%d: process identity changed\n",
			(int)collector_pid);
		return NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH;
	}
	if(kill(collector_pid, SIGTERM) != 0 && errno != ESRCH) {
		fprintf(stderr, "failed to signal collector pid=%d: %s\n",
			(int)collector_pid, strerror(errno));
		return 1;
	}
	for(int i = 0; i < 50; ++i) {
		pid_t wr = waitpid(collector_pid, &status, WNOHANG);

		if(wr == collector_pid) {
			break;
		}
		identity = collector_identity_state(collector_pid, collector_start_ticks);
		if(identity == 0) {
			return 0;
		}
		if(identity != 1) {
			fprintf(stderr,
				"collector pid=%d identity changed while waiting for stop\n",
				(int)collector_pid);
			return NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH;
		}
		usleep(100000);
	}
	if(collector_identity_state(collector_pid, collector_start_ticks) == 0) {
		return 0;
	}
	fprintf(stderr,
		"nodrop_bpf_ctl %s pending: collector pid=%d is draining; retry status/stop later\n",
		reason ? reason : "stop", (int)collector_pid);
	return NODROP_BPF_STOP_PENDING;
}

static int do_start(const struct ctl_config *cfg)
{
	struct ctl_state_file state = {};
	struct nodrop_bpf_status gate_status = {};
	struct ctl_state_file existing = {};
	int rc;
	int child_status;
	pid_t wr;
	pid_t collector_pid;
	bool gate_ready = false;
	char uid_scope[32] = {};
	uint32_t target_uid = effective_target_uid(cfg);

	if(ensure_dir("/tmp/nodrop_bpf") != 0) {
		fprintf(stderr, "failed to prepare /tmp/nodrop_bpf\n");
		return 1;
	}
	if(ensure_parent_dir(cfg->log_file) != 0 || ensure_parent_dir(cfg->stats_file) != 0 ||
	   ensure_parent_dir(cfg->state_file) != 0 || ensure_dir(cfg->output_dir) != 0) {
		fprintf(stderr, "failed to prepare output directories\n");
		return 1;
	}

	if(read_state_file(cfg->state_file, &existing) == 0) {
		int identity = collector_identity_state(existing.collector_pid,
						 existing.collector_start_ticks);

		if(identity == 1) {
			printf("nodrop_bpf_ctl already running (pid=%d)\n",
			       (int)existing.collector_pid);
			return 0;
		}
		if(verify_collector_completion(&existing) == 0) {
			(void)unlink(cfg->state_file);
		} else {
			(void)stale_cleanup_runtime();
			fprintf(stderr,
				"existing collector state is unresolved; preserved %s for diagnosis\n",
				cfg->state_file);
			return 1;
		}
	}

	if(stale_cleanup_runtime() != 0) {
		fprintf(stderr, "refusing to start while stale runtime cleanup is incomplete\n");
		return 1;
	}
	{
		int control_fd = open_ioctl_fd();

		if(control_fd < 0) {
			return 1;
		}
		close(control_fd);
	}
	if(generate_run_id(state.run_id, sizeof(state.run_id)) != 0 ||
	   snprintf(state.completion_receipt,
		    sizeof(state.completion_receipt),
		    "/tmp/nodrop_bpf/collector-%s.completion.env",
		    state.run_id) >= (int)sizeof(state.completion_receipt)) {
		fprintf(stderr, "failed to generate collector completion identity\n");
		return 1;
	}
	if((unlink(state.completion_receipt) != 0 && errno != ENOENT) ||
	   (unlink(cfg->stats_file) != 0 && errno != ENOENT)) {
		fprintf(stderr, "failed to remove stale collector evidence: %s\n", strerror(errno));
		return 1;
	}

	collector_pid = daemon_spawn_collector(cfg, state.run_id, state.completion_receipt);
	if(collector_pid < 0) {
		fprintf(stderr, "failed to spawn collector: %s\n", strerror(errno));
		return 1;
	}
	state.collector_pid = collector_pid;
	for(int i = 0; i < 50; ++i) {
		char proc_state = '\0';

		rc = read_process_identity(collector_pid,
					   &state.collector_start_ticks,
					   &proc_state);
		if(rc == 0 && proc_state != 'Z') {
			break;
		}
		wr = waitpid(collector_pid, &child_status, WNOHANG);
		if(wr == collector_pid) {
			break;
		}
		usleep(20000);
	}
	if(state.collector_start_ticks == 0) {
		fprintf(stderr, "collector exited before its process identity was recorded\n");
		(void)stale_cleanup_runtime();
		return 1;
	}
	state.mode = cfg->mode;
	state.target_pid = cfg->target_pid;
	state.target_uid = target_uid;
	state.ring_size_mb = cfg->ring_size_mb;
	snprintf(state.target_comm, sizeof(state.target_comm), "%s", cfg->target_comm);
	snprintf(state.stats_file, sizeof(state.stats_file), "%s", cfg->stats_file);
	snprintf(state.log_file, sizeof(state.log_file), "%s", cfg->log_file);
	snprintf(state.bpffs_dir, sizeof(state.bpffs_dir), "%s", cfg->bpffs_dir);
	snprintf(state.nodrop_bin, sizeof(state.nodrop_bin), "%s", cfg->nodrop_bin);
	snprintf(state.output_dir, sizeof(state.output_dir), "%s", cfg->output_dir);
	snprintf(state.lua_path, sizeof(state.lua_path), "%s", cfg->lua_path);
	if(write_state_file(cfg->state_file, &state) != 0) {
		fprintf(stderr, "failed to write state file %s\n", cfg->state_file);
		rc = request_collector_stop(collector_pid,
					    state.collector_start_ticks,
					    "start-cleanup");
		if(rc != 0) {
			return rc;
		}
		if(verify_collector_completion(&state) != 0) {
			(void)stale_cleanup_runtime();
		}
		return 1;
	}

	for(int i = 0; i < 50; ++i) {
		int identity = collector_identity_state(collector_pid,
							state.collector_start_ticks);

		if(identity != 1) {
			break;
		}
		if(query_runtime_status(&gate_status, false) == 0 &&
		   gate_status.nodrop_bpf_gate != 0 &&
		   gate_status.runtime_state == NODROP_BPF_RUNTIME_RECORDING &&
		   gate_status.invariant_violation == 0U) {
			gate_ready = true;
			break;
		}
		usleep(100000);
	}
	if(!gate_ready) {
		int identity = collector_identity_state(collector_pid,
							state.collector_start_ticks);

		if(identity == 0 && verify_collector_completion(&state) == 0 &&
		   cfg->mode == NODROP_BPF_MODE_TARGETED && cfg->target_pid > 0 &&
		   !pid_alive((pid_t)cfg->target_pid)) {
			(void)unlink(cfg->state_file);
			printf("nodrop_bpf_ctl start completed: target pid=%u exited quickly; "
			       "collector cleanup verified\n",
			       cfg->target_pid);
			return 0;
		}
		fprintf(stderr,
			"collector did not reach a healthy recording gate (pid=%d), see log: %s\n",
			(int)collector_pid,
			cfg->log_file);
		if(identity == 1) {
			rc = request_collector_stop(collector_pid,
						    state.collector_start_ticks,
						    "start-cleanup");
			if(rc != 0) {
				return rc;
			}
		}
		if(verify_collector_completion(&state) == 0) {
			(void)unlink(cfg->state_file);
		} else {
			(void)stale_cleanup_runtime();
		}
		return 1;
	}

	printf("nodrop_bpf_ctl started: mode=%s target_pid=%u target_comm=%s uid_scope=%s collector_pid=%d\n",
	       cfg->mode == NODROP_BPF_MODE_GLOBAL ? "global" :
		       (cfg->mode == NODROP_BPF_MODE_COMM ? "comm" : "targeted"),
	       cfg->target_pid,
	       cfg->target_comm,
	       format_uid_scope(target_uid, uid_scope, sizeof(uid_scope)),
	       (int)collector_pid);
	return 0;
}

static int do_stop(const char *state_file)
{
	struct ctl_state_file state = {};
	int rc;

	if(read_state_file(state_file, &state) == 0) {
		int identity = collector_identity_state(state.collector_pid,
							state.collector_start_ticks);

		if(identity == 1) {
			rc = request_collector_stop(state.collector_pid,
						    state.collector_start_ticks,
						    "stop");
			if(rc != 0) {
				return rc;
			}
		} else if(identity == NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH) {
			fprintf(stderr,
				"collector pid=%d no longer matches the recorded owner; not signaling it\n",
				(int)state.collector_pid);
		}
		if(verify_collector_completion(&state) == 0) {
			(void)unlink(state_file);
			printf("nodrop_bpf_ctl stopped; collector receipt and disabled runtime verified\n");
			return 0;
		}
		rc = stale_cleanup_runtime();
		fprintf(stderr,
			"collector completion could not be verified; state preserved at %s%s\n",
			state_file,
			rc == 0 ? " (runtime recovered)" : " (runtime cleanup also failed)");
		return 1;
	}

	rc = stale_cleanup_runtime();
	if(rc != 0) {
		return rc;
	}
	printf("nodrop_bpf_ctl stopped stale runtime with no recorded owner\n");
	return 0;
}

static const char *lua_state_label(const struct nodrop_bpf_lua_status *status,
				   bool available)
{
	if(!available || !status) {
		return "unavailable";
	}
	switch(status->state) {
	case NODROP_BPF_LUA_DISABLED:
		return "disabled";
	case NODROP_BPF_LUA_PENDING:
		return "pending";
	case NODROP_BPF_LUA_READY:
		return "ready";
	case NODROP_BPF_LUA_DEGRADED:
		return "degraded";
	case NODROP_BPF_LUA_FAILED:
		return "failed";
	default:
		return "unknown";
	}
}

static void print_lua_json_fields(const struct nodrop_bpf_lua_status *status,
				  bool available)
{
	struct nodrop_bpf_lua_status zero = {};
	const struct nodrop_bpf_lua_status *value = status ? status : &zero;
	unsigned int ready = available && value->state == NODROP_BPF_LUA_READY;

	printf("\"lua_status_available\":%u,\"lua_state\":\"%s\",\"lua_ready\":%u,"
	       "\"lua_loads_ok\":%llu,\"lua_load_errors\":%llu,\"lua_init_errors\":%llu,"
	       "\"lua_events_seen\":%llu,\"lua_events_processed\":%llu,"
	       "\"lua_runtime_errors\":%llu,\"lua_unknown_fields\":%llu,"
	       "\"lua_results_emitted\":%llu,\"lua_result_errors\":%llu",
	       available ? 1U : 0U,
	       lua_state_label(value, available),
	       ready,
	       (unsigned long long)value->loads_ok,
	       (unsigned long long)value->load_errors,
	       (unsigned long long)value->init_errors,
	       (unsigned long long)value->events_seen,
	       (unsigned long long)value->events_processed,
	       (unsigned long long)value->runtime_errors,
	       (unsigned long long)value->unknown_fields,
	       (unsigned long long)value->results_emitted,
	       (unsigned long long)value->result_errors);
}

static void print_lua_text_fields(const struct nodrop_bpf_lua_status *status,
				  bool available)
{
	struct nodrop_bpf_lua_status zero = {};
	const struct nodrop_bpf_lua_status *value = status ? status : &zero;
	unsigned int ready = available && value->state == NODROP_BPF_LUA_READY;

	printf("lua_status_available=%u lua_state=%s lua_ready=%u "
	       "lua_loads_ok=%llu lua_load_errors=%llu lua_init_errors=%llu "
	       "lua_events_seen=%llu lua_events_processed=%llu "
	       "lua_runtime_errors=%llu lua_unknown_fields=%llu "
	       "lua_results_emitted=%llu lua_result_errors=%llu",
	       available ? 1U : 0U,
	       lua_state_label(value, available),
	       ready,
	       (unsigned long long)value->loads_ok,
	       (unsigned long long)value->load_errors,
	       (unsigned long long)value->init_errors,
	       (unsigned long long)value->events_seen,
	       (unsigned long long)value->events_processed,
	       (unsigned long long)value->runtime_errors,
	       (unsigned long long)value->unknown_fields,
	       (unsigned long long)value->results_emitted,
	       (unsigned long long)value->result_errors);
}

static int do_status(const char *state_file, bool as_json)
{
	struct ctl_state_file state = {};
	struct ctl_stats_file stats = {};
	struct nodrop_bpf_status kstatus = {};
	struct nodrop_bpf_lua_status lua_status = {};
	unsigned long long out_active_threads;
	unsigned long long out_seen;
	unsigned long long out_emitted;
	unsigned long long out_dropped;
	unsigned long long out_dropped_ring_full;
	unsigned long long out_dropped_not_ready;
	unsigned long long out_skipped;
	unsigned long long out_filtered;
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
	bool lua_status_available = false;
	char uid_scope[32] = {};

	if(read_state_file(state_file, &state) == 0) {
		has_state = true;
		if(state.stats_file[0] != '\0') {
			has_stats = (read_stats_file(state.stats_file, &stats) == 0);
		}
		collector_alive =
			collector_identity_state(state.collector_pid,
						 state.collector_start_ticks) == 1 ? 1U : 0U;
		target_alive = state.target_pid > 0 ? pid_alive((pid_t)state.target_pid) : false;
	}

	fd = open_ioctl_fd();
	if(fd >= 0) {
		if(ioctl(fd, NOD_IOCTL_NODROP_BPF_QUERY, &kstatus) != 0) {
			fprintf(stderr, "NODROP_BPF_QUERY failed: %s\n", strerror(errno));
		}
		if(ioctl(fd, NOD_IOCTL_NODROP_BPF_LUA_QUERY, &lua_status) == 0 &&
		   lua_status.abi_version == NODROP_BPF_LUA_STATUS_ABI_VERSION) {
			lua_status_available = true;
		}
		close(fd);
	}

	if(!has_state) {
		status_label = kstatus.enabled ? "running" : "stopped";
		out_threadlet_seen = (unsigned long long)kstatus.seen;
		out_threadlet_emitted = (unsigned long long)kstatus.emitted;
		out_threadlet_dropped = (unsigned long long)kstatus.dropped_total;
		if(out_threadlet_seen > 0) {
			out_ebpf_seen = out_threadlet_seen;
			out_ebpf_emitted = out_threadlet_emitted;
			out_ebpf_dropped = out_threadlet_dropped;
		}
		note = kstatus.enabled ? "live_no_state" : "state_missing";
		if(as_json) {
			printf("{\"status\":\"%s\",\"enabled\":%u,\"runtime_state\":%u,\"mode\":%u,\"target_pid\":%u,\"target_uid\":null,\"uid_scope\":\"unknown\",\"target_comm\":\"%s\","
			       "\"active_threads\":%u,\"seen\":%llu,\"emitted\":%llu,\"dropped\":%llu,"
			       "\"ebpf_seen\":%llu,\"ebpf_emitted\":%llu,\"ebpf_dropped\":%llu,"
			       "\"threadlet_seen\":%llu,\"threadlet_emitted\":%llu,\"threadlet_dropped\":%llu,"
			       "\"dropped_ring_full\":%llu,\"dropped_not_ready\":%llu,"
			       "\"skipped\":%llu,\"filtered\":%llu,\"attach_ok\":%llu,\"attach_fail\":%llu,"
			       "\"kfunc_ready\":%u,\"threadlet_ready\":%u,\"collector_alive\":%u,"
			       "\"threadlet_active_threads\":%u,\"nodrop_bpf_gate\":%u,"
			       "\"flush_event_exit\":%llu,\"flush_process_exit\":%llu,"
			       "\"flush_stop\":%llu,\"flush_watermark\":%llu,"
			       "\"last_error_code\":%d,\"invariant_violation\":%u,"
			       "\"lua_enabled\":%u,\"lua_path\":\"%s\",",
			       status_label,
			       kstatus.enabled,
			       kstatus.runtime_state,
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
			       (unsigned long long)kstatus.filtered,
			       (unsigned long long)kstatus.attach_ok,
			       (unsigned long long)kstatus.attach_fail,
			       kstatus.kfunc_ready,
			       kstatus.threadlet_ready,
			       collector_alive,
			       kstatus.threadlet_active_threads,
			       kstatus.nodrop_bpf_gate,
			       (unsigned long long)kstatus.flush_event_exit,
			       (unsigned long long)kstatus.flush_process_exit,
			       (unsigned long long)kstatus.flush_stop,
			       (unsigned long long)kstatus.flush_watermark,
			       (int)kstatus.last_error_code,
			       kstatus.invariant_violation,
			       kstatus.policy.enabled,
			       kstatus.policy.path);
			print_lua_json_fields(&lua_status, lua_status_available);
			printf(",\"notes\":\"%s\"}\n", note);
		} else {
			printf("status=%s enabled=%u runtime_state=%u mode=%u target_pid=%u target_uid=unknown uid_scope=unknown active_threads=%u seen=%llu emitted=%llu dropped=%llu dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu filtered=%llu attach_ok=%llu attach_fail=%llu kfunc_ready=%u threadlet_ready=%u collector_alive=%u threadlet_active_threads=%u nodrop_bpf_gate=%u flush_event_exit=%llu flush_process_exit=%llu flush_stop=%llu flush_watermark=%llu last_error_code=%d invariant_violation=%u lua_enabled=%u lua_path=%s ",
			       status_label,
			       kstatus.enabled,
			       kstatus.runtime_state,
			       kstatus.mode,
			       kstatus.target_pid,
			       kstatus.active_threads,
			       (unsigned long long)kstatus.seen,
			       (unsigned long long)kstatus.emitted,
			       (unsigned long long)kstatus.dropped_total,
			       (unsigned long long)kstatus.dropped_ring_full,
			       (unsigned long long)kstatus.dropped_not_ready,
			       (unsigned long long)kstatus.skipped,
			       (unsigned long long)kstatus.filtered,
			       (unsigned long long)kstatus.attach_ok,
			       (unsigned long long)kstatus.attach_fail,
			       kstatus.kfunc_ready,
			       kstatus.threadlet_ready,
			       collector_alive,
			       kstatus.threadlet_active_threads,
			       kstatus.nodrop_bpf_gate,
			       (unsigned long long)kstatus.flush_event_exit,
			       (unsigned long long)kstatus.flush_process_exit,
			       (unsigned long long)kstatus.flush_stop,
			       (unsigned long long)kstatus.flush_watermark,
			       (int)kstatus.last_error_code,
			       kstatus.invariant_violation,
			       kstatus.policy.enabled,
			       kstatus.policy.path);
			print_lua_text_fields(&lua_status, lua_status_available);
			printf(" notes=%s\n", note);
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
	} else if(!has_stats) {
		note = "ok_threadlet_full";
	}

	out_active_threads = (unsigned long long)kstatus.threadlet_active_threads;
	out_seen = (unsigned long long)kstatus.seen;
	out_emitted = (unsigned long long)kstatus.emitted;
	out_dropped = (unsigned long long)kstatus.dropped_total;
	out_dropped_ring_full = (unsigned long long)kstatus.dropped_ring_full;
	out_dropped_not_ready = (unsigned long long)kstatus.dropped_not_ready;
	out_skipped = (unsigned long long)kstatus.skipped;
	out_filtered = (unsigned long long)kstatus.filtered;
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
	if(out_ebpf_seen == 0 && out_threadlet_seen > 0) {
		/* In full threadlet mode, use threadlet counters as eBPF source-seen proxy. */
		out_ebpf_seen = out_threadlet_seen;
		out_ebpf_emitted = out_threadlet_emitted;
		out_ebpf_dropped = out_threadlet_dropped;
	}

	if(as_json) {
		printf("{\"status\":\"%s\",\"enabled\":%u,\"runtime_state\":%u,\"mode\":%u,\"target_pid\":%u,\"target_uid\":%u,\"uid_scope\":\"%s\",\"target_comm\":\"%s\",\"collector_pid\":%d,"
		       "\"active_threads\":%llu,\"seen\":%llu,\"emitted\":%llu,\"dropped\":%llu,"
		       "\"ebpf_seen\":%llu,\"ebpf_emitted\":%llu,\"ebpf_dropped\":%llu,"
		       "\"threadlet_seen\":%llu,\"threadlet_emitted\":%llu,\"threadlet_dropped\":%llu,"
		       "\"dropped_ring_full\":%llu,\"dropped_not_ready\":%llu,"
		       "\"skipped\":%llu,\"filtered\":%llu,\"attach_ok\":%llu,\"attach_fail\":%llu,"
		       "\"kfunc_ready\":%u,\"threadlet_ready\":%u,\"collector_alive\":%u,"
		       "\"threadlet_active_threads\":%u,\"nodrop_bpf_gate\":%u,"
		       "\"flush_event_exit\":%llu,\"flush_process_exit\":%llu,"
		       "\"flush_stop\":%llu,\"flush_watermark\":%llu,"
		       "\"last_error_code\":%d,\"invariant_violation\":%u,"
		       "\"lua_enabled\":%u,\"lua_path\":\"%s\",",
		       status_label,
		       kstatus.enabled,
		       kstatus.runtime_state,
		       state.mode,
		       state.target_pid,
		       state.target_uid,
		       format_uid_scope(state.target_uid, uid_scope, sizeof(uid_scope)),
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
		       out_filtered,
		       out_attach_ok,
		       out_attach_fail,
		       kstatus.kfunc_ready,
		       kstatus.threadlet_ready,
		       collector_alive,
		       kstatus.threadlet_active_threads,
		       kstatus.nodrop_bpf_gate,
		       (unsigned long long)kstatus.flush_event_exit,
		       (unsigned long long)kstatus.flush_process_exit,
		       (unsigned long long)kstatus.flush_stop,
		       (unsigned long long)kstatus.flush_watermark,
		       (int)kstatus.last_error_code,
		       kstatus.invariant_violation,
		       kstatus.policy.enabled,
		       kstatus.policy.path);
		print_lua_json_fields(&lua_status, lua_status_available);
		printf(",\"notes\":\"%s\"}\n", note);
	} else {
		printf("status=%s enabled=%u runtime_state=%u mode=%u target_pid=%u target_uid=%u uid_scope=%s collector_pid=%d active_threads=%llu seen=%llu emitted=%llu dropped=%llu ebpf_seen=%llu ebpf_emitted=%llu ebpf_dropped=%llu threadlet_seen=%llu threadlet_emitted=%llu threadlet_dropped=%llu dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu filtered=%llu attach_ok=%llu attach_fail=%llu kfunc_ready=%u threadlet_ready=%u collector_alive=%u threadlet_active_threads=%u nodrop_bpf_gate=%u flush_event_exit=%llu flush_process_exit=%llu flush_stop=%llu flush_watermark=%llu last_error_code=%d invariant_violation=%u lua_enabled=%u lua_path=%s ",
		       status_label,
		       kstatus.enabled,
		       kstatus.runtime_state,
		       state.mode,
		       state.target_pid,
		       state.target_uid,
		       format_uid_scope(state.target_uid, uid_scope, sizeof(uid_scope)),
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
		       out_filtered,
		       out_attach_ok,
		       out_attach_fail,
		       kstatus.kfunc_ready,
		       kstatus.threadlet_ready,
		       collector_alive,
		       kstatus.threadlet_active_threads,
		       kstatus.nodrop_bpf_gate,
		       (unsigned long long)kstatus.flush_event_exit,
		       (unsigned long long)kstatus.flush_process_exit,
		       (unsigned long long)kstatus.flush_stop,
		       (unsigned long long)kstatus.flush_watermark,
		       (int)kstatus.last_error_code,
		       kstatus.invariant_violation,
		       kstatus.policy.enabled,
		       kstatus.policy.path);
		print_lua_text_fields(&lua_status, lua_status_available);
		printf(" notes=%s\n", note);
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
