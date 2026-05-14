#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "nodrop.skel.h"
#include "nodrop_stats.h"
#include "nodrop_user.h"

static int ensure_store_dir(const char *path)
{
	if(mkdir(path, 0755) == 0) {
		return 0;
	}

	if(errno == EEXIST) {
		return 0;
	}

	return -1;
}

static int ensure_parent_dir(const char *path)
{
	char dir[PATH_MAX];
	char *slash;

	if(!path || path[0] == '\0') {
		return -1;
	}
	if(strlen(path) >= sizeof(dir)) {
		return -1;
	}

	snprintf(dir, sizeof(dir), "%s", path);
	slash = strrchr(dir, '/');
	if(!slash || slash == dir) {
		return 0;
	}

	*slash = '\0';
	return ensure_store_dir(dir);
}

static int read_runtime_stats(struct nodrop_bpf *skel, struct nod_runtime_stats *out)
{
	int map_fd;
	int ncpus;
	size_t values_sz;
	struct nod_runtime_stats *values;
	uint64_t outcome_total;
	uint32_t key = 0;

	if(!skel || !out) {
		return -1;
	}

	map_fd = bpf_map__fd(skel->maps.stats);
	if(map_fd < 0) {
		return -1;
	}

	ncpus = libbpf_num_possible_cpus();
	if(ncpus <= 0) {
		return -1;
	}

	values_sz = (size_t)ncpus * sizeof(*values);
	values = calloc(1, values_sz);
	if(!values) {
		return -1;
	}

	if(bpf_map_lookup_elem(map_fd, &key, values) != 0) {
		free(values);
		return -1;
	}

	memset(out, 0, sizeof(*out));
	for(int i = 0; i < ncpus; ++i) {
		out->seen += values[i].seen;
		out->emitted += values[i].emitted;
		out->dropped += values[i].dropped;
		out->dropped_ring_full += values[i].dropped_ring_full;
		out->dropped_not_ready += values[i].dropped_not_ready;
		out->skipped += values[i].skipped;
		out->skip_tail_call_miss += values[i].skip_tail_call_miss;
		out->skip_filler_internal += values[i].skip_filler_internal;
		out->isolated += values[i].isolated;
		out->drop_build_fail += values[i].drop_build_fail;
		out->drop_submit_enospc += values[i].drop_submit_enospc;
		out->drop_submit_not_ready += values[i].drop_submit_not_ready;
		out->drop_output_full += values[i].drop_output_full;
		out->fallback_exit_regs += values[i].fallback_exit_regs;
	}
	outcome_total = out->emitted + out->dropped + out->skipped + out->isolated;
	if(out->seen < outcome_total) {
		out->seen = outcome_total;
	}

	free(values);
	return 0;
}

static int write_runtime_stats_file(const char *path,
				    struct nodrop_bpf *skel,
				    const char *tag,
				    const struct nod_runtime_stats *stats,
				    uint64_t attach_ok,
				    uint64_t attach_fail,
				    uint64_t active_threads)
{
	char tmp_path[PATH_MAX];
	FILE *fp;

	if(!path || path[0] == '\0' || !stats || !tag) {
		return 0;
	}
	if(snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path) >= (int)sizeof(tmp_path)) {
		return -1;
	}
	if(ensure_parent_dir(path) != 0) {
		return -1;
	}

	fp = fopen(tmp_path, "w");
	if(!fp) {
		return -1;
	}

	fprintf(fp, "tag=%s\n", tag);
	fprintf(fp, "seen=%llu\n", (unsigned long long)stats->seen);
	fprintf(fp, "emitted=%llu\n", (unsigned long long)stats->emitted);
	fprintf(fp, "dropped=%llu\n", (unsigned long long)stats->dropped);
	fprintf(fp,
		"dropped_ring_full=%llu\n",
		(unsigned long long)stats->dropped_ring_full);
	fprintf(fp,
		"dropped_not_ready=%llu\n",
		(unsigned long long)stats->dropped_not_ready);
	fprintf(fp, "skipped=%llu\n", (unsigned long long)stats->skipped);
	fprintf(fp,
		"skip_tail_call_miss=%llu\n",
		(unsigned long long)stats->skip_tail_call_miss);
	fprintf(fp,
		"skip_filler_internal=%llu\n",
		(unsigned long long)stats->skip_filler_internal);
	fprintf(fp, "isolated=%llu\n", (unsigned long long)stats->isolated);
	fprintf(fp, "drop_build_fail=%llu\n", (unsigned long long)stats->drop_build_fail);
	fprintf(fp,
		"drop_submit_enospc=%llu\n",
		(unsigned long long)stats->drop_submit_enospc);
	fprintf(fp,
		"drop_submit_not_ready=%llu\n",
		(unsigned long long)stats->drop_submit_not_ready);
	fprintf(fp, "drop_output_full=%llu\n", (unsigned long long)stats->drop_output_full);
	fprintf(fp, "fallback_exit_regs=%llu\n", (unsigned long long)stats->fallback_exit_regs);
	fprintf(fp, "attach_ok=%llu\n", (unsigned long long)attach_ok);
	fprintf(fp, "attach_fail=%llu\n", (unsigned long long)attach_fail);
	fprintf(fp, "active_threads=%llu\n", (unsigned long long)active_threads);
	if(skel) {
		int map_fd = bpf_map__fd(skel->maps.drop_build_fail_by_event);
		int ncpus = libbpf_num_possible_cpus();
		uint64_t *values = NULL;

		if(map_fd >= 0 && ncpus > 0) {
			values = calloc((size_t)ncpus, sizeof(*values));
		}
		if(values) {
			for(uint32_t event_type = 0; event_type < NODE_EVENT_MAX; ++event_type) {
				uint64_t total = 0;

				if(bpf_map_lookup_elem(map_fd, &event_type, values) != 0) {
					continue;
				}
				for(int cpu = 0; cpu < ncpus; ++cpu) {
					total += values[cpu];
				}
				if(total) {
					fprintf(fp,
						"drop_build_fail_event_%u=%llu\n",
						event_type,
						(unsigned long long)total);
				}
			}
			free(values);
		}
	}
	fclose(fp);

	if(rename(tmp_path, path) != 0) {
		(void)unlink(tmp_path);
		return -1;
	}
	return 0;
}

static void print_runtime_stats(FILE *out,
				const char *tag,
				const struct nod_runtime_stats *stats,
				uint64_t attach_ok,
				uint64_t attach_fail,
				uint64_t active_threads)
{
	fprintf(out,
		"%s stats seen=%llu emitted=%llu dropped=%llu dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu skip_tail_call_miss=%llu skip_filler_internal=%llu isolated=%llu drop_build_fail=%llu drop_submit_enospc=%llu drop_submit_not_ready=%llu drop_output_full=%llu fallback_exit_regs=%llu attach_ok=%llu attach_fail=%llu active_threads=%llu\n",
		tag,
		(unsigned long long)stats->seen,
		(unsigned long long)stats->emitted,
		(unsigned long long)stats->dropped,
		(unsigned long long)stats->dropped_ring_full,
		(unsigned long long)stats->dropped_not_ready,
		(unsigned long long)stats->skipped,
		(unsigned long long)stats->skip_tail_call_miss,
		(unsigned long long)stats->skip_filler_internal,
		(unsigned long long)stats->isolated,
		(unsigned long long)stats->drop_build_fail,
		(unsigned long long)stats->drop_submit_enospc,
		(unsigned long long)stats->drop_submit_not_ready,
		(unsigned long long)stats->drop_output_full,
		(unsigned long long)stats->fallback_exit_regs,
		(unsigned long long)attach_ok,
		(unsigned long long)attach_fail,
		(unsigned long long)active_threads);
}

void report_runtime_stats(struct nodrop_bpf *skel,
			  const char *stats_file_path,
			  const char *tag)
{
	struct nod_runtime_stats stats = {};

	if(read_runtime_stats(skel, &stats) != 0) {
		return;
	}

	print_runtime_stats(stderr, tag, &stats, 0, 0, 0);
	(void)write_runtime_stats_file(stats_file_path, skel, tag, &stats, 0, 0, 0);
}
