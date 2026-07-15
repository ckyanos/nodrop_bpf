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

	return -errno;
}

static int ensure_parent_dir(const char *path)
{
	char dir[PATH_MAX];
	char *slash;

	if(!path || path[0] == '\0') {
		return -EINVAL;
	}
	if(strlen(path) >= sizeof(dir)) {
		return -ENAMETOOLONG;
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
	uint32_t key = 0;

	if(!skel || !out) {
		return -EINVAL;
	}

	map_fd = bpf_map__fd(skel->maps.stats);
	if(map_fd < 0) {
		return -ENODEV;
	}

	ncpus = libbpf_num_possible_cpus();
	if(ncpus <= 0) {
		return -EINVAL;
	}

	values_sz = (size_t)ncpus * sizeof(*values);
	values = calloc(1, values_sz);
	if(!values) {
		return -ENOMEM;
	}

	if(bpf_map_lookup_elem(map_fd, &key, values) != 0) {
		int saved = errno;

		free(values);
		return -saved;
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
		out->filtered += values[i].filtered;
		out->drop_build_fail += values[i].drop_build_fail;
		out->drop_submit_enospc += values[i].drop_submit_enospc;
		out->drop_submit_not_ready += values[i].drop_submit_not_ready;
		out->drop_output_full += values[i].drop_output_full;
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
		return -ENAMETOOLONG;
	}
	{
		int rc = ensure_parent_dir(path);

		if(rc != 0) {
			return rc;
		}
	}

	fp = fopen(tmp_path, "w");
	if(!fp) {
		return -errno;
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
	fprintf(fp, "filtered=%llu\n", (unsigned long long)stats->filtered);
	fprintf(fp, "drop_build_fail=%llu\n", (unsigned long long)stats->drop_build_fail);
	fprintf(fp,
		"drop_submit_enospc=%llu\n",
		(unsigned long long)stats->drop_submit_enospc);
	fprintf(fp,
		"drop_submit_not_ready=%llu\n",
		(unsigned long long)stats->drop_submit_not_ready);
	fprintf(fp, "drop_output_full=%llu\n", (unsigned long long)stats->drop_output_full);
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
	if(fclose(fp) != 0) {
		int saved = errno;

		(void)unlink(tmp_path);
		return -saved;
	}

	if(rename(tmp_path, path) != 0) {
		int saved = errno;

		(void)unlink(tmp_path);
		return -saved;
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
		"%s stats seen=%llu emitted=%llu dropped=%llu dropped_ring_full=%llu dropped_not_ready=%llu skipped=%llu skip_tail_call_miss=%llu skip_filler_internal=%llu filtered=%llu drop_build_fail=%llu drop_submit_enospc=%llu drop_submit_not_ready=%llu drop_output_full=%llu attach_ok=%llu attach_fail=%llu active_threads=%llu\n",
		tag,
		(unsigned long long)stats->seen,
		(unsigned long long)stats->emitted,
		(unsigned long long)stats->dropped,
		(unsigned long long)stats->dropped_ring_full,
		(unsigned long long)stats->dropped_not_ready,
		(unsigned long long)stats->skipped,
		(unsigned long long)stats->skip_tail_call_miss,
		(unsigned long long)stats->skip_filler_internal,
		(unsigned long long)stats->filtered,
		(unsigned long long)stats->drop_build_fail,
		(unsigned long long)stats->drop_submit_enospc,
		(unsigned long long)stats->drop_submit_not_ready,
		(unsigned long long)stats->drop_output_full,
		(unsigned long long)attach_ok,
		(unsigned long long)attach_fail,
		(unsigned long long)active_threads);
}

int report_runtime_stats(struct nodrop_bpf *skel,
			 const char *stats_file_path,
			 const char *tag,
			 struct nod_runtime_stats *out)
{
	struct nod_runtime_stats stats = {};
	int rc;

	rc = read_runtime_stats(skel, &stats);
	if(rc != 0) {
		return rc;
	}
	rc = write_runtime_stats_file(stats_file_path, skel, tag, &stats, 0, 0, 0);
	if(rc != 0) {
		return rc;
	}
	print_runtime_stats(stderr, tag, &stats, 0, 0, 0);
	if(out) {
		*out = stats;
	}
	return 0;
}

static bool valid_receipt_run_id(const char *run_id)
{
	const unsigned char *cursor = (const unsigned char *)run_id;

	if(!run_id || run_id[0] == '\0' || strlen(run_id) > 255) {
		return false;
	}
	for(; *cursor; ++cursor) {
		if(*cursor < 0x21 || *cursor == 0x7f || *cursor == '=') {
			return false;
		}
	}
	return true;
}

int write_completion_receipt(const char *path,
			     const char *run_id,
			     const struct nod_runtime_stats *ebpf,
			     const struct nodrop_bpf_status *threadlet,
			     const struct nodrop_bpf_status *disabled)
{
	char tmp_path[PATH_MAX];
	FILE *fp;
	int rc;

	if(!path || path[0] == '\0' || !valid_receipt_run_id(run_id) ||
	   !ebpf || !threadlet || !disabled) {
		return -EINVAL;
	}
	if(snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path,
		    (long)getpid()) >= (int)sizeof(tmp_path)) {
		return -ENAMETOOLONG;
	}
	rc = ensure_parent_dir(path);
	if(rc != 0) {
		return rc;
	}
	fp = fopen(tmp_path, "w");
	if(!fp) {
		return -errno;
	}
	if(fprintf(fp,
		   "schema=nodrop.collector.completion/v1\n"
		   "run_id=%s\n"
		   "status=success\n"
		   "ebpf_seen=%llu\n"
		   "ebpf_emitted=%llu\n"
		   "ebpf_dropped=%llu\n"
		   "ebpf_skipped=%llu\n"
		   "ebpf_filtered=%llu\n"
		   "ebpf_attach_fail=%llu\n"
		   "threadlet_seen=%llu\n"
		   "threadlet_emitted=%llu\n"
		   "threadlet_dropped=%llu\n"
		   "threadlet_skipped=%llu\n"
		   "threadlet_filtered=%llu\n"
		   "threadlet_flush_stop=%llu\n"
		   "threadlet_active_threads=%u\n"
		   "threadlet_invariant_violation=%u\n"
		   "enabled=%u\n"
		   "runtime_state=%u\n"
		   "nodrop_bpf_gate=%u\n"
		   "active_threads=%u\n",
		   run_id,
		   (unsigned long long)ebpf->seen,
		   (unsigned long long)ebpf->emitted,
		   (unsigned long long)ebpf->dropped,
		   (unsigned long long)ebpf->skipped,
		   (unsigned long long)ebpf->filtered,
		   (unsigned long long)threadlet->attach_fail,
		   (unsigned long long)threadlet->seen,
		   (unsigned long long)threadlet->emitted,
		   (unsigned long long)threadlet->dropped_total,
		   (unsigned long long)threadlet->skipped,
		   (unsigned long long)threadlet->filtered,
		   (unsigned long long)threadlet->flush_stop,
		   threadlet->threadlet_active_threads,
		   threadlet->invariant_violation,
		   disabled->enabled,
		   disabled->runtime_state,
		   disabled->nodrop_bpf_gate,
		   disabled->active_threads) < 0) {
		rc = errno ? -errno : -EIO;
		goto fail;
	}
	if(fflush(fp) != 0 || fsync(fileno(fp)) != 0) {
		rc = -errno;
		goto fail;
	}
	if(fclose(fp) != 0) {
		rc = -errno;
		fp = NULL;
		goto fail;
	}
	fp = NULL;
	if(rename(tmp_path, path) != 0) {
		rc = -errno;
		goto fail;
	}
	return 0;

fail:
	if(fp) {
		(void)fclose(fp);
	}
	(void)unlink(tmp_path);
	return rc;
}
