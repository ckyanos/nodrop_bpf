#ifndef NODROP_STATS_H_
#define NODROP_STATS_H_

struct nodrop_bpf;

void report_runtime_stats(struct nodrop_bpf *skel,
			  const char *stats_file_path,
			  const char *tag);

#endif
