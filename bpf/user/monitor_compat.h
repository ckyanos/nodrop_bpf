#ifndef NODROP_BPF_MONITOR_COMPAT_H_
#define NODROP_BPF_MONITOR_COMPAT_H_

#include <stdio.h>
#include <stddef.h>

enum nod_monitor_output_format {
	NOD_MONITOR_FMT_TEXT = 0,
	NOD_MONITOR_FMT_JSONL = 1,
};

int nod_monitor_compat_print_event(FILE *out, const void *data, size_t data_sz);
int nod_monitor_compat_print_event_ex(FILE *out,
				      const void *data,
				      size_t data_sz,
				      enum nod_monitor_output_format format);

#endif
