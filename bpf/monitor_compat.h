#ifndef NODROP_BPF_MONITOR_COMPAT_H_
#define NODROP_BPF_MONITOR_COMPAT_H_

#include <stdio.h>
#include <stddef.h>

int nod_monitor_compat_print_event(FILE *out, const void *data, size_t data_sz);

#endif
