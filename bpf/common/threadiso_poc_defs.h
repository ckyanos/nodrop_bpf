#ifndef NODROP_BPF_THREADISO_POC_DEFS_H_
#define NODROP_BPF_THREADISO_POC_DEFS_H_

#define THREADISO_POC_MAGIC 0x54524953U

struct threadiso_poc_event {
	unsigned long long ts_ns;
	unsigned int tid;
	unsigned int pid;
	unsigned int magic;
};

#endif
