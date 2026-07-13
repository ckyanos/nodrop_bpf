#ifndef NODROP_BPF_LUA_STATUS_ABI_H_
#define NODROP_BPF_LUA_STATUS_ABI_H_

#ifdef __KERNEL__
#include <linux/types.h>
typedef __u32 nodrop_bpf_lua_u32;
typedef __u64 nodrop_bpf_lua_u64;
#else
#include <stdint.h>
typedef uint32_t nodrop_bpf_lua_u32;
typedef uint64_t nodrop_bpf_lua_u64;
#endif

#define NODROP_BPF_LUA_STATUS_ABI_VERSION 1U

enum nodrop_bpf_lua_state {
	NODROP_BPF_LUA_DISABLED = 0,
	NODROP_BPF_LUA_PENDING = 1,
	NODROP_BPF_LUA_READY = 2,
	NODROP_BPF_LUA_DEGRADED = 3,
	NODROP_BPF_LUA_FAILED = 4,
};

struct nodrop_bpf_lua_status {
	nodrop_bpf_lua_u32 abi_version;
	nodrop_bpf_lua_u32 state;
	nodrop_bpf_lua_u64 loads_ok;
	nodrop_bpf_lua_u64 load_errors;
	nodrop_bpf_lua_u64 init_errors;
	nodrop_bpf_lua_u64 events_seen;
	nodrop_bpf_lua_u64 events_processed;
	nodrop_bpf_lua_u64 runtime_errors;
	nodrop_bpf_lua_u64 unknown_fields;
	nodrop_bpf_lua_u64 results_emitted;
	nodrop_bpf_lua_u64 result_errors;
};

#endif
