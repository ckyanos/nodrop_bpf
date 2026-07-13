#include <stdio.h>
#include <sys/ioctl.h>

#include "nodrop_bpf/nodrop_bpf_abi.h"

_Static_assert(sizeof(struct nodrop_bpf_policy) == 272,
	       "nodrop_bpf_policy ABI changed");
_Static_assert(sizeof(struct nodrop_bpf_enable_req) == 560,
	       "nodrop_bpf_enable_req ABI changed");
_Static_assert(sizeof(struct nodrop_bpf_status) == 440,
	       "nodrop_bpf_status ABI changed");
_Static_assert(sizeof(struct nodrop_bpf_lua_status) == 80,
	       "nodrop_bpf_lua_status ABI changed");

_Static_assert(_IOC_NR(NOD_IOCTL_NODROP_BPF_ENABLE) == 9,
	       "enable ioctl number changed");
_Static_assert(_IOC_NR(NOD_IOCTL_NODROP_BPF_DISABLE) == 10,
	       "disable ioctl number changed");
_Static_assert(_IOC_NR(NOD_IOCTL_NODROP_BPF_QUERY) == 11,
	       "status ioctl number changed");
_Static_assert(_IOC_NR(NOD_IOCTL_NODROP_BPF_POLICY_QUERY) == 12,
	       "policy ioctl number changed");
_Static_assert(_IOC_NR(NOD_IOCTL_NODROP_BPF_LUA_QUERY) == 13,
	       "Lua status ioctl number changed");

int main(void)
{
	puts("PASS: nodrop_bpf ioctl ABI layout verified");
	return 0;
}
