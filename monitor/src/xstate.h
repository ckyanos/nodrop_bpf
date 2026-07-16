#ifndef NODROP_MONITOR_XSTATE_H
#define NODROP_MONITOR_XSTATE_H

struct nod_stack_info;

__attribute__((noreturn))
void nod_xstate_restore_and_ioctl(struct nod_stack_info *stack, int ioctl_fd,
				     unsigned long request);

#endif /* NODROP_MONITOR_XSTATE_H */
