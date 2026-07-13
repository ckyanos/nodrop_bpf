#ifndef NODROP_LUA_RUNTIME_H
#define NODROP_LUA_RUNTIME_H

#include "events.h"
#include "lua_field.h"
#include "nodrop_bpf_abi.h"

void lua_runtime_init(void);
void lua_runtime_bind(struct nod_buffer_info *buffer_info, unsigned int tid);
int lua_run_script(const struct nodrop_bpf_policy *policy);
void lua_on_event(struct lua_event *evt);
void lua_on_capture_end(void);

#endif
