#ifndef NODROP_LUA_HEALTH_H
#define NODROP_LUA_HEALTH_H

#include <stdint.h>

#include "events.h"
#include "lua_status_abi.h"

void lua_health_bind(struct nod_buffer_info *buffer_info);
uint64_t lua_health_generation(void);
void lua_health_set_state(enum nodrop_bpf_lua_state state);
enum nodrop_bpf_lua_state lua_health_state(void);
void lua_health_note_load_ok(void);
void lua_health_note_load_error(void);
void lua_health_note_init_error(void);
void lua_health_note_event_seen(void);
void lua_health_note_event_processed(void);
void lua_health_note_runtime_error(void);
void lua_health_note_unknown_field(void);
void lua_health_note_result_emitted(void);
void lua_health_note_result_error(void);

#endif
