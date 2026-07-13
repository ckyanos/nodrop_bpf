#include <stddef.h>

#include "lua_health.h"

#include "lua_status_abi.h"

static struct nod_buffer_info *g_buffer_info;

static struct nod_lua_buffer_status *status_page(void)
{
	if(!g_buffer_info ||
	   g_buffer_info->lua.abi_version != NODROP_BPF_LUA_STATUS_ABI_VERSION) {
		return NULL;
	}
	return &g_buffer_info->lua;
}

void lua_health_bind(struct nod_buffer_info *buffer_info)
{
	g_buffer_info = buffer_info;
}

uint64_t lua_health_generation(void)
{
	return g_buffer_info ? g_buffer_info->capture_generation : 0;
}

void lua_health_set_state(enum nodrop_bpf_lua_state state)
{
	struct nod_lua_buffer_status *status = status_page();

	if(status) {
		status->state = (uint32_t)state;
	}
}

enum nodrop_bpf_lua_state lua_health_state(void)
{
	struct nod_lua_buffer_status *status = status_page();

	return status ? (enum nodrop_bpf_lua_state)status->state :
		NODROP_BPF_LUA_DISABLED;
}

#define LUA_HEALTH_NOTE(_field) \
	do { \
		struct nod_lua_buffer_status *status = status_page(); \
		if(status) \
			status->_field++; \
	} while(0)

void lua_health_note_load_ok(void)
{
	LUA_HEALTH_NOTE(loads_ok);
}

void lua_health_note_load_error(void)
{
	LUA_HEALTH_NOTE(load_errors);
}

void lua_health_note_init_error(void)
{
	LUA_HEALTH_NOTE(init_errors);
}

void lua_health_note_event_seen(void)
{
	LUA_HEALTH_NOTE(events_seen);
}

void lua_health_note_event_processed(void)
{
	LUA_HEALTH_NOTE(events_processed);
}

void lua_health_note_runtime_error(void)
{
	LUA_HEALTH_NOTE(runtime_errors);
	if(lua_health_state() == NODROP_BPF_LUA_READY) {
		lua_health_set_state(NODROP_BPF_LUA_DEGRADED);
	}
}

void lua_health_note_unknown_field(void)
{
	LUA_HEALTH_NOTE(unknown_fields);
}

void lua_health_note_result_emitted(void)
{
	LUA_HEALTH_NOTE(results_emitted);
}

void lua_health_note_result_error(void)
{
	LUA_HEALTH_NOTE(result_errors);
	if(lua_health_state() == NODROP_BPF_LUA_READY) {
		lua_health_set_state(NODROP_BPF_LUA_DEGRADED);
	}
}
