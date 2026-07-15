#include <stdio.h>
#include <string.h>
#include <sys/time.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

#include "common.h"
#include "lua_health.h"
#include "lua_output.h"
#include "lua_runtime.h"

static lua_State *g_L;
static struct nodrop_bpf_policy run_state;
static uint64_t bound_generation;
static int script_active;
static int policy_configured;

struct fp_state_guard {
    unsigned char area[512] __attribute__((aligned(16)));
};

static void fp_state_save(struct fp_state_guard *guard)
{
    __asm__ volatile("fxsave64 %0" : "=m"(guard->area) : : "memory");
}

static void fp_state_restore(const struct fp_state_guard *guard)
{
    __asm__ volatile("fxrstor64 %0" : : "m"(guard->area) : "memory");
}

static void report_lua_error(lua_State *L, const char *stage)
{
    const char *message = lua_tostring(L, -1);

    fprintf(stderr, "[lua] %s error: %s\n", stage,
            message ? message : "unknown error");
    lua_pop(L, 1);
}

static void remove_global(lua_State *L, const char *name)
{
    lua_pushnil(L);
    lua_setglobal(L, name);
}

static void open_safe_libraries(lua_State *L)
{
    static const struct luaL_Reg libraries[] = {
        {LUA_GNAME, luaopen_base},
        {LUA_TABLIBNAME, luaopen_table},
        {LUA_STRLIBNAME, luaopen_string},
        {LUA_MATHLIBNAME, luaopen_math},
        {LUA_UTF8LIBNAME, luaopen_utf8},
        {NULL, NULL},
    };

    for (const struct luaL_Reg *lib = libraries; lib->func; ++lib) {
        luaL_requiref(L, lib->name, lib->func, 1);
        lua_pop(L, 1);
    }

    remove_global(L, "io");
    remove_global(L, "os");
    remove_global(L, "package");
    remove_global(L, "debug");
    remove_global(L, "require");
    remove_global(L, "load");
    remove_global(L, "loadfile");
    remove_global(L, "dofile");
}

static lua_State *new_lua_state(void)
{
    lua_State *L = luaL_newstate();

    if (!L)
        return NULL;
    open_safe_libraries(L);
    lua_field_register_api(L);
    lua_output_register_api(L);
    return L;
}

static void reset_runtime_state(void)
{
    if (g_L) {
        lua_close(g_L);
        g_L = NULL;
    }
    memset(&run_state, 0, sizeof(run_state));
    lua_field_reset();
    lua_output_set_policy(NULL);
    script_active = 0;
    policy_configured = 0;
}

void lua_runtime_init(void)
{
    memset(&run_state, 0, sizeof(run_state));
    lua_field_reset();
    script_active = 0;
    policy_configured = 0;
    bound_generation = 0;
}

void lua_runtime_bind(struct nod_buffer_info *buffer_info, unsigned int tid)
{
    struct fp_state_guard guard;
    struct timeval tv = {};
    uint64_t generation;

    lua_health_bind(buffer_info);
    generation = lua_health_generation();
    if (generation == bound_generation)
        return;

    fp_state_save(&guard);
    reset_runtime_state();
    bound_generation = generation;
    (void)gettimeofday(&tv, NULL);
    lua_output_init(tid,
                    (uint64_t)tv.tv_sec * SECOND_IN_US + (uint64_t)tv.tv_usec,
                    generation);
    fp_state_restore(&guard);
}

static int call_callback(lua_State *L, const char *name, int required)
{
    lua_getglobal(L, name);
    if (!lua_isfunction(L, -1)) {
        lua_pop(L, 1);
        if (required)
            fprintf(stderr, "[lua] missing required callback: %s\n", name);
        return required ? -1 : 0;
    }
    if (lua_pcall(L, 0, 0, 0) != LUA_OK) {
        report_lua_error(L, name);
        return -1;
    }
    return 0;
}

void lua_on_event(struct lua_event *evt)
{
    struct fp_state_guard guard;
    int rc;

    if (!policy_configured)
        return;
    lua_health_note_event_seen();
    if (!g_L || !script_active)
        return;

    fp_state_save(&guard);
    lua_field_set_current_event(evt);
    rc = call_callback(g_L, "on_event", 1);
    lua_field_set_current_event(NULL);
    if (rc == 0)
        lua_health_note_event_processed();
    else
        lua_health_note_runtime_error();
    fp_state_restore(&guard);
}

void lua_on_capture_end(void)
{
    struct fp_state_guard guard;
    int rc;

    if (!g_L || !script_active)
        return;
    fp_state_save(&guard);
    lua_field_set_current_event(NULL);
    rc = call_callback(g_L, "on_capture_end", 0);
    if (rc != 0)
        lua_health_note_runtime_error();
    fp_state_restore(&guard);
}

int lua_run_script(const struct nodrop_bpf_policy *policy)
{
    lua_State *candidate;
    struct fp_state_guard guard;
    int rc = -1;

    if (!policy || !policy->enabled) {
        if (g_L || policy_configured) {
            fp_state_save(&guard);
            reset_runtime_state();
            fp_state_restore(&guard);
        }
        lua_health_set_state(NODROP_BPF_LUA_DISABLED);
        return 0;
    }
    policy_configured = 1;
    if (policy->reserved != 0 || policy->mtime_ns == 0 || policy->path[0] != '/' ||
        !memchr(policy->path, '\0', sizeof(policy->path))) {
        lua_health_note_load_error();
        lua_health_set_state(NODROP_BPF_LUA_FAILED);
        return -1;
    }
    if (memcmp(policy, &run_state, sizeof(*policy)) == 0)
        return script_active ? 0 : -1;

    fp_state_save(&guard);
    reset_runtime_state();
    policy_configured = 1;
    run_state = *policy;
    lua_output_set_policy(policy->path);
    lua_health_set_state(NODROP_BPF_LUA_PENDING);

    candidate = new_lua_state();
    if (!candidate) {
        fprintf(stderr, "[lua] cannot allocate policy state\n");
        lua_health_note_load_error();
        lua_health_set_state(NODROP_BPF_LUA_FAILED);
        goto out;
    }
    if (luaL_loadfile(candidate, policy->path) != LUA_OK) {
        report_lua_error(candidate, "load");
        lua_health_note_load_error();
        lua_health_set_state(NODROP_BPF_LUA_FAILED);
        lua_close(candidate);
        goto out;
    }
    if (lua_pcall(candidate, 0, 0, 0) != LUA_OK) {
        report_lua_error(candidate, "initialize");
        lua_health_note_load_error();
        lua_health_set_state(NODROP_BPF_LUA_FAILED);
        lua_close(candidate);
        goto out;
    }
    if (call_callback(candidate, "on_init", 0) != 0) {
        lua_health_note_init_error();
        lua_health_set_state(NODROP_BPF_LUA_FAILED);
        lua_close(candidate);
        lua_field_reset();
        goto out;
    }

    g_L = candidate;
    script_active = 1;
    lua_health_note_load_ok();
    lua_health_set_state(NODROP_BPF_LUA_READY);
    rc = 0;
out:
    fp_state_restore(&guard);
    return rc;
}
