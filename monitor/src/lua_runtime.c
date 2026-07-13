#include <stdio.h>
#include <string.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

#include "lua_runtime.h"

static lua_State *g_L;
static struct nodrop_bpf_policy run_state;
static int script_active;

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

    fprintf(stderr, "[lua] %s error: %s\n", stage, message ? message : "unknown error");
    lua_pop(L, 1);
}

static lua_State *new_lua_state(void)
{
    lua_State *L = luaL_newstate();

    if (!L)
        return NULL;
    luaL_openlibs(L);
    lua_field_register_api(L);
    return L;
}

void lua_runtime_init(void)
{
    struct fp_state_guard guard;

    if (g_L)
        return;
    fp_state_save(&guard);
    lua_field_reset();
    g_L = new_lua_state();
    if (!g_L)
        fprintf(stderr, "[lua] runtime initialization failed\n");
    memset(&run_state, 0, sizeof(run_state));
    script_active = 0;
    fp_state_restore(&guard);
}

static int call_optional(const char *name, int report_missing)
{
    if (!g_L || !script_active)
        return 0;

    lua_getglobal(g_L, name);
    if (!lua_isfunction(g_L, -1)) {
        lua_pop(g_L, 1);
        if (report_missing)
            fprintf(stderr, "[lua] missing required callback: %s\n", name);
        return report_missing ? -1 : 0;
    }
    if (lua_pcall(g_L, 0, 0, 0) != LUA_OK) {
        report_lua_error(g_L, name);
        return -1;
    }
    return 0;
}

void lua_on_event(struct lua_event *evt)
{
    struct fp_state_guard guard;

    if (!g_L || !script_active)
        return;
    fp_state_save(&guard);
    lua_field_set_current_event(evt);
    (void)call_optional("on_event", 1);
    lua_field_set_current_event(NULL);
    fp_state_restore(&guard);
}

void lua_on_init(void)
{
    struct fp_state_guard guard;

    if (!g_L || !script_active)
        return;
    fp_state_save(&guard);
    (void)call_optional("on_init", 0);
    fp_state_restore(&guard);
}

void lua_on_capture_end(void)
{
    struct fp_state_guard guard;

    if (!g_L || !script_active)
        return;
    fp_state_save(&guard);
    (void)call_optional("on_capture_end", 0);
    fp_state_restore(&guard);
}

int lua_run_script(const struct nodrop_bpf_policy *policy)
{
    lua_State *candidate;
    struct fp_state_guard guard;
    int rc = -1;

    if (!policy || !policy->enabled) {
        script_active = 0;
        memset(&run_state, 0, sizeof(run_state));
        return 0;
    }
    if (policy->reserved != 0 || policy->mtime_ns == 0 || policy->path[0] != '/' ||
        !memchr(policy->path, '\0', sizeof(policy->path)))
        return -1;
    if (memcmp(policy, &run_state, sizeof(*policy)) == 0)
        return script_active ? 0 : -1;

    fp_state_save(&guard);
    candidate = new_lua_state();
    if (!candidate) {
        fprintf(stderr, "[lua] cannot allocate policy state\n");
        run_state = *policy;
        script_active = 0;
        goto out;
    }

    lua_field_reset();
    if (luaL_loadfile(candidate, policy->path) != LUA_OK) {
        report_lua_error(candidate, "load");
        lua_close(candidate);
        run_state = *policy;
        script_active = 0;
        goto out;
    }
    if (lua_pcall(candidate, 0, 0, 0) != LUA_OK) {
        report_lua_error(candidate, "initialize");
        lua_close(candidate);
        run_state = *policy;
        script_active = 0;
        goto out;
    }

    if (g_L)
        lua_close(g_L);
    g_L = candidate;
    run_state = *policy;
    script_active = 1;
    (void)call_optional("on_init", 0);
    rc = 0;
out:
    fp_state_restore(&guard);
    return rc;
}
