#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lua.h"
#include "lauxlib.h"

#include "common.h"
#include "lua_field.h"
#include "lua_health.h"
#include "parser.h"

#define NODROP_FALCO_FIFO_PATH "/tmp/nodrop.fifo"

static struct nod_field_desc g_fields[NOD_MAX_FIELDS];
static int g_nr_fields;
static struct lua_event *g_current_evt;

void lua_field_set_current_event(struct lua_event *evt)
{
    g_current_evt = evt;
}

const struct lua_event *lua_field_current_event(void)
{
    return g_current_evt;
}

void lua_field_reset(void)
{
    memset(g_fields, 0, sizeof(g_fields));
    g_nr_fields = 0;
    g_current_evt = NULL;
}

static void push_string(lua_State *L, const char *s)
{
    if (s)
        lua_pushstring(L, s);
    else
        lua_pushnil(L);
}

static void push_u64_as_string(lua_State *L, uint64_t v)
{
    char buf[32];

    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v);
    lua_pushstring(L, buf);
}

static int lua_request_field(lua_State *L)
{
    const char *s = luaL_checkstring(L, 1);
    struct nod_field_desc *field;

    if (g_nr_fields >= NOD_MAX_FIELDS)
        return luaL_error(L, "too many fields requested (max %d)",
                          NOD_MAX_FIELDS);

    field = &g_fields[g_nr_fields];
    memset(field, 0, sizeof(*field));
    if (strcmp(s, "evt.time") == 0) {
        field->kind = NOD_FLD_EVT_TIME;
    } else if (strcmp(s, "evt.type") == 0) {
        field->kind = NOD_FLD_EVT_TYPE;
    } else if (strcmp(s, "evt.tid") == 0) {
        field->kind = NOD_FLD_EVT_TID;
    } else if (strncmp(s, "evt.arg.", 8) == 0 && s[8] != '\0') {
        field->kind = NOD_FLD_EVT_ARG;
        strncpy(field->arg_name, s + 8, NOD_MAX_ARG_NAME - 1);
        field->arg_name[NOD_MAX_ARG_NAME - 1] = '\0';
    } else {
        lua_health_note_unknown_field();
        return luaL_error(L, "unknown field: %s", s);
    }

    lua_pushinteger(L, g_nr_fields);
    g_nr_fields++;
    return 1;
}

static void push_arg_as_string(lua_State *L, const struct nod_event_hdr *hdr,
                               const char *arg_name)
{
    char value[256];
    const struct nod_event_info *info;
    uint16_t *args;
    char *data;
    size_t i;

    if (!hdr || !arg_name || nod_event_validate(hdr) != 0) {
        lua_pushnil(L);
        return;
    }

    info = &g_event_info[hdr->type];
    args = (uint16_t *)(hdr + 1);
    data = (char *)(args + info->nparams);
    for (i = 0; i < info->nparams; ++i) {
        const struct nod_param_info *param = &info->params[i];

        if (strcmp(param->name, arg_name) == 0) {
            value[0] = '\0';
            (void)evt_arg_to_string(param, data, args[i], value, sizeof(value));
            lua_pushstring(L, value);
            return;
        }
        data += args[i];
    }
    lua_pushnil(L);
}

static int lua_evt_field(lua_State *L)
{
    const struct nod_event_info *info;
    const struct nod_field_desc *field;
    const struct nod_event_hdr *hdr;
    int idx = luaL_checkinteger(L, 1);

    if (!g_current_evt)
        return luaL_error(L, "evt.field() called with no current event");
    if (idx < 0 || idx >= g_nr_fields)
        return luaL_error(L, "invalid field index %d", idx);

    field = &g_fields[idx];
    hdr = g_current_evt->raw;
    switch (field->kind) {
    case NOD_FLD_EVT_TIME:
        push_u64_as_string(L, hdr->ts);
        return 1;
    case NOD_FLD_EVT_TYPE:
        info = &g_event_info[hdr->type];
        push_string(L, info->name);
        return 1;
    case NOD_FLD_EVT_TID:
        push_u64_as_string(L, hdr->tid);
        return 1;
    case NOD_FLD_EVT_ARG:
        push_arg_as_string(L, hdr, field->arg_name);
        return 1;
    default:
        lua_pushnil(L);
        return 1;
    }
}

static int append_json_string(char *out, size_t out_sz, size_t *off,
                              const char *value)
{
    const unsigned char *p = (const unsigned char *)(value ? value : "");

    if (*off + 1 >= out_sz)
        return -1;
    out[(*off)++] = '"';
    while (*p) {
        const char *escape = NULL;
        char unicode[7];
        size_t len;

        switch (*p) {
        case '"': escape = "\\\""; break;
        case '\\': escape = "\\\\"; break;
        case '\n': escape = "\\n"; break;
        case '\r': escape = "\\r"; break;
        case '\t': escape = "\\t"; break;
        default:
            if (*p < 0x20) {
                snprintf(unicode, sizeof(unicode), "\\u%04x", *p);
                escape = unicode;
            }
            break;
        }
        if (escape) {
            len = strlen(escape);
            if (*off + len >= out_sz)
                return -1;
            memcpy(out + *off, escape, len);
            *off += len;
        } else {
            if (*off + 1 >= out_sz)
                return -1;
            out[(*off)++] = (char)*p;
        }
        ++p;
    }
    if (*off + 1 >= out_sz)
        return -1;
    out[(*off)++] = '"';
    out[*off] = '\0';
    return 0;
}

static int build_event_json(const struct nod_event_hdr *hdr, char *out,
                            size_t out_sz)
{
    const struct nod_event_info *info;
    uint16_t *lens;
    char *data;
    char value[512];
    size_t off = 0;
    size_t i;
    int written;

    if (nod_event_validate(hdr) != 0 || out_sz < 64)
        return -1;
    info = &g_event_info[hdr->type];
    lens = (uint16_t *)(hdr + 1);
    data = (char *)(lens + info->nparams);
    written = snprintf(out, out_sz, "{\"evt\":{\"time\":\"%llu\",\"type\":",
                       (unsigned long long)hdr->ts);
    if (written < 0 || (size_t)written >= out_sz)
        return -1;
    off = (size_t)written;
    if (append_json_string(out, out_sz, &off, info->name) != 0)
        return -1;
    written = snprintf(out + off, out_sz - off,
                       ",\"tid\":%u,\"cpu\":%u,\"args\":{",
                       hdr->tid, hdr->cpuid);
    if (written < 0 || (size_t)written >= out_sz - off)
        return -1;
    off += (size_t)written;
    for (i = 0; i < info->nparams; ++i) {
        if (i && off + 1 < out_sz)
            out[off++] = ',';
        if (append_json_string(out, out_sz, &off, info->params[i].name) != 0)
            return -1;
        if (off + 1 >= out_sz)
            return -1;
        out[off++] = ':';
        value[0] = '\0';
        (void)evt_arg_to_string(&info->params[i], data, lens[i],
                                value, sizeof(value));
        if (append_json_string(out, out_sz, &off, value) != 0)
            return -1;
        data += lens[i];
    }
    if (off + 5 > out_sz)
        return -1;
    memcpy(out + off, "}}}\n", 5);
    off += 4;
    return (int)off;
}

static int lua_evt_emit_json(lua_State *L)
{
    const struct nod_event_hdr *hdr;
    char out[4096];
    int fd;
    int len;
    ssize_t written;

    if (lua_gettop(L) != 0)
        return luaL_error(L, "evt.emit_json does not accept a path");
    if (!g_current_evt || !g_current_evt->raw) {
        lua_pushboolean(L, 0);
        return 1;
    }
    hdr = g_current_evt->raw;
    len = build_event_json(hdr, out, sizeof(out));
    if (len <= 0) {
        lua_pushboolean(L, 0);
        return 1;
    }
    fd = open(NODROP_FALCO_FIFO_PATH, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        lua_pushboolean(L, 0);
        return 1;
    }
    written = write(fd, out, (size_t)len);
    close(fd);
    lua_pushboolean(L, written == len);
    return 1;
}

void lua_field_register_api(lua_State *L)
{
    lua_newtable(L);
    lua_pushcfunction(L, lua_request_field);
    lua_setfield(L, -2, "request_field");
    lua_setglobal(L, "chisel");

    lua_newtable(L);
    lua_pushcfunction(L, lua_evt_field);
    lua_setfield(L, -2, "field");
    lua_pushcfunction(L, lua_evt_emit_json);
    lua_setfield(L, -2, "emit_json");
    lua_setglobal(L, "evt");
}
