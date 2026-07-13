#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <errno.h>
#include "lua_field.h"

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include "config.h"
#include "parser.h"
#include "common.h"

static struct nod_field_desc g_fields[NOD_MAX_FIELDS];
static int g_nr_fields = 0;

static struct lua_event *g_current_evt = NULL;

static char save_log_path[100];
void set_log_path(struct timeval tv, unsigned int tid) {
    (void)snprintf(save_log_path, sizeof(save_log_path), STORE_PATH"/%u-%ld.log",
                   tid, tv.tv_sec * SECOND_IN_US + tv.tv_usec);
}

void lua_field_set_current_event(struct lua_event *evt)
{
    g_current_evt = evt;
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
    snprintf(buf, sizeof(buf), "%lu", (unsigned long)v);
    lua_pushstring(L, buf);
}

/* ============================================================
 * Lua API: chisel.request_field("evt.xxx" / "evt.arg.xxx")
 * ============================================================ */

static int lua_request_field(lua_State *L)
{
    const char *s = luaL_checkstring(L, 1);

    if (g_nr_fields >= NOD_MAX_FIELDS) {
        return luaL_error(
            L, "too many fields requested (max %d)",
            NOD_MAX_FIELDS);
    }

    struct nod_field_desc *f = &g_fields[g_nr_fields];
    memset(f, 0, sizeof(*f));

    /* fixed evt fields */
    if (strcmp(s, "evt.time") == 0) {
        f->kind = NOD_FLD_EVT_TIME;
    }
    else if (strcmp(s, "evt.type") == 0) {
        f->kind = NOD_FLD_EVT_TYPE;
    }
    else if (strcmp(s, "evt.tid") == 0) {
        f->kind = NOD_FLD_EVT_TID;
    }
    else if (strncmp(s, "evt.arg.", 8) == 0) {
        f->kind = NOD_FLD_EVT_ARG;
        strncpy(f->arg_name, s + 8, NOD_MAX_ARG_NAME - 1);
        f->arg_name[NOD_MAX_ARG_NAME - 1] = '\0';
    }
    else {
        return luaL_error(L, "unknown field: %s", s);
    }

    lua_pushinteger(L, g_nr_fields);
    g_nr_fields++;
    return 1;
}

/* ============================================================
 * Helper: extract evt.arg by name 
 * ============================================================ */

void push_arg_as_string(lua_State *L, const struct nod_event_hdr *hdr, const char *arg_name)
{
    static char buf[256];

    size_t i;
    const struct nod_event_info *info;
    const struct nod_param_info *param;
    uint16_t *args;
    char *data;

    if (!hdr || !arg_name) {
        lua_pushnil(L);
        return;
    }

    if (nod_event_validate(hdr) != 0) {
        lua_pushnil(L);
        return;
    }

    info = &g_event_info[hdr->type];
    args = (uint16_t *)(hdr + 1);
    data = (char *)(args + info->nparams);

    for (i = 0; i < info->nparams; ++i) {
        param = &info->params[i];

        if (strcmp(param->name, arg_name) == 0) {
            evt_arg_to_string(param, data, args[i],
                              buf, sizeof(buf));
            lua_pushstring(L, buf);
            return;
        }
        data += args[i];
    }

    lua_pushnil(L);
}

/* ============================================================
 * Lua API: evt.field(index)
 * ============================================================ */

static int lua_evt_field(lua_State *L)
{
    const struct nod_event_info *info;
    int idx = luaL_checkinteger(L, 1);

    if (!g_current_evt) {
        return luaL_error(L, "evt.field() called with no current event");
    }

    if (idx < 0 || idx >= g_nr_fields) {
        return luaL_error(L, "invalid field index %d", idx);
    }

    const struct nod_field_desc *f = &g_fields[idx];
    const struct nod_event_hdr *hdr = g_current_evt->raw;

    switch (f->kind) {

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
        push_arg_as_string(L, hdr, f->arg_name);
        return 1;

    default:
        lua_pushnil(L);
        return 1;
    }
}


/* ============================================================
 * Lua API: evt.send(ip, port)
 * ============================================================ */
static int lua_evt_send(lua_State *L)
{
    const char *ip;
    int port;

    const struct nod_event_hdr *hdr;

    char out[2048];
    int off = 0;

    int fd;
    struct sockaddr_in addr;

    ip   = luaL_checkstring(L, 1);
    port = luaL_checkinteger(L, 2);

    if (!g_current_evt || !g_current_evt->raw)
        return 0;

    hdr = g_current_evt->raw;

    if (nod_event_validate(hdr) != 0)
        return 0;

    off = get_whole_event(hdr, out, sizeof(out));
    if (off <= 0)
        return 0;
    
    /* ----------------------------
     * UDP send
     * ---------------------------- */
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return 0;

    addr.sin_family = AF_INET;
    addr.sin_port   = htons(port);
    addr.sin_addr.s_addr = inet_addr(ip);

    sendto(fd, out, off, 0,
           (struct sockaddr *)&addr,
           sizeof(addr));

    close(fd);

    return 0;  /* Lua: no return value */
}

/* ============================================================
 * Lua API: evt.save()
 * ============================================================ */
static int lua_evt_save(lua_State *L)
{

    const struct nod_event_hdr *hdr;

    char out[MAX_EVENT_STR];
    int off = 0;

    FILE *fp;

    if (!g_current_evt || !g_current_evt->raw)
        return 0;

    hdr = g_current_evt->raw;

    if (nod_event_validate(hdr) != 0)
        return 0;

    off = get_whole_event(hdr, out, sizeof(out));
    if (off <= 0)
        return 0;
    
    fp = fopen(save_log_path, "a");
    
    if (!fp) {
        return 0;
    }

    fwrite(out, 1, (size_t)off, fp);
    fclose(fp);

    return 0;
}

static int append_json_string(char *out, size_t out_sz, size_t *off, const char *value)
{
    const unsigned char *p = (const unsigned char *)(value ? value : "");
    if (*off + 1 >= out_sz)
        return -1;
    out[(*off)++] = '"';
    while (*p) {
        const char *esc = NULL;
        char hex[7];
        size_t len;
        switch (*p) {
        case '"': esc = "\\\""; break;
        case '\\': esc = "\\\\"; break;
        case '\n': esc = "\\n"; break;
        case '\r': esc = "\\r"; break;
        case '\t': esc = "\\t"; break;
        default:
            if (*p < 0x20) {
                snprintf(hex, sizeof(hex), "\\u%04x", *p);
                esc = hex;
            }
            break;
        }
        if (esc) {
            len = strlen(esc);
            if (*off + len >= out_sz)
                return -1;
            memcpy(out + *off, esc, len);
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

static int build_event_json(const struct nod_event_hdr *hdr, char *out, size_t out_sz)
{
    const struct nod_event_info *info;
    uint16_t *lens;
    char *data;
    char value[512];
    size_t off = 0;
    int n;

    if (nod_event_validate(hdr) != 0 || out_sz < 64)
        return -1;
    info = &g_event_info[hdr->type];
    lens = (uint16_t *)(hdr + 1);
    data = (char *)(lens + info->nparams);
    n = snprintf(out, out_sz, "{\"evt\":{\"time\":\"%lu\",\"type\":", hdr->ts);
    if (n < 0 || (size_t)n >= out_sz)
        return -1;
    off = (size_t)n;
    if (append_json_string(out, out_sz, &off, info->name) != 0)
        return -1;
    n = snprintf(out + off, out_sz - off, ",\"tid\":%u,\"cpu\":%u,\"args\":{",
                 hdr->tid, hdr->cpuid);
    if (n < 0 || (size_t)n >= out_sz - off)
        return -1;
    off += (size_t)n;
    for (size_t i = 0; i < info->nparams; ++i) {
        if (i && off + 1 < out_sz)
            out[off++] = ',';
        if (append_json_string(out, out_sz, &off, info->params[i].name) != 0)
            return -1;
        if (off + 1 >= out_sz)
            return -1;
        out[off++] = ':';
        value[0] = '\0';
        (void)evt_arg_to_string(&info->params[i], data, lens[i], value, sizeof(value));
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

/* Non-blocking JSONL bridge for the optional Falco source plugin. */
static int lua_evt_emit_json(lua_State *L)
{
    const char *path = luaL_optstring(L, 1, "/tmp/nodrop.fifo");
    char out[4096];
    int fd;
    int len;
    ssize_t written;

    if (!g_current_evt || !g_current_evt->raw) {
        lua_pushboolean(L, 0);
        return 1;
    }
    len = build_event_json(g_current_evt->raw, out, sizeof(out));
    if (len <= 0) {
        lua_pushboolean(L, 0);
        return 1;
    }
    fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        lua_pushboolean(L, 0);
        return 1;
    }
    written = write(fd, out, (size_t)len);
    close(fd);
    lua_pushboolean(L, written == len);
    return 1;
}
/* ============================================================
 * Lua registration
 * ============================================================ */

void lua_field_register_api(lua_State *L)
{
    /* chisel table */
    lua_newtable(L);
    lua_pushcfunction(L, lua_request_field);
    lua_setfield(L, -2, "request_field");
    lua_setglobal(L, "chisel");

    /* evt table*/
    lua_newtable(L);
    /* evt.field(index) */
    lua_pushcfunction(L, lua_evt_field);
    lua_setfield(L, -2, "field");
    /* evt.send(ip, port)*/
    lua_pushcfunction(L, lua_evt_send);
    lua_setfield(L, -2, "send");
    /* evt.save()*/
    lua_pushcfunction(L, lua_evt_save);
    lua_setfield(L, -2, "save");
    lua_pushcfunction(L, lua_evt_emit_json);
    lua_setfield(L, -2, "emit_json");
    lua_setglobal(L, "evt");
    
}
