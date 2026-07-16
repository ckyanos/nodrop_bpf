#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "lua.h"
#include "lauxlib.h"

#include "common.h"
#include "config.h"
#include "lua_field.h"
#include "lua_health.h"
#include "lua_output.h"
#include "nodrop_bpf_abi.h"
#include "output_path.h"

#define LUA_RESULT_LINE_MAX 4096
#define LUA_RESULT_TYPE_MAX 64
#define LUA_RESULT_FIELDS_MAX 32
#define LUA_RESULT_KEY_MAX 64
#define LUA_RESULT_STRING_MAX 512

static char g_result_name[160];
static char g_policy_name[NODROP_BPF_POLICY_PATH_MAX];
static struct nod_output_identity g_result_identity;
static unsigned int g_tid;
static unsigned int g_tgid;
static uint64_t g_capture_generation;
static uint64_t g_process_start_ticks;
static uint64_t g_thread_start_us;
static int g_identity_initialized;
static int g_store_dir_fd = -1;

static int stat_separator(char ch)
{
	return ch == ' ' || ch == '\t' || ch == '\n';
}

static uint64_t read_process_start_ticks(void)
{
	char stat_line[1024];
	char *cursor;
	char *end;
	ssize_t len;
	uint64_t value;
	int field;
	int fd;

	fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
	if(fd < 0) {
		return 0;
	}
	do {
		len = read(fd, stat_line, sizeof(stat_line) - 1);
	} while(len < 0 && errno == EINTR);
	(void)close(fd);
	if(len <= 0) {
		return 0;
	}
	stat_line[len] = '\0';

	/* The comm field may contain spaces or ')', so start after its last ')'. */
	cursor = strrchr(stat_line, ')');
	if(!cursor) {
		return 0;
	}
	++cursor;
	for(field = 3; field <= 22; ++field) {
		char *token;
		char saved;

		while(*cursor && stat_separator(*cursor)) {
			++cursor;
		}
		if(!*cursor) {
			return 0;
		}
		token = cursor;
		while(*cursor && !stat_separator(*cursor)) {
			++cursor;
		}
		if(field != 22) {
			continue;
		}
		saved = *cursor;
		*cursor = '\0';
		errno = 0;
		value = strtoull(token, &end, 10);
		*cursor = saved;
		if(errno != 0 || end == token || end != cursor) {
			return 0;
		}
		return value;
	}
	return 0;
}

static void ensure_process_identity(void)
{
	if(g_identity_initialized) {
		return;
	}
	g_tgid = (unsigned int)syscall(SYS_getpid);
	g_process_start_ticks = read_process_start_ticks();
	g_identity_initialized = 1;
	if(g_process_start_ticks == 0) {
		fprintf(stderr,
			"[lua] cannot read /proc/self/stat starttime; "
			"process_start_ticks will be 0\n");
	}
}

static int append_bytes(char *out, size_t out_sz, size_t *off,
			const char *value, size_t len)
{
	if(!out || !off || !value || *off + len >= out_sz) {
		return -1;
	}
	memcpy(out + *off, value, len);
	*off += len;
	out[*off] = '\0';
	return 0;
}

static size_t valid_utf8_sequence(const unsigned char *value, size_t remaining)
{
	if(!value || remaining == 0) {
		return 0;
	}
	if(value[0] < 0x80) {
		return 1;
	}
	if(value[0] >= 0xc2 && value[0] <= 0xdf && remaining >= 2 &&
	   value[1] >= 0x80 && value[1] <= 0xbf) {
		return 2;
	}
	if(remaining >= 3 &&
	   ((value[0] == 0xe0 && value[1] >= 0xa0 && value[1] <= 0xbf) ||
	    ((value[0] >= 0xe1 && value[0] <= 0xec) &&
	     value[1] >= 0x80 && value[1] <= 0xbf) ||
	    (value[0] == 0xed && value[1] >= 0x80 && value[1] <= 0x9f) ||
	    ((value[0] >= 0xee && value[0] <= 0xef) &&
	     value[1] >= 0x80 && value[1] <= 0xbf)) &&
	   value[2] >= 0x80 && value[2] <= 0xbf) {
		return 3;
	}
	if(remaining >= 4 &&
	   ((value[0] == 0xf0 && value[1] >= 0x90 && value[1] <= 0xbf) ||
	    ((value[0] >= 0xf1 && value[0] <= 0xf3) &&
	     value[1] >= 0x80 && value[1] <= 0xbf) ||
	    (value[0] == 0xf4 && value[1] >= 0x80 && value[1] <= 0x8f)) &&
	   value[2] >= 0x80 && value[2] <= 0xbf &&
	   value[3] >= 0x80 && value[3] <= 0xbf) {
		return 4;
	}
	return 0;
}

static int append_json_string(char *out, size_t out_sz, size_t *off,
			      const char *value, size_t value_len)
{
	size_t i;

	if(append_bytes(out, out_sz, off, "\"", 1) != 0) {
		return -1;
	}
	for(i = 0; i < value_len; ++i) {
		const unsigned char ch = (unsigned char)value[i];
		const char *escape = NULL;
		char unicode[7];
		size_t escape_len;
		size_t sequence_len;

		if(ch >= 0x80) {
			sequence_len = valid_utf8_sequence(
				(const unsigned char *)&value[i], value_len - i);
			if(sequence_len > 0) {
				if(append_bytes(out, out_sz, off, &value[i],
						sequence_len) != 0) {
					return -1;
				}
				i += sequence_len - 1;
				continue;
			}
			snprintf(unicode, sizeof(unicode), "\\u%04x", ch);
			escape = unicode;
		}

		switch(ch) {
		case '"': escape = "\\\""; break;
		case '\\': escape = "\\\\"; break;
		case '\b': escape = "\\b"; break;
		case '\f': escape = "\\f"; break;
		case '\n': escape = "\\n"; break;
		case '\r': escape = "\\r"; break;
		case '\t': escape = "\\t"; break;
		default:
			if(escape) {
				break;
			}
			if(ch < 0x20) {
				snprintf(unicode, sizeof(unicode), "\\u%04x", ch);
				escape = unicode;
			}
			break;
		}
		if(escape) {
			escape_len = strlen(escape);
			if(append_bytes(out, out_sz, off, escape, escape_len) != 0) {
				return -1;
			}
		} else if(append_bytes(out, out_sz, off, (const char *)&value[i], 1) != 0) {
			return -1;
		}
	}
	return append_bytes(out, out_sz, off, "\"", 1);
}

static int append_format(char *out, size_t out_sz, size_t *off,
			 const char *fmt, ...)
{
	va_list ap;
	int written;

	if(*off >= out_sz) {
		return -1;
	}
	va_start(ap, fmt);
	written = vsnprintf(out + *off, out_sz - *off, fmt, ap);
	va_end(ap);
	if(written < 0 || (size_t)written >= out_sz - *off) {
		return -1;
	}
	*off += (size_t)written;
	return 0;
}

static uint64_t result_timestamp_ns(void)
{
	const struct lua_event *evt = lua_field_current_event();
	struct timespec ts = {};

	if(evt && evt->raw) {
		return evt->raw->ts;
	}
	if(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts) != 0) {
		return 0;
	}
	return (uint64_t)ts.tv_sec * SECOND_IN_NS + (uint64_t)ts.tv_nsec;
}

static int append_lua_value(lua_State *L, int index, char *out,
			    size_t out_sz, size_t *off)
{
	int type = lua_type(L, index);

	switch(type) {
	case LUA_TBOOLEAN:
		return append_bytes(out, out_sz, off,
				    lua_toboolean(L, index) ? "true" : "false",
				    lua_toboolean(L, index) ? 4 : 5);
	case LUA_TNUMBER:
		if(lua_isinteger(L, index)) {
			return append_format(out, out_sz, off, "%lld",
					     (long long)lua_tointeger(L, index));
		} else {
			lua_Number value = lua_tonumber(L, index);

			if(!isfinite(value)) {
				return -1;
			}
			return append_format(out, out_sz, off, "%.17g", (double)value);
		}
	case LUA_TSTRING: {
		size_t len;
		const char *value = lua_tolstring(L, index, &len);

		if(!value || len > LUA_RESULT_STRING_MAX) {
			return -1;
		}
		return append_json_string(out, out_sz, off, value, len);
	}
	default:
		return -1;
	}
}

static int write_result_line(const char *line, size_t len)
{
	size_t off = 0;
	int fd;

	fd = nod_output_open_regular_at(g_store_dir_fd, g_result_name, 1, 0,
					&g_result_identity);
	if(fd < 0) {
		return -1;
	}
	while(off < len) {
		ssize_t written = write(fd, line + off, len - off);

		if(written < 0 && errno == EINTR) {
			continue;
		}
		if(written <= 0) {
			int saved_errno = written < 0 ? errno : EIO;

			(void)close(fd);
			errno = saved_errno;
			return -1;
		}
		off += (size_t)written;
	}
	return close(fd);
}

static int emit_failure(lua_State *L, const char *message)
{
	lua_health_note_result_error();
	lua_pushboolean(L, 0);
	lua_pushstring(L, message);
	return 2;
}

static int lua_output_emit(lua_State *L)
{
	const struct lua_event *evt;
	const char *result_type;
	size_t type_len;
	char out[LUA_RESULT_LINE_MAX];
	size_t off = 0;
	uint64_t timestamp_ns;
	unsigned int tid;
	int field_count = 0;

	if(lua_gettop(L) != 2) {
		return emit_failure(L, "output.emit expects type and fields");
	}
	result_type = lua_tolstring(L, 1, &type_len);
	if(!result_type || type_len == 0 || type_len > LUA_RESULT_TYPE_MAX) {
		return emit_failure(L, "invalid result type");
	}
	if(!lua_istable(L, 2)) {
		return emit_failure(L, "result fields must be a table");
	}

	ensure_process_identity();
	timestamp_ns = result_timestamp_ns();
	evt = lua_field_current_event();
	tid = evt && evt->raw ? evt->raw->tid : g_tid;
	if(append_bytes(out, sizeof(out), &off,
			 "{\"schema\":\"nodrop.lua.result/v2\",\"policy\":",
			 sizeof("{\"schema\":\"nodrop.lua.result/v2\",\"policy\":") - 1) != 0 ||
	   append_json_string(out, sizeof(out), &off, g_policy_name,
			      strlen(g_policy_name)) != 0 ||
	   append_bytes(out, sizeof(out), &off, ",\"type\":", 8) != 0 ||
	   append_json_string(out, sizeof(out), &off, result_type, type_len) != 0 ||
	   append_format(out, sizeof(out), &off,
			 ",\"timestamp_ns\":\"%llu\",\"capture_generation\":\"%llu\""
			 ",\"tgid\":%u,\"process_start_ticks\":\"%llu\",\"tid\":%u"
			 ",\"thread_start_us\":\"%llu\",\"fields\":{",
			 (unsigned long long)timestamp_ns,
			 (unsigned long long)g_capture_generation, g_tgid,
			 (unsigned long long)g_process_start_ticks, tid,
			 (unsigned long long)g_thread_start_us) != 0) {
		return emit_failure(L, "result exceeds line limit");
	}

	lua_pushnil(L);
	while(lua_next(L, 2) != 0) {
		const char *key;
		size_t key_len;

		if(++field_count > LUA_RESULT_FIELDS_MAX) {
			lua_pop(L, 2);
			return emit_failure(L, "too many result fields");
		}
		if(lua_type(L, -2) != LUA_TSTRING) {
			lua_pop(L, 2);
			return emit_failure(L, "result field keys must be strings");
		}
		key = lua_tolstring(L, -2, &key_len);
		if(!key || key_len == 0 || key_len > LUA_RESULT_KEY_MAX) {
			lua_pop(L, 2);
			return emit_failure(L, "invalid result field key");
		}
		if((field_count > 1 && append_bytes(out, sizeof(out), &off, ",", 1) != 0) ||
		   append_json_string(out, sizeof(out), &off, key, key_len) != 0 ||
		   append_bytes(out, sizeof(out), &off, ":", 1) != 0 ||
		   append_lua_value(L, -1, out, sizeof(out), &off) != 0) {
			lua_pop(L, 2);
			return emit_failure(L, "unsupported or oversized result field");
		}
		lua_pop(L, 1);
	}
	if(append_bytes(out, sizeof(out), &off, "}}\n", 3) != 0) {
		return emit_failure(L, "result exceeds line limit");
	}
	if(write_result_line(out, off) != 0) {
		return emit_failure(L, strerror(errno));
	}
	lua_health_note_result_emitted();
	lua_pushboolean(L, 1);
	return 1;
}

void lua_output_init(unsigned int tid, uint64_t start_us,
		     uint64_t capture_generation)
{
	g_tid = tid;
	g_tgid = 0;
	g_capture_generation = capture_generation;
	g_process_start_ticks = 0;
	g_thread_start_us = start_us;
	g_identity_initialized = 0;
	memset(&g_result_identity, 0, sizeof(g_result_identity));
	g_policy_name[0] = '\0';
	(void)snprintf(g_result_name, sizeof(g_result_name),
		       "%u-%llu.analysis.jsonl", tid,
		       (unsigned long long)start_us);
}

void lua_output_set_policy(const char *path)
{
	const char *name = path ? strrchr(path, '/') : NULL;

	name = name ? name + 1 : path;
	(void)snprintf(g_policy_name, sizeof(g_policy_name), "%s",
		       name ? name : "");
}

void lua_output_bind_store_fd(int store_dir_fd)
{
	g_store_dir_fd = store_dir_fd;
}

void lua_output_register_api(lua_State *L)
{
	lua_newtable(L);
	lua_pushcfunction(L, lua_output_emit);
	lua_setfield(L, -2, "emit");
	lua_setglobal(L, "output");
}
