#ifndef NODROP_LUA_FIELD_H
#define NODROP_LUA_FIELD_H

#include <stdint.h>

#include "events.h"

struct lua_State;

struct lua_event {
    const struct nod_event_hdr *raw;
};

#define NOD_MAX_FIELDS 16
#define NOD_MAX_ARG_NAME 32

enum nod_field_kind {
    NOD_FLD_EVT_TIME = 0,
    NOD_FLD_EVT_TYPE,
    NOD_FLD_EVT_TID,
    NOD_FLD_EVT_ARG,
};

struct nod_field_desc {
    enum nod_field_kind kind;
    char arg_name[NOD_MAX_ARG_NAME];
};

void lua_field_set_current_event(struct lua_event *evt);
const struct lua_event *lua_field_current_event(void);
void lua_field_reset(void);
void lua_field_register_api(struct lua_State *L);

#endif
