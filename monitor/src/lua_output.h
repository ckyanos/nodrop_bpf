#ifndef NODROP_LUA_OUTPUT_H
#define NODROP_LUA_OUTPUT_H

#include <stdint.h>

struct lua_State;

void lua_output_init(unsigned int tid, uint64_t start_us,
		     uint64_t capture_generation);
void lua_output_bind_store_fd(int store_dir_fd);
void lua_output_set_policy(const char *path);
void lua_output_register_api(struct lua_State *L);

#endif
