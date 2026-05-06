# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause

cmake_minimum_required(VERSION 3.16)
project(nodrop_bpf_framework)

option(NOD_BPF_ENABLE_HYBRID_KFUNC
  "Build BPF program with direct nodrop_hybrid kfunc submission path" ON)

if(NOD_BPF_ENABLE_HYBRID_KFUNC AND NOT BPFOBJECT_CLANG_EXE)
  find_program(BPFOBJECT_CLANG_EXE NAMES clang-18 clang)
endif()

# Tell cmake where to find BpfObject module
list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/../tools/cmake)

# Build vendored libbpf
include(ExternalProject)
ExternalProject_Add(libbpf
  PREFIX libbpf
  SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../libbpf/src
  CONFIGURE_COMMAND ""
  BUILD_COMMAND make
    BUILD_STATIC_ONLY=1
    OBJDIR=${CMAKE_CURRENT_BINARY_DIR}/libbpf/libbpf
    DESTDIR=${CMAKE_CURRENT_BINARY_DIR}/libbpf
    INCLUDEDIR=
    LIBDIR=
    UAPIDIR=
    install install_uapi_headers
  BUILD_IN_SOURCE TRUE
  INSTALL_COMMAND ""
  STEP_TARGETS build
)

ExternalProject_Add(bpftool
  PREFIX bpftool
  SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../bpftool/src
  CONFIGURE_COMMAND ""
  BUILD_COMMAND make bootstrap
    OUTPUT=${CMAKE_CURRENT_BINARY_DIR}/bpftool/
  BUILD_IN_SOURCE TRUE
  INSTALL_COMMAND ""
  STEP_TARGETS build
)

find_program(CARGO_EXISTS cargo)
if(CARGO_EXISTS)
  ExternalProject_Add(blazesym
    PREFIX blazesym
    SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../blazesym
    CONFIGURE_COMMAND ""
    BUILD_COMMAND cargo build --package=blazesym-c --release
    BUILD_IN_SOURCE TRUE
    INSTALL_COMMAND ""
    STEP_TARGETS build
  )
endif()

# Set BpfObject input parameters -- note this is usually not necessary unless
# you're in a highly vendored environment (like libbpf-bootstrap)
if(${CMAKE_SYSTEM_PROCESSOR} MATCHES "x86_64")
  set(ARCH "x86")
elseif(${CMAKE_SYSTEM_PROCESSOR} MATCHES "arm")
  set(ARCH "arm")
elseif(${CMAKE_SYSTEM_PROCESSOR} MATCHES "aarch64")
  set(ARCH "arm64")
elseif(${CMAKE_SYSTEM_PROCESSOR} MATCHES "ppc64le")
  set(ARCH "powerpc")
elseif(${CMAKE_SYSTEM_PROCESSOR} MATCHES "mips")
  set(ARCH "mips")
elseif(${CMAKE_SYSTEM_PROCESSOR} MATCHES "riscv64")
  set(ARCH "riscv")
elseif(${CMAKE_SYSTEM_PROCESSOR} MATCHES "loongarch64")
  set(ARCH "loongarch")
endif()

set(BPFOBJECT_BPFTOOL_EXE ${CMAKE_CURRENT_BINARY_DIR}/bpftool/bootstrap/bpftool)
set(BPFOBJECT_VMLINUX_H ${CMAKE_CURRENT_SOURCE_DIR}/../vmlinux.h/include/${ARCH}/vmlinux.h)
set(LIBBPF_INCLUDE_DIRS ${CMAKE_CURRENT_BINARY_DIR}/libbpf)
set(LIBBPF_LIBRARIES ${CMAKE_CURRENT_BINARY_DIR}/libbpf/libbpf.a)
find_package(BpfObject REQUIRED)

set(BPF_KERNEL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/kernel)
set(BPF_USER_DIR ${CMAKE_CURRENT_SOURCE_DIR}/user)
set(BPF_COMMON_DIR ${CMAKE_CURRENT_SOURCE_DIR}/common)
find_program(NOD_BPF_PYTHON3 NAMES python3 REQUIRED)
set(NOD_BPF_EXTRA_CFLAGS)
if(NOD_BPF_ENABLE_HYBRID_KFUNC)
  list(APPEND NOD_BPF_EXTRA_CFLAGS -DNOD_BPF_ENABLE_HYBRID_KFUNC)
endif()

add_custom_target(nodrop_bpf_table_check
  COMMAND ${NOD_BPF_PYTHON3}
    ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/nodrop_bpf_table_check.py
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/..
  DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/nodrop_bpf_table_check.py
    ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/nodrop_bpf_table_sync.py
    ${CMAKE_CURRENT_SOURCE_DIR}/../kmodule/tables/events_table.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../kmodule/fillers_table.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../kmodule/syscall_table.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../kmodule/tables/flags_table.c
  COMMENT "Validate generated NoDrop BPF event/syscall tables"
  VERBATIM
)

add_custom_target(nodrop_bpf_active_check
  COMMAND ${NOD_BPF_PYTHON3}
    ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/nodrop_bpf_active_check.py
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/..
  DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/../scripts/nodrop_bpf_active_check.py
    ${BPF_KERNEL_DIR}/nodrop_bpf_active_fillers.h
    ${BPF_KERNEL_DIR}/nodrop_bpf_tail_called/programs.h
    ${BPF_KERNEL_DIR}/syscall_table.h
    ${BPF_USER_DIR}/nodrop.c
    ${CMAKE_CURRENT_SOURCE_DIR}/../kmodule/fillers_table.c
    /root/test/NoDrop/kmodule/fillers.h
    /root/test/NoDrop/kmodule/fillers.c
    /root/test/NoDrop/kmodule/fillers_table.c
  COMMENT "Validate active NoDrop BPF filler manifest"
  VERBATIM
)

add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/lkm/kmodule
                 ${CMAKE_CURRENT_BINARY_DIR}/lkm_kmodule)

# Create an executable for each application
file(GLOB apps RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} kernel/*.bpf.c)
file(GLOB_RECURSE bpf_dep_headers RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}
  kernel/*.h
  kernel/nodrop_bpf_tail_called/*.bpf.c
  common/*.h
)
list(FILTER bpf_dep_headers EXCLUDE REGEX "^kernel/quarantine/")
list(FILTER bpf_dep_headers EXCLUDE REGEX "^kernel/reference/")
if(NOT CARGO_EXISTS)
  list(REMOVE_ITEM apps kernel/profile.bpf.c)
endif()
foreach(app ${apps})
  get_filename_component(app_stem ${app} NAME_WE)

  # Build object skeleton and depend skeleton on libbpf build
  bpf_object(${app_stem} ${app} ${bpf_dep_headers})
  add_dependencies(${app_stem}_skel
    libbpf-build
    bpftool-build
    nodrop_bpf_table_check
    nodrop_bpf_active_check)

  if(${app_stem} STREQUAL test)
    add_executable(${app_stem} EXCLUDE_FROM_ALL ${BPF_USER_DIR}/${app_stem}.c)
  else()
    add_executable(${app_stem} ${BPF_USER_DIR}/${app_stem}.c)
  endif()
  target_include_directories(${app_stem} PRIVATE
    ${BPF_USER_DIR}
    ${BPF_KERNEL_DIR}
    ${BPF_COMMON_DIR}
  )
  target_link_libraries(${app_stem} ${app_stem}_skel)
  if(${app_stem} STREQUAL profile)
    target_include_directories(${app_stem} PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/../blazesym/capi/include)
    target_link_libraries(${app_stem}
      ${CMAKE_CURRENT_SOURCE_DIR}/../blazesym/target/release/libblazesym_c.a -lpthread -lrt -ldl)
  endif()
endforeach()

add_executable(monitor_compat_selftest
  ${BPF_USER_DIR}/monitor_compat.c
  ${BPF_USER_DIR}/event_table.c
  ${BPF_USER_DIR}/monitor_compat_selftest.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../kmodule/tables/dynamic_params_table.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../kmodule/tables/events_table.c
  ${CMAKE_CURRENT_SOURCE_DIR}/../kmodule/tables/flags_table.c
)
target_include_directories(monitor_compat_selftest PRIVATE
  ${BPF_USER_DIR}
  ${BPF_COMMON_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

add_executable(nodrop_hybrid_ctl
  ${CMAKE_CURRENT_SOURCE_DIR}/lkm/nodrop_hybrid_ctl.c
)
target_include_directories(nodrop_hybrid_ctl PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/lkm
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

add_custom_target(install_nodrop_hybrid_ctl
  COMMAND "${CMAKE_COMMAND}" -E copy "$<TARGET_FILE:nodrop_hybrid_ctl>" "/usr/bin/nodrop_hybrid_ctl"
  DEPENDS nodrop_hybrid_ctl
  COMMENT "Install nodrop_hybrid_ctl to /usr/bin/nodrop_hybrid_ctl"
  VERBATIM
)
