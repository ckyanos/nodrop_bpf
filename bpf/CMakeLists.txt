# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause

cmake_minimum_required(VERSION 3.16)
project(nodrop_bpf_framework)

option(NOD_BPF_ENABLE_NODROP_BPF_KFUNC
  "Build BPF program with direct nodrop_bpf kfunc submission path" ON)

if(NOD_BPF_ENABLE_NODROP_BPF_KFUNC AND NOT BPFOBJECT_CLANG_EXE)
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
if(NOD_BPF_ENABLE_NODROP_BPF_KFUNC)
  list(APPEND NOD_BPF_EXTRA_CFLAGS -DNOD_BPF_ENABLE_NODROP_BPF_KFUNC)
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

set(apps
  kernel/nodrop.bpf.c
)
file(GLOB_RECURSE bpf_dep_headers RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}
  kernel/*.h
  kernel/nodrop_bpf_tail_called/*.bpf.c
  common/*.h
)
list(FILTER bpf_dep_headers EXCLUDE REGEX "^kernel/reference/")
foreach(app ${apps})
  get_filename_component(app_stem ${app} NAME_WE)

  # Build object skeleton and depend skeleton on libbpf build
  bpf_object(${app_stem} ${app} ${bpf_dep_headers})
  add_dependencies(${app_stem}_skel
    libbpf-build
    bpftool-build
    nodrop_bpf_table_check
    nodrop_bpf_active_check)

  add_executable(${app_stem} ${BPF_USER_DIR}/${app_stem}.c)
  target_include_directories(${app_stem} PRIVATE
    ${BPF_USER_DIR}
    ${BPF_KERNEL_DIR}
    ${BPF_COMMON_DIR}
  )
  target_link_libraries(${app_stem} ${app_stem}_skel)
endforeach()

add_executable(nodrop_bpf_ctl
  ${CMAKE_CURRENT_SOURCE_DIR}/lkm/nodrop_bpf_ctl.c
)
target_include_directories(nodrop_bpf_ctl PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/lkm
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
)

add_custom_target(install_nodrop_bpf_ctl
  COMMAND "${CMAKE_COMMAND}" -E copy "$<TARGET_FILE:nodrop_bpf_ctl>" "/usr/bin/nodrop_bpf_ctl"
  DEPENDS nodrop_bpf_ctl
  COMMENT "Install nodrop_bpf_ctl to /usr/bin/nodrop_bpf_ctl"
  VERBATIM
)

add_custom_target(install_nodrop_bpf
  COMMAND "${CMAKE_COMMAND}" -E make_directory "/usr/lib/nodrop_bpf"
  COMMAND install -m 0755 "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/nodrop_bpf" "/usr/bin/nodrop_bpf"
  COMMAND install -m 0755 "$<TARGET_FILE:nodrop_bpf_ctl>" "/usr/bin/nodrop_bpf_ctl"
  COMMAND install -m 0755 "$<TARGET_FILE:nodrop>" "/usr/bin/nodrop_bpf_collector"
  COMMAND install -m 0644 "${CMAKE_CURRENT_BINARY_DIR}/lkm_kmodule/src/nodrop_bpf.ko" "/usr/lib/nodrop_bpf/nodrop_bpf.ko"
  DEPENDS nodrop nodrop_bpf_ctl nodrop_bpf_kmodule
  COMMENT "Install /usr/bin/nodrop_bpf control entry and nodrop_bpf runtime files"
  VERBATIM
)
