if(EXISTS ${CMAKE_CURRENT_BINARY_DIR}/CMakeLists.txt)
        message(FATAL_ERROR
                "Looks like you are trying to run cmake from the base NoDrop source directory.\n"
                "** RUNNING CMAKE FROM THE BASE NODROP DIRECTORY WILL NOT WORK **\n"
                "To Fix:\n"
                " 1. Remove the CMakeCache.txt file in this directory. ex: rm CMakeCache.txt\n"
                " 2. Create a build directory from here. ex: mkdir build\n"
                " 3. cd into that directory. ex: cd build\n"
                " 4. Run cmake from the build directory. ex: cmake ..\n"
                " 5. Run make from the build directory. ex: make\n"
                "Full paste-able example:\n"
                "( rm -f CMakeCache.txt; mkdir build; cd build; cmake ..; make )\n")
endif()
if(NOT(${CMAKE_HOST_SYSTEM_NAME} MATCHES "Linux"))
        message(FATAL_ERROR
                "NoDrop currently only support Linux Platform.\n"
                "${CMAKE_HOST_SYSTEM_NAME} is NOT supported.\n")
endif()

cmake_minimum_required(VERSION 3.16 FATAL_ERROR)

project("NoDrop")

option(PKEY_SUPPORT "Using Intel Memory Protection Key to protect consumer's memory" ON)
option(NOD_BPF_ENABLE_NODROP_BPF_KFUNC
        "Build BPF program with direct nodrop_bpf kfunc submission path" ON)
set(NODROP_KERNEL_RELEASE "" CACHE STRING
        "Kernel release used to build nodrop_bpf.ko (default: uname -r)")
set(NODROP_KDIR "" CACHE PATH
        "Kernel build directory used by Kbuild (default: /lib/modules/<release>/build)")
set(NODROP_KBUILD_BTF "" CACHE FILEPATH
        "Kernel BTF file used by Kbuild (default: /sys/kernel/btf/vmlinux)")

if(NOT NODROP_KERNEL_RELEASE)
        execute_process(
                COMMAND uname -r
                OUTPUT_VARIABLE NODROP_KERNEL_RELEASE
                OUTPUT_STRIP_TRAILING_WHITESPACE
        )
endif()
if(NOT NODROP_KDIR)
        set(NODROP_KDIR "/lib/modules/${NODROP_KERNEL_RELEASE}/build")
endif()
if(NOT NODROP_KBUILD_BTF)
        set(NODROP_KBUILD_BTF "/sys/kernel/btf/vmlinux")
endif()

message(STATUS "NoDrop kernel release: ${NODROP_KERNEL_RELEASE}")
message(STATUS "NoDrop Kbuild directory: ${NODROP_KDIR}")
message(STATUS "NoDrop Kbuild BTF: ${NODROP_KBUILD_BTF}")

if(PKEY_SUPPORT)
        execute_process(
                COMMAND sh -c "grep -qw pku /proc/cpuinfo && grep -qw ospke /proc/cpuinfo"
                RESULT_VARIABLE PKEY_CPU_UNSUPPORTED
                OUTPUT_QUIET
                ERROR_QUIET)
        if(PKEY_CPU_UNSUPPORTED)
                message(STATUS "Disable Protection Key: CPU does not expose pku+ospke")
                set(PKEY_SUPPORT OFF CACHE BOOL "Using Intel Memory Protection Key to protect consumer's memory" FORCE)
        endif()
endif()

if (NOT DEFINED PROBE_NAME)
        set(PROBE_NAME "nodrop")
endif()

if(${CMAKE_GENERATOR} STREQUAL "Unix Makefiles")
        set(MAKE_COMMAND "$(MAKE)")
else()
        set(MAKE_COMMAND "make")
endif()

if(PKEY_SUPPORT)
        add_definitions(-DNOD_PKEY_SUPPORT)
        message(STATUS "Enable Protection Key")
else()
        message(STATUS "Disable Protection Key")
endif()

if(NOT BUFFER_SIZE)
        set(BUFFER_SIZE 8*Mib)
endif()

if(NOT MONITOR)
        set(MONITOR monitor)
endif()

if(NOT MONITOR_PATH)
        set(MONITOR_PATH ${PROJECT_BINARY_DIR}/monitor/${MONITOR})
endif()

if(NOT STORE_PATH)
        set(STORE_PATH /tmp/nodrop)
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

message(STATUS "Buffer size: ${BUFFER_SIZE}")
message(STATUS "Monitor path: ${MONITOR_PATH}")
message(STATUS "Store path: ${STORE_PATH}")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")

add_subdirectory(monitor ${PROJECT_BINARY_DIR}/monitor)
add_subdirectory(scripts ${PROJECT_BINARY_DIR}/scripts)

if(NOD_BPF_ENABLE_NODROP_BPF_KFUNC AND NOT BPFOBJECT_CLANG_EXE)
        find_program(BPFOBJECT_CLANG_EXE NAMES clang-18 clang)
endif()

list(APPEND CMAKE_MODULE_PATH ${PROJECT_SOURCE_DIR}/tools/cmake)

include(ExternalProject)
ExternalProject_Add(libbpf
        PREFIX libbpf
        SOURCE_DIR ${PROJECT_SOURCE_DIR}/libbpf/src
        CONFIGURE_COMMAND ""
        BUILD_COMMAND make
                BUILD_STATIC_ONLY=1
                OBJDIR=${PROJECT_BINARY_DIR}/libbpf/libbpf
                DESTDIR=${PROJECT_BINARY_DIR}/libbpf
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
        SOURCE_DIR ${PROJECT_SOURCE_DIR}/bpftool/src
        CONFIGURE_COMMAND ""
        BUILD_COMMAND make bootstrap
                OUTPUT=${PROJECT_BINARY_DIR}/bpftool/
        BUILD_IN_SOURCE TRUE
        INSTALL_COMMAND ""
        STEP_TARGETS build
)

find_program(CARGO_EXISTS cargo)
if(CARGO_EXISTS)
        ExternalProject_Add(blazesym
                PREFIX blazesym
                SOURCE_DIR ${PROJECT_SOURCE_DIR}/blazesym
                CONFIGURE_COMMAND ""
                BUILD_COMMAND cargo build --package=blazesym-c --release
                BUILD_IN_SOURCE TRUE
                INSTALL_COMMAND ""
                STEP_TARGETS build
        )
endif()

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

set(BPFOBJECT_BPFTOOL_EXE ${PROJECT_BINARY_DIR}/bpftool/bootstrap/bpftool)
set(BPFOBJECT_VMLINUX_H ${PROJECT_SOURCE_DIR}/vmlinux.h/include/${ARCH}/vmlinux.h)
set(LIBBPF_INCLUDE_DIRS ${PROJECT_BINARY_DIR}/libbpf)
set(LIBBPF_LIBRARIES ${PROJECT_BINARY_DIR}/libbpf/libbpf.a)
find_package(BpfObject REQUIRED)

set(BPF_KERNEL_DIR ${PROJECT_SOURCE_DIR}/kmodule/bpf)
set(BPF_LOADER_SOURCE
        ${PROJECT_SOURCE_DIR}/user/nodrop.c
        ${PROJECT_SOURCE_DIR}/user/nodrop_runtime.c
        ${PROJECT_SOURCE_DIR}/user/nodrop_stats.c)
set(BPF_SHARED_INCLUDE_DIR ${PROJECT_SOURCE_DIR}/include/nodrop_bpf)
set(BPF_KMODULE_DIR ${PROJECT_SOURCE_DIR}/kmodule/nodrop_bpf)
set(BPF_CTL_SOURCE ${PROJECT_SOURCE_DIR}/scripts/ctrl/nodrop_bpf_ctl.c)
find_program(NOD_BPF_PYTHON3 NAMES python3 REQUIRED)
set(NOD_BPF_EXTRA_CFLAGS)
if(NOD_BPF_ENABLE_NODROP_BPF_KFUNC)
        list(APPEND NOD_BPF_EXTRA_CFLAGS -DNOD_BPF_ENABLE_NODROP_BPF_KFUNC)
endif()

add_custom_target(nodrop_bpf_table_check
        COMMAND ${NOD_BPF_PYTHON3}
                ${PROJECT_SOURCE_DIR}/scripts/nodrop_bpf_table_check.py
        WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}
        DEPENDS
                ${PROJECT_SOURCE_DIR}/scripts/nodrop_bpf_table_check.py
                ${BPF_KERNEL_DIR}/generated/table_audit.json
                ${BPF_KERNEL_DIR}/generated/event_schema.h
                ${BPF_KERNEL_DIR}/generated/event_filler_table.h
                ${BPF_KERNEL_DIR}/generated/syscall_event_table.h
                ${BPF_KERNEL_DIR}/generated/dynamic_params.h
                ${BPF_KERNEL_DIR}/generated/flags_table.h
                ${BPF_KERNEL_DIR}/generated/filler_ids.h
                ${BPF_KERNEL_DIR}/generated/table_meta.h
        COMMENT "Validate generated NoDrop BPF event/syscall tables"
        VERBATIM
)

add_custom_target(nodrop_bpf_active_check
        COMMAND ${NOD_BPF_PYTHON3}
                ${PROJECT_SOURCE_DIR}/scripts/nodrop_bpf_active_check.py
        WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}
        DEPENDS
                ${PROJECT_SOURCE_DIR}/scripts/nodrop_bpf_active_check.py
                ${BPF_KERNEL_DIR}/nodrop_bpf_active_fillers.h
                ${BPF_KERNEL_DIR}/generated/filler_ids.h
                ${BPF_KERNEL_DIR}/tailcalls/programs.h
                ${BPF_KERNEL_DIR}/syscall_table.h
                ${BPF_LOADER_SOURCE}
        COMMENT "Validate active NoDrop BPF filler manifest"
        VERBATIM
)

add_subdirectory(${BPF_KMODULE_DIR} ${PROJECT_BINARY_DIR}/lkm_kmodule)

set(apps
        kmodule/bpf/nodrop.bpf.c
)
file(GLOB_RECURSE bpf_dep_headers RELATIVE ${PROJECT_SOURCE_DIR}
        kmodule/bpf/*.h
        kmodule/bpf/tailcalls/*.bpf.c
        include/nodrop_bpf/*.h
)
list(FILTER bpf_dep_headers EXCLUDE REGEX "^kmodule/bpf/reference/")
foreach(app ${apps})
        get_filename_component(app_stem ${app} NAME_WE)

        bpf_object(${app_stem} ${app} ${bpf_dep_headers})
        add_dependencies(${app_stem}_skel
                libbpf-build
                bpftool-build
                nodrop_bpf_table_check
                nodrop_bpf_active_check)

        add_executable(${app_stem} ${BPF_LOADER_SOURCE})
        target_include_directories(${app_stem} PRIVATE
                ${BPF_KERNEL_DIR}
                ${BPF_SHARED_INCLUDE_DIR}
        )
        target_link_libraries(${app_stem} ${app_stem}_skel)
endforeach()

add_executable(nodrop_bpf_ctl
        ${BPF_CTL_SOURCE}
)
target_include_directories(nodrop_bpf_ctl PRIVATE
        ${BPF_SHARED_INCLUDE_DIR}
        ${PROJECT_SOURCE_DIR}/include
)

add_custom_target(install_nodrop_bpf_ctl
        COMMAND "${CMAKE_COMMAND}" -E copy "$<TARGET_FILE:nodrop_bpf_ctl>" "/usr/bin/nodrop_bpf_ctl"
        DEPENDS nodrop_bpf_ctl
        COMMENT "Install nodrop_bpf_ctl to /usr/bin/nodrop_bpf_ctl"
        VERBATIM
)

add_custom_target(install_nodrop_bpf
        COMMAND "${CMAKE_COMMAND}" -E make_directory "/usr/lib/nodrop_bpf"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "/usr/lib/nodrop_bpf/lua"
        COMMAND install -m 0755 "${PROJECT_SOURCE_DIR}/scripts/nodrop_bpf" "/usr/bin/nodrop_bpf"
        COMMAND install -m 0755 "$<TARGET_FILE:nodrop_bpf_ctl>" "/usr/bin/nodrop_bpf_ctl"
        COMMAND install -m 0755 "$<TARGET_FILE:nodrop>" "/usr/bin/nodrop_bpf_collector"
        COMMAND install -m 0755 "${PROJECT_BINARY_DIR}/monitor/${MONITOR}" "/usr/lib/nodrop_bpf/monitor"
        COMMAND install -m 0644 "${PROJECT_BINARY_DIR}/lkm_kmodule/src/nodrop_bpf.ko" "/usr/lib/nodrop_bpf/nodrop_bpf.ko"
        COMMAND install -m 0644 "${PROJECT_SOURCE_DIR}/scripts/lua/example.lua" "/usr/lib/nodrop_bpf/lua/example.lua"
        COMMAND install -m 0644 "${PROJECT_SOURCE_DIR}/scripts/lua/save.lua" "/usr/lib/nodrop_bpf/lua/save.lua"
        COMMAND install -m 0644 "${PROJECT_SOURCE_DIR}/scripts/lua/calc.lua" "/usr/lib/nodrop_bpf/lua/calc.lua"
        COMMAND install -m 0644 "${PROJECT_SOURCE_DIR}/scripts/lua/syscall_count.lua" "/usr/lib/nodrop_bpf/lua/syscall_count.lua"
        COMMAND install -m 0644 "${PROJECT_SOURCE_DIR}/scripts/lua/error_rate.lua" "/usr/lib/nodrop_bpf/lua/error_rate.lua"
        COMMAND install -m 0644 "${PROJECT_SOURCE_DIR}/scripts/lua/high_rate_detector.lua" "/usr/lib/nodrop_bpf/lua/high_rate_detector.lua"
        COMMAND install -m 0644 "${PROJECT_SOURCE_DIR}/scripts/lua/showcase.lua" "/usr/lib/nodrop_bpf/lua/showcase.lua"
        COMMAND install -m 0644 "${PROJECT_SOURCE_DIR}/scripts/lua/falco.lua" "/usr/lib/nodrop_bpf/lua/falco.lua"
        DEPENDS nodrop nodrop_bpf_ctl nodrop_bpf_kmodule monitor
        COMMENT "Install /usr/bin/nodrop_bpf control entry and nodrop_bpf runtime files"
        VERBATIM
)

# Convenience targets for eBPF workflow.
# Usage (from build dir):
#   make bpf        -> build nodrop + nodrop_bpf control/data-plane artifacts
#   make load_bpf   -> run nodrop in short self-tracing mode
add_custom_target(bpf
        DEPENDS nodrop nodrop_bpf_ctl nodrop_bpf_kmodule monitor
)

add_custom_target(load_bpf
        COMMAND $<TARGET_FILE:nodrop> --live --self --duration-sec 10
        DEPENDS nodrop monitor
        WORKING_DIRECTORY ${PROJECT_BINARY_DIR}
        USES_TERMINAL
        VERBATIM)
