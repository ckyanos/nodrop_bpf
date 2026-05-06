execute_process(
	COMMAND uname -r
	OUTPUT_VARIABLE KERNEL_RELEASE
	OUTPUT_STRIP_TRAILING_WHITESPACE
)

find_path(
	KERNELHEADERS_DIR
	include/linux/user.h
	PATHS /usr/src/linux-headers-${KERNEL_RELEASE}
)
find_path(
	KERNELHEADERS_ASM
	include/asm/linkage.h
	PATHS /usr/src/linux-headers-${KERNEL_RELEASE}/arch/x86
)

message(STATUS "Hybrid kmodule kernel release: ${KERNEL_RELEASE}")
message(STATUS "Hybrid kmodule headers: ${KERNELHEADERS_DIR}")

configure_file(${CMAKE_CURRENT_SOURCE_DIR}/Makefile.in src/Makefile)
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/../../../include/config.h.in src/config.h)

set(HYBRID_KMODULE_SOURCES
	nod_hybrid_main.c
	nod_bpf_dataplane.c
	nod_bpf_dataplane.h
	nodrop.h
	procinfo.h
	syscall.h
	loader.c
	privil.c
	elf.c
	nod_hybrid_proc.c
	nod_hybrid_proc.h
	nod_hybrid_runtime.c
	nod_hybrid_runtime.h
	nod_hybrid_trace.c
	nod_hybrid_trace.h
	nod_bpf_exit_hook.c
	nod_bpf_exit_hook.h
	nod_hybrid_kfunc.c
	nod_hybrid_kfunc.h
	../hybrid_abi.h
	../threadlet_relay_abi.h
	../../../kmodule/fillers.h
	../../../kmodule/flags.h
	../../../kmodule/tables/dynamic_params_table.c
	../../../kmodule/tables/events_table.c
	../../../kmodule/tables/flags_table.c
	../../../include/common.h
	../../../include/events.h
	../../../include/ioctl.h
)

foreach(FILENAME ${HYBRID_KMODULE_SOURCES})
	get_filename_component(TMP_NAME ${FILENAME} NAME)
	configure_file(${FILENAME} src/${TMP_NAME} COPYONLY)
endforeach()

add_custom_target(nodrop_hybrid_kmodule
	COMMAND ${MAKE_COMMAND}
	COMMAND "${CMAKE_COMMAND}" -E copy_if_different nodrop_hybrid.ko "${CMAKE_BINARY_DIR}"
	WORKING_DIRECTORY src
	DEPENDS ${HYBRID_KMODULE_SOURCES}
	VERBATIM
)
