set(KERNEL_RELEASE "${NODROP_KERNEL_RELEASE}")
if(NOT EXISTS "${NODROP_KDIR}/Makefile")
	message(FATAL_ERROR
		"NoDrop BPF Kbuild directory is missing or invalid: ${NODROP_KDIR}\n"
		"Pass -DNODROP_KDIR=/path/to/kernel/build and, when cross-building, "
		"-DNODROP_KERNEL_RELEASE=<release>.")
endif()

message(STATUS "NoDrop BPF kmodule kernel release: ${KERNEL_RELEASE}")
message(STATUS "NoDrop BPF kmodule KDIR: ${NODROP_KDIR}")
message(STATUS "NoDrop BPF kmodule BTF: ${NODROP_KBUILD_BTF}")

configure_file(${CMAKE_CURRENT_SOURCE_DIR}/Makefile.in src/Makefile)
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/../../include/config.h.in src/config.h)

set(NODROP_BPF_KMODULE_SOURCES
	main.c
	threadlet.c
	nodrop.h
	procinfo.h
	syscall.h
	loader.c
	privil.c
	elf.c
	proc.c
	runtime.c
	trace.c
	exit_hook.c
	kfunc.c
	../../include/nodrop_bpf/nodrop_bpf_abi.h
	../../include/nodrop_bpf/lua_status_abi.h
	../../include/nodrop_bpf/threadlet_abi.h
	../../include/fillers.h
	../../tables/dynamic_params_table.c
	../../tables/events_table.c
	../../tables/flags_table.c
	../../include/common.h
	../../include/events.h
	../../include/ioctl.h
)

foreach(FILENAME ${NODROP_BPF_KMODULE_SOURCES})
	get_filename_component(TMP_NAME ${FILENAME} NAME)
	configure_file(${FILENAME} src/${TMP_NAME} COPYONLY)
endforeach()

add_custom_target(nodrop_bpf_kmodule
	COMMAND ${MAKE_COMMAND}
	COMMAND "${CMAKE_COMMAND}" -E copy_if_different nodrop_bpf.ko "${CMAKE_BINARY_DIR}"
	WORKING_DIRECTORY src
	DEPENDS ${NODROP_BPF_KMODULE_SOURCES}
	VERBATIM
)
