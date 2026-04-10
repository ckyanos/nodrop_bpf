set(CTRL_SOURCES
        nodrop-ctl.c
        ${PROJECT_SOURCE_DIR}/include/ioctl.h)
set(KMOD_CTL_SOURCES
        nodrop-kmod-ctl.c
        ${PROJECT_SOURCE_DIR}/include/ioctl.h)
include_directories(${PROJECT_SOURCE_DIR}/include)

add_executable(ctrl EXCLUDE_FROM_ALL ${CTRL_SOURCES})
add_executable(nodrop_kmod_ctl EXCLUDE_FROM_ALL ${KMOD_CTL_SOURCES})

add_custom_target(install_nodrop_kmod_cli
        COMMAND "${CMAKE_COMMAND}" -E copy "$<TARGET_FILE:nodrop_kmod_ctl>" "/usr/bin/nodrop_kmod_ctl"
        DEPENDS nodrop_kmod_ctl
        COMMENT "Install nodrop_kmod_ctl CLI to /usr/bin/nodrop_kmod_ctl"
        VERBATIM)

set_target_properties(install_nodrop_kmod_cli PROPERTIES EXCLUDE_FROM_ALL TRUE)
