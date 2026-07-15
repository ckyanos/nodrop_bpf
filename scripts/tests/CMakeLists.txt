add_executable(helloworld EXCLUDE_FROM_ALL helloworld.c)
add_executable(multithread EXCLUDE_FROM_ALL multithread.c)
target_link_libraries(multithread pthread)

add_executable(latency_isolation EXCLUDE_FROM_ALL latency_isolation.c)
target_link_libraries(latency_isolation pthread)

add_executable(nodrop_monitor_mt_target EXCLUDE_FROM_ALL
        nodrop_monitor_mt_target.c)
target_link_libraries(nodrop_monitor_mt_target pthread)

add_executable(nodrop_armed_stop_target EXCLUDE_FROM_ALL
        nodrop_armed_stop_target.c)
target_link_libraries(nodrop_armed_stop_target pthread)

add_executable(nodrop_watermark_target EXCLUDE_FROM_ALL
        nodrop_watermark_target.c)
target_include_directories(nodrop_watermark_target PRIVATE
        ${PROJECT_SOURCE_DIR}/include
        ${PROJECT_SOURCE_DIR}/monitor/src)
target_compile_options(nodrop_watermark_target PRIVATE
        -Wall -Wextra -Werror)
target_link_libraries(nodrop_watermark_target pthread)

add_executable(nodrop_io_bench EXCLUDE_FROM_ALL nodrop_io_bench.c)
target_link_libraries(nodrop_io_bench pthread)

add_custom_target(tests
        DEPENDS multithread helloworld latency_isolation nodrop_monitor_mt_target
                nodrop_armed_stop_target nodrop_watermark_target nodrop_io_bench)
