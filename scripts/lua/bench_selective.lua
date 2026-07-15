local TARGET_SYSCALL = "write"
local event_type
local selected = 0

function on_init()
    event_type = chisel.request_field("evt.type")
end

function on_event()
    if evt.field(event_type) == TARGET_SYSCALL then
        selected = selected + 1
    end
end

function on_capture_end()
    assert(output.emit("benchmark_selective", {
        syscall = TARGET_SYSCALL,
        count = selected,
    }))
end
