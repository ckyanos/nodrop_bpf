local event_time
local event_type
local event_tid

function on_init()
    event_time = chisel.request_field("evt.time")
    event_type = chisel.request_field("evt.type")
    event_tid = chisel.request_field("evt.tid")
end

function on_event()
    assert(output.emit("event", {
        time = tostring(evt.field(event_time)),
        syscall = tostring(evt.field(event_type)),
        tid = tostring(evt.field(event_tid)),
    }))
end
