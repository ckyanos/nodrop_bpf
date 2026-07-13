local event_tid
local observed_tid
local events = 0

function on_init()
    event_tid = chisel.request_field("evt.tid")
end

function on_event()
    local tid = evt.field(event_tid)
    if observed_tid == nil then
        observed_tid = tid
    end
    assert(tid == observed_tid, "Lua state received events from multiple threads")
    events = events + 1
end

function on_capture_end()
    assert(output.emit("thread_isolation", {
        observed_tid = tostring(observed_tid),
        events = events,
    }))
end
