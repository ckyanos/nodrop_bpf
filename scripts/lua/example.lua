local event_type
local event_fd
local event_size

function on_init()
    event_type = chisel.request_field("evt.type")
    event_fd = chisel.request_field("evt.arg.fd")
    event_size = chisel.request_field("evt.arg.size")
end

function on_event()
    if evt.field(event_type) ~= "write" then
        return
    end
    assert(output.emit("write_event", {
        fd = tostring(evt.field(event_fd)),
        size = tostring(evt.field(event_size)),
    }))
end
