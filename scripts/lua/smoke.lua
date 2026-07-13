local event_type
local event_fd
local event_size

function on_init()
    assert(io == nil and os == nil and package == nil and debug == nil and socket == nil)
    assert(require == nil and load == nil and loadfile == nil and dofile == nil)
    assert(evt.send == nil and evt.save == nil)
    event_type = chisel.request_field("evt.type")
    event_fd = chisel.request_field("evt.arg.fd")
    event_size = chisel.request_field("evt.arg.size")
    assert(output.emit("lifecycle", { stage = "init" }))
end

function on_event()
    if evt.field(event_type) ~= "write" then
        return
    end
    assert(output.emit("write_event", {
        fd = tostring(evt.field(event_fd)),
        size = tostring(evt.field(event_size)),
    }))
    assert(evt.emit_json())
end

function on_capture_end()
    assert(output.emit("lifecycle", { stage = "capture_end" }))
end
