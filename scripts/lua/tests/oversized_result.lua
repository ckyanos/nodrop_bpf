local event_type

function on_init()
    event_type = chisel.request_field("evt.type")
end

function on_event()
    local ok, message = output.emit("oversized", {
        payload = string.rep("x", 513),
    })
    assert(ok == false)
    assert(type(message) == "string")
    evt.field(event_type)
end
