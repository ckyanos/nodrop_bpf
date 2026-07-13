local event_type

function on_init()
    event_type = chisel.request_field("evt.type")
end

function on_event()
    if evt.field(event_type) ~= "write" then
        return
    end
    local ok, message = output.emit("write_failure", { expected = true })
    assert(ok == false)
    assert(type(message) == "string")
end
