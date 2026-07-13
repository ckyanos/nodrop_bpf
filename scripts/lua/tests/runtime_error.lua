local event_type

function on_init()
    event_type = chisel.request_field("evt.type")
end

function on_event()
    error("intentional runtime error for Lua smoke")
end
