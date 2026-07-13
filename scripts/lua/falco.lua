local fifo = "/tmp/nodrop.fifo"

function on_init()
    return true
end

function on_event()
    -- Non-blocking: a missing or slow Falco reader must not stall the traced thread.
    evt.emit_json(fifo)
    return true
end

function on_capture_end()
    return true
end
