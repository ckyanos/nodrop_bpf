local result_path = "/tmp/nodrop-lua-smoke.result"
local result
local event_type
local event_fd
local event_size

function on_init()
    event_type = chisel.request_field("evt.type")
    event_fd = chisel.request_field("evt.arg.fd")
    event_size = chisel.request_field("evt.arg.size")
    result = assert(io.open(result_path, "w"))
    result:write("init\n")
    result:flush()
end

function on_event()
    if evt.field(event_type) == "write" then
        result:write(string.format("write fd=%s size=%s\n",
            tostring(evt.field(event_fd)), tostring(evt.field(event_size))))
        result:flush()
        assert(evt.emit_json("/tmp/nodrop-lua-smoke.fifo"))
    end
end

function on_capture_end()
    if result then
        result:write("capture_end\n")
        result:close()
        result = nil
    end
end
