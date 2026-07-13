-- Compatibility example. Prefer syscall_count.lua for ranked output.
local event_type
local counts = {}

function on_init()
    event_type = chisel.request_field("evt.type")
end

function on_event()
    local name = evt.field(event_type)
    if name ~= nil then
        counts[name] = (counts[name] or 0) + 1
    end
end

function on_capture_end()
    for name, count in pairs(counts) do
        assert(output.emit("syscall_count", {
            syscall = name,
            count = count,
        }))
    end
end
