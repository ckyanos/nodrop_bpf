local WINDOW_NS = 1000000000
local event_time
local event_type
local event_result
local window_start_ns
local window_rows = {}

local function emit_window()
    if window_start_ns == nil then
        return
    end

    local names = {}
    for name, _ in pairs(window_rows) do
        names[#names + 1] = name
    end
    table.sort(names)

    for _, name in ipairs(names) do
        local row = window_rows[name]
        if row.events > 0 then
            assert(output.emit("syscall_window", {
                window_start_ns = tostring(window_start_ns),
                window_end_ns = tostring(window_start_ns + WINDOW_NS),
                syscall = name,
                events = row.events,
                result_events = row.result_events,
                errors = row.errors,
            }))
        end
    end
end

function on_init()
    event_time = chisel.request_field("evt.time")
    event_type = chisel.request_field("evt.type")
    event_result = chisel.request_field("evt.arg.res")
end

function on_event()
    local timestamp = tonumber(evt.field(event_time))
    local name = evt.field(event_type)

    if timestamp == nil or name == nil then
        return
    end

    local current_start_ns = (timestamp // WINDOW_NS) * WINDOW_NS
    if window_start_ns == nil then
        window_start_ns = current_start_ns
    elseif current_start_ns ~= window_start_ns then
        emit_window()
        window_rows = {}
        window_start_ns = current_start_ns
    end

    local row = window_rows[name]
    if row == nil then
        row = { events = 0, result_events = 0, errors = 0 }
        window_rows[name] = row
    end
    row.events = row.events + 1

    local result = tonumber(evt.field(event_result))
    if result ~= nil then
        row.result_events = row.result_events + 1
        if result < 0 then
            row.errors = row.errors + 1
        end
    end
end

function on_capture_end()
    emit_window()
end
