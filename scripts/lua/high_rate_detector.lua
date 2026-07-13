local WINDOW_NS = 1000000000
local THRESHOLD_PER_SEC = 1000
local event_time
local event_type
local windows = {}

local function emit_window(name, window)
    if window.count < THRESHOLD_PER_SEC then
        return
    end
    assert(output.emit("high_rate_alert", {
        syscall = name,
        window_start_ns = tostring(window.start_ns),
        window_end_ns = tostring(window.start_ns + WINDOW_NS),
        count = window.count,
        rate_per_sec = window.count,
        threshold = THRESHOLD_PER_SEC,
    }))
end

function on_init()
    event_time = chisel.request_field("evt.time")
    event_type = chisel.request_field("evt.type")
end

function on_event()
    local timestamp = tonumber(evt.field(event_time))
    local name = evt.field(event_type)

    if timestamp == nil or name == nil then
        return
    end
    local window_start = math.floor(timestamp / WINDOW_NS) * WINDOW_NS
    local window = windows[name]
    if window == nil then
        windows[name] = { start_ns = window_start, count = 1 }
        return
    end
    if window.start_ns ~= window_start then
        emit_window(name, window)
        windows[name] = { start_ns = window_start, count = 1 }
        return
    end
    window.count = window.count + 1
end

function on_capture_end()
    local names = {}

    for name, _ in pairs(windows) do
        names[#names + 1] = name
    end
    table.sort(names)
    for _, name in ipairs(names) do
        emit_window(name, windows[name])
    end
end
