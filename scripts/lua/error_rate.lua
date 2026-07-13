local event_type
local event_result
local totals = {}
local failures = {}
local all_calls = 0
local all_failures = 0

function on_init()
    event_type = chisel.request_field("evt.type")
    event_result = chisel.request_field("evt.arg.res")
end

function on_event()
    local name = evt.field(event_type)
    local result = tonumber(evt.field(event_result))

    if name == nil or result == nil then
        return
    end
    all_calls = all_calls + 1
    totals[name] = (totals[name] or 0) + 1
    if result < 0 then
        all_failures = all_failures + 1
        failures[name] = (failures[name] or 0) + 1
    end
end

function on_capture_end()
    local names = {}

    for name, _ in pairs(totals) do
        names[#names + 1] = name
    end
    table.sort(names)
    assert(output.emit("error_rate_summary", {
        calls = all_calls,
        errors = all_failures,
        rate = all_calls == 0 and 0 or all_failures / all_calls,
    }))
    for _, name in ipairs(names) do
        local calls = totals[name]
        local errors = failures[name] or 0
        assert(output.emit("error_rate", {
            syscall = name,
            calls = calls,
            errors = errors,
            rate = errors / calls,
        }))
    end
end
