local TOP_N = 10
local event_type
local counts = {}
local total = 0

function on_init()
    event_type = chisel.request_field("evt.type")
end

function on_event()
    local name = evt.field(event_type)
    if name == nil then
        return
    end
    total = total + 1
    counts[name] = (counts[name] or 0) + 1
end

function on_capture_end()
    local rows = {}
    local distinct = 0

    for name, count in pairs(counts) do
        distinct = distinct + 1
        rows[#rows + 1] = { syscall = name, count = count }
    end
    table.sort(rows, function(left, right)
        if left.count == right.count then
            return left.syscall < right.syscall
        end
        return left.count > right.count
    end)

    assert(output.emit("syscall_summary", {
        total = total,
        distinct = distinct,
        top_n = TOP_N,
    }))
    for rank = 1, math.min(TOP_N, #rows) do
        assert(output.emit("syscall_count", {
            rank = rank,
            syscall = rows[rank].syscall,
            count = rows[rank].count,
        }))
    end
end
