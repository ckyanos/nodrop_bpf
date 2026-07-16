done = function(summary, latency, requests)
    io.write(string.format("nodrop_latency_p50_us=%.3f\n", latency:percentile(50.0)))
    io.write(string.format("nodrop_latency_p95_us=%.3f\n", latency:percentile(95.0)))
    io.write(string.format("nodrop_latency_p99_us=%.3f\n", latency:percentile(99.0)))
end
