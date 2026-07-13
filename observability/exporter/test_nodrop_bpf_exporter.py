#!/usr/bin/env python3

import tempfile
import threading
import unittest
import http.client
from pathlib import Path

import nodrop_bpf_exporter as exporter


SAMPLE_STATUS = {
    "status": "running",
    "enabled": 1,
    "active_threads": 3,
    "seen": 100,
    "emitted": 98,
    "dropped": 2,
    "dropped_ring_full": 1,
    "dropped_not_ready": 1,
    "skipped": 4,
    "filtered": 5,
    "attach_ok": 6,
    "attach_fail": 0,
    "collector_alive": 1,
    "threadlet_active_threads": 3,
    "nodrop_bpf_gate": 1,
    "flush_event_exit": 7,
    "flush_process_exit": 8,
    "flush_stop": 9,
    "flush_watermark": 10,
    "invariant_violation": 0,
    "lua_status_available": 1,
    "lua_ready": 1,
    "lua_loads_ok": 3,
    "lua_load_errors": 0,
    "lua_init_errors": 0,
    "lua_events_seen": 20,
    "lua_events_processed": 20,
    "lua_runtime_errors": 0,
    "lua_unknown_fields": 0,
    "lua_results_emitted": 4,
    "lua_result_errors": 0,
}


class ExporterTest(unittest.TestCase):
    def test_status_json_maps_to_prometheus_metrics(self):
        def reader(_cmd, _timeout):
            return SAMPLE_STATUS, ""

        with tempfile.TemporaryDirectory() as tmp:
            stats = Path(tmp) / "stats.env"
            stats.write_text("drop_build_fail=11\nskip_tail_call_miss=12\n", encoding="utf-8")
            text = exporter.Collector("unused", str(stats), 1, reader).collect()

        self.assertIn("nodrop_bpf_up 1", text)
        self.assertIn("nodrop_bpf_seen_total 100", text)
        self.assertIn("nodrop_bpf_emitted_total 98", text)
        self.assertIn("nodrop_bpf_dropped_total 2", text)
        self.assertIn("nodrop_bpf_gate 1", text)
        self.assertIn("nodrop_bpf_flush_watermark_total 10", text)
        self.assertIn("nodrop_bpf_drop_build_fail_total 11", text)
        self.assertIn("nodrop_bpf_skip_tail_call_miss_total 12", text)
        self.assertIn("nodrop_bpf_lua_status_available 1", text)
        self.assertIn("nodrop_bpf_lua_ready 1", text)
        self.assertIn("nodrop_bpf_lua_loads_ok_total 3", text)
        self.assertIn("nodrop_bpf_lua_events_processed_total 20", text)
        self.assertIn("nodrop_bpf_lua_results_emitted_total 4", text)

    def test_command_failure_still_serves_up_zero(self):
        def reader(_cmd, _timeout):
            raise RuntimeError("boom")

        text = exporter.Collector("unused", "/does/not/exist", 1, reader).collect()
        self.assertIn("nodrop_bpf_up 0", text)
        self.assertIn("nodrop_bpf_status_error", text)
        self.assertIn('error="RuntimeError"', text)
        self.assertIn("nodrop_bpf_seen_total 0", text)

    def test_missing_stats_file_is_ok(self):
        def reader(_cmd, _timeout):
            return SAMPLE_STATUS, ""

        text = exporter.Collector("unused", "/does/not/exist", 1, reader).collect()
        self.assertIn("nodrop_bpf_up 1", text)
        self.assertIn("nodrop_bpf_drop_build_fail_total 0", text)

    def test_http_metrics_returns_200_when_command_fails(self):
        def reader(_cmd, _timeout):
            raise RuntimeError("boom")

        exporter.MetricsHandler.collector = exporter.Collector("unused", "/does/not/exist", 1, reader)
        server = exporter.ThreadingHTTPServer(("127.0.0.1", 0), exporter.MetricsHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        try:
            conn.request("GET", "/metrics")
            response = conn.getresponse()
            body = response.read().decode("utf-8")
            self.assertEqual(response.status, 200)
            self.assertIn("nodrop_bpf_up 0", body)
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
