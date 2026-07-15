#!/usr/bin/env python3

import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import nodrop_bpf_analysis as analysis


def result(
    *,
    generation=7,
    tgid=100,
    process_start=900,
    tid=101,
    thread_start=1000,
    window=1_000_000_000,
    syscall="write",
    events=600,
    result_events=None,
    errors=0,
    schema=analysis.RESULT_V2,
    result_type="syscall_window",
):
    if result_events is None:
        result_events = events
    row = {
        "schema": schema,
        "policy": "showcase.lua",
        "type": result_type,
        "timestamp_ns": str(window + analysis.WINDOW_NS),
        "tid": tid,
        "fields": {
            "window_start_ns": str(window),
            "window_end_ns": str(window + analysis.WINDOW_NS),
            "syscall": syscall,
            "events": events,
            "result_events": result_events,
            "errors": errors,
        },
    }
    if schema == analysis.RESULT_V2:
        row.update({
            "capture_generation": str(generation),
            "tgid": tgid,
            "process_start_ticks": str(process_start),
            "thread_start_us": str(thread_start),
        })
    return row


class AggregatorTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.input_dir = self.root / "input"
        self.input_dir.mkdir()
        self.snapshot_path = self.root / "state" / "snapshot.json"

    def tearDown(self):
        self.temp.cleanup()

    def write_rows(self, name, rows, *, trailing_newline=True):
        body = "\n".join(json.dumps(row, separators=(",", ":")) for row in rows)
        if trailing_newline:
            body += "\n"
        path = self.input_dir / name
        path.write_text(body, encoding="utf-8")
        return path

    def aggregator(self, **kwargs):
        return analysis.AnalysisAggregator(str(self.input_dir), str(self.snapshot_path), **kwargs)

    def test_v2_thread_process_global_conservation_and_high_rate(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(tid=101, thread_start=1000, events=600, errors=1),
            result(tid=101, thread_start=1000, syscall="openat", events=4, errors=1),
        ])
        self.write_rows("102-2000.analysis.jsonl", [
            result(tid=102, thread_start=2000, events=600, errors=2),
        ])

        snapshot = self.aggregator().poll_once()

        self.assertEqual(snapshot["status"], "healthy")
        self.assertEqual(snapshot["capture_generation"], "7")
        self.assertEqual(snapshot["summary"]["threads"], 2)
        self.assertEqual(snapshot["summary"]["processes"], 1)
        self.assertEqual(snapshot["summary"]["syscalls"], 2)
        self.assertEqual(snapshot["summary"]["window_start_ns"], "1000000000")
        self.assertEqual(snapshot["summary"]["window_end_ns"], "2000000000")
        self.assertTrue(snapshot["summary"]["window_fresh"])
        self.assertEqual(snapshot["global"]["events"], 1204)
        self.assertEqual(snapshot["processes"][0]["events"], 1204)
        self.assertEqual(sum(row["events"] for row in snapshot["threads"]), 1204)
        self.assertFalse(snapshot["threads"][0]["high_rate"])
        self.assertFalse(snapshot["threads"][1]["high_rate"])
        self.assertTrue(snapshot["processes"][0]["high_rate"])
        self.assertTrue(snapshot["global"]["high_rate"])
        self.assertEqual(snapshot["global"]["top_syscalls"][0]["syscall"], "write")
        self.assertAlmostEqual(snapshot["global"]["error_rate"], 4 / 1204)
        self.assertEqual(json.loads(self.snapshot_path.read_text())["schema"], analysis.SNAPSHOT_SCHEMA)

    def test_scope_high_rate_uses_total_across_syscalls(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(tid=101, thread_start=1000, syscall="read", events=600),
        ])
        self.write_rows("102-2000.analysis.jsonl", [
            result(tid=102, thread_start=2000, syscall="write", events=600),
        ])

        aggregator = self.aggregator()
        snapshot = aggregator.poll_once()
        self.assertTrue(snapshot["global"]["high_rate"])
        self.assertTrue(snapshot["processes"][0]["high_rate"])
        self.assertTrue(all(not row["high_rate"] for row in snapshot["threads"]))
        self.assertTrue(all(not row["high_rate"] for row in snapshot["global"]["windows"][0]["syscalls"]))
        metrics = aggregator.metrics()
        self.assertIn(
            'nodrop_analysis_scope_window_high_rate{scope="global"} 1',
            metrics,
        )

    def test_top_n_tie_break_and_zero_denominator_is_null(self):
        rows = [
            result(syscall="zeta", events=5, result_events=0),
            result(syscall="alpha", events=5, result_events=0),
        ]
        self.write_rows("101-1000.analysis.jsonl", rows)
        aggregator = self.aggregator()
        snapshot = aggregator.poll_once()
        top = snapshot["global"]["top_syscalls"]
        self.assertEqual([row["syscall"] for row in top], ["alpha", "zeta"])
        self.assertIsNone(snapshot["global"]["error_rate"])
        metrics = aggregator.metrics()
        self.assertIn('nodrop_analysis_window_error_rate{scope="global",syscall="alpha"} NaN', metrics)

    def test_v1_is_thread_and_global_only_and_explicitly_degraded(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(schema=analysis.RESULT_V1, tid=101, thread_start=1000),
        ])
        snapshot = self.aggregator().poll_once()
        self.assertEqual(snapshot["status"], "degraded")
        self.assertIn("legacy_v1_without_generation", snapshot["reasons"])
        self.assertIsNone(snapshot["capture_generation"])
        self.assertFalse(snapshot["process_aggregation_available"])
        self.assertEqual(len(snapshot["threads"]), 1)
        self.assertEqual(snapshot["processes"], [])
        self.assertEqual(snapshot["global"]["events"], 600)

    def test_v1_non_window_record_is_compatible_but_metadata_degraded(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(schema=analysis.RESULT_V1, result_type="syscall_summary"),
        ])
        snapshot = self.aggregator().poll_once()
        self.assertEqual(snapshot["source"]["ignored_records"], 1)
        self.assertEqual(snapshot["source"]["legacy_v1_records"], 1)
        self.assertEqual(snapshot["status"], "degraded")
        self.assertIn("legacy_v1_without_generation", snapshot["reasons"])

    def test_partial_line_is_consumed_once_after_completion(self):
        row = json.dumps(result(), separators=(",", ":")).encode()
        path = self.input_dir / "101-1000.analysis.jsonl"
        path.write_bytes(row[: len(row) // 2])
        aggregator = self.aggregator()

        first = aggregator.poll_once()
        self.assertEqual(first["source"]["partial_lines"], 1)
        self.assertEqual(first["global"]["events"], 0)
        with path.open("ab") as stream:
            stream.write(row[len(row) // 2 :] + b"\n")
        second = aggregator.poll_once()
        third = aggregator.poll_once()
        self.assertEqual(second["source"]["partial_lines"], 0)
        self.assertEqual(second["global"]["events"], 600)
        self.assertEqual(third["global"]["events"], 600)
        self.assertEqual(aggregator.counters.records_seen, 1)

    def test_invalid_and_oversized_lines_degrade_without_blocking_valid_data(self):
        path = self.input_dir / "101-1000.analysis.jsonl"
        valid = json.dumps(result(), separators=(",", ":")).encode()
        path.write_bytes(b"not-json\n" + b"x" * (analysis.RESULT_LINE_MAX + 1) + b"\n" + valid + b"\n")
        aggregator = self.aggregator()
        snapshot = aggregator.poll_once()
        self.assertEqual(snapshot["status"], "degraded")
        self.assertEqual(snapshot["source"]["invalid_records"], 2)
        self.assertEqual(snapshot["global"]["events"], 600)
        self.assertEqual(aggregator.counters.records_invalid, 2)

    def test_unterminated_oversized_line_is_counted_once(self):
        path = self.input_dir / "101-1000.analysis.jsonl"
        path.write_bytes(b"x" * (analysis.RESULT_LINE_MAX + 1))
        aggregator = self.aggregator()
        self.assertEqual(aggregator.poll_once()["source"]["invalid_records"], 1)
        with path.open("ab") as stream:
            stream.write(b"more-without-newline")
        self.assertEqual(aggregator.poll_once()["source"]["invalid_records"], 1)
        with path.open("ab") as stream:
            stream.write(b"\n" + json.dumps(result(), separators=(",", ":")).encode() + b"\n")
        snapshot = aggregator.poll_once()
        self.assertEqual(snapshot["source"]["invalid_records"], 1)
        self.assertEqual(snapshot["global"]["events"], 600)
        self.assertEqual(aggregator.counters.records_invalid, 1)

    def test_result_events_cannot_exceed_events(self):
        self.write_rows("101-1000.analysis.jsonl", [result(events=2, result_events=3)])
        snapshot = self.aggregator().poll_once()
        self.assertEqual(snapshot["source"]["invalid_records"], 1)
        self.assertEqual(snapshot["global"]["events"], 0)

    def test_result_contract_rejects_oversized_line_fields_and_zero_identity(self):
        oversized = json.dumps(result(), separators=(",", ":")).encode()
        oversized = oversized[:-1] + b',"padding":"' + b"x" * 4096 + b'"}'
        with self.assertRaisesRegex(ValueError, "4096-byte"):
            analysis.parse_result_line(oversized, self.input_dir / "101-1000.analysis.jsonl")

        too_many = result()
        too_many["fields"] = {f"k{index}": index for index in range(33)}
        with self.assertRaisesRegex(ValueError, "at most 32"):
            analysis.parse_result_line(
                json.dumps(too_many).encode(),
                self.input_dir / "101-1000.analysis.jsonl",
            )

        zero_tid = result(tid=0)
        with self.assertRaisesRegex(ValueError, "tid must be"):
            analysis.parse_result_line(
                json.dumps(zero_tid).encode(),
                self.input_dir / "0-1000.analysis.jsonl",
            )

        zero_start = result(thread_start=0)
        with self.assertRaisesRegex(ValueError, "thread_start_us must be"):
            analysis.parse_result_line(
                json.dumps(zero_start).encode(),
                self.input_dir / "101-0.analysis.jsonl",
            )

    def test_duplicate_thread_window_syscall_is_rejected_and_degraded(self):
        self.write_rows("101-1000.analysis.jsonl", [result(events=10), result(events=10)])
        aggregator = self.aggregator()
        snapshot = aggregator.poll_once()
        self.assertEqual(snapshot["global"]["events"], 10)
        self.assertEqual(snapshot["source"]["valid_records"], 2)
        self.assertEqual(snapshot["source"]["retained_window_records"], 1)
        self.assertEqual(snapshot["source"]["duplicate_records"], 1)
        self.assertEqual(snapshot["status"], "degraded")
        self.assertIn("duplicate_window_facts", snapshot["reasons"])
        self.assertEqual(aggregator.counters.records_duplicate, 1)

    def test_truncate_replaces_prior_contribution(self):
        path = self.write_rows("101-1000.analysis.jsonl", [result(events=800)])
        aggregator = self.aggregator()
        self.assertEqual(aggregator.poll_once()["global"]["events"], 800)
        path.write_text(json.dumps(result(events=3), separators=(",", ":")) + "\n", encoding="utf-8")
        snapshot = aggregator.poll_once()
        self.assertEqual(snapshot["global"]["events"], 3)
        self.assertEqual(aggregator.counters.truncations, 1)

    def test_inode_replacement_and_restart_do_not_duplicate(self):
        path = self.write_rows("101-1000.analysis.jsonl", [result(events=10)])
        aggregator = self.aggregator()
        self.assertEqual(aggregator.poll_once()["global"]["events"], 10)
        replacement = self.input_dir / "replacement"
        replacement.write_text(json.dumps(result(events=20), separators=(",", ":")) + "\n", encoding="utf-8")
        os.replace(replacement, path)
        self.assertEqual(aggregator.poll_once()["global"]["events"], 20)
        self.assertEqual(aggregator.counters.replacements, 1)

        restarted = self.aggregator()
        self.assertEqual(restarted.poll_once()["global"]["events"], 20)
        self.assertEqual(restarted.poll_once()["global"]["events"], 20)

    def test_latest_generation_retention_and_pid_reuse(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(generation=6, process_start=800, events=999, window=1_000_000_000),
            result(generation=7, process_start=900, events=2, window=400_000_000_000),
            result(generation=7, process_start=900, events=3, window=401_000_000_000),
        ])
        self.write_rows("102-2000.analysis.jsonl", [
            result(generation=7, process_start=901, tid=102, thread_start=2000, events=4, window=401_000_000_000),
        ])
        snapshot = self.aggregator(retention_windows=1).poll_once()
        self.assertEqual(snapshot["capture_generation"], "7")
        self.assertEqual(snapshot["source"]["stale_generation_records"], 1)
        self.assertEqual(snapshot["source"]["retention_expired_records"], 1)
        self.assertEqual(snapshot["global"]["events"], 7)
        self.assertEqual(len(snapshot["processes"]), 2)
        self.assertEqual({p["identity"]["process_start_ticks"] for p in snapshot["processes"]}, {"900", "901"})

    def test_module_reload_generation_reset_selects_newest_thread_instance(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(generation=42, tid=101, thread_start=1000, events=999),
        ])
        self.write_rows("102-9000.analysis.jsonl", [
            result(generation=1, tid=102, thread_start=9000, events=7),
        ])

        snapshot = self.aggregator().poll_once()
        self.assertEqual(snapshot["capture_generation"], "1")
        self.assertEqual(snapshot["global"]["events"], 7)
        self.assertEqual(snapshot["source"]["stale_generation_records"], 1)

    def test_retention_prunes_cursor_facts(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(window=index * analysis.WINDOW_NS, events=index)
            for index in range(1, 6)
        ])
        aggregator = self.aggregator(retention_windows=2)
        snapshot = aggregator.poll_once()
        self.assertEqual(snapshot["source"]["retention_expired_records"], 3)
        self.assertEqual(snapshot["source"]["retained_window_records"], 2)
        self.assertEqual(sum(len(cursor.facts) for cursor in aggregator.cursors.values()), 2)
        self.assertEqual(snapshot["global"]["events"], 9)

    def test_limits_are_visible_and_data_is_not_silently_truncated(self):
        self.write_rows("101-1000.analysis.jsonl", [result(syscall="write")])
        self.write_rows("102-2000.analysis.jsonl", [
            result(tgid=200, process_start=901, tid=102, thread_start=2000, syscall="openat"),
        ])
        aggregator = self.aggregator(max_threads=1, max_processes=1, max_syscalls=1)
        snapshot = aggregator.poll_once()
        self.assertEqual(snapshot["status"], "degraded")
        self.assertEqual(len(snapshot["threads"]), 1)
        self.assertEqual(len(snapshot["processes"]), 1)
        self.assertEqual(snapshot["summary"]["syscalls"], 1)
        self.assertEqual(snapshot["source"]["thread_limit_records"], 1)
        self.assertEqual(snapshot["source"]["process_limit_records"], 1)
        self.assertEqual(snapshot["source"]["syscall_limit_records"], 1)
        self.assertEqual(sum(len(cursor.facts) for cursor in aggregator.cursors.values()), 1)
        self.assertEqual(set(snapshot["reasons"]), {
            "thread_limit_exceeded", "process_limit_exceeded", "syscall_limit_exceeded"
        })
        metrics = aggregator.metrics()
        self.assertEqual(metrics.count('nodrop_analysis_window_events{scope="global"'), 1)

    def test_total_fact_limit_is_visible_and_bounded(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(window=1_000_000_000, events=1),
            result(window=2_000_000_000, events=2),
        ])
        aggregator = self.aggregator(max_facts=1)
        snapshot = aggregator.poll_once()
        self.assertEqual(snapshot["status"], "degraded")
        self.assertIn("fact_limit_exceeded", snapshot["reasons"])
        self.assertEqual(snapshot["source"]["fact_limit_records"], 1)
        self.assertEqual(snapshot["source"]["retained_window_records"], 1)
        self.assertEqual(sum(len(cursor.facts) for cursor in aggregator.cursors.values()), 1)

    def test_file_removal_rebuilds_and_recovers_previously_limited_fact(self):
        first = self.write_rows("101-1000.analysis.jsonl", [result(tid=101, thread_start=1000, events=10)])
        self.write_rows("102-2000.analysis.jsonl", [
            result(tgid=200, process_start=901, tid=102, thread_start=2000, events=20),
        ])
        aggregator = self.aggregator(max_threads=1, max_processes=1)
        initial = aggregator.poll_once()
        self.assertEqual(initial["global"]["events"], 10)
        self.assertEqual(initial["source"]["thread_limit_records"], 1)
        first.unlink()
        rebuilt = aggregator.poll_once()
        self.assertEqual(rebuilt["global"]["events"], 20)
        self.assertEqual(rebuilt["source"]["thread_limit_records"], 0)
        self.assertEqual(rebuilt["status"], "healthy")

    def test_zero_process_start_sentinel_is_preserved_but_degraded(self):
        self.write_rows("101-1000.analysis.jsonl", [result(process_start=0)])
        snapshot = self.aggregator().poll_once()
        self.assertEqual(snapshot["global"]["events"], 600)
        self.assertEqual(snapshot["processes"][0]["events"], 600)
        self.assertEqual(snapshot["processes"][0]["identity"]["process"], "100:unknown")
        self.assertFalse(snapshot["processes"][0]["identity"]["process_identity_reliable"])
        self.assertFalse(snapshot["process_aggregation_available"])
        self.assertEqual(snapshot["status"], "degraded")
        self.assertIn("process_identity_unavailable", snapshot["reasons"])

    def test_prometheus_is_global_plus_bounded_processes_without_thread_labels(self):
        for index in range(25):
            self.write_rows(f"{1000 + index}-{2000 + index}.analysis.jsonl", [
                result(
                    tgid=1000 + index,
                    process_start=3000 + index,
                    tid=1000 + index,
                    thread_start=2000 + index,
                    events=index + 1,
                )
            ])
        aggregator = self.aggregator(prometheus_processes=20)
        aggregator.poll_once()
        metrics = aggregator.metrics()
        self.assertIn('nodrop_analysis_window_events{scope="global",syscall="write"} 325', metrics)
        self.assertIn('nodrop_analysis_scope_window_events{scope="global"} 325', metrics)
        self.assertEqual(metrics.count('nodrop_analysis_window_events{process="'), 20)
        self.assertNotIn('scope="thread"', metrics)
        self.assertNotIn("tid=", metrics)

    def test_prometheus_process_set_contains_only_current_window_activity(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(tgid=100, process_start=900, tid=101, thread_start=1000, window=1_000_000_000),
        ])
        self.write_rows("102-2000.analysis.jsonl", [
            result(tgid=200, process_start=901, tid=102, thread_start=2000, window=2_000_000_000),
        ])
        aggregator = self.aggregator()
        aggregator.poll_once()
        metrics = aggregator.metrics()
        self.assertNotIn('nodrop_analysis_window_events{process="100:900"', metrics)
        self.assertIn(
            'nodrop_analysis_scope_recent_high_rate{process="100:900",process_start_ticks="900",scope="process",tgid="100"} 0',
            metrics,
        )
        self.assertIn('process="200:901"', metrics)

    def test_recent_high_rate_preserves_exit_batch_before_latest_partial_window(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(
                tgid=100,
                process_start=900,
                tid=101,
                thread_start=1000,
                window=1_000_000_000,
                events=1_200,
            ),
            result(
                tgid=100,
                process_start=900,
                tid=101,
                thread_start=1000,
                window=2_000_000_000,
                events=25,
            ),
        ])
        aggregator = self.aggregator(active_window_grace_sec=1.1)
        snapshot = aggregator.poll_once()

        metrics = aggregator.metrics()
        self.assertFalse(snapshot["global"]["windows"][-1]["high_rate"])
        self.assertIn(
            'nodrop_analysis_scope_window_high_rate{scope="global"} 0',
            metrics,
        )
        self.assertIn(
            'nodrop_analysis_scope_recent_high_rate{scope="global"} 1',
            metrics,
        )
        self.assertIn(
            'nodrop_analysis_scope_window_high_rate{process="100:900",process_start_ticks="900",scope="process",tgid="100"} 0',
            metrics,
        )
        self.assertIn(
            'nodrop_analysis_scope_recent_high_rate{process="100:900",process_start_ticks="900",scope="process",tgid="100"} 1',
            metrics,
        )

    def test_stale_source_windows_are_not_reexported_as_live_metrics(self):
        path = self.write_rows("101-1000.analysis.jsonl", [result()])
        old = time.time() - 60
        os.utime(path, (old, old))
        aggregator = self.aggregator(active_window_grace_sec=5)
        snapshot = aggregator.poll_once()
        self.assertFalse(snapshot["summary"]["window_fresh"])
        metrics = aggregator.metrics()
        self.assertIn("nodrop_analysis_latest_window_fresh 0", metrics)
        self.assertNotIn('nodrop_analysis_window_events{scope="global"', metrics)
        self.assertNotIn('nodrop_analysis_scope_window_high_rate{scope="global"', metrics)
        self.assertNotIn('nodrop_analysis_scope_recent_high_rate{scope="global"', metrics)

    def test_recent_high_rate_expires_by_event_time_while_source_is_fresh(self):
        self.write_rows("101-1000.analysis.jsonl", [
            result(window=1_000_000_000, events=1_200),
            result(window=10_000_000_000, events=25),
        ])
        aggregator = self.aggregator(active_window_grace_sec=5)
        snapshot = aggregator.poll_once()

        self.assertTrue(snapshot["summary"]["window_fresh"])
        metrics = aggregator.metrics()
        self.assertIn(
            'nodrop_analysis_scope_window_high_rate{scope="global"} 0',
            metrics,
        )
        self.assertIn(
            'nodrop_analysis_scope_recent_high_rate{scope="global"} 0',
            metrics,
        )

    def test_http_health_snapshot_metrics_and_not_found(self):
        self.write_rows("101-1000.analysis.jsonl", [result()])
        aggregator = self.aggregator()
        aggregator.poll_once()
        analysis.AnalysisHandler.aggregator = aggregator
        server = analysis.ThreadingHTTPServer(("127.0.0.1", 0), analysis.AnalysisHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for path, expected_status, needle in (
                ("/healthz", 200, '"status":"healthy"'),
                ("/api/v1/snapshot", 200, analysis.SNAPSHOT_SCHEMA),
                ("/metrics", 200, "nodrop_analysis_up 1"),
                ("/missing", 404, "Error response"),
            ):
                conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
                conn.request("GET", path)
                response = conn.getresponse()
                body = response.read().decode("utf-8")
                conn.close()
                self.assertEqual(response.status, expected_status)
                self.assertIn(needle, body)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_snapshot_write_failure_is_degraded_and_recovers(self):
        self.write_rows("101-1000.analysis.jsonl", [result()])
        aggregator = analysis.AnalysisAggregator(str(self.input_dir), str(self.input_dir))
        failed = aggregator.poll_once()
        self.assertEqual(failed["status"], "degraded")
        self.assertTrue(any(reason.startswith("snapshot_write_error:") for reason in failed["reasons"]))
        self.assertEqual(aggregator.counters.snapshot_errors, 1)

        aggregator.snapshot_path = self.snapshot_path
        recovered = aggregator.poll_once()
        self.assertEqual(recovered["status"], "healthy")
        self.assertEqual(aggregator.counters.snapshot_errors, 1)
        self.assertTrue(self.snapshot_path.is_file())


class AnalysisAssetsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observability = Path(__file__).resolve().parents[1]

    def test_english_and_chinese_dashboards_have_matching_structure(self):
        english = json.loads((self.observability / "grafana/dashboards/nodrop-bpf-analysis.json").read_text())
        chinese = json.loads((self.observability / "grafana/dashboards/nodrop-bpf-analysis-zh.json").read_text())
        self.assertEqual(english["uid"], "nodrop-bpf-analysis")
        self.assertEqual(chinese["uid"], "nodrop-bpf-analysis-zh")
        self.assertEqual(len(english["panels"]), len(chinese["panels"]))
        for left, right in zip(english["panels"], chinese["panels"]):
            self.assertEqual(left["id"], right["id"])
            self.assertEqual(left["type"], right["type"])
            self.assertEqual(left["gridPos"], right["gridPos"])
            self.assertEqual(
                [target.get("expr") for target in left.get("targets", [])],
                [target.get("expr") for target in right.get("targets", [])],
            )
        self.assertEqual(english["templating"]["list"][0]["name"], "process")
        self.assertEqual(chinese["templating"]["list"][0]["name"], "process")

    def test_dashboards_and_alert_use_bounded_recent_high_rate(self):
        recent_metric = "nodrop_analysis_scope_recent_high_rate"
        latest_metric = "nodrop_analysis_scope_window_high_rate"
        for name in ("nodrop-bpf-analysis.json", "nodrop-bpf-analysis-zh.json"):
            dashboard = json.loads(
                (self.observability / "grafana/dashboards" / name).read_text()
            )
            expressions = [
                target.get("expr", "")
                for panel in dashboard["panels"]
                for target in panel.get("targets", [])
            ]
            high_rate_expressions = [
                expression for expression in expressions if "high_rate" in expression
            ]
            self.assertTrue(high_rate_expressions)
            self.assertTrue(
                all(recent_metric in expression for expression in high_rate_expressions)
            )
            self.assertTrue(
                all(latest_metric not in expression for expression in high_rate_expressions)
            )

        alerts = (self.observability / "prometheus/alerts.yml").read_text()
        self.assertIn(f"max({recent_metric}) > 0", alerts)
        self.assertNotIn(f"max({latest_metric}) > 0", alerts)

    def test_compose_and_prometheus_wire_least_privilege_analysis_sidecar(self):
        compose = (self.observability / "docker-compose.yml").read_text()
        prometheus = (self.observability / "prometheus/prometheus.yml").read_text()
        service = compose.split("  nodrop-bpf-analysis:\n", 1)[1].split("\n  prometheus:", 1)[0]

        def capability_block(name):
            lines = service.splitlines()
            marker = f"    {name}:"
            start = lines.index(marker) + 1
            values = []
            for line in lines[start:]:
                if not line.startswith("      - "):
                    break
                values.append(line.split("- ", 1)[1])
            return values

        self.assertIn("read_only: true", service)
        self.assertIn("no-new-privileges:true", service)
        self.assertEqual(service.count("    cap_drop:"), 1)
        self.assertEqual(service.count("    cap_add:"), 1)
        self.assertEqual(capability_block("cap_drop"), ["ALL"])
        self.assertEqual(capability_block("cap_add"), ["DAC_READ_SEARCH"])
        self.assertNotIn("DAC_OVERRIDE", service)
        self.assertNotIn("privileged:", service)
        self.assertNotIn("pid: host", service)
        self.assertIn("/tmp/nodrop:/tmp/nodrop:ro", service)
        self.assertIn('"9109:9109"', service)
        self.assertIn("job_name: nodrop-analysis", prometheus)
        self.assertIn("nodrop-bpf-analysis:9109", prometheus)


if __name__ == "__main__":
    unittest.main()
