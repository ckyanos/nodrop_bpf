#!/usr/bin/env python3
"""Static contracts for observability runtime target-stop timing."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
STRICT_SMOKE = ROOT / "scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh"
RUNTIME_ACCEPTANCE = ROOT / "observability/run_runtime_acceptance.sh"
SHOWCASE = ROOT / "observability/run_showcase.sh"
MAKEFILE = ROOT / "Makefile"
OBSERVABILITY_PROVISION = ROOT / "scripts/lab/provision-observability-guest.sh"
ANALYSIS_SIDECAR = ROOT / "observability/aggregator/nodrop_bpf_analysis.py"
SHOWCASE_SETTLED_CHECKER = ROOT / "scripts/tests/check_showcase_settled.py"
SHOWCASE_LIVE_CHECKER = ROOT / "scripts/tests/check_showcase_live.py"
KFUNC_SELFCHECK = ROOT / "scripts/tests/nodrop_bpf_kfunc_selfcheck.sh"

SETTLED_SPEC = importlib.util.spec_from_file_location(
    "check_showcase_settled", SHOWCASE_SETTLED_CHECKER
)
assert SETTLED_SPEC is not None and SETTLED_SPEC.loader is not None
SETTLED = importlib.util.module_from_spec(SETTLED_SPEC)
SETTLED_SPEC.loader.exec_module(SETTLED)


class RuntimeAcceptanceTimingTests(unittest.TestCase):
    def test_strict_smoke_keeps_two_second_default(self) -> None:
        script = STRICT_SMOKE.read_text(encoding="utf-8")

        self.assertIn(
            'LUA_TARGET_STOP_TIMEOUT_SEC="${LUA_TARGET_STOP_TIMEOUT_SEC:-2}"',
            script,
        )
        self.assertIn(
            "lua_target_stop_attempts=$((LUA_TARGET_STOP_TIMEOUT_SEC * 50))",
            script,
        )
        self.assertIn(
            "LUA_TARGET_STOP_TIMEOUT_SEC must be a positive integer",
            script,
        )

    def test_strict_smoke_reports_the_staged_target_readable_policy(self) -> None:
        script = STRICT_SMOKE.read_text(encoding="utf-8")

        stage = 'staged_lua_policy="$(mktemp /tmp/nodrop-policy.XXXXXX.lua)"'
        status = '\\"lua_path\\":\\"${staged_lua_policy}\\"'
        self.assertIn(stage, script)
        self.assertIn(status, script)
        self.assertNotIn('\\"lua_path\\":\\"${LUA_POLICY}\\"', script)
        self.assertLess(script.index(stage), script.index(status))

    def test_runtime_timeout_exceeds_requested_target_hold(self) -> None:
        script = RUNTIME_ACCEPTANCE.read_text(encoding="utf-8")
        hold_match = re.search(
            r"^\s*TARGET_HOLD_AFTER_WRITE_SEC=(\d+) \\$", script, re.MULTILINE
        )
        timeout_match = re.search(
            r"^\s*LUA_TARGET_STOP_TIMEOUT_SEC=(\d+) \\$", script, re.MULTILINE
        )

        self.assertIsNotNone(hold_match)
        self.assertIsNotNone(timeout_match)
        assert hold_match is not None
        assert timeout_match is not None
        self.assertGreater(int(timeout_match.group(1)), int(hold_match.group(1)))

    def test_showcase_scopes_finite_kfunc_selfcheck_duration(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")

        self.assertIn(
            'SHOWCASE_SELFCHECK_DURATION_SEC="${SHOWCASE_SELFCHECK_DURATION_SEC:-4}"',
            script,
        )
        self.assertIn(
            'DURATION_SEC="${SHOWCASE_SELFCHECK_DURATION_SEC}" \\',
            script,
        )
        self.assertIn(
            'SHOWCASE_SELFCHECK_DURATION_SEC must be positive',
            script,
        )

    def test_kfunc_selfcheck_prepares_the_trusted_output_store(self) -> None:
        script = KFUNC_SELFCHECK.read_text(encoding="utf-8")

        order = [
            script.index('mkdir -p "${STORE_DIR}"'),
            script.index('chown 0:0 "${STORE_DIR}"'),
            script.index('chmod 1777 "${STORE_DIR}"'),
            script.index('timeout "${TIMEOUT_SEC}s"'),
        ]
        self.assertEqual(order, sorted(order))
        self.assertIn(
            "nodrop_bpf kfunc selfcheck requires root inside the disposable Guest",
            script,
        )

    def test_showcase_accepts_while_validation_workloads_are_live(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")

        duration = 'validation_duration_sec="${showcase_validation_sec}"'
        launch = (
            'launch_workloads validation "${validation_duration_sec}" '
            '"${SHOWCASE_ERROR_EVERY}"'
        )
        warmup = 'sleep "${SHOWCASE_WARMUP_SEC}"'
        acceptance = (
            "for ((attempt = 1; attempt <= SHOWCASE_READY_TIMEOUT_SEC; "
            "++attempt)); do"
        )
        live_guard = "if ! workloads_are_running; then"
        fetch = "if fetch_showcase_state &&"
        post_verify_live_guard = "   workloads_are_running; then"
        stop = "stop_workloads"
        display = 'launch_workloads display "${display_sec}"'

        live_phase_start = script.index(duration)
        positions = [
            script.index(token, live_phase_start)
            for token in (
                duration,
                launch,
                warmup,
                acceptance,
                live_guard,
                fetch,
                post_verify_live_guard,
            )
        ]
        self.assertEqual(positions, sorted(positions))
        self.assertIn(
            "showcase_validation_sec=$((SHOWCASE_WARMUP_SEC + "
            "SHOWCASE_READY_TIMEOUT_SEC + 5))",
            script,
        )
        self.assertIn(
            'required_analysis["nodrop_analysis_latest_window_fresh"] = 1.0',
            script,
        )

        running_start = script.index("workloads_are_running()\n{")
        running_end = script.index("\ncleanup()", running_start)
        running = script[running_start:running_end]
        self.assertIn('kill -0 "${pid}"', running)
        self.assertIn('<"/proc/${pid}/stat"', running)
        self.assertIn('"${process_state}" != "Z"', running)

        acceptance_end = script.index(
            '"${ROOT_DIR}/observability/check_observability_demo.sh"',
            positions[-1],
        )
        stop_position = script.rfind(stop, positions[-1], acceptance_end)
        self.assertGreater(stop_position, positions[-1])
        self.assertLess(stop_position, script.index(display, acceptance_end))

        pre_acceptance = script[positions[1] : positions[3]]
        self.assertNotIn("wait_workloads validation", pre_acceptance)

    def test_showcase_cycles_threads_for_fresh_exit_flush_results(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")
        sidecar = ANALYSIS_SIDECAR.read_text(encoding="utf-8")

        numeric_validation = (
            '"${SHOWCASE_PRODUCER_INTERVAL_US}" "${SHOWCASE_ROUND_SEC}" \\'
        )
        payload_check = (
            '[[ "${SHOWCASE_WRITE_SIZE}" == "1" ]] || fail '
            '"SHOWCASE_WRITE_SIZE must remain 1 for bounded showcase artifacts"'
        )
        round_check = (
            '[[ "${SHOWCASE_ROUND_SEC}" == "4" ]] || fail '
            '"SHOWCASE_ROUND_SEC must remain 4 for fresh exit-flush analysis"'
        )
        evidence = 'write_size=%s\\ndata_snaplen=%s\\nerror_every=%s\\n'
        build = 'cmake --build "${BUILD_DIR}" --target bpf'
        start = (
            'NODROP_DATA_SNAPLEN="${SHOWCASE_WRITE_SIZE}" \\\n'
            '\tnodrop_bpf start --mode targeted'
        )

        self.assertIn(
            'SHOWCASE_WRITE_SIZE="${SHOWCASE_WRITE_SIZE:-1}"',
            script,
        )
        self.assertIn('SHOWCASE_ROUND_SEC="${SHOWCASE_ROUND_SEC:-4}"', script)
        self.assertIn(numeric_validation, script)
        self.assertIn(payload_check, script)
        self.assertIn(round_check, script)
        self.assertIn(
            'local samples=$((SHOWCASE_ROUND_SEC * 1000000 / '
            'SHOWCASE_LATENCY_INTERVAL_US))',
            script,
        )
        self.assertIn(
            'local rounds=$(((duration_sec + SHOWCASE_ROUND_SEC - 1) / '
            'SHOWCASE_ROUND_SEC))',
            script,
        )
        self.assertIn('--rounds "${rounds}"', script)
        self.assertIn('--write-size "${SHOWCASE_WRITE_SIZE}"', script)
        self.assertIn('ANALYSIS_RETENTION_WINDOWS=300', script)
        self.assertIn('ANALYSIS_MAX_THREADS=1024', script)
        self.assertIn('SHOWCASE_MAX_SOURCE_THREADS=2048', script)
        self.assertIn(
            'showcase_thread_budget=$(((((ANALYSIS_RETENTION_WINDOWS + '
            'SHOWCASE_ROUND_SEC - 1) / SHOWCASE_ROUND_SEC) + 2) * 2 * '
            'SHOWCASE_PROCESSES))',
            script,
        )
        self.assertIn(
            'showcase thread churn exceeds the analysis sidecar limit',
            script,
        )
        self.assertIn(
            'showcase hold/process settings create too many source thread files',
            script,
        )
        self.assertIn("DEFAULT_RETENTION_WINDOWS = 300", sidecar)
        self.assertIn("DEFAULT_MAX_THREADS = 1024", sidecar)
        self.assertIn(evidence, script)
        self.assertIn(start, script)
        positions = [
            script.index(token)
            for token in (
                numeric_validation,
                round_check,
                payload_check,
                evidence,
                build,
            )
        ]
        self.assertEqual(positions, sorted(positions))

    def test_showcase_cleanup_reaps_workloads_on_failure_or_signal(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")
        cleanup_start = script.index("cleanup()\n{")
        cleanup_end = script.index("\nsignal_exit()", cleanup_start)
        cleanup = script[cleanup_start:cleanup_end]

        self.assertIn("stop_workloads", cleanup)
        self.assertLess(cleanup.index("stop_workloads"), cleanup.index("nodrop_bpf stop"))
        self.assertIn("trap cleanup EXIT", script)
        for signal in ("HUP", "INT", "TERM"):
            self.assertIn(f"trap 'signal_exit {signal}' {signal}", script)

    def test_showcase_requires_two_identical_settled_snapshots(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")

        settle_start = script.index("settle_showcase_state()\n{")
        settle_end = script.index("\nverify_live_safety()", settle_start)
        settle = script[settle_start:settle_end]
        self.assertIn('verify_showcase_state settled', settle)
        self.assertIn('settle-state.previous.json', settle)
        self.assertIn(
            'cmp -s "${previous_state}" "${tmpdir}/settle-state.json"',
            settle,
        )
        self.assertIn(
            'persist_evidence "${phase}-attempt-${attempt}-failed"',
            settle,
        )
        self.assertIn(
            'persist_evidence "${phase}-attempt-${attempt}-candidate"',
            settle,
        )
        self.assertIn("two consecutive settled showcase snapshots are identical", settle)

    def test_showcase_live_checks_only_layer_local_conservation(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")
        checker = SHOWCASE_LIVE_CHECKER.read_text(encoding="utf-8")
        live_start = script.index("verify_live_safety()\n{")
        live_end = script.index("\ncapture_display_baseline()", live_start)
        live = script[live_start:live_end]

        for pair in (
            '("seen", "emitted")',
            '("ebpf_seen", "ebpf_emitted")',
            '("threadlet_seen", "threadlet_emitted")',
            '("lua_events_seen", "lua_events_processed")',
        ):
            self.assertIn(pair, checker)
        self.assertNotIn('("ebpf_seen", "threadlet_seen")', checker)
        self.assertNotIn('("threadlet_seen", "lua_events_seen")', checker)
        self.assertIn("fetch_showcase_state", live)
        self.assertIn("check_showcase_live.py", live)
        self.assertIn('--state-dir "${tmpdir}"', live)
        self.assertIn("nodrop_analysis_scope_recent_high_rate", checker)
        self.assertIn("max_attempts=3", live)
        self.assertIn("live-transient-inflight", live)
        self.assertIn("live-inflight-timeout", live)
        self.assertIn("grep -Fq 'FAIL: live layer conservation failed: '", live)
        self.assertIn("sleep 1.1", live)
        attempts = re.search(r"max_attempts=(\d+)", live)
        interval = re.search(r"sleep ([0-9]+(?:\.[0-9]+)?)", live)
        self.assertIsNotNone(attempts)
        self.assertIsNotNone(interval)
        assert attempts is not None and interval is not None
        self.assertGreater(
            (int(attempts.group(1)) - 1) * float(interval.group(1)),
            1.0,
        )
        self.assertNotIn('status_json="$(nodrop_bpf status --json)"', live)
        self.assertNotIn('snapshot_json="$(curl', live)

    def test_showcase_waits_for_new_display_facts_before_ready(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")

        baseline = 'fetch_showcase_state || fail "cannot read the pre-display showcase baseline"'
        launch = 'launch_workloads display "${display_sec}" "${SHOWCASE_ERROR_EVERY}"'
        readiness = "wait_for_display_readiness"
        ready = 'echo "SHOWCASE READY"'
        hold = 'remaining="${DEMO_HOLD_SEC}"'
        baseline_start = script.index(baseline)
        positions = [
            baseline_start,
            script.index(launch, baseline_start),
            script.index(readiness, baseline_start),
            script.index(ready, baseline_start),
            script.index(hold, baseline_start),
        ]

        self.assertEqual(positions, sorted(positions))
        self.assertIn(
            "showcase_display_ready_timeout_sec=$((SHOWCASE_ROUND_SEC + 5))",
            script,
        )
        self.assertIn(
            "display_min_exit_flush=$((display_flush_baseline + "
            "SHOWCASE_PROCESSES * 2))",
            script,
        )
        for token in (
            "display_min_results_emitted",
            "display_min_valid_records",
            "display_min_window_start_ns",
        ):
            self.assertIn(token, script[baseline_start : positions[-1]])

        wait_start = script.index("wait_for_display_readiness()\n{")
        wait_end = script.index('\ncd "${ROOT_DIR}"', wait_start)
        wait_body = script[wait_start:wait_end]
        self.assertIn("verify_live_safety", wait_body)
        self.assertIn("showcase_display_ready_timeout_sec", wait_body)
        self.assertIn('persist_evidence "display-ready-attempt-', wait_body)

    def test_showcase_stop_timeout_is_an_explicit_failure(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")

        self.assertIn("did not stop gracefully before the showcase timeout", script)
        self.assertIn(
            'stop_workloads || fail "validation workloads did not stop gracefully"',
            script,
        )
        self.assertIn(
            'stop_workloads || fail "display workloads did not stop gracefully"',
            script,
        )

    def test_showcase_persists_complete_raw_and_analysis_manifests(self) -> None:
        script = SHOWCASE.read_text(encoding="utf-8")

        self.assertIn("check_showcase_settled.py", script)
        self.assertIn('raw-buf-manifest.tsv', script)
        self.assertIn('analysis-jsonl-manifest.tsv', script)
        self.assertIn('settle-state.json', script)

    def test_observability_guest_targets_enable_docker_daemon_proxy(self) -> None:
        makefile = MAKEFILE.read_text(encoding="utf-8")
        provision = OBSERVABILITY_PROVISION.read_text(encoding="utf-8")

        for target, following in (
            ("guest-demo-runtime: guest-build", "guest-demo-showcase:"),
            ("guest-demo-showcase: guest-build", "guest-monitor-mt-smoke:"),
        ):
            start = makefile.index(target)
            end = makefile.index(following, start)
            body = makefile[start:end]
            self.assertIn(
                "DOCKER_DAEMON_PROXY=1 ./scripts/lab/provision-observability-guest.sh",
                body,
            )

        self.assertIn(
            '[[ -n "${proxy_url}" && "${DOCKER_DAEMON_PROXY:-0}" == "1" ]]',
            provision,
        )
        self.assertIn("nodrop-bpf-proxy.conf", provision)
        self.assertIn('Environment="HTTP_PROXY=${proxy_url}"', provision)
        self.assertIn('Environment="HTTPS_PROXY=${proxy_url}"', provision)
        self.assertIn('APT_LOCK_TIMEOUT_SEC="${APT_LOCK_TIMEOUT_SEC:-180}"', provision)
        self.assertIn(
            'fail "APT_LOCK_TIMEOUT_SEC must be a positive integer"', provision
        )
        self.assertEqual(provision.count('apt-get -o "${apt_lock_option}"'), 2)


class ShowcaseSettledCheckerTests(unittest.TestCase):
    @staticmethod
    def _write_fixture(
        root: Path,
        records: list[dict[str, int]],
        *,
        retention_windows: int = 300,
    ) -> tuple[Path, Path, Path, Path, Path]:
        state_dir = root / "state"
        input_dir = root / "input"
        state_dir.mkdir()
        input_dir.mkdir()
        total_events = sum(record["events"] for record in records)
        latest_window = max(record["window_start_ns"] for record in records)
        oldest_window = latest_window - (retention_windows - 1) * 1_000_000_000
        retained = [
            record for record in records if record["window_start_ns"] >= oldest_window
        ]

        (input_dir / "101-1000.buf").write_text(
            "".join(f"event-{index}\n" for index in range(total_events)),
            encoding="utf-8",
        )
        analysis_path = input_dir / "101-1000.analysis.jsonl"
        rows = []
        for record in records:
            rows.append(
                {
                    "schema": "nodrop.lua.result/v2",
                    "policy": "showcase.lua",
                    "type": "syscall_window",
                    "timestamp_ns": str(record["window_start_ns"]),
                    "capture_generation": "7",
                    "tgid": 100,
                    "process_start_ticks": "500",
                    "tid": 101,
                    "thread_start_us": "1000",
                    "fields": {
                        "window_start_ns": str(record["window_start_ns"]),
                        "window_end_ns": str(
                            record["window_start_ns"] + 1_000_000_000
                        ),
                        "syscall": "write",
                        "events": record["events"],
                        "result_events": record["result_events"],
                        "errors": record["errors"],
                    },
                }
            )
        analysis_path.write_text(
            "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
            encoding="utf-8",
        )

        status = {key: total_events for key in SETTLED.CAPTURE_KEYS}
        status.update({key: 0 for key in SETTLED.ZERO_STATUS_KEYS})
        status.update(
            {
                "status": "running",
                "active_threads": 0,
                "threadlet_active_threads": 0,
                "flush_event_exit": 4,
                "lua_results_emitted": len(records),
            }
        )
        source = {key: 0 for key in SETTLED.ZERO_SOURCE_KEYS}
        source.update(
            {
                "files": 1,
                "valid_records": len(records),
                "retained_window_records": len(retained),
                "retention_expired_records": len(records) - len(retained),
            }
        )
        snapshot = {
            "schema": "nodrop.analysis.snapshot/v1",
            "generated_at_ns": "111",
            "status": "healthy",
            "reasons": [],
            "capture_generation": "7",
            "config": {"retention_windows": retention_windows},
            "source": source,
            "summary": {
                "window_start_ns": str(latest_window),
                "window_source_age_seconds": 0.1,
                "window_fresh": True,
            },
            "global": {
                "events": sum(record["events"] for record in retained),
                "result_events": sum(record["result_events"] for record in retained),
                "errors": sum(record["errors"] for record in retained),
            },
        }
        (state_dir / "status.json").write_text(json.dumps(status), encoding="utf-8")
        (state_dir / "health.json").write_text(
            json.dumps({"status": "healthy", "capture_generation": "7"}),
            encoding="utf-8",
        )
        (state_dir / "snapshot.json").write_text(
            json.dumps(snapshot), encoding="utf-8"
        )
        capture_metrics = {
            metric: int(status[status_key])
            for metric, status_key in SETTLED.CAPTURE_STATUS_METRICS.items()
        }
        for metric in SETTLED.ZERO_CAPTURE_METRICS:
            capture_metrics[metric] = 0
        (state_dir / "capture.metrics").write_text(
            "".join(
                f"{metric} {value}\n"
                for metric, value in sorted(capture_metrics.items())
            ),
            encoding="utf-8",
        )
        return (
            state_dir,
            input_dir,
            root / "fingerprint.json",
            root / "raw.tsv",
            root / "analysis.tsv",
        )

    def test_exact_conservation_writes_hash_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._write_fixture(
                Path(temporary),
                [{"window_start_ns": 10_000_000_000, "events": 3, "result_events": 2, "errors": 1}],
            )
            fingerprint = SETTLED.verify_settled_state(*paths[:2], 2, *paths[2:])

            self.assertEqual(fingerprint["raw"]["lines"], 3)
            self.assertEqual(fingerprint["analysis"]["totals"]["events"], 3)
            self.assertIn("sha256", paths[3].read_text(encoding="utf-8").splitlines()[0])
            self.assertIn("sha256", paths[4].read_text(encoding="utf-8").splitlines()[0])
            self.assertNotIn("generated_at_ns", fingerprint["snapshot"])
            self.assertNotIn("window_source_age_seconds", fingerprint["snapshot"]["summary"])

    def test_retention_expiration_is_explicitly_conserved(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._write_fixture(
                Path(temporary),
                [
                    {"window_start_ns": 10_000_000_000, "events": 2, "result_events": 2, "errors": 0},
                    {"window_start_ns": 11_000_000_000, "events": 3, "result_events": 2, "errors": 1},
                ],
                retention_windows=1,
            )
            fingerprint = SETTLED.verify_settled_state(*paths[:2], 2, *paths[2:])

            totals = fingerprint["analysis"]["totals"]
            self.assertEqual(totals["events"], 5)
            self.assertEqual(totals["retained_events"], 3)
            self.assertEqual(totals["expired_records"], 1)

    def test_raw_line_mismatch_fails_without_erasing_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._write_fixture(
                Path(temporary),
                [{"window_start_ns": 10_000_000_000, "events": 3, "result_events": 3, "errors": 0}],
            )
            (paths[1] / "101-1000.buf").write_text("one\ntwo\n", encoding="utf-8")

            with self.assertRaisesRegex(AssertionError, r"raw \.buf -> capture"):
                SETTLED.verify_settled_state(*paths[:2], 2, *paths[2:])
            self.assertTrue(paths[3].is_file())

    def test_nonzero_detailed_drop_metric_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            paths = self._write_fixture(
                Path(temporary),
                [{"window_start_ns": 10_000_000_000, "events": 3, "result_events": 3, "errors": 0}],
            )
            metrics_path = paths[0] / "capture.metrics"
            metrics = metrics_path.read_text(encoding="utf-8").replace(
                "nodrop_bpf_skip_tail_call_miss_total 0",
                "nodrop_bpf_skip_tail_call_miss_total 1",
            )
            metrics_path.write_text(metrics, encoding="utf-8")

            with self.assertRaisesRegex(AssertionError, "skip_tail_call_miss"):
                SETTLED.verify_settled_state(*paths[:2], 2, *paths[2:])

    def test_fingerprint_ignores_only_poll_time_fields(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = self._write_fixture(
                root,
                [{"window_start_ns": 10_000_000_000, "events": 3, "result_events": 3, "errors": 0}],
            )
            SETTLED.verify_settled_state(*paths[:2], 2, *paths[2:])
            first = paths[2].read_bytes()
            snapshot_path = paths[0] / "snapshot.json"
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            snapshot["generated_at_ns"] = "222"
            snapshot["summary"]["window_source_age_seconds"] = 9.9
            snapshot["summary"]["window_fresh"] = False
            snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
            SETTLED.verify_settled_state(*paths[:2], 2, *paths[2:])

            self.assertEqual(first, paths[2].read_bytes())


if __name__ == "__main__":
    unittest.main()
