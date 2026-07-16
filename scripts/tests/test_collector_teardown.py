from __future__ import annotations

from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def function_body(source: str, signature: str, next_signature: str) -> str:
    start = source.index(signature)
    end = source.index(next_signature, start)
    return source[start:end]


def parse_receipt(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if not separator or not key or key in values:
            raise ValueError(f"invalid receipt line: {line!r}")
        values[key] = value
    return values


class CollectorTeardownTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.main = (ROOT / "user/nodrop.c").read_text(encoding="utf-8")
        cls.runtime = (ROOT / "user/nodrop_runtime.c").read_text(encoding="utf-8")
        cls.runtime_h = (ROOT / "user/nodrop_runtime.h").read_text(encoding="utf-8")
        cls.stats = (ROOT / "user/nodrop_stats.c").read_text(encoding="utf-8")
        cls.stats_h = (ROOT / "user/nodrop_stats.h").read_text(encoding="utf-8")
        cls.user_h = (ROOT / "user/nodrop_user.h").read_text(encoding="utf-8")

    def test_teardown_is_monotonic_retryable_and_retains_skeleton(self) -> None:
        cleanup = self.main[self.main.index("cleanup:") :]
        self.assertIn(
            "while(teardown.phase != NOD_TEARDOWN_COMPLETE)", cleanup
        )
        order = [
            cleanup.index("quiesce_nodrop_bpf_ingress(skel)"),
            cleanup.index("stop_nodrop_bpf_threadlet_recording()"),
            cleanup.index("report_nodrop_bpf_threadlet_final_status("),
            cleanup.index("report_runtime_stats("),
            cleanup.index("disable_nodrop_bpf_threadlet_runtime("),
            cleanup.index("write_completion_receipt("),
            cleanup.index("nodrop_bpf__destroy(skel)"),
        ]
        self.assertEqual(order, sorted(order))
        self.assertIn("teardown.phase++", cleanup)
        self.assertIn("log_teardown_retry(&teardown, cleanup_rc)", cleanup)
        self.assertLess(
            cleanup.index("while(teardown.phase != NOD_TEARDOWN_COMPLETE)"),
            cleanup.index("nodrop_bpf__destroy(skel)"),
        )

    def test_ingress_link_ownership_is_transferred_before_destroy(self) -> None:
        quiesce = function_body(
            self.runtime,
            "int quiesce_nodrop_bpf_ingress",
            "int stop_nodrop_bpf_threadlet_recording",
        )
        for name in ("handle_sys_enter", "handle_sys_exit"):
            local = quiesce.index(f"struct bpf_link *link = skel->links.{name};")
            clear = quiesce.index(f"skel->links.{name} = NULL;", local)
            destroy = quiesce.index("bpf_link__destroy(link)", clear)
            self.assertLess(local, clear)
            self.assertLess(clear, destroy)
        phases = [
            "NOD_INGRESS_OPEN",
            "NOD_INGRESS_ADMISSION_CLOSED",
            "NOD_INGRESS_ENTER_CRITICAL_ZERO",
            "NOD_INGRESS_SYS_ENTER_DETACHED",
            "NOD_INGRESS_ARMED_EMPTY",
            "NOD_INGRESS_SYS_EXIT_DETACHED",
        ]
        for phase in phases:
            self.assertIn(phase, self.runtime)

    def test_stop_issues_one_ioctl_per_outer_teardown_iteration(self) -> None:
        stop = function_body(
            self.runtime,
            "int stop_nodrop_bpf_threadlet_recording(void)",
            "int report_nodrop_bpf_threadlet_final_status",
        )
        cleanup = self.main[self.main.index("cleanup:") :]

        self.assertEqual(stop.count("NOD_IOCTL_STOP_RECORDING"), 1)
        self.assertIn("return -errno;", stop)
        self.assertNotIn("stop_recording_with_resume", self.runtime)
        self.assertNotIn("attempt < 100", self.runtime)
        self.assertNotIn("usleep(1000)", stop)
        self.assertEqual(
            cleanup.count("stop_nodrop_bpf_threadlet_recording()"), 1
        )

    def test_disable_keeps_fd_until_verified_disabled(self) -> None:
        disable = function_body(
            self.runtime,
            "int disable_nodrop_bpf_threadlet_runtime",
            "\n}",
        )
        order = [
            disable.index("NOD_IOCTL_NODROP_BPF_DISABLE"),
            disable.index("g_disable_ioctl_succeeded = true"),
            disable.index("NOD_IOCTL_NODROP_BPF_QUERY"),
            disable.index("status.enabled != 0"),
            disable.index("status.runtime_state != NODROP_BPF_RUNTIME_DISABLED"),
            disable.index("status.nodrop_bpf_gate != 0"),
            disable.index("status.active_threads != 0"),
            disable.index("status.threadlet_active_threads != 0"),
            disable.index("fd = g_nodrop_bpf_ctl_fd"),
            disable.index("g_nodrop_bpf_ctl_fd = -1"),
            disable.index("close(fd)"),
            disable.index("nodrop-bpf-drain=runtime-disabled"),
        ]
        self.assertEqual(order, sorted(order))
        ioctl_failure = disable.index("return -errno", disable.index("NOD_IOCTL_NODROP_BPF_DISABLE"))
        self.assertLess(ioctl_failure, disable.index("close(fd)"))
        self.assertIn("if(!g_disable_ioctl_succeeded)", disable)

    def test_final_reporting_returns_data_and_propagates_errors(self) -> None:
        self.assertIn(
            "int report_nodrop_bpf_threadlet_final_status(struct nodrop_bpf_status *out)",
            self.runtime,
        )
        self.assertIn("*out = status", self.runtime)
        self.assertIn(
            "int report_runtime_stats(struct nodrop_bpf *skel,", self.stats
        )
        report = self.stats[self.stats.index("int report_runtime_stats") :]
        self.assertLess(
            report.index("write_runtime_stats_file"),
            report.index("print_runtime_stats"),
        )
        self.assertIn("*out = stats", report)
        self.assertIn("return rc", report)
        self.assertIn("struct nod_runtime_stats *out", self.stats_h)

    def test_receipt_contract_and_atomic_publish_are_fixed(self) -> None:
        writer = self.stats[self.stats.index("int write_completion_receipt") :]
        keys = (
            "schema=nodrop.collector.completion/v1",
            "run_id=%s",
            "status=success",
            "ebpf_seen=%llu",
            "ebpf_emitted=%llu",
            "ebpf_dropped=%llu",
            "ebpf_skipped=%llu",
            "ebpf_filtered=%llu",
            "ebpf_attach_fail=%llu",
            "threadlet_seen=%llu",
            "threadlet_emitted=%llu",
            "threadlet_dropped=%llu",
            "threadlet_skipped=%llu",
            "threadlet_filtered=%llu",
            "threadlet_flush_stop=%llu",
            "threadlet_active_threads=%u",
            "threadlet_invariant_violation=%u",
            "enabled=%u",
            "runtime_state=%u",
            "nodrop_bpf_gate=%u",
            '"active_threads=%u\\n"',
        )
        positions = [writer.index(key) for key in keys]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("(unsigned long long)threadlet->flush_stop", writer)
        atomic_order = [
            writer.index('"%s.tmp.%ld"'),
            writer.index('fopen(tmp_path, "w")'),
            writer.index("fflush(fp)"),
            writer.index("fsync(fileno(fp))"),
            writer.index("fclose(fp)"),
            writer.index("rename(tmp_path, path)"),
        ]
        self.assertEqual(atomic_order, sorted(atomic_order))

    def test_receipt_fixture_has_exact_success_schema(self) -> None:
        expected = {
            "schema",
            "run_id",
            "status",
            "ebpf_seen",
            "ebpf_emitted",
            "ebpf_dropped",
            "ebpf_skipped",
            "ebpf_filtered",
            "ebpf_attach_fail",
            "threadlet_seen",
            "threadlet_emitted",
            "threadlet_dropped",
            "threadlet_skipped",
            "threadlet_filtered",
            "threadlet_flush_stop",
            "threadlet_active_threads",
            "threadlet_invariant_violation",
            "enabled",
            "runtime_state",
            "nodrop_bpf_gate",
            "active_threads",
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "completion.receipt"
            path.write_text(
                "schema=nodrop.collector.completion/v1\n"
                "run_id=run-123\n"
                "status=success\n"
                "ebpf_seen=1\n"
                "ebpf_emitted=1\n"
                "ebpf_dropped=0\n"
                "ebpf_skipped=0\n"
                "ebpf_filtered=0\n"
                "ebpf_attach_fail=0\n"
                "threadlet_seen=1\n"
                "threadlet_emitted=1\n"
                "threadlet_dropped=0\n"
                "threadlet_skipped=0\n"
                "threadlet_filtered=0\n"
                "threadlet_flush_stop=1\n"
                "threadlet_active_threads=0\n"
                "threadlet_invariant_violation=0\n"
                "enabled=0\n"
                "runtime_state=0\n"
                "nodrop_bpf_gate=0\n"
                "active_threads=0\n",
                encoding="utf-8",
            )
            values = parse_receipt(path)
        self.assertEqual(set(values), expected)
        self.assertEqual(values["schema"], "nodrop.collector.completion/v1")
        self.assertEqual(values["status"], "success")
        self.assertEqual(values["threadlet_flush_stop"], "1")
        for key in ("enabled", "runtime_state", "nodrop_bpf_gate", "active_threads"):
            self.assertEqual(values[key], "0")

    def test_optional_receipt_environment_preserves_direct_invocation(self) -> None:
        self.assertIn('getenv("NODROP_RUN_ID")', self.main)
        self.assertIn('getenv("NODROP_COMPLETION_RECEIPT")', self.main)
        self.assertIn(
            "(runtime.run_id == NULL) != (runtime.completion_receipt_path == NULL)",
            self.main,
        )
        receipt_phase = self.main[
            self.main.index("case NOD_TEARDOWN_COMPLETION_RECEIPT") :
        ]
        self.assertIn("if(runtime.completion_receipt_path)", receipt_phase)

    def test_retry_logging_is_monotonic_and_rate_limited(self) -> None:
        logger = function_body(
            self.main,
            "static void log_teardown_retry",
            "static bool valid_completion_run_id",
        )
        self.assertIn("CLOCK_MONOTONIC", logger)
        self.assertIn("state->next_log.tv_sec++", logger)
        self.assertIn("state->have_log_deadline", logger)
        progress_start = logger.index(
            "state->phase == NOD_TEARDOWN_STOP_RECORDING && rc == -EINPROGRESS"
        )
        progress_end = logger.index("} else {", progress_start)
        progress = logger[progress_start:progress_end]
        self.assertIn('fprintf(stderr, "nodrop-bpf-drain=stop-pending\\n")', progress)
        self.assertNotIn("retry error", progress)
        self.assertLess(
            progress_start,
            logger.index("nodrop-bpf-teardown phase=%s retry error=%d"),
        )
        retry_log = logger.index("nodrop-bpf-teardown phase=%s retry error=%d")
        retry_branch_end = logger.index("\n\t}", retry_log)
        flush = logger.index("(void)fflush(stderr);")
        self.assertEqual(logger.count("fflush(stderr)"), 1)
        self.assertGreater(flush, retry_branch_end)
        self.assertLess(flush, logger.index("state->next_log = now"))
        self.assertIn("NOD_TEARDOWN_RETRY_USEC", self.main)


if __name__ == "__main__":
    unittest.main()
