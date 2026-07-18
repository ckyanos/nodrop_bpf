#!/usr/bin/env python3

import os
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]


def key_values(text: str) -> dict[str, str]:
    return dict(
        line.split("=", 1)
        for line in text.splitlines()
        if "=" in line
    )


class BenchmarkWorkloadBudgetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temp = tempfile.TemporaryDirectory()
        cls.temp = Path(cls._temp.name)
        cls.io_binary = cls.temp / "nodrop_io_bench"
        cls.latency_binary = cls.temp / "latency_isolation"
        cls.oracle_binary = cls.temp / "nodrop_common_event_oracle"
        compiler = os.environ.get("CC", "cc")
        for source, binary in (
            (REPO_ROOT / "scripts/tests/nodrop_io_bench.c", cls.io_binary),
            (REPO_ROOT / "scripts/tests/latency_isolation.c", cls.latency_binary),
            (
                REPO_ROOT / "scripts/tests/nodrop_common_event_oracle.c",
                cls.oracle_binary,
            ),
        ):
            build = subprocess.run(
                [
                    compiler,
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-std=c11",
                    "-pthread",
                    str(source),
                    "-o",
                    str(binary),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            if build.returncode != 0:
                raise AssertionError(build.stderr or build.stdout)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temp.cleanup()

    def run_command(self, command: list[object], timeout: float = 5.0):
        return subprocess.run(
            [str(part) for part in command],
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout,
        )

    def latency_cpus(self) -> tuple[int, int]:
        cpus = sorted(os.sched_getaffinity(0))
        if len(cpus) < 2:
            self.skipTest("latency isolation needs two allowed CPUs")
        return cpus[0], cpus[1]

    def test_io_workers_complete_the_exact_operation_budget(self):
        work = self.temp / "io-complete"
        proc = self.run_command(
            [
                self.io_binary,
                "2",
                "3",
                "1",
                "1",
                work,
                "--operations-per-worker",
                "64",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        values = key_values(proc.stdout)
        self.assertEqual(values["producer_workers_requested"], "3")
        self.assertEqual(values["producer_workers"], "3")
        self.assertEqual(values["producer_workers_completed"], "3")
        self.assertEqual(values["producer_operations_per_worker_limit"], "64")
        self.assertEqual(values["producer_operations_budget"], "192")
        self.assertEqual(values["producer_loops"], "192")
        self.assertEqual(values["producer_operations_completed"], "1")
        self.assertEqual(values["producer_workers_deadline_hit"], "0")
        self.assertGreater(int(values["producer_elapsed_ns"]), 0)
        self.assertEqual(
            [path.stat().st_size for path in sorted(work.glob("payload_*.bin"))],
            [1, 1, 1],
        )

    def test_io_deadline_cannot_be_reported_as_a_completed_budget(self):
        work = self.temp / "io-deadline"
        limit = str(2**64 - 1)
        proc = self.run_command(
            [
                self.io_binary,
                "1",
                "1",
                "1",
                "1",
                work,
                "--operations-per-worker",
                limit,
            ],
            timeout=4.0,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        values = key_values(proc.stdout)
        self.assertEqual(values["producer_operations_per_worker_limit"], limit)
        self.assertEqual(values["producer_operations_completed"], "0")
        self.assertEqual(values["producer_workers_completed"], "0")
        self.assertEqual(values["producer_workers_deadline_hit"], "1")
        self.assertLess(int(values["producer_loops"]), int(limit))

    def test_io_rejects_invalid_or_overflowing_parameters(self):
        cases = (
            ([self.io_binary, "-1"], "invalid duration_sec"),
            (
                [
                    self.io_binary,
                    "1",
                    "2",
                    "1",
                    "1",
                    self.temp / "io-budget-overflow",
                    "--operations-per-worker",
                    str(2**64 - 1),
                ],
                "worker operation budget overflows",
            ),
            (
                [
                    self.io_binary,
                    "1",
                    "1",
                    str(2**64 - 1),
                    "2",
                ],
                "block_size multiplied by block_count overflows",
            ),
            (
                [self.io_binary, "--operations-per-worker", "0"],
                "invalid --operations-per-worker",
            ),
        )
        for command, expected in cases:
            with self.subTest(command=command):
                proc = self.run_command(command)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(expected, proc.stderr)

    def test_common_event_oracle_interval_paces_without_changing_budget(self):
        expected = self.temp / "oracle-paced.expected.jsonl"
        data = self.temp / "oracle-paced.data"
        events = 8
        interval_us = 1000
        proc = self.run_command(
            [
                self.oracle_binary,
                "--threads",
                "1",
                "--events-per-thread",
                str(events),
                "--interval-us",
                str(interval_us),
                "--expected",
                expected,
                "--data-file",
                data,
            ],
            timeout=5.0,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        values = key_values(proc.stdout)
        self.assertEqual(values["oracle_threads"], "1")
        self.assertEqual(values["oracle_events_per_thread"], str(events))
        self.assertEqual(values["oracle_interval_us"], str(interval_us))
        self.assertEqual(values["oracle_expected"], str(events))
        self.assertEqual(values["oracle_failures"], "0")
        self.assertEqual(values["oracle_target_events_per_sec"], "1000.000000")
        # The first event is scheduled one interval after release and every
        # later event has an absolute one-millisecond deadline.  Check only
        # the lower bound; scheduler overhead makes an upper bound brittle.
        self.assertGreaterEqual(
            int(values["oracle_elapsed_ns"]), events * interval_us * 1000
        )
        self.assertEqual(len(expected.read_text(encoding="utf-8").splitlines()), events)
        self.assertEqual(data.stat().st_size, ((events - 1) * 64) + 48)

    def test_latency_workers_are_ready_before_one_released_round(self):
        producer_cpu, latency_cpu = self.latency_cpus()
        proc = self.run_command(
            [
                self.latency_binary,
                "--samples",
                "12",
                "--rounds",
                "1",
                "--interval-us",
                "1000",
                "--latency-cpu",
                latency_cpu,
                "--producer-cpu",
                producer_cpu,
                "--producer",
                "on",
                "--producer-interval-us",
                "500",
                "--write-size",
                "1",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        values = key_values(proc.stdout)
        self.assertEqual(values["latency_samples"], "12")
        self.assertEqual(values["latency_rounds"], "1")
        self.assertEqual(values["latency_rounds_requested"], "1")
        self.assertEqual(values["latency_budget_samples"], "12")
        self.assertEqual(values["latency_budget_completed"], "1")
        self.assertEqual(values["worker_ready_expected"], "2")
        self.assertEqual(values["worker_ready_observed"], "2")
        self.assertEqual(values["worker_ready_completed"], "1")
        self.assertEqual(values["producer_interval_ns"], "500000")
        self.assertEqual(values["write_size"], "1")
        self.assertGreater(int(values["producer_syscalls"]), 0)

    def test_latency_defaults_keep_one_round_and_one_byte_writes(self):
        producer_cpu, latency_cpu = self.latency_cpus()
        proc = self.run_command(
            [
                self.latency_binary,
                "--samples",
                "3",
                "--interval-us",
                "1000",
                "--latency-cpu",
                latency_cpu,
                "--producer-cpu",
                producer_cpu,
                "--producer",
                "off",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        values = key_values(proc.stdout)
        self.assertEqual(values["latency_rounds_requested"], "1")
        self.assertEqual(values["latency_budget_completed"], "1")
        self.assertEqual(values["worker_ready_completed"], "1")
        self.assertEqual(values["producer_interval_ns"], "0")
        self.assertEqual(values["producer_syscalls"], "0")
        self.assertEqual(values["write_size"], "1")

    def test_latency_rejects_unbounded_sleep_and_strict_numeric_errors(self):
        producer_cpu, latency_cpu = self.latency_cpus()
        cases = (
            (
                [
                    self.latency_binary,
                    "--samples",
                    "2",
                    "--interval-us",
                    "1000",
                    "--latency-cpu",
                    latency_cpu,
                    "--producer-cpu",
                    producer_cpu,
                    "--producer",
                    "on",
                    "--producer-interval-us",
                    "3000",
                ],
                "producer interval exceeds one latency-round duration",
            ),
            (
                [self.latency_binary, "--producer-interval-us", "-1"],
                "invalid --producer-interval-us",
            ),
            (
                [
                    self.latency_binary,
                    "--samples",
                    "1",
                    "--rounds",
                    str(2**63),
                ],
                "round worker-ready budget overflows",
            ),
        )
        for command, expected in cases:
            with self.subTest(command=command):
                proc = self.run_command(command)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(expected, proc.stderr)


if __name__ == "__main__":
    unittest.main()
