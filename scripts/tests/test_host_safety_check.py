#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "scripts/lab/host-safety-check.sh"


class HostSafetyCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        if not Path("/dev/kvm").is_char_device():
            self.skipTest("host safety check requires /dev/kvm")
        if Path("/proc/nodrop_bpf").exists():
            self.skipTest("physical host already has /proc/nodrop_bpf")

        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.modules = self.root / "modules.txt"
        self.processes = self.root / "processes.txt"
        self.programs = self.root / "programs.json"
        self.maps = self.root / "maps.json"
        self.modules.write_text("Module Size Used by\nkvm 1 0\n", encoding="utf-8")
        self.processes.write_text(
            "101 make make sysdig-bench-formal VM=nodrop-compare-68\n"
            "102 python3 python3 helper.py --label scap_fixture\n",
            encoding="utf-8",
        )
        self.write_json(self.programs, [{"id": 1, "name": "sd_fw_egress", "map_ids": [1]}])
        self.write_json(self.maps, [{"id": 1, "name": "ordinary_map"}])

        self.write_stub("virsh", "exit 0")
        self.write_stub("lsmod", 'cat -- "$HOST_SAFETY_MODULES"')
        self.write_stub("ps", 'cat -- "$HOST_SAFETY_PROCESSES"')
        self.write_stub(
            "bpftool",
            textwrap.dedent(
                """
                if [[ "${HOST_SAFETY_BPFTOOL_FAIL:-0}" == "1" ]]; then
                    exit 23
                fi
                case "$*" in
                "-j -p prog show") cat -- "$HOST_SAFETY_PROGRAMS" ;;
                "-j -p map show")
                    if [[ "${HOST_SAFETY_MAP_QUERY_FAIL:-0}" == "1" ]]; then
                        exit 25
                    fi
                    cat -- "$HOST_SAFETY_MAPS"
                    ;;
                *) exit 24 ;;
                esac
                """
            ).strip(),
        )

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    @staticmethod
    def write_json(path: Path, value: object) -> None:
        path.write_text(json.dumps(value), encoding="utf-8")

    def write_stub(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)

    def run_check(self, **extra_env: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{self.bin}:{env['PATH']}",
                "HOST_SAFETY_MODULES": str(self.modules),
                "HOST_SAFETY_PROCESSES": str(self.processes),
                "HOST_SAFETY_PROGRAMS": str(self.programs),
                "HOST_SAFETY_MAPS": str(self.maps),
            }
        )
        env.update(extra_env)
        return subprocess.run(
            [str(CHECK)],
            cwd=ROOT,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def assert_rejected(self, expected: str) -> None:
        result = self.run_check()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(expected, result.stderr)

    def test_clean_fixture_ignores_benchmark_words_in_parent_arguments(self) -> None:
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("no active NoDrop/Sysdig/scap kernel runtime", result.stdout)

    def test_rejects_nodrop_and_sysdig_capture_modules(self) -> None:
        for module in ("nodrop_bpf", "nodrop_hybrid", "notamper", "scap", "scap_driver", "sysdig_probe"):
            with self.subTest(module=module):
                self.modules.write_text(
                    f"Module Size Used by\n{module} 1 0\n", encoding="utf-8"
                )
                self.assert_rejected(f"capture module is loaded on the physical host: {module}")

    def test_rejects_capture_process_identities_without_matching_parent_arguments(self) -> None:
        cases = (
            ("nodrop_bpf_col /usr/bin/nodrop_bpf_collector --live", "NoDrop collector"),
            ("nodrop /usr/bin/nodrop --live --uid all", "NoDrop live collector"),
            ("nodrop_bpf /usr/bin/nodrop_bpf start --uid all", "NoDrop control transition"),
            ("nodrop_bpf_ctl /usr/bin/nodrop_bpf_ctl start --uid all", "NoDrop control transition"),
            ("sysdig /opt/sysdig/bin/sysdig --modern-bpf -w out.scap", "Sysdig capture process"),
            ("csysdig /usr/bin/csysdig", "Sysdig capture process"),
            ("scap-driver-loa /usr/bin/scap-driver-loader", "scap capture process"),
        )
        for process, reason in cases:
            with self.subTest(process=process):
                self.processes.write_text(f"200 {process}\n", encoding="utf-8")
                self.assert_rejected(reason)

    def test_rejects_owned_bpf_program_names_and_pins(self) -> None:
        cases = (
            {"id": 10, "name": "nod_bpf_exit", "map_ids": []},
            {"id": 11, "name": "sysdig_capture", "map_ids": []},
            {"id": 12, "name": "scap_sys_enter", "map_ids": []},
            {
                "id": 13,
                "name": "sys_enter",
                "map_ids": [],
                "pinned": ["/sys/fs/bpf/sysdig/sys_enter"],
            },
        )
        for program in cases:
            with self.subTest(program=program):
                self.write_json(self.programs, [program])
                self.assert_rejected("NoDrop/Sysdig/scap BPF programs found on host")

    def test_rejects_generic_program_linked_to_modern_sysdig_map_signature(self) -> None:
        self.write_json(
            self.maps,
            [
                {"id": 21, "name": "syscall_enter_t"},
                {"id": 22, "name": "capture_setting"},
                {"id": 23, "name": "ringbuf_maps"},
            ],
        )
        self.write_json(
            self.programs,
            [{"id": 30, "name": "sys_enter", "map_ids": [21, 22, 23]}],
        )
        self.assert_rejected("modern Sysdig/scap map signature")

    def test_rejects_owned_bpf_map_names_and_pins_without_programs(self) -> None:
        cases = (
            {"id": 50, "name": "nod_bpf_state"},
            {"id": 51, "name": "sysdig_events"},
            {"id": 52, "name": "scap_ringbuf"},
            {
                "id": 53,
                "name": "events",
                "pinned": ["/sys/fs/bpf/nodrop_bpf/events"],
            },
            {
                "id": 54,
                "name": "events",
                "pinned": "/sys/fs/bpf/sysdig/events",
            },
        )
        self.write_json(self.programs, [])
        for bpf_map in cases:
            with self.subTest(bpf_map=bpf_map):
                self.write_json(self.maps, [bpf_map])
                self.assert_rejected("NoDrop/Sysdig/scap BPF maps found on host")

    def test_rejects_map_only_modern_sysdig_signature(self) -> None:
        self.write_json(self.programs, [])
        self.write_json(
            self.maps,
            [
                {"id": 61, "name": "syscall_enter_t"},
                {"id": 62, "name": "capture_setting"},
                {"id": 63, "name": "ringbuf_maps"},
            ],
        )
        self.assert_rejected("modern Sysdig/scap map signature")

    def test_allows_partial_or_repeated_generic_map_signature_without_programs(self) -> None:
        self.write_json(self.programs, [])
        cases = (
            [
                {"id": 70, "name": "capture_setting"},
                {"id": 71, "name": "ringbuf_maps"},
            ],
            [
                {"id": 72, "name": "ringbuf_maps"},
                {"id": 73, "name": "ringbuf_maps"},
                {"id": 74, "name": "ringbuf_maps"},
            ],
        )
        for maps in cases:
            with self.subTest(maps=maps):
                self.write_json(self.maps, maps)
                result = self.run_check()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_does_not_treat_landscape_or_unrelated_generic_bpf_as_scap(self) -> None:
        self.write_json(
            self.programs,
            [{"id": 40, "name": "landscape", "map_ids": [40]}],
        )
        self.write_json(self.maps, [{"id": 40, "name": "ringbuf_maps"}])
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_bpftool_inventory_failure_fails_closed(self) -> None:
        result = self.run_check(HOST_SAFETY_BPFTOOL_FAIL="1")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("BPF program inventory is unavailable", result.stderr)

    def test_bpftool_map_inventory_failure_fails_closed(self) -> None:
        result = self.run_check(HOST_SAFETY_MAP_QUERY_FAIL="1")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("BPF map inventory is unavailable", result.stderr)


if __name__ == "__main__":
    unittest.main()
