#!/usr/bin/env python3
"""Regression coverage for collector ownership and completion proof."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
CTL_SOURCE = ROOT / "scripts/ctrl/nodrop_bpf_ctl.c"


VALID_RECEIPT = """\
schema=nodrop.collector.completion/v1
run_id={run_id}
status=success
ebpf_seen=1
ebpf_emitted=1
ebpf_dropped=0
ebpf_skipped=0
ebpf_filtered=0
ebpf_attach_fail=0
threadlet_seen=1
threadlet_emitted=1
threadlet_dropped=0
threadlet_skipped=0
threadlet_filtered=0
threadlet_active_threads=0
threadlet_invariant_violation=0
threadlet_flush_stop=1
enabled=0
runtime_state=0
nodrop_bpf_gate=0
active_threads=0
"""


class CtlShutdownContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = CTL_SOURCE.read_text(encoding="utf-8")
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.helper = Path(cls.tempdir.name) / "ctl-contract-helper"
        helper_source = Path(cls.tempdir.name) / "ctl-contract-helper.c"
        helper_source.write_text(
            textwrap.dedent(
                f"""
                #define main nodrop_bpf_ctl_entry
                #include \"{CTL_SOURCE}\"
                #undef main

                int main(int argc, char **argv)
                {{
                    uint64_t ticks = 0;
                    char state = 0;

                    if(argc < 2) {{
                        return 2;
                    }}
                    if(strcmp(argv[1], "identity") == 0) {{
                        if(read_process_identity(getpid(), &ticks, &state) != 0 ||
                           ticks == 0 || state == 'Z') {{
                            return 3;
                        }}
                        if(collector_identity_state(getpid(), ticks) != 1) {{
                            return 4;
                        }}
                        if(collector_identity_state(getpid(), ticks + 1) !=
                           NODROP_BPF_COLLECTOR_IDENTITY_MISMATCH) {{
                            return 5;
                        }}
                        return 0;
                    }}
                    if(strcmp(argv[1], "receipt") == 0 && argc == 4) {{
                        struct ctl_state_file ctl_state = {{}};

                        snprintf(ctl_state.run_id, sizeof(ctl_state.run_id), "%s", argv[3]);
                        snprintf(ctl_state.completion_receipt,
                                 sizeof(ctl_state.completion_receipt),
                                 "%s",
                                 argv[2]);
                        return verify_collector_completion(&ctl_state) == 0 ? 0 : 6;
                    }}
                    return 2;
                }}
                """
            ),
            encoding="utf-8",
        )
        subprocess.run(
            [
                "cc",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-std=c11",
                "-I",
                str(ROOT / "include"),
                "-I",
                str(ROOT / "include/nodrop_bpf"),
                str(helper_source),
                "-o",
                str(cls.helper),
            ],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tempdir.cleanup()

    def run_helper(self, *args: str, expected: int = 0) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [str(self.helper), *args],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return result

    def test_live_pid_requires_matching_start_ticks(self) -> None:
        self.run_helper("identity")

    def test_matching_receipt_and_absent_kernel_pass(self) -> None:
        run_id = "0123456789abcdef0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "completion.env"
            receipt.write_text(VALID_RECEIPT.format(run_id=run_id), encoding="utf-8")
            self.run_helper("receipt", str(receipt), run_id)

    def test_receipt_run_id_and_conservation_are_mandatory(self) -> None:
        run_id = "0123456789abcdef0123456789abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "completion.env"
            receipt.write_text(VALID_RECEIPT.format(run_id="f" * 32), encoding="utf-8")
            self.run_helper("receipt", str(receipt), run_id, expected=6)
            receipt.write_text(
                VALID_RECEIPT.format(run_id=run_id).replace("ebpf_emitted=1", "ebpf_emitted=0"),
                encoding="utf-8",
            )
            self.run_helper("receipt", str(receipt), run_id, expected=6)

    def test_receipt_rejects_missing_duplicate_and_unknown_fields(self) -> None:
        run_id = "0123456789abcdef0123456789abcdef"
        valid = VALID_RECEIPT.format(run_id=run_id)
        variants = (
            valid.replace("\nactive_threads=0\n", "\n", 1),
            valid + "enabled=0\n",
            valid + "unexpected=1\n",
        )
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "completion.env"
            for content in variants:
                receipt.write_text(content, encoding="utf-8")
                self.run_helper("receipt", str(receipt), run_id, expected=6)

    def test_stop_requires_identity_receipt_and_disabled_kernel_before_unlink(self) -> None:
        stop_start = self.source.index("static int do_stop")
        stop_end = self.source.index("static const char *lua_state_label", stop_start)
        body = self.source[stop_start:stop_end]
        self.assertIn("collector_identity_state", body)
        self.assertIn("request_collector_stop", body)
        self.assertLess(body.index("verify_collector_completion"), body.index("unlink(state_file)"))
        self.assertIn("state preserved", body)
        self.assertNotIn("SIGKILL", body)

    def test_stale_cleanup_propagates_ioctl_failures_and_postconditions(self) -> None:
        start = self.source.index("static int stale_cleanup_runtime")
        end = self.source.index("static int request_collector_stop", start)
        body = self.source[start:end]
        self.assertIn("STOP_RECORDING failed", body)
        self.assertIn("NODROP_BPF_DISABLE failed", body)
        self.assertIn("post-cleanup NODROP_BPF_QUERY failed", body)
        self.assertIn("status.runtime_state != NODROP_BPF_RUNTIME_DISABLED", body)
        self.assertNotIn("(void)ioctl", body)

    def test_start_uses_one_collector_owner_and_records_receipt_identity(self) -> None:
        start = self.source.index("static int do_start")
        end = self.source.index("static int do_stop", start)
        body = self.source[start:end]
        self.assertNotIn("NOD_IOCTL_NODROP_BPF_ENABLE", body)
        self.assertNotIn("NOD_IOCTL_START_RECORDING", body)
        self.assertIn("generate_run_id", body)
        self.assertIn("completion_receipt", body)
        self.assertLess(body.index("write_state_file"), body.index("query_runtime_status(&gate_status"))


if __name__ == "__main__":
    unittest.main()
