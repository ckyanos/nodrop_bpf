#!/usr/bin/env python3
"""Static regression checks for monitor fd binding before shared mappings."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[2]
STARTUP_SOURCE = ROOT / "monitor/src/startup.c"
XSTATE_SOURCE = ROOT / "monitor/src/xstate_x86_64.S"
MONITOR_CMAKE = ROOT / "monitor/CMakeLists.txt"
MONITOR_LINKER = ROOT / "monitor/script_x86-64.ld"


def function_body(source: str, signature: str) -> str:
    start = source.index(signature)
    brace = source.index("{", start)
    depth = 0
    for offset, character in enumerate(source[brace:], start=brace):
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return source[start : offset + 1]
    raise AssertionError(f"unterminated function: {signature}")


class MonitorStartupBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = STARTUP_SOURCE.read_text(encoding="utf-8")
        cls.start = function_body(cls.source, "nod_start_main(int argc")

    def test_policy_query_immediately_follows_monitor_fd_open(self) -> None:
        bind = re.search(
            r"ASSERT_OUT\(likely\(\(p->ioctl_fd\s*=\s*open\("
            r"NOD_IOCTL_PATH,\s*O_RDWR\s*\|\s*O_CLOEXEC\)\)\s*>=\s*0\),"
            r"[\s\S]*?\);\s*"
            r"ASSERT_OUT\(likely\(ioctl\(p->ioctl_fd,\s*"
            r"NOD_IOCTL_NODROP_BPF_POLICY_QUERY,\s*&policy\)\s*==\s*0\),"
            r"[\s\S]*?\);",
            self.start,
        )
        self.assertIsNotNone(bind, "POLICY_QUERY must immediately follow open")

    def test_binding_precedes_all_shared_mappings_and_monitor_execution(self) -> None:
        ordered = [
            self.start.index("open(NOD_IOCTL_PATH"),
            self.start.index("NOD_IOCTL_NODROP_BPF_POLICY_QUERY"),
            self.start.index("mmap(NULL, BUFFER_SIZE"),
            self.start.index("mmap(NULL, sizeof(struct nod_buffer_info)"),
            self.start.index("nod_monitor_main("),
        ]
        self.assertEqual(ordered, sorted(ordered))
        self.assertEqual(
            self.start.count("NOD_IOCTL_NODROP_BPF_POLICY_QUERY"),
            1,
            "startup must bind the monitor fd exactly once",
        )

    def test_query_failure_uses_restore_path_without_policy_fallback(self) -> None:
        query = self.start.index("NOD_IOCTL_NODROP_BPF_POLICY_QUERY")
        first_mmap = self.start.index("mmap(NULL, BUFFER_SIZE")
        query_statement = self.start[self.start.rfind("ASSERT_OUT", 0, query) : first_mmap]
        self.assertIn("&policy) == 0", query_statement)
        self.assertNotIn("memset(&policy", self.start)

        restore = self.start.index("nod_restore_context(p)")
        out_label = self.start.index("out:")
        monitor = self.start.index("nod_monitor_main(")
        self.assertLess(monitor, out_label)
        self.assertLess(out_label, restore)
        self.assertTrue(query_statement.lstrip().startswith("ASSERT_OUT"))
        self.assertRegex(
            self.source,
            r"#define ASSERT_OUT\([^\n]+\)\s+__ASSERT\([^\n]+goto out\)",
        )

    def test_bound_policy_survives_until_monitor_main(self) -> None:
        declaration = self.start.index("struct nodrop_bpf_policy policy = {};")
        open_fd = self.start.index("open(NOD_IOCTL_PATH")
        monitor = self.start.index("nod_monitor_main(")
        self.assertLess(declaration, open_fd)
        self.assertIn("p->buffer_info, &policy,", self.start[monitor:])

    def test_restore_tail_uses_xstate_assembly_not_libc_ioctl(self) -> None:
        restore = function_body(self.source, "static void\nnod_restore_context")

        self.assertIn("nod_xstate_restore_and_ioctl(", restore)
        self.assertNotRegex(
            restore,
            r"(?<![A-Za-z0-9_])ioctl\s*\([^;]*NOD_IOCTL_RESTORE_CONTEXT",
        )


class MonitorXstateBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assembly = XSTATE_SOURCE.read_text(encoding="utf-8")
        cls.cmake = MONITOR_CMAKE.read_text(encoding="utf-8")
        cls.linker = MONITOR_LINKER.read_text(encoding="utf-8")

    def test_entry_saves_before_entering_c(self) -> None:
        entry = self.assembly[
            self.assembly.index("_start:") : self.assembly.index(".Lentry_fail:")
        ]
        first_c_call = entry.index("call _start_c")

        self.assertLess(entry.index("xsave64 __nod_xstate_area"), first_c_call)
        self.assertLess(entry.index("fxsave64 __nod_xstate_area"), first_c_call)
        self.assertIn("xgetbv", entry)
        self.assertIn("cmpl $NOD_XSTATE_AREA_SIZE, %ebx", entry)
        self.assertIn("xchgl %eax, __nod_xstate_active", entry)
        self.assertNotIn("call ", entry[: entry.index(".Lentry_saved:")])

    def test_restore_has_no_memory_access_or_call_after_xrstor(self) -> None:
        restore = self.assembly[
            self.assembly.index("nod_xstate_restore_and_ioctl:") :
            self.assembly.index(".Lrestore_fail:")
        ]
        tail = restore[restore.index(".Lrestore_ioctl:") :]

        self.assertIn("xrstor64 __nod_xstate_area", restore)
        self.assertIn("fxrstor64 __nod_xstate_area", restore)
        self.assertIn("movl $NOD_SYS_IOCTL, %eax", tail)
        self.assertIn("syscall", tail)
        self.assertNotRegex(tail, r"(?m)^\s*call\b")
        self.assertNotRegex(tail, r"\([^\n]*%rip\)")

    def test_xstate_storage_is_private_aligned_and_not_shared_abi(self) -> None:
        self.assertIn("enable_language(ASM)", self.cmake)
        self.assertIn("src/xstate_x86_64.S", self.cmake)
        self.assertIn("xstate PT_LOAD", self.linker)
        self.assertIn(".monitor.xstate (NOLOAD)", self.linker)
        self.assertIn("(__nod_xstate_area & 63) == 0", self.linker)
        self.assertIn("SIZEOF(.monitor.xstate) >= 65536", self.linker)

    def test_built_entry_contains_both_save_paths_when_available(self) -> None:
        monitor = ROOT / "build/monitor/monitor"
        if not monitor.is_file():
            self.skipTest("built monitor is unavailable")
        disassembly = subprocess.run(
            ["objdump", "-d", "-M", "intel", str(monitor)],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

        self.assertRegex(disassembly, r"\bxsave64\b")
        self.assertRegex(disassembly, r"\bfxsave64\b")
        self.assertRegex(disassembly, r"\bxrstor64\b")
        self.assertRegex(disassembly, r"\bfxrstor64\b")

    def test_built_monitor_has_no_interpreter_before_xstate_entry(self) -> None:
        monitor = ROOT / "build/monitor/monitor"
        if not monitor.is_file():
            self.skipTest("built monitor is unavailable")
        program_headers = subprocess.run(
            ["readelf", "-lW", str(monitor)],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

        self.assertIn("Elf file type is DYN", program_headers)
        self.assertNotRegex(program_headers, r"(?m)^\s*INTERP\s")
        self.assertIn(".monitor.xstate", program_headers)


if __name__ == "__main__":
    unittest.main()
