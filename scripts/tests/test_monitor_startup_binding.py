#!/usr/bin/env python3
"""Static regression checks for monitor fd binding before shared mappings."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[2]
STARTUP_SOURCE = ROOT / "monitor/src/startup.c"
XSTATE_SOURCE = ROOT / "monitor/src/xstate_x86_64.S"
MONITOR_CMAKE = ROOT / "monitor/CMakeLists.txt"
MONITOR_LINKER = ROOT / "monitor/script_x86-64.ld"
BUILD_DIR = Path(os.environ.get("BUILD_DIR", "build"))
if not BUILD_DIR.is_absolute():
    BUILD_DIR = ROOT / BUILD_DIR
STARTUP_OBJECT = BUILD_DIR / "monitor/CMakeFiles/monitor.dir/src/startup.c.o"
REQUIRE_BUILT_STARTUP_OBJECT = (
    os.environ.get("NODROP_REQUIRE_BUILT_STARTUP_OBJECT") == "1"
)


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
        cls.startup_fail = function_body(cls.source, "nod_startup_fail(void)")
        cls.bootstrap = function_body(
            cls.source, "static int\nnod_bootstrap_stack_valid(size_t *sp"
        )
        cls.entry = function_body(cls.source, "hidden void _start_c")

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

    def test_entry_requires_the_prebuilt_separated_stack(self) -> None:
        self.assertNotIn("nod_prepare_separated_stack", self.source)
        self.assertIn("initial_sp != stack->stack_addr", self.bootstrap)
        self.assertIn("info_addr != stack->stack_info_addr", self.bootstrap)
        self.assertIn("live_sp < stack->stack_start", self.bootstrap)
        self.assertIn("live_sp >= stack->stack_end", self.bootstrap)
        self.assertEqual(
            self.entry.count("nod_bootstrap_stack_valid(sp, argc, argv, &stack)"),
            2,
        )
        self.assertLess(
            self.entry.rindex("nod_bootstrap_stack_valid(sp, argc, argv, &stack)"),
            self.entry.index("__libc_start_main("),
        )

    def test_first_stack_validation_precedes_unrelocated_state_access(self) -> None:
        first_validation = self.entry.index(
            "nod_bootstrap_stack_valid(sp, argc, argv, &stack)"
        )
        for marker in (
            "__info.fsbase",
            "nod_start_main(argc, argv, argv + argc + 1)",
            "for (i = argc + 1; argv[i]; i++);",
            "size_t *auxv",
            "for (i = 0; auxv[i]; i += 2)",
            "rel = (void *) (base + dyn[DT_REL]);",
            "rel = (void *) (base + dyn[DT_RELA]);",
        ):
            self.assertLess(first_validation, self.entry.index(marker), marker)

    def test_pre_relocation_validation_failure_uses_raw_exit_syscall(self) -> None:
        first_validation = self.entry.index(
            "nod_bootstrap_stack_valid(sp, argc, argv, &stack)"
        )
        first_unrelocated_access = self.entry.index("__info.fsbase")
        failure_path = self.entry[first_validation:first_unrelocated_access]

        self.assertIn("nod_startup_fail();", failure_path)
        self.assertNotIn("ASSERT_EXIT", failure_path)
        self.assertNotIn("perror", failure_path)
        self.assertNotRegex(failure_path, r"(?<!_)syscall\s*\(")

        self.assertIn("always_inline, noreturn", self.source)
        self.assertIn('register long nr __asm__("rax") = SYS_exit;', self.startup_fail)
        self.assertIn('register long code __asm__("rdi") = -1;', self.startup_fail)
        self.assertIn('__asm__ volatile("syscall"', self.startup_fail)
        self.assertNotRegex(self.startup_fail, r"(?<!_)syscall\s*\(")

    def test_startup_fail_and_all_entry_exit_edges_are_terminal(self) -> None:
        self.assertIn(r'"\n\tud2"', self.startup_fail)
        self.assertIn('"rcx", "r11", "cc", "memory"', self.startup_fail)
        self.assertIn("__builtin_unreachable();", self.startup_fail)

        self.assertEqual(self.entry.count("nod_startup_fail();"), 4)
        self.assertNotIn("syscall(SYS_exit", self.entry)
        self.assertNotIn("for(;;)", self.entry)

        first_validation = self.entry.index(
            "nod_bootstrap_stack_valid(sp, argc, argv, &stack)"
        )
        first_state_access = self.entry.index("__info.fsbase")
        self.assertIn(
            "nod_startup_fail();",
            self.entry[first_validation:first_state_access],
        )

        fast_path = self.entry[
            self.entry.index("if (likely(__info.fsbase != 0))") :
            self.entry.index("for (i = argc + 1; argv[i]; i++);")
        ]
        self.assertLess(
            fast_path.index("nod_start_main("),
            fast_path.index("nod_startup_fail();"),
        )

        second_validation = self.entry.rindex(
            "nod_bootstrap_stack_valid(sp, argc, argv, &stack)"
        )
        libc_start = self.entry.index("__libc_start_main(")
        self.assertIn(
            "nod_startup_fail();",
            self.entry[second_validation:libc_start],
        )
        tail = self.entry[libc_start:]
        self.assertLess(
            tail.index("__libc_start_main("), tail.index("nod_startup_fail();")
        )
        self.assertEqual(tail.count("nod_startup_fail();"), 1)

    def test_built_pre_relocation_validator_has_no_got_or_libc_call(self) -> None:
        if not STARTUP_OBJECT.is_file():
            if REQUIRE_BUILT_STARTUP_OBJECT:
                self.fail(f"required built startup object is unavailable: {STARTUP_OBJECT}")
            self.skipTest("built startup object is unavailable")
        if STARTUP_OBJECT.stat().st_mtime_ns < STARTUP_SOURCE.stat().st_mtime_ns:
            if REQUIRE_BUILT_STARTUP_OBJECT:
                self.fail(f"built startup object predates startup source: {STARTUP_OBJECT}")
            self.skipTest("built startup object predates startup source")

        entry = subprocess.run(
            [
                "objdump",
                "-drwC",
                "-M",
                "intel",
                "--disassemble=_start_c",
                str(STARTUP_OBJECT),
            ],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout
        validator = subprocess.run(
            [
                "objdump",
                "-drwC",
                "-M",
                "intel",
                "--disassemble=nod_bootstrap_stack_valid",
                str(STARTUP_OBJECT),
            ],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

        self.assertIn("<_start_c>:", entry)
        self.assertIn("<nod_bootstrap_stack_valid>:", validator)
        pre_info = entry[: entry.index("__info")]
        calls = [line for line in pre_info.splitlines() if re.search(r"\bcall\b", line)]
        self.assertTrue(calls, "pre-relocation path must validate the stack")
        self.assertTrue(
            all("<nod_bootstrap_stack_valid>" in line for line in calls),
            f"unexpected pre-relocation call(s): {calls}",
        )
        self.assertIn("syscall", pre_info)
        self.assertNotRegex(pre_info, r"R_X86_64_(?:[^\s]*GOT[^\s]*|PLT32)")
        self.assertNotRegex(validator, r"(?m)^\s*[0-9a-f]+:.*\bcall\b")
        self.assertNotRegex(validator, r"R_X86_64_(?:[^\s]*GOT[^\s]*|PLT32)")

        instruction_lines = [
            line
            for line in entry.splitlines()
            if re.match(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2}\s+)+", line)
        ]
        syscall_indexes = [
            index
            for index, line in enumerate(instruction_lines)
            if re.search(r"\bsyscall\b", line)
        ]
        self.assertEqual(len(syscall_indexes), 3)
        for index in syscall_indexes:
            self.assertLess(index + 1, len(instruction_lines))
            self.assertRegex(instruction_lines[index + 1], r"\bud2\b")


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
