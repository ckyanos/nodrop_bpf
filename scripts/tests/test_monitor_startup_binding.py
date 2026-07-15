#!/usr/bin/env python3
"""Static regression checks for monitor fd binding before shared mappings."""

from __future__ import annotations

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
STARTUP_SOURCE = ROOT / "monitor/src/startup.c"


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


if __name__ == "__main__":
    unittest.main()
