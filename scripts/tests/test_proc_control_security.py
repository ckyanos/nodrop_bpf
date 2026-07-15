#!/usr/bin/env python3
"""Static regression checks for the proc control-plane lifecycle."""

from __future__ import annotations

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
PROC_SOURCE = ROOT / "kmodule/nodrop_bpf/proc.c"
MAIN_SOURCE = ROOT / "kmodule/nodrop_bpf/main.c"


def function_body(source: str, signature: str, next_signature: str) -> str:
    start = source.index(signature)
    end = source.index(next_signature, start)
    return source[start:end]


class ProcControlSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.proc = PROC_SOURCE.read_text(encoding="utf-8")
        cls.main = MAIN_SOURCE.read_text(encoding="utf-8")

    def test_control_node_is_private_and_capability_gated(self) -> None:
        create = re.search(
            r"proc_create\(NODROP_BPF_IOCTL_NAME,\s*(?P<mode>0[0-7]+),",
            self.proc,
        )
        self.assertIsNotNone(create, "control proc_create call is missing")
        self.assertEqual(create.group("mode"), "0600")

        open_body = function_body(
            self.proc,
            "static int nodrop_bpf_open",
            "static ssize_t nodrop_bpf_read",
        )
        ioctl_body = function_body(
            self.proc,
            "static long nodrop_bpf_ioctl",
            "static int nodrop_bpf_release",
        )
        self.assertIn("capable(CAP_SYS_ADMIN)", open_body)
        self.assertIn("return -EPERM;", open_body)
        self.assertLess(
            ioctl_body.index("capable(CAP_SYS_ADMIN)"),
            ioctl_body.index("switch(cmd)"),
        )
        self.assertLess(ioctl_body.index("return -EPERM;"), ioctl_body.index("switch(cmd)"))

    def test_all_control_ioctls_share_the_rundown_gate(self) -> None:
        ioctl_body = function_body(
            self.proc,
            "static long nodrop_bpf_ioctl",
            "static int nodrop_bpf_release",
        )
        ordered = [
            ioctl_body.index("mutex_lock(&g_lifecycle_lock)"),
            ioctl_body.index("if(!g_control_accepting)"),
            ioctl_body.index("switch(cmd)"),
            ioctl_body.rindex("mutex_unlock(&g_lifecycle_lock)"),
        ]
        self.assertEqual(ordered, sorted(ordered))
        self.assertIn("rc = -ESHUTDOWN;", ioctl_body)

    def test_destroy_closes_gate_before_procfs_rundown(self) -> None:
        destroy = function_body(
            self.proc,
            "void proc_destroy(void)",
            "\n}",
        )
        ordered = [
            destroy.index("mutex_lock(&g_lifecycle_lock)"),
            destroy.index("g_control_accepting = false;"),
            destroy.index("entry = g_proc_ent;"),
            destroy.index("g_proc_ent = NULL;"),
            destroy.index("mutex_unlock(&g_lifecycle_lock)"),
            destroy.index("proc_remove(entry)"),
        ]
        self.assertEqual(ordered, sorted(ordered))

    def test_proc_ops_do_not_claim_permanent_or_owner_semantics(self) -> None:
        ops = function_body(
            self.proc,
            "static const struct proc_ops g_nodrop_bpf_fops",
            "int proc_init(void)",
        )
        self.assertNotIn(".owner", ops)
        self.assertNotIn("PROC_ENTRY_PERMANENT", ops)

    def test_module_exit_unpublishes_control_before_runtime_teardown(self) -> None:
        exit_body = function_body(
            self.main,
            "static void nodrop_bpf_exit",
            "module_init(nodrop_bpf_init)",
        )
        ordered = [
            exit_body.index("proc_destroy()"),
            exit_body.index("kfunc_unregister()"),
            exit_body.index("runtime_stop_recording()"),
            exit_body.index("trace_stop()"),
            exit_body.index("runtime_disable()"),
            exit_body.index("loader_destory()"),
            exit_body.index("threadlet_destroy()"),
        ]
        self.assertEqual(ordered, sorted(ordered))

    def test_initialization_failures_roll_back_in_reverse_order(self) -> None:
        init_body = function_body(
            self.main,
            "static int nodrop_bpf_init",
            "static void nodrop_bpf_exit",
        )
        proc_failure = init_body[
            init_body.index("rc = proc_init();") : init_body.index("rc = kfunc_register();")
        ]
        self.assertLess(proc_failure.index("loader_destory()"), proc_failure.index("threadlet_destroy()"))

        kfunc_failure = init_body[init_body.index("rc = kfunc_register();") :]
        ordered = [
            kfunc_failure.index("proc_destroy()"),
            kfunc_failure.index("loader_destory()"),
            kfunc_failure.index("threadlet_destroy()"),
        ]
        self.assertEqual(ordered, sorted(ordered))


if __name__ == "__main__":
    unittest.main()
