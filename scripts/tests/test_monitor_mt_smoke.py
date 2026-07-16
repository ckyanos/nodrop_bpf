#!/usr/bin/env python3
"""Unit and static checks for the multi-thread monitor regression."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/tests"))

import check_monitor_mt_smoke as checker  # noqa: E402


def status(mode: str, threads: int, writes: int) -> dict[str, object]:
    total_threads = threads + 1
    event_count = threads * (writes + 1) + 1
    value: dict[str, object] = {
        "enabled": 1,
        "mode": 3,
        "target_pid": 0,
        "target_comm": "nodrop_monitor_",
        "active_threads": 0,
        "seen": event_count,
        "emitted": event_count,
        "ebpf_seen": event_count,
        "ebpf_emitted": event_count,
        "ebpf_dropped": 0,
        "threadlet_seen": event_count,
        "threadlet_emitted": event_count,
        "threadlet_dropped": 0,
        "threadlet_active_threads": 0,
        "dropped": 0,
        "dropped_ring_full": 0,
        "dropped_not_ready": 0,
        "skipped": 0,
        "filtered": 0,
        "attach_fail": 0,
        "kfunc_ready": 1,
        "threadlet_ready": 1,
        "nodrop_bpf_gate": 1,
        "last_error_code": 0,
        "invariant_violation": 0,
        "lua_enabled": int(mode == "lua"),
        "lua_state": "ready" if mode == "lua" else "disabled",
    }
    if mode == "lua":
        value.update(
            {
                "lua_status_available": 1,
                "lua_ready": 1,
                "lua_loads_ok": total_threads,
                "lua_load_errors": 0,
                "lua_init_errors": 0,
                "lua_events_seen": event_count,
                "lua_events_processed": event_count,
                "lua_runtime_errors": 0,
                "lua_unknown_fields": 0,
                "lua_results_emitted": total_threads * 2,
                "lua_result_errors": 0,
            }
        )
    return value


class MonitorMtSmokeTests(unittest.TestCase):
    def make_case(self, root: Path, mode: str = "lua") -> dict[str, Path]:
        rounds = 2
        writes = 3
        pkey_slots = 16
        worker_threads = checker.expected_worker_threads(rounds, pkey_slots)
        tids = tuple(range(101, 101 + worker_threads))
        target = root / "target.log"
        target_lines = [
            "ready pid=77 cpu_a=0 cpu_b=1 rounds=2 writes=3 "
            "pkey_slots=16 worker_threads=17"
        ]
        for round_number in range(1, rounds + 1):
            offset = (round_number - 1) * 2
            target_lines.append(
                f"round={round_number} tid_a={tids[offset]} cpu_a=0 "
                f"tid_b={tids[offset + 1]} cpu_b=1 writes=3"
            )
        for churn, tid in enumerate(tids[rounds * 2 :], 1):
            target_lines.append(
                f"churn={churn} tid={tid} cpu={0 if churn % 2 else 1} writes=3"
            )
        target_lines.append(
            "complete rounds=2 paired_worker_threads=4 "
            "churn_worker_threads=13 worker_threads=17 "
            "writes_per_thread=3 pkey_slots=16"
        )
        target.write_text("\n".join(target_lines) + "\n", encoding="utf-8")
        nodrop = root / "nodrop.log"
        event_count = worker_threads * (writes + 1) + 1
        nodrop.write_text(
            f"nodrop-final stats seen={event_count} emitted={event_count} dropped=0 "
            "dropped_ring_full=0 dropped_not_ready=0 skipped=0 "
            "skip_tail_call_miss=0 skip_filler_internal=0 filtered=0 "
            "drop_build_fail=0 drop_submit_enospc=0 "
            "drop_submit_not_ready=0 drop_output_full=0 attach_ok=0 "
            "attach_fail=0 active_threads=0\n",
            encoding="utf-8",
        )
        status_path = root / "status.json"
        status_path.write_text(
            json.dumps(status(mode, len(tids), writes)), encoding="utf-8"
        )
        buf_list = root / "buf.list"
        buf_paths = []
        for tid in tids:
            path = root / f"{tid}-100{tid}.buf"
            path.write_text(
                "".join(
                    f"{index} {tid} (0): write(fd=3, size=1, res=1, data=m)\n"
                    for index in range(writes)
                )
                + f"9 {tid} (0): exit(code=0)\n",
                encoding="utf-8",
            )
            buf_paths.append(path)
        buf_list.write_text(
            "".join(f"{path}\n" for path in buf_paths), encoding="utf-8"
        )
        main_buf = root / "77-10077.buf"
        main_buf.write_text("10 77 (0): exit_group(code=0)\n", encoding="utf-8")
        buf_paths.append(main_buf)
        buf_list.write_text(
            "".join(f"{path}\n" for path in buf_paths), encoding="utf-8"
        )
        analysis_list = root / "analysis.list"
        analysis_paths = []
        if mode == "lua":
            for tid in tids:
                path = root / f"{tid}-200{tid}.analysis.jsonl"
                base = {
                    "schema": "nodrop.lua.result/v2",
                    "policy": "syscall_count.lua",
                    "timestamp_ns": "1",
                    "capture_generation": "42",
                    "tgid": 77,
                    "process_start_ticks": "10",
                    "tid": tid,
                    "thread_start_us": f"200{tid}",
                }
                rows = [
                    {
                        **base,
                        "type": "syscall_summary",
                        "fields": {"total": writes + 1, "distinct": 2, "top_n": 10},
                    },
                    {
                        **base,
                        "type": "syscall_count",
                        "fields": {"rank": 1, "syscall": "write", "count": writes},
                    },
                ]
                path.write_text(
                    "".join(json.dumps(row) + "\n" for row in rows),
                    encoding="utf-8",
                )
                analysis_paths.append(path)
            main_path = root / "77-20077.analysis.jsonl"
            main_base = {
                "schema": "nodrop.lua.result/v2",
                "policy": "syscall_count.lua",
                "timestamp_ns": "1",
                "capture_generation": "42",
                "tgid": 77,
                "process_start_ticks": "10",
                "tid": 77,
                "thread_start_us": "20077",
            }
            main_rows = [
                {
                    **main_base,
                    "type": "syscall_summary",
                    "fields": {"total": 1, "distinct": 1, "top_n": 10},
                },
                {
                    **main_base,
                    "type": "syscall_count",
                    "fields": {
                        "rank": 1,
                        "syscall": "exit_group",
                        "count": 1,
                    },
                },
            ]
            main_path.write_text(
                "".join(json.dumps(row) + "\n" for row in main_rows),
                encoding="utf-8",
            )
            analysis_paths.append(main_path)
        analysis_list.write_text(
            "".join(f"{path}\n" for path in analysis_paths), encoding="utf-8"
        )
        initial_maps = root / "initial.maps"
        initial_maps.write_text(
            "00400000-00401000 r-xp 00000000 00:00 0 /tmp/target\n",
            encoding="utf-8",
        )
        post_maps = root / "post.maps"
        post_maps.write_text(initial_maps.read_text(encoding="utf-8"), encoding="utf-8")
        post_fds = root / "post.fds"
        post_fds.write_text("1\t/tmp/target.log\n", encoding="utf-8")
        post_status = root / "post.status"
        post_status.write_text(
            "Name:\ttarget\nState:\tT (stopped)\nThreads:\t1\n", encoding="utf-8"
        )
        return {
            "target": target,
            "nodrop": nodrop,
            "status": status_path,
            "buf_list": buf_list,
            "analysis_list": analysis_list,
            "initial_maps": initial_maps,
            "post_maps": post_maps,
            "post_fds": post_fds,
            "post_status": post_status,
        }

    def validate(self, paths: dict[str, Path], mode: str) -> None:
        checker.validate_case(
            mode=mode,
            rounds=2,
            writes=3,
            status_path=paths["status"],
            target_log=paths["target"],
            nodrop_log=paths["nodrop"],
            buf_list=paths["buf_list"],
            analysis_list=paths["analysis_list"],
            initial_maps=paths["initial_maps"],
            post_maps=paths["post_maps"],
            post_fds=paths["post_fds"],
            post_status=paths["post_status"],
            monitor_path="/build/monitor/monitor",
            target_comm="nodrop_monitor_",
            pkey_slots=16,
        )

    def test_valid_lua_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.validate(self.make_case(Path(directory)), "lua")

    def test_valid_raw_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.validate(self.make_case(Path(directory), "raw"), "raw")

    def test_rejects_unsettled_and_nonconserved_raw_counters(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = self.make_case(root, "raw")
            current = json.loads(paths["status"].read_text(encoding="utf-8"))
            current["active_threads"] = 1
            paths["status"].write_text(json.dumps(current), encoding="utf-8")
            with self.assertRaisesRegex(checker.ValidationError, "settled active_threads"):
                self.validate(paths, "raw")

            paths = self.make_case(root, "raw")
            current = json.loads(paths["status"].read_text(encoding="utf-8"))
            current.update(
                {
                    "seen": 101,
                    "emitted": 99,
                    "threadlet_seen": 101,
                    "threadlet_emitted": 99,
                }
            )
            paths["status"].write_text(json.dumps(current), encoding="utf-8")
            with self.assertRaisesRegex(
                checker.ValidationError, r"runtime=\(101, 99, 0\)"
            ):
                self.validate(paths, "raw")

            paths = self.make_case(root, "raw")
            current = json.loads(paths["status"].read_text(encoding="utf-8"))
            current["threadlet_seen"] += 1
            paths["status"].write_text(json.dumps(current), encoding="utf-8")
            with self.assertRaisesRegex(
                checker.ValidationError, "runtime/eBPF/threadlet counters"
            ):
                self.validate(paths, "raw")

    def test_rejects_settled_ebpf_lua_and_final_log_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = self.make_case(root, "lua")
            current = json.loads(paths["status"].read_text(encoding="utf-8"))
            current["ebpf_seen"] += 1
            paths["status"].write_text(json.dumps(current), encoding="utf-8")
            with self.assertRaisesRegex(
                checker.ValidationError, "runtime/eBPF/threadlet counters"
            ):
                self.validate(paths, "lua")

            paths = self.make_case(root, "lua")
            current = json.loads(paths["status"].read_text(encoding="utf-8"))
            current["lua_events_seen"] -= 1
            current["lua_events_processed"] -= 1
            paths["status"].write_text(json.dumps(current), encoding="utf-8")
            with self.assertRaisesRegex(
                checker.ValidationError, "threadlet/Lua counters"
            ):
                self.validate(paths, "lua")

            paths = self.make_case(root, "raw")
            paths["nodrop"].write_text(
                paths["nodrop"].read_text(encoding="utf-8").replace(
                    "seen=69 emitted=69", "seen=68 emitted=68"
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                checker.ValidationError, "status/final collector counters"
            ):
                self.validate(paths, "raw")

    def test_rejects_same_cpu_workers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = self.make_case(Path(directory))
            text = paths["target"].read_text(encoding="utf-8")
            paths["target"].write_text(
                text.replace("cpu_b=1", "cpu_b=0"), encoding="utf-8"
            )
            with self.assertRaisesRegex(checker.ValidationError, "same CPU"):
                self.validate(paths, "lua")

    def test_rejects_missing_worker_buf(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = self.make_case(Path(directory))
            listed = paths["buf_list"].read_text(encoding="utf-8").splitlines()
            paths["buf_list"].write_text(
                "\n".join(listed[:-1]) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(checker.ValidationError, "TIDs do not match"):
                self.validate(paths, "lua")

    def test_rejects_lua_allocation_failure_marker(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = self.make_case(Path(directory))
            paths["target"].write_text(
                paths["target"].read_text(encoding="utf-8")
                + "[lua] cannot allocate policy state\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.ValidationError, "policy state"):
                self.validate(paths, "lua")

    def test_rejects_monitor_and_buffer_vma_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = self.make_case(Path(directory))
            paths["post_maps"].write_text(
                paths["post_maps"].read_text(encoding="utf-8")
                + "70000000-70001000 r-xp 00000000 00:00 0 /build/monitor/monitor\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.ValidationError, "monitor image VMA"):
                self.validate(paths, "lua")

            paths = self.make_case(Path(directory))
            paths["post_maps"].write_text(
                paths["post_maps"].read_text(encoding="utf-8")
                + "71000000-71001000 rw-s 00000000 00:00 0 /proc/nodrop\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.ValidationError, "data-plane VMA"):
                self.validate(paths, "lua")

    def test_rejects_monitor_proc_fd_leak(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = self.make_case(Path(directory))
            leaked_fds = "".join(
                f"{fd}\t/proc/nodrop\n" for fd in range(4, 21)
            )
            self.assertEqual(leaked_fds.count("/proc/nodrop"), 17)
            paths["post_fds"].write_text(
                leaked_fds,
                encoding="utf-8",
            )
            with self.assertRaisesRegex(checker.ValidationError, "data-plane fd"):
                self.validate(paths, "lua")

    def test_monitor_proc_recording_ioctls_are_rejected(self) -> None:
        source = (ROOT / "kmodule/nodrop_bpf/threadlet.c").read_text(
            encoding="utf-8"
        )
        start = source.index("static long nod_bpf_proc_ioctl")
        end = source.index("static int nod_bpf_proc_mmap", start)
        ioctl_body = source[start:end]
        cases = re.search(
            r"case NOD_IOCTL_START_RECORDING:\s*"
            r"case NOD_IOCTL_STOP_RECORDING:\s*(.*?)"
            r"case NOD_IOCTL_RESTORE_SECURITY:",
            ioctl_body,
            re.DOTALL,
        )

        self.assertIsNotNone(cases, "recording ioctl cases must remain paired")
        recording_body = cases.group(1)
        self.assertIn("ret = -EOPNOTSUPP;", recording_body)
        self.assertNotIn("threadlet_start(", ioctl_body)
        self.assertNotIn("threadlet_stop(", ioctl_body)

    def test_monitor_fd_binding_and_close_order_are_identity_safe(self) -> None:
        source = (ROOT / "kmodule/nodrop_bpf/threadlet.c").read_text(
            encoding="utf-8"
        )

        bind_start = source.index("static int nod_bpf_bind_monitor_fd")
        bind_end = source.index("static int nod_bpf_reap_monitor_ioctl", bind_start)
        bind_body = source[bind_start:bind_end]
        bind_order = [
            bind_body.index("p->stack_info_addr"),
            bind_body.index("get_user(fd, &user_stack->ioctl_fd)"),
            bind_body.index("spin_lock(&files->file_lock)"),
            bind_body.index("files_lookup_fd_locked"),
            bind_body.index("if(found != file)"),
            bind_body.index("get_file(file)"),
            bind_body.index("p->active_ioctl_file = file;"),
            bind_body.index("p->ioctl_fd = fd;"),
            bind_body.index("spin_unlock(&files->file_lock)"),
        ]
        self.assertEqual(bind_order, sorted(bind_order))

        reap_start = bind_end
        reap_end = source.index("static int nod_bpf_close_exact_fd", reap_start)
        reap_body = source[reap_start:reap_end]
        self.assertLess(
            reap_body.index("p->active_ioctl_file = NULL;"),
            reap_body.index("nod_bpf_close_exact_fd(fd, expected, &closed)"),
        )
        self.assertLess(
            reap_body.index("nod_bpf_close_exact_fd(fd, expected, &closed)"),
            reap_body.rindex("fput(expected)"),
        )

        exact_start = reap_end
        exact_end = source.index("static int nod_bpf_validate_output_store", exact_start)
        exact_body = source[exact_start:exact_end]
        exact_order = [
            exact_body.index("spin_lock(&files->file_lock)"),
            exact_body.index("files_fdtable(files)"),
            exact_body.index("if(file != expected)"),
            exact_body.index("rcu_assign_pointer(fdt->fd[fd], NULL)"),
            exact_body.index("__clear_bit(fd, fdt->close_on_exec)"),
            exact_body.rindex("spin_unlock(&files->file_lock)"),
            exact_body.index("filp_close(file, files)"),
        ]
        self.assertEqual(exact_order, sorted(exact_order))

        ioctl_start = source.index("static long nod_bpf_proc_ioctl")
        ioctl_end = source.index("static int nod_bpf_proc_mmap", ioctl_start)
        ioctl_body = source[ioctl_start:ioctl_end]
        policy_start = ioctl_body.index("case NOD_IOCTL_NODROP_BPF_POLICY_QUERY:")
        policy_end = ioctl_body.index("case NOD_IOCTL_START_RECORDING:", policy_start)
        policy_case = ioctl_body[policy_start:policy_end]
        self.assertLess(
            policy_case.index("nod_bpf_bind_monitor_fd(p, filp)"),
            policy_case.index("runtime_query_policy(&policy)"),
        )

        restore_start = ioctl_body.index("case NOD_IOCTL_RESTORE_CONTEXT:")
        restore_end = ioctl_body.index("default:", restore_start)
        restore_case = ioctl_body[restore_start:restore_end]
        self.assertIn("p->active_ioctl_file != filp", restore_case)
        self.assertIn("stack.ioctl_fd != p->ioctl_fd", restore_case)
        self.assertIn("nod_bpf_fd_matches_file(current->files", restore_case)
        normal_order = [
            restore_case.rindex('nod_bpf_reap_monitor_files(p, "restore", true)'),
            restore_case.index("nod_restore_security(p)"),
            restore_case.index("nod_restore_context(p, current_pt_regs())"),
        ]
        self.assertEqual(normal_order, sorted(normal_order))

        exit_start = source.index("int threadlet_force_exit_flush_current")
        exit_end = source.index("static void nod_bpf_monitor_task_work", exit_start)
        exit_body = source[exit_start:exit_end]
        in_start = exit_body.index("if(p->status == NOD_IN) {")
        in_end = exit_body.index("if(!READ_ONCE(g_recording)", in_start)
        in_branch = exit_body[in_start:in_end]
        exact_close = in_branch.index(
            'nod_bpf_reap_monitor_files(p, "exit-family", true)'
        )
        exit_order = [
            exact_close,
            in_branch.index("nod_restore_security(p)"),
            in_branch.index("goto out;"),
        ]
        self.assertEqual(exit_order, sorted(exit_order))

    def test_exit_hook_symbol_lookup_uses_fresh_local_kprobe(self) -> None:
        source = (ROOT / "kmodule/nodrop_bpf/exit_hook.c").read_text(
            encoding="utf-8"
        )
        start = source.index("static unsigned long nod_exit_lookup_name")
        end = source.index("static __always_inline bool nod_exit_is_exit_nr", start)
        lookup_body = source[start:end]
        local_probe = re.search(
            r"struct kprobe (?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*\{\s*"
            r"\.symbol_name\s*=\s*\"kallsyms_lookup_name\"\s*,?\s*\};",
            lookup_body,
            re.DOTALL,
        )

        self.assertNotRegex(
            source, r"static\s+struct\s+kprobe\s+g_kp_lookup\b"
        )
        self.assertIsNotNone(local_probe, "lookup helper must use a fresh local kprobe")
        probe_name = local_probe.group("name")
        self.assertIn(f"register_kprobe(&{probe_name})", lookup_body)
        self.assertIn(f"unregister_kprobe(&{probe_name})", lookup_body)
        self.assertIn(f"{probe_name}.addr", lookup_body)
        self.assertIn('nod_exit_lookup_name("do_exit")', source)
        self.assertIn('nod_exit_lookup_name("x64_sys_call")', source)

    def test_ftrace_ops_preserve_initialized_state_and_check_cleanup(self) -> None:
        source = (ROOT / "kmodule/nodrop_bpf/exit_hook.c").read_text(
            encoding="utf-8"
        )

        self.assertNotRegex(
            source,
            r"memset\s*\(\s*&g_(?:do_)?exit_ftrace_ops\b",
            "an initialized ftrace_ops must never be zeroed for reuse",
        )
        for ops_name, callback in (
            ("g_exit_ftrace_ops", "nod_x64_sys_call_exit_thunk"),
            ("g_do_exit_ftrace_ops", "nod_do_exit_restore_thunk"),
        ):
            initializer = re.search(
                rf"static struct ftrace_ops {ops_name}\s*=\s*\{{(?P<body>.*?)\n\}};",
                source,
                re.DOTALL,
            )
            self.assertIsNotNone(initializer)
            self.assertIn(f".func = {callback}", initializer.group("body"))
            self.assertIn(".flags =", initializer.group("body"))
            if ops_name == "g_do_exit_ftrace_ops":
                for flag in (
                    "FTRACE_OPS_FL_SAVE_REGS",
                    "FTRACE_OPS_FL_RECURSION",
                    "FTRACE_OPS_FL_IPMODIFY",
                ):
                    self.assertIn(flag, initializer.group("body"))

        thunk_start = source.index(
            "static void notrace nod_do_exit_restore_thunk(",
            source.index("static __always_inline bool nod_exit_is_exit_nr"),
        )
        thunk_end = source.index("static __noreturn void notrace nod_do_exit_hook", thunk_start)
        thunk = source[thunk_start:thunk_end]
        self.assertIn("within_module(parent_ip, THIS_MODULE)", thunk)
        self.assertIn("nod_exit_ftrace_set_ip(fregs", thunk)
        self.assertNotIn("threadlet_prepare_do_exit_current()", thunk)
        self.assertNotIn("filp_close", thunk)
        self.assertNotIn("fput(", thunk)
        hook_end = source.index("static int nod_do_exit_restore_start", thunk_end)
        hook = source[thunk_end:hook_end]
        self.assertIn("threadlet_prepare_do_exit_current()", hook)
        self.assertIn("old_do_exit(code)", hook)

        do_stop_start = source.index("static int nod_do_exit_restore_stop(void)\n{")
        do_stop_end = source.index(
            "static long notrace nod_x64_sys_call_exit_hook", do_stop_start
        )
        do_stop = source[do_stop_start:do_stop_end]
        do_order = [
            do_stop.index("unregister_ftrace_function(&g_do_exit_ftrace_ops)"),
            do_stop.index("g_do_exit_ftrace_hooked = false"),
            do_stop.index("synchronize_rcu_tasks_rude()"),
            do_stop.index("rc = ftrace_set_filter_ip(&g_do_exit_ftrace_ops"),
            do_stop.index("g_do_exit_ftrace_filtered = false"),
            do_stop.index("g_old_do_exit = NULL"),
            do_stop.index("g_do_exit_addr = 0"),
        ]
        self.assertEqual(do_order, sorted(do_order))
        self.assertIn("if(rc != 0)", do_stop)

        x64_stop_start = source.index("static int nod_x64_sys_call_exit_stop(void)")
        x64_stop_end = source.index("int exit_hook_start(void)", x64_stop_start)
        x64_stop = source[x64_stop_start:x64_stop_end]
        x64_order = [
            x64_stop.index("unregister_ftrace_function(&g_exit_ftrace_ops)"),
            x64_stop.index("g_exit_ftrace_hooked = false"),
            x64_stop.index("rc = ftrace_set_filter_ip(&g_exit_ftrace_ops"),
            x64_stop.index("g_exit_ftrace_filtered = false"),
            x64_stop.index("g_x64_sys_call_addr = 0"),
        ]
        self.assertEqual(x64_order, sorted(x64_order))
        self.assertIn("if(rc != 0)", x64_stop)

        stop_start = source.index("int exit_hook_stop(void)")
        stop = source[stop_start:]
        self.assertLess(
            stop.index("rc = nod_x64_sys_call_exit_stop()"),
            stop.index("rc = nod_do_exit_restore_stop()"),
        )
        self.assertIn("first_rc", stop)

        start = source[source.index("int exit_hook_start(void)") : stop_start]
        self.assertGreaterEqual(start.count("cleanup_rc = exit_hook_stop()"), 3)
        self.assertGreaterEqual(start.count("return cleanup_rc"), 3)

    def test_syscall_armed_map_cannot_silently_evict_markers(self) -> None:
        maps = (ROOT / "kmodule/bpf/maps.h").read_text(encoding="utf-8")
        bpf = (ROOT / "kmodule/bpf/nodrop.bpf.c").read_text(encoding="utf-8")

        map_end = maps.index("} nodrop_bpf_armed_tids SEC(\".maps\");")
        map_start = maps.rfind("struct {", 0, map_end)
        armed_map = maps[map_start:map_end]
        self.assertIn("BPF_MAP_TYPE_HASH", armed_map)
        self.assertNotIn("BPF_MAP_TYPE_LRU_HASH", armed_map)
        self.assertIn("__uint(max_entries, 16384)", armed_map)

        enter_start = bpf.index("int BPF_PROG(handle_sys_enter")
        enter_end = bpf.index('SEC("tp_btf/sys_exit")', enter_start)
        enter = bpf[enter_start:enter_end]
        failure_start = enter.index(
            "if(bpf_map_update_elem(&nodrop_bpf_armed_tids"
        )
        failure_end = enter.index("args->unused", failure_start)
        failure = enter[failure_start:failure_end]
        self.assertIn("!= 0", failure)
        self.assertIn("nod_bpf_count_seen()", failure)
        self.assertIn("nod_bpf_count_dropped_not_ready()", failure)
        self.assertIn("return 0", failure)
        self.assertIn(
            "if(!nod_bpf_event_is_enter_only(dispatch.event_type))", enter
        )
        self.assertLess(
            enter.index("nod_bpf_lookup_syscall_dispatch"),
            enter.index("nod_bpf_event_is_enter_only(dispatch.event_type)"),
        )
        helper_start = bpf.index(
            "static __always_inline bool nod_bpf_event_is_enter_only"
        )
        helper_end = bpf.index(
            "static __always_inline void nod_bpf_emit_autofill_exit_and_cleanup",
            helper_start,
        )
        helper = bpf[helper_start:helper_end]
        self.assertIn("NODE_SYSCALL_EXIT", helper)
        self.assertIn("NODE_SYSCALL_EXIT_GROUP", helper)

    def test_exit_family_uses_identity_bound_kernel_fd_close(self) -> None:
        source = (ROOT / "kmodule/nodrop_bpf/threadlet.c").read_text(
            encoding="utf-8"
        )
        bind_start = source.index("static int nod_bpf_bind_monitor_fd")
        bind_end = source.index("static int nod_bpf_reap_monitor_ioctl", bind_start)
        bind_body = source[bind_start:bind_end]
        exit_start = source.index("int threadlet_force_exit_flush_current")
        exit_end = source.index("static void nod_bpf_monitor_task_work", exit_start)
        exit_body = source[exit_start:exit_end]
        ioctl_start = source.index("static long nod_bpf_proc_ioctl")
        ioctl_end = source.index("static int nod_bpf_proc_mmap", ioctl_start)
        ioctl_body = source[ioctl_start:ioctl_end]
        startup = (ROOT / "monitor/src/startup.c").read_text(encoding="utf-8")

        self.assertIn("get_user(fd, &user_stack->ioctl_fd)", bind_body)
        self.assertIn("spin_lock(&files->file_lock)", bind_body)
        self.assertIn("found = files_lookup_fd_locked", bind_body)
        self.assertIn("if(found != file)", bind_body)
        self.assertIn("get_file(file)", bind_body)
        self.assertIn("p->active_ioctl_file = file;", bind_body)
        self.assertIn("p->ioctl_fd = fd;", bind_body)
        self.assertIn("nod_bpf_bind_monitor_fd(p, filp)", ioctl_body)
        close_at = exit_body.index(
            'nod_bpf_reap_monitor_files(p, "exit-family", true)'
        )
        restore_at = exit_body.index("nod_restore_security(p)")
        self.assertLess(close_at, restore_at)
        self.assertNotIn("syscall(SYS_close", startup)

    def test_monitor_internal_syscalls_are_excluded_before_bpf_accounting(self) -> None:
        threadlet = (ROOT / "kmodule/nodrop_bpf/threadlet.c").read_text(
            encoding="utf-8"
        )
        kfunc = (ROOT / "kmodule/nodrop_bpf/kfunc.c").read_text(
            encoding="utf-8"
        )
        kfunc_header = (ROOT / "kmodule/bpf/nodrop_bpf_kfunc.h").read_text(
            encoding="utf-8"
        )
        helpers = (ROOT / "kmodule/bpf/filler_helpers.h").read_text(
            encoding="utf-8"
        )
        bpf_helpers = (ROOT / "kmodule/bpf/helpers.h").read_text(
            encoding="utf-8"
        )
        bpf = (ROOT / "kmodule/bpf/nodrop.bpf.c").read_text(encoding="utf-8")
        selfcheck = (
            ROOT / "scripts/tests/nodrop_bpf_kfunc_selfcheck.sh"
        ).read_text(encoding="utf-8")

        query_start = threadlet.index("bool threadlet_current_is_monitor_internal")
        query_end = threadlet.index("int threadlet_event_begin", query_start)
        query = threadlet[query_start:query_end]
        self.assertIn("spin_lock_irqsave(&g_proc_table_lock", query)
        for state in ("NOD_IN", "NOD_RESTORE_CONTEXT", "NOD_RESTORE_SECURITY"):
            self.assertIn(state, query)
        self.assertIn("spin_unlock_irqrestore(&g_proc_table_lock", query)

        self.assertIn("BTF_ID_FLAGS(func, nod_bpf_monitor_internal)", kfunc)
        self.assertIn("__bpf_kfunc int nod_bpf_monitor_internal(void)", kfunc)
        self.assertIn("threadlet_current_is_monitor_internal() ? 1 : 0", kfunc)
        self.assertIn(
            "extern int nod_bpf_monitor_internal(void) __ksym __weak;",
            kfunc_header,
        )
        btf_loop_start = selfcheck.index("for fn in ")
        btf_loop_end = selfcheck.index("; do", btf_loop_start)
        self.assertIn(
            "nod_bpf_monitor_internal",
            selfcheck[btf_loop_start:btf_loop_end],
        )
        self.assertIn("bpftool -B /sys/kernel/btf/vmlinux", selfcheck)
        self.assertIn("nod_bpf_current_is_monitor_internal", helpers)
        self.assertIn(
            "nod_bpf_monitor_internal && nod_bpf_monitor_internal() != 0",
            helpers,
        )
        cleanup_start = bpf_helpers.index(
            "static __always_inline void nod_bpf_cleanup_current_tid_state"
        )
        cleanup_end = bpf_helpers.index(
            "static __always_inline bool nod_bpf_should_trace_current_stable",
            cleanup_start,
        )
        self.assertIn(
            "bpf_map_delete_elem(&nodrop_bpf_armed_tids, &tid)",
            bpf_helpers[cleanup_start:cleanup_end],
        )

        enter_start = bpf.index("int BPF_PROG(handle_sys_enter")
        enter_end = bpf.index('SEC("tp_btf/sys_exit")', enter_start)
        enter = bpf[enter_start:enter_end]
        critical_start = bpf.index(
            "static __always_inline volatile uint32_t *nod_bpf_enter_critical_acquire"
        )
        critical_end = bpf.index(
            "static __always_inline void nod_bpf_enter_critical_release",
            critical_start,
        )
        critical = bpf[critical_start:critical_end]
        exit_start = enter_end
        exit_end = bpf.index("char LICENSE[]", exit_start)
        exit_body = bpf[exit_start:exit_end]
        first_admission = critical.index("*admission != NOD_BPF_ADMISSION_OPEN")
        critical_increment = critical.index("*critical += 1")
        second_admission = critical.index(
            "*admission != NOD_BPF_ADMISSION_OPEN", first_admission + 1
        )
        self.assertLess(first_admission, critical_increment)
        self.assertLess(critical_increment, second_admission)
        self.assertIn("*critical -= 1", critical[second_admission:])
        enter_order = [
            enter.index("nod_bpf_should_trace_current_stable"),
            enter.index("nod_bpf_current_is_monitor_internal"),
            enter.index("nod_bpf_should_trace_current_uid"),
            enter.index("nod_bpf_enter_critical_acquire"),
            enter.index("bpf_map_delete_elem(&nodrop_bpf_armed_tids"),
            enter.index("sys_enter_args_scratch"),
            enter.index("nod_bpf_lookup_syscall_dispatch"),
            enter.index("bpf_map_update_elem(&nodrop_bpf_armed_tids"),
            enter.index("nod_bpf_enter_critical_release"),
            enter.index("bpf_tail_call"),
        ]
        self.assertEqual(enter_order, sorted(enter_order))
        self.assertEqual(enter.count("nod_bpf_current_is_monitor_internal"), 1)
        arm_failure_start = enter.index(
            "if(bpf_map_update_elem(&nodrop_bpf_armed_tids"
        )
        arm_failure_end = enter.index("args->unused", arm_failure_start)
        arm_failure = enter[arm_failure_start:arm_failure_end]
        self.assertIn("nod_bpf_count_seen()", arm_failure)
        self.assertIn("nod_bpf_count_dropped_not_ready()", arm_failure)

        submit_start = threadlet.index("int threadlet_submit_raw")
        submit_end = threadlet.index(
            "bool threadlet_current_is_monitor_internal", submit_start
        )
        submit = threadlet[submit_start:submit_end]
        internal_start = submit.index("if(p && (p->status == NOD_IN")
        internal_end = submit.index("runtime_note_seen()", internal_start)
        internal_guard = submit[internal_start:internal_end]
        self.assertLess(
            submit.index("p = nod_bpf_find_proc_info"),
            internal_start,
        )
        self.assertIn("return -EAGAIN;", internal_guard)
        self.assertNotIn("return 0;", internal_guard)
        self.assertLess(internal_start, submit.index("runtime_note_seen()"))
        self.assertLess(
            submit.index("runtime_note_seen()"),
            submit.index("p = nod_bpf_get_or_create_current()"),
        )

        exit_order = [
            exit_body.index("bpf_map_lookup_elem(&nodrop_bpf_armed_tids"),
            exit_body.index("bpf_map_delete_elem(&nodrop_bpf_armed_tids"),
            exit_body.index("sys_exit_args_scratch"),
            exit_body.index("bpf_tail_call"),
        ]
        self.assertEqual(exit_order, sorted(exit_order))
        self.assertNotIn("nod_bpf_current_is_monitor_internal", exit_body)

    def test_static_vm_only_wiring_contract(self) -> None:
        source = (ROOT / "scripts/tests/nodrop_monitor_mt_target.c").read_text(
            encoding="utf-8"
        )
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        runner = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        smoke = (ROOT / "scripts/dev/monitor-mt-smoke.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("pthread_setaffinity_np", source)
        self.assertIn("pthread_barrier_wait", source)
        self.assertIn("NODROP_PKEY_SLOTS", source)
        self.assertGreaterEqual(source.count("raise(SIGSTOP)"), 2)
        self.assertIn("monitor-mt-smoke:", makefile)
        self.assertIn("guest-monitor-mt-smoke:", makefile)
        self.assertIn("monitor-mt-smoke", runner)
        self.assertIn('MONITOR_PROC_PATH="/proc/nodrop"', smoke)
        self.assertIn('CONTROL_PROC_PATH="/proc/nodrop_bpf"', smoke)
        self.assertIn('--comm "${target_comm}"', smoke)
        self.assertNotIn('--pid "${target_pid}"', smoke)
        settle_start = smoke.index("wait_settled_status()\n{")
        settle_end = smoke.index("\ncopy_case_artifacts()", settle_start)
        settle = smoke[settle_start:settle_end]
        self.assertIn("--status-only --settled", settle)
        self.assertIn('cmp -s "${previous}" "${candidate}"', settle)

        run_start = smoke.index("run_case()\n{")
        run_end = smoke.index('\nif [[ "$(id -u)"', run_start)
        run_case = smoke[run_start:run_end]
        target_exit = run_case.index('wait "${target_pid}"')
        settled_status = run_case.index('wait_settled_status "${mode}"')
        collector_stop = run_case.index(
            'kill -TERM "${nodrop_child_pid}"', settled_status
        )
        self.assertLess(target_exit, settled_status)
        self.assertLess(settled_status, collector_stop)
        self.assertNotIn('"${CTL_BIN}" stop', run_case)
        self.assertIn('nodrop_child_pid="$(wait_timeout_child "${nodrop_pid}")"', run_case)


if __name__ == "__main__":
    unittest.main()
