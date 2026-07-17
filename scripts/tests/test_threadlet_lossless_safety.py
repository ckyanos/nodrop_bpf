#!/usr/bin/env python3
"""Static safety contracts for the same-thread NoDrop data plane."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[2]
THREADLET = ROOT / "kmodule/nodrop_bpf/threadlet.c"
PROCINFO = ROOT / "kmodule/nodrop_bpf/procinfo.h"
EVENTS = ROOT / "include/events.h"
LOADER = ROOT / "kmodule/nodrop_bpf/loader.c"
STARTUP = ROOT / "monitor/src/startup.c"
MONITOR_MAIN = ROOT / "monitor/src/main.c"
PRIVIL = ROOT / "kmodule/nodrop_bpf/privil.c"
PROC = ROOT / "kmodule/nodrop_bpf/proc.c"
KERNEL_RUNTIME = ROOT / "kmodule/nodrop_bpf/runtime.c"
TRACE = ROOT / "kmodule/nodrop_bpf/trace.c"
MAPS = ROOT / "kmodule/bpf/maps.h"
BPF = ROOT / "kmodule/bpf/nodrop.bpf.c"
RUNTIME = ROOT / "user/nodrop_runtime.c"
USER = ROOT / "user/nodrop.c"
CTL = ROOT / "scripts/ctrl/nodrop_bpf_ctl.c"
BUILD_DIR = Path(os.environ.get("BUILD_DIR", "build"))
if not BUILD_DIR.is_absolute():
    BUILD_DIR = ROOT / BUILD_DIR
KMODULE_BUILD_ARTIFACT = BUILD_DIR / "lkm_kmodule/src/nodrop_bpf.ko"
KMODULE_ARTIFACT = BUILD_DIR / "nodrop_bpf.ko"
REQUIRE_BUILT_KMODULE_ARTIFACT = (
    os.environ.get("NODROP_REQUIRE_BUILT_KMODULE_ARTIFACT") == "1"
)


def function_body(source: str, start: str, end: str) -> str:
    begin = source.index(start)
    finish = source.index(end, begin)
    return source[begin:finish]


class ThreadletLosslessSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.threadlet = THREADLET.read_text(encoding="utf-8")
        cls.procinfo = PROCINFO.read_text(encoding="utf-8")
        cls.events = EVENTS.read_text(encoding="utf-8")
        cls.loader = LOADER.read_text(encoding="utf-8")
        cls.startup = STARTUP.read_text(encoding="utf-8")
        cls.monitor_main = MONITOR_MAIN.read_text(encoding="utf-8")
        cls.privil = PRIVIL.read_text(encoding="utf-8")
        cls.proc = PROC.read_text(encoding="utf-8")
        cls.kernel_runtime = KERNEL_RUNTIME.read_text(encoding="utf-8")
        cls.trace = TRACE.read_text(encoding="utf-8")
        cls.maps = MAPS.read_text(encoding="utf-8")
        cls.bpf = BPF.read_text(encoding="utf-8")
        cls.runtime = RUNTIME.read_text(encoding="utf-8")
        cls.user = USER.read_text(encoding="utf-8")
        cls.ctl = CTL.read_text(encoding="utf-8")

    def test_kernel_owns_producer_cursor_and_generation(self) -> None:
        nod_buffer = function_body(
            self.events, "struct nod_buffer {", "};\n#endif //__KERNEL__"
        )
        for field in (
            "uint64_t producer_nevents;",
            "uint32_t producer_tail;",
            "uint64_t capture_generation;",
        ):
            self.assertIn(field, nod_buffer)

        submit = function_body(
            self.threadlet,
            "int threadlet_submit_raw",
            "bool threadlet_current_is_monitor_internal",
        )
        self.assertIn("tail = buffer->producer_tail;", submit)
        self.assertIn("BUFFER_SIZE - tail", submit)
        self.assertNotIn("info->tail", submit)
        self.assertNotIn("buffer.info->tail", submit)
        self.assertIn("tail > BUFFER_SIZE", submit)

        query = function_body(
            self.threadlet,
            "void threadlet_query_lua_status",
            "int threadlet_prepare_current",
        )
        self.assertIn("p->buffer.capture_generation", query)
        self.assertNotIn("buffer.info->capture_generation) != generation", query)

    def test_handoff_page_is_snapshot_only_and_raw_mapping_cannot_gain_write(self) -> None:
        publish = function_body(
            self.threadlet,
            "static int nod_bpf_publish_handoff(struct nod_proc_info *p)\n{",
            "static void nod_bpf_complete_handoff(struct nod_proc_info *p)\n{",
        )
        self.assertIn("buffer->producer_nevents", publish)
        self.assertIn("buffer->producer_tail", publish)
        self.assertIn("WRITE_ONCE(buffer->info->tail, tail)", publish)

        mmap_body = function_body(
            self.threadlet,
            "static int nod_bpf_proc_mmap",
            "static int nod_bpf_proc_release",
        )
        self.assertIn("vm_flags_clear(vma, VM_MAYWRITE)", mmap_body)
        self.assertIn("vm_flags_clear(vma, VM_MAYEXEC)", mmap_body)
        self.assertIn("p->active_ioctl_file != filp", mmap_body)
        self.assertLess(
            mmap_body.index("p->active_ioctl_file != filp"),
            mmap_body.index("remap_vmalloc_range"),
        )

    def test_monitor_output_ack_is_checked_before_every_handoff_clear(self) -> None:
        acknowledgement = function_body(
            self.threadlet,
            "static void nod_bpf_note_handoff_result(struct nod_proc_info *p)\n{",
            "static void nod_bpf_complete_handoff(struct nod_proc_info *p)\n{",
        )
        self.assertIn("READ_ONCE(p->buffer.info->tail)", acknowledgement)
        self.assertIn("READ_ONCE(p->buffer.info->nevents)", acknowledgement)
        self.assertIn("runtime_set_last_error(-EIO)", acknowledgement)
        self.assertIn("runtime_set_invariant_violation(true)", acknowledgement)
        self.assertEqual(
            self.threadlet.count("nod_bpf_note_handoff_result(p);"), 4
        )

        monitor = function_body(
            self.monitor_main,
            "int nod_monitor_main",
            "\n}\n",
        )
        for marker in ("fflush(file)", "ferror(file)", "fclose(file)"):
            self.assertIn(marker, monitor)
        self.assertIn("if(output_error != 0)", monitor)
        self.assertLess(
            monitor.index("if(output_error != 0)"),
            monitor.index("buffer_info->nevents = buffer_info->tail = 0"),
        )

    def test_watermark_queues_noalloc_task_work_and_never_overwrites_overflow(self) -> None:
        submit = function_body(
            self.threadlet,
            "int threadlet_submit_raw",
            "bool threadlet_current_is_monitor_internal",
        )
        self.assertIn("nod_bpf_queue_monitor_work(p)", submit)
        self.assertLess(
            submit.index("nod_bpf_queue_monitor_work(p)"),
            submit.index("runtime_note_emitted()"),
        )
        self.assertIn("runtime_note_dropped_ring_full()", submit)
        self.assertIn("runtime_set_invariant_violation(true)", submit)
        self.assertNotIn("dst = (struct nod_event_hdr *)buffer->overflow.addr", submit)

        queue = function_body(
            self.threadlet,
            "static int nod_bpf_queue_monitor_work",
            "int threadlet_submit_raw",
        )
        self.assertIn("TWA_RESUME | TWAF_NO_ALLOC", queue)
        self.assertIn("refcount_inc_not_zero(&p->refs)", queue)
        self.assertIn("p->monitor_work_ref_held = true", queue)

    def test_builder_and_stop_have_an_inflight_drain_barrier(self) -> None:
        begin = function_body(
            self.threadlet,
            "int threadlet_event_begin",
            "int threadlet_event_append_param",
        )
        self.assertIn("atomic_inc(&g_inflight_builders)", begin)
        self.assertIn("builder->inflight_held = true", begin)

        commit = function_body(
            self.threadlet,
            "int threadlet_event_commit",
            "int threadlet_event_abort",
        )
        abort = function_body(
            self.threadlet,
            "int threadlet_event_abort",
            "int threadlet_flush_current",
        )
        self.assertIn("nod_bpf_builder_finish(builder)", commit)
        self.assertIn("nod_bpf_builder_finish(builder)", abort)
        self.assertNotIn("memset(builder", commit)
        self.assertNotIn("memset(builder", abort)

        finish = function_body(
            self.threadlet,
            "static void nod_bpf_builder_finish",
            "static int threadlet_builder_append",
        )
        finish_order = [
            finish.index("inflight_held = builder->inflight_held"),
            finish.index("memset(builder, 0, sizeof(*builder))"),
            finish.index("atomic_dec_and_test(&g_inflight_builders)"),
            finish.index("wake_up_all(&g_drain_waitq)"),
        ]
        self.assertEqual(finish_order, sorted(finish_order))
        after_decrement = finish[
            finish.index("atomic_dec_and_test(&g_inflight_builders)") :
        ]
        self.assertNotIn("builder->", after_decrement)
        self.assertNotIn("memset(builder", after_decrement)

        stop = function_body(
            self.threadlet,
            "static int nod_bpf_stop(bool drain_timeout_is_progress)",
            "int threadlet_stop(void)",
        )
        order = [
            stop.index("tracepoint_synchronize_unregister()"),
            stop.index("WRITE_ONCE(g_recording, false)"),
            stop.index("atomic_read(&g_inflight_builders) == 0"),
            stop.index("nod_proc_traverse(__proc_queue_stop_flush)"),
            stop.index("nod_bpf_drain_complete()"),
            stop.index("g_accept_new_monitors = false"),
        ]
        self.assertEqual(order, sorted(order))
        self.assertEqual(stop.count("wait_event_timeout("), 2)
        queue_stop_flush = stop.index(
            "nod_proc_traverse(__proc_queue_stop_flush)"
        )
        progress_returns = [
            match.start()
            for match in re.finditer(r"return -EINPROGRESS;", stop)
        ]
        self.assertEqual(len(progress_returns), 2)
        self.assertTrue(
            all(queue_stop_flush < position for position in progress_returns)
        )

        strict_stop = function_body(
            self.threadlet,
            "int threadlet_stop(void)",
            "int threadlet_stop_recording_poll(void)",
        )
        polling_stop = function_body(
            self.threadlet,
            "int threadlet_stop_recording_poll(void)",
            "int threadlet_quiesce(void)",
        )
        self.assertIn("return nod_bpf_stop(false);", strict_stop)
        self.assertIn("return nod_bpf_stop(true);", polling_stop)

        inflight_timeout = stop[
            stop.index(
                "if(waited == 0 && atomic_read(&g_inflight_builders) != 0)"
            ) : stop.index("queued_rc = nod_proc_traverse")
        ]
        self.assertIn("runtime_set_last_error(-ETIMEDOUT)", inflight_timeout)
        self.assertIn("return -ETIMEDOUT", inflight_timeout)
        self.assertNotIn("drain_timeout_is_progress", inflight_timeout)

        drain_start = stop.index(
            "if(waited == 0 && !nod_bpf_drain_complete())"
        )
        drain_end = stop.index(
            "spin_lock_irqsave(&g_proc_table_lock", drain_start
        )
        drain_timeout = stop[drain_start:drain_end]
        self.assertLess(
            drain_timeout.index("if(drain_timeout_is_progress)"),
            drain_timeout.index("runtime_set_last_error(-ETIMEDOUT)"),
        )
        self.assertIn("return -EINPROGRESS", drain_timeout)
        self.assertIn("return -ETIMEDOUT", drain_timeout)

        stop_case = function_body(
            self.proc,
            "case NOD_IOCTL_STOP_RECORDING:",
            "default:",
        )
        self.assertLess(
            stop_case.index("rc = threadlet_stop_recording_poll()"),
            stop_case.index("runtime_stop_recording()"),
        )
        self.assertNotIn("rc = threadlet_stop();", stop_case)
        self.assertIn("if(rc == 0)", stop_case)

        quiesce = function_body(
            self.threadlet, "int threadlet_quiesce(void)", "int threadlet_init(void)"
        )
        self.assertIn("threadlet_stop()", quiesce)
        self.assertNotIn("threadlet_stop_recording_poll()", quiesce)

    def test_builder_uses_dynamic_percpu_storage_with_full_lifecycle(self) -> None:
        self.assertIn("#include <linux/percpu.h>", self.threadlet)
        self.assertIn(
            "static struct nod_bpf_event_builder __percpu *g_bpf_event_builder;",
            self.threadlet,
        )
        self.assertNotIn(
            "DEFINE_PER_CPU(struct nod_bpf_event_builder, g_bpf_event_builder)",
            self.threadlet,
        )
        self.assertEqual(
            self.threadlet.count("this_cpu_ptr(g_bpf_event_builder)"), 5
        )
        self.assertNotIn("this_cpu_ptr(&g_bpf_event_builder)", self.threadlet)

        init = function_body(
            self.threadlet,
            "int threadlet_init(void)",
            "void threadlet_proc_destroy(void)",
        )
        ordered = [
            init.index("alloc_percpu(struct nod_bpf_event_builder)"),
            init.index("kmem_cache_create("),
            init.index("alloc_workqueue("),
            init.index("proc_create("),
        ]
        self.assertEqual(ordered, sorted(ordered))
        self.assertIn("goto free_builder;", init)
        self.assertIn("goto destroy_cache;", init)
        self.assertIn("goto destroy_workqueue;", init)
        self.assertIn("free_percpu(g_bpf_event_builder);", init)
        self.assertIn("g_bpf_event_builder = NULL;", init)

        destroy = self.threadlet[self.threadlet.index("void threadlet_destroy(void)") :]
        teardown = [
            destroy.index("threadlet_quiesce()"),
            destroy.index("atomic_read(&g_inflight_builders) != 0"),
            destroy.index("free_percpu(g_bpf_event_builder)"),
            destroy.rindex("g_bpf_event_builder = NULL"),
        ]
        self.assertEqual(teardown, sorted(teardown))
        self.assertIn("retaining per-cpu builder backing", destroy)

    def test_built_module_has_no_page_sized_static_percpu_builder(self) -> None:
        if not KMODULE_BUILD_ARTIFACT.is_file() or not KMODULE_ARTIFACT.is_file():
            if REQUIRE_BUILT_KMODULE_ARTIFACT:
                self.fail(
                    "required built kernel module is unavailable: "
                    f"{KMODULE_BUILD_ARTIFACT} or {KMODULE_ARTIFACT}"
                )
            self.skipTest("built kernel module is unavailable")
        if KMODULE_BUILD_ARTIFACT.stat().st_mtime_ns < THREADLET.stat().st_mtime_ns:
            if REQUIRE_BUILT_KMODULE_ARTIFACT:
                self.fail(
                    "canonical built kernel module predates threadlet source: "
                    f"{KMODULE_BUILD_ARTIFACT}"
                )
            self.skipTest("built kernel module predates threadlet source")
        self.assertEqual(
            KMODULE_ARTIFACT.read_bytes(),
            KMODULE_BUILD_ARTIFACT.read_bytes(),
            "top-level kernel module copy differs from canonical Kbuild artifact",
        )

        sections_output = subprocess.run(
            ["readelf", "-SW", str(KMODULE_ARTIFACT)],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout
        symbols_output = subprocess.run(
            ["readelf", "-sW", str(KMODULE_ARTIFACT)],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

        sections: dict[int, tuple[str, int]] = {}
        for line in sections_output.splitlines():
            match = re.match(
                r"\s*\[\s*(\d+)\]\s+(\S+)\s+\S+\s+\S+\s+\S+\s+([0-9a-fA-F]+)\s+",
                line,
            )
            if match:
                sections[int(match.group(1))] = (
                    match.group(2),
                    int(match.group(3), 16),
                )

        builder_symbols = []
        for line in symbols_output.splitlines():
            match = re.match(
                r"\s*\d+:\s+[0-9a-fA-F]+\s+(\d+)\s+OBJECT\s+\S+\s+\S+\s+(\d+)\s+g_bpf_event_builder$",
                line,
            )
            if match:
                builder_symbols.append((int(match.group(1)), int(match.group(2))))

        self.assertEqual(len(builder_symbols), 1, symbols_output)
        builder_size, builder_section_index = builder_symbols[0]
        self.assertIn(builder_section_index, sections)
        builder_section_name, _ = sections[builder_section_index]
        self.assertNotEqual(builder_section_name, ".data..percpu")
        self.assertLessEqual(builder_size, 16)

        static_percpu_size = next(
            (size for name, size in sections.values() if name == ".data..percpu"),
            0,
        )
        self.assertLess(static_percpu_size, 4096)

    def test_kernel_stop_and_disable_are_retryable_and_idempotent(self) -> None:
        disable_case = function_body(
            self.proc,
            "case NOD_IOCTL_NODROP_BPF_DISABLE:",
            "case NOD_IOCTL_NODROP_BPF_QUERY:",
        )
        disable_order = [
            disable_case.index("rc = threadlet_stop()"),
            disable_case.index("rc = runtime_stop_recording()"),
            disable_case.index("trace_flush_all()"),
            disable_case.index("threadlet_wait_active_monitors"),
            disable_case.index("rc = threadlet_quiesce()"),
            disable_case.index("rc = trace_stop()"),
            disable_case.index("rc = runtime_disable()"),
        ]
        self.assertEqual(disable_order, sorted(disable_order))
        self.assertLess(
            disable_case.index("if(rc == 0)", disable_case.index("trace_stop()")),
            disable_case.index("runtime_disable()"),
        )

        stop_case = function_body(
            self.proc,
            "case NOD_IOCTL_STOP_RECORDING:",
            "default:",
        )
        self.assertEqual(stop_case.count("trace_flush_all()"), 1)

        runtime_stop = function_body(
            self.kernel_runtime,
            "int runtime_stop_recording(void)",
            "bool runtime_is_recording(void)",
        )
        self.assertIn("if(!g_runtime.enabled)", runtime_stop)
        self.assertNotIn("rc = -EINVAL", runtime_stop)

        runtime_disable = function_body(
            self.kernel_runtime,
            "int runtime_disable(void)",
            "int runtime_start_recording(void)",
        )
        self.assertIn("NODROP_BPF_RUNTIME_DISABLED", runtime_disable)
        self.assertIn("goto out;", runtime_disable)

        runtime_start = function_body(
            self.kernel_runtime,
            "int runtime_start_recording(void)",
            "int runtime_stop_recording(void)",
        )
        self.assertIn("atomic_set(&g_runtime.stop_flush_pending, 1)", runtime_start)
        self.assertLess(
            runtime_start.index("NODROP_BPF_RUNTIME_RECORDING"),
            runtime_start.index("atomic_set(&g_runtime.stop_flush_pending, 1)"),
        )

        note_flush = function_body(
            self.kernel_runtime,
            "void runtime_note_flush(enum nod_threadlet_flush_reason reason)",
            "void runtime_set_last_error(int err)",
        )
        stop_flush = note_flush[
            note_flush.index("case NOD_THREADLET_FLUSH_STOP:") :
            note_flush.index("case NOD_THREADLET_FLUSH_BUFFER_WATERMARK:")
        ]
        self.assertIn(
            "atomic_cmpxchg(&g_runtime.stop_flush_pending, 1, 0)",
            stop_flush,
        )
        self.assertEqual(stop_flush.count("atomic64_inc(&g_runtime.flush_stop)"), 1)

        trace_stop = function_body(
            self.trace,
            "int trace_stop(void)",
            "\n}",
        )
        self.assertIn("NOD_TRACE_CLEANUP_PENDING", trace_stop)
        self.assertIn("return rc;", trace_stop)

    def test_bpf_pairing_quiesce_precedes_kernel_stop_and_disable(self) -> None:
        self.assertRegex(
            self.maps,
            re.compile(
                r"BPF_MAP_TYPE_ARRAY.*?nodrop_bpf_admission SEC\(\"\.maps\"\);",
                re.DOTALL,
            ),
        )
        self.assertRegex(
            self.maps,
            re.compile(
                r"BPF_MAP_TYPE_PERCPU_ARRAY.*?nodrop_bpf_sys_enter_critical "
                r"SEC\(\"\.maps\"\);",
                re.DOTALL,
            ),
        )

        acquire = function_body(
            self.bpf,
            "nod_bpf_enter_critical_acquire(void)",
            "static __always_inline void nod_bpf_enter_critical_release",
        )
        self.assertEqual(acquire.count("*admission != NOD_BPF_ADMISSION_OPEN"), 2)
        self.assertLess(
            acquire.index("*critical += 1"),
            acquire.rindex("*admission != NOD_BPF_ADMISSION_OPEN"),
        )
        self.assertIn("volatile uint32_t *critical", acquire)

        enter = function_body(
            self.bpf, "int BPF_PROG(handle_sys_enter", 'SEC("tp_btf/sys_exit")'
        )
        enter_order = [
            enter.index("nod_bpf_enter_critical_acquire()"),
            enter.index("bpf_map_delete_elem(&nodrop_bpf_armed_tids"),
            enter.index("bpf_map_update_elem(&nodrop_bpf_armed_tids"),
            enter.index("nod_bpf_enter_critical_release(enter_critical)"),
            enter.index("bpf_tail_call"),
        ]
        self.assertEqual(enter_order, sorted(enter_order))

        quiesce = function_body(
            self.runtime,
            "int quiesce_nodrop_bpf_ingress",
            "int stop_nodrop_bpf_threadlet_recording",
        )
        quiesce_order = [
            quiesce.index("NOD_BPF_ADMISSION_CLOSED"),
            quiesce.index("wait_enter_critical_zero"),
            quiesce.index("skel->links.handle_sys_enter = NULL"),
            quiesce.index("bpf_link__destroy(link)"),
            quiesce.index("wait_armed_tids_empty"),
            quiesce.index("skel->links.handle_sys_exit = NULL"),
            quiesce.index("bpf_link__destroy(link)", quiesce.index("handle_sys_exit")),
        ]
        self.assertEqual(quiesce_order, sorted(quiesce_order))
        self.assertLess(
            quiesce.index("skel->links.handle_sys_enter = NULL"),
            quiesce.index("bpf_link__destroy(link)"),
        )
        self.assertLess(
            quiesce.index("skel->links.handle_sys_exit = NULL"),
            quiesce.index("bpf_link__destroy(link)", quiesce.index("handle_sys_exit")),
        )

        self.assertLess(
            self.user.index("start_nodrop_bpf_threadlet_recording()"),
            self.user.index("open_nodrop_bpf_admission(skel)"),
        )
        cleanup = self.user[self.user.index("cleanup:") :]
        cleanup_order = [
            cleanup.index("quiesce_nodrop_bpf_ingress(skel)"),
            cleanup.index("stop_nodrop_bpf_threadlet_recording()"),
            cleanup.index("report_nodrop_bpf_threadlet_final_status("),
            cleanup.index("report_runtime_stats("),
            cleanup.index("disable_nodrop_bpf_threadlet_runtime("),
            cleanup.index("nodrop_bpf__destroy(skel)"),
        ]
        self.assertEqual(cleanup_order, sorted(cleanup_order))

        ctl_stop = function_body(
            self.ctl, "static int do_stop(const char *state_file)",
            "static const char *lua_state_label",
        )
        self.assertIn("collector_identity_state", ctl_stop)
        self.assertIn("request_collector_stop(state.collector_pid", ctl_stop)
        self.assertLess(
            ctl_stop.index("verify_collector_completion(&state)"),
            ctl_stop.index("unlink(state_file)"),
        )
        self.assertIn("stale_cleanup_runtime()", ctl_stop)
        self.assertIn("state preserved", ctl_stop)
        self.assertNotIn("SIGKILL", ctl_stop)

        owner_stop = function_body(
            self.ctl,
            "static int request_collector_stop",
            "static int do_start",
        )
        self.assertIn("kill(collector_pid, SIGTERM)", owner_stop)
        self.assertIn("return NODROP_BPF_STOP_PENDING", owner_stop)
        self.assertNotIn("NOD_IOCTL_STOP_RECORDING", owner_stop)
        self.assertNotIn("NOD_IOCTL_NODROP_BPF_DISABLE", owner_stop)
        self.assertNotIn("SIGKILL", owner_stop)

        start = function_body(
            self.ctl, "static int do_start", "static int do_stop"
        )
        self.assertNotIn("NOD_IOCTL_NODROP_BPF_ENABLE", start)
        self.assertNotIn("NOD_IOCTL_START_RECORDING", start)
        self.assertIn("generate_run_id", start)
        self.assertIn("completion_receipt", start)
        self.assertLess(
            start.index("write_state_file"),
            start.index("query_runtime_status(&gate_status"),
        )

    def test_kfunc_first_tid_path_uses_a_preallocated_pool(self) -> None:
        prepare_pool = function_body(
            self.threadlet,
            "static int nod_bpf_prepare_proc_pool",
            "static void nod_bpf_release_proc_pool",
        )
        self.assertIn("NOD_BPF_PROC_POOL_SIZE", prepare_pool)
        self.assertIn("init_buffer(&p->buffer)", prepare_pool)
        self.assertIn("GFP_KERNEL", prepare_pool)

        alloc = function_body(
            self.threadlet,
            "static struct nod_proc_info *nod_bpf_alloc_procinfo",
            "static struct nod_proc_info *nod_bpf_get_or_create_current",
        )
        for forbidden in ("GFP_KERNEL", "vmalloc", "mm_pkey_alloc", "mutex_lock"):
            self.assertNotIn(forbidden, alloc)
        self.assertIn("list_first_entry(&g_proc_free", alloc)

        submit = function_body(
            self.threadlet,
            "int threadlet_submit_raw",
            "bool threadlet_current_is_monitor_internal",
        )
        for forbidden in ("GFP_KERNEL", "vmalloc", "mm_pkey_alloc", "mutex_lock"):
            self.assertNotIn(forbidden, submit)
        self.assertNotIn("nod_bpf_refresh_proc_mm(p)", submit)

    def test_monitor_never_runs_with_elevated_creds_or_weakened_seccomp(self) -> None:
        for forbidden in (
            "CAP_FULL_SET",
            "override_creds(",
            "prepare_creds(",
            "nod_disable_seccomp",
            "current->seccomp.mode = SECCOMP_MODE_DISABLED",
            "clear_tsk_thread_flag(current, TIF_SECCOMP)",
        ):
            self.assertNotIn(forbidden, self.privil)
        self.assertIn("sec->seccomp_mode = nod_get_seccomp()", self.privil)

    def test_monitor_mapping_reuse_and_cleanup_are_identity_checked(self) -> None:
        load = function_body(
            self.loader,
            "int\nnod_load_monitor_regs",
            "int\nnod_load_monitor(struct nod_proc_info *p)",
        )
        self.assertGreaterEqual(load.count("nod_validate_monitor_mappings(p)"), 2)
        self.assertLess(
            load.index("nod_validate_monitor_mappings(p)"),
            load.index("nod_prepare_security(p)"),
        )
        self.assertIn("monitor_entry_owned", self.loader)
        self.assertIn("vma->vm_file == filp_monitor", self.loader)
        self.assertIn("refusing to unmap replaced monitor", self.loader)

    def test_data_vmas_use_nonowning_tokens_and_never_pin_proc_inodes(self) -> None:
        mmap_body = function_body(
            self.threadlet,
            "static int nod_bpf_proc_mmap",
            "static int nod_bpf_proc_release",
        )
        matcher = function_body(
            self.threadlet,
            "static bool nod_bpf_vma_matches_mapping",
            "static bool nod_bpf_mapping_present",
        )
        cleanup = function_body(
            self.threadlet,
            "static int nod_bpf_unmap_user_mapping",
            "static void nod_bpf_prepare_monitor_cleanup",
        )

        self.assertIn("vma->vm_private_data = mapping", mmap_body)
        self.assertIn("vma->vm_pgoff = (unsigned long)cookie", mmap_body)
        self.assertIn("vma->vm_private_data != mapping", matcher)
        self.assertIn("mapping->cookie_pgoff", matcher)
        self.assertIn("mapping->cookie_pages", matcher)
        self.assertIn("vm_munmap(addr, len)", cleanup)
        self.assertNotIn("ihold(", self.threadlet)
        self.assertNotIn("iput(", self.threadlet)
        self.assertNotIn("struct inode *inode;", self.procinfo)

    def test_trusted_output_fds_precede_monitor_context_switch(self) -> None:
        install = function_body(
            self.threadlet,
            "int threadlet_install_monitor_output",
            "static int nod_bpf_reap_output_fd",
        )
        store = function_body(
            self.threadlet,
            "static int nod_bpf_open_output_store",
            "static void nod_bpf_close_output_store",
        )
        raw = function_body(
            self.threadlet,
            "static struct file *nod_bpf_open_raw_output",
            "static int nod_bpf_install_output_file",
        )
        load = function_body(
            self.loader,
            "int\nnod_load_monitor_regs",
            "int\nnod_load_monitor(struct nod_proc_info *p)",
        )

        self.assertIn("get_current_cred()", store)
        self.assertIn("filp_open(STORE_PATH", store)
        self.assertIn("override_creds(g_output_store_cred)", raw)
        self.assertIn("file_open_root(&g_output_store_dir->f_path", raw)
        for flag in ("O_NOFOLLOW", "O_CREAT", "O_EXCL", "O_APPEND"):
            self.assertIn(flag, raw)
        self.assertIn("nod_bpf_set_created_output_mode(file)", raw)
        self.assertIn("get_unused_fd_flags(O_CLOEXEC)", self.threadlet)
        self.assertIn("fd_install((unsigned int)fd, file)", self.threadlet)
        self.assertIn("p->active_raw_output_file = raw_file", install)
        self.assertIn("p->active_store_dir_file = store_file", install)
        self.assertGreaterEqual(install.count("get_file(raw_file)"), 1)
        self.assertGreaterEqual(install.count("get_file(store_file)"), 2)
        self.assertIn("fput(expected)", self.threadlet)
        self.assertLess(
            load.index("threadlet_install_monitor_output(p)"),
            load.index("nod_prepare_security(p)"),
        )
        self.assertIn("nod_output_bind_regular(output_fd, 0", self.monitor_main)
        self.assertNotIn("STORE_PATH", self.monitor_main)
        self.assertIn("nod_output_open_regular_at(g_store_dir_fd", (
            ROOT / "monitor/src/lua_output.c"
        ).read_text(encoding="utf-8"))

    def test_do_exit_reaps_only_identity_bound_monitor_fds(self) -> None:
        do_exit = function_body(
            self.threadlet,
            "void threadlet_prepare_do_exit_current",
            "int threadlet_force_exit_flush_current",
        )
        exact = function_body(
            self.threadlet,
            "static int nod_bpf_close_exact_fd",
            "static int nod_bpf_validate_output_store",
        )

        self.assertIn('nod_bpf_reap_monitor_files(p, "do_exit", true)', do_exit)
        self.assertIn("if(file != expected)", exact)
        self.assertLess(
            do_exit.index('nod_bpf_reap_monitor_files(p, "do_exit", true)'),
            do_exit.index("nod_restore_security(p)"),
        )

    def test_closed_output_fd_reuse_by_shared_files_struct_is_success(self) -> None:
        reap = function_body(
            self.threadlet,
            "static int nod_bpf_reap_output_fd",
            "static int nod_bpf_reap_monitor_output",
        )
        ioctl_reap = function_body(
            self.threadlet,
            "static int nod_bpf_reap_monitor_ioctl",
            "static int nod_bpf_close_exact_fd",
        )

        # A sibling can reuse the monitor-closed fd in a shared files_struct.
        # The retained file reference rules out pointer ABA, so ESTALE means
        # the original output is closed and the replacement must be untouched.
        reuse = "if(require_closed && ret == -ESTALE)"
        self.assertIn(reuse, reap)
        reuse_start = reap.index(reuse)
        reuse_end = reap.index("if(ret != 0)", reuse_start)
        reuse_body = reap[reuse_start:reuse_end]
        self.assertLess(
            reuse_start,
            reap.index('pr_warn_ratelimited("nodrop_bpf: monitor %s fd identity'),
        )
        self.assertIn("fput(expected);", reuse_body)
        self.assertIn("return 0;", reuse_body)

        # ioctl ownership and pre-monitor aborts retain strict identity checks.
        self.assertNotIn("require_closed", ioctl_reap)
        self.assertIn("if(ret != 0)", ioctl_reap)
        self.assertIn("nod_bpf_reap_monitor_output(p, false)", self.threadlet)

    def test_monitor_ioctl_owned_reference_is_reaped_on_all_abort_paths(self) -> None:
        bind = function_body(
            self.threadlet,
            "static int nod_bpf_bind_monitor_fd",
            "static int nod_bpf_reap_monitor_ioctl",
        )
        reap = function_body(
            self.threadlet,
            "static int nod_bpf_reap_monitor_ioctl",
            "static int nod_bpf_close_exact_fd",
        )
        refresh = function_body(
            self.threadlet,
            "static void nod_bpf_refresh_proc_mm",
            "static struct nod_proc_info *__find_proc_info_locked",
        )
        ioctl = function_body(
            self.threadlet,
            "static long nod_bpf_proc_ioctl",
            "static int nod_bpf_proc_mmap",
        )

        self.assertIn("p->active_ioctl_file || p->ioctl_fd >= 0", bind)
        self.assertIn("get_file(file)", bind)
        self.assertIn("nod_bpf_close_exact_fd(fd, expected, &closed)", reap)
        self.assertIn("fput(expected)", reap)
        self.assertIn('nod_bpf_reap_monitor_files(p, "exec-mm-refresh", true)', refresh)
        for reason in (
            "restore-state-mismatch",
            "restore-copy-failure",
            "restore-file-mismatch",
            "restore-hash-mismatch",
            "restore-mapping-mismatch",
        ):
            self.assertIn(reason, ioctl)

    def test_exec_rotates_output_instance_and_forgets_raw_identity(self) -> None:
        refresh = function_body(
            self.threadlet,
            "static void nod_bpf_refresh_proc_mm",
            "static struct nod_proc_info *__find_proc_info_locked",
        )
        ordered = [
            refresh.index('nod_bpf_reap_monitor_files(p, "exec-mm-refresh", true)'),
            refresh.index("next_output_start_us = div_u64"),
            refresh.index("if(next_output_start_us <= p->output_start_us)"),
            refresh.index("p->output_start_us = next_output_start_us"),
            refresh.index("p->stack.output_start_us = next_output_start_us"),
            refresh.index("p->raw_output_initialized = false"),
            refresh.index("p->monitor_image_addr = 0"),
        ]
        self.assertEqual(ordered, sorted(ordered))
        self.assertIn("next_output_start_us = p->output_start_us + 1", refresh)
        self.assertIn("p->raw_output_device = 0", refresh)
        self.assertIn("p->raw_output_inode = 0", refresh)

    def test_quiesce_releases_global_store_after_admission_stops(self) -> None:
        quiesce = function_body(
            self.threadlet,
            "int threadlet_quiesce(void)",
            "int threadlet_init(void)",
        )
        wait_failure = quiesce[quiesce.index("threadlet_wait_active_monitors") :]

        self.assertGreaterEqual(wait_failure.count("nod_bpf_close_output_store()"), 3)
        self.assertIn("per-proc fd references keep their files alive", quiesce)
        self.assertIn("Timed-out procinfo objects intentionally retain", quiesce)
        destroy = self.threadlet[self.threadlet.index("void threadlet_destroy(void)") :]
        self.assertLess(
            destroy.index("g_accept_new_monitors = false"),
            destroy.index("nod_bpf_close_output_store()"),
        )

    def test_kernel_and_monitor_plan_the_same_empty_environment_stack(self) -> None:
        layout = function_body(
            self.loader,
            "static int calculate_bootstrap_layout",
            "static int\nplan_separated_stack",
        )
        bootstrap = function_body(
            self.loader,
            "static int\ncreate_bootstrap_tbls",
            "static int\nupdate_stack_info",
        )

        self.assertIn("const uint64_t envc = 0;", layout)
        self.assertNotIn("count_current_envc", self.loader)
        self.assertIn(
            "frame_words = (argc + 1) + (envc + 1) + 1 + 1;",
            layout,
        )
        self.assertIn(
            "check_add_overflow(frame_bytes, aux_bytes, &frame_total)", layout
        )
        self.assertIn(
            "check_add_overflow(cursor, frame_total, &frame_end)", layout
        )
        self.assertNotIn("frame_bytes + aux_bytes", layout)
        self.assertIn("layout.initial_sp", bootstrap)
        self.assertNotIn("nod_prepare_separated_stack", self.startup)

    def test_first_bootstrap_is_built_on_the_planned_monitor_stack(self) -> None:
        layout = function_body(
            self.loader,
            "static int calculate_bootstrap_layout",
            "static int\nplan_separated_stack",
        )
        bootstrap = function_body(
            self.loader,
            "static int\ncreate_bootstrap_tbls",
            "static int\nupdate_stack_info",
        )

        self.assertNotIn("regs->sp", bootstrap)
        self.assertIn("cursor = stack_info->stack_end", layout)
        self.assertIn("stack_info->stack_start", layout)
        self.assertIn("calculate_bootstrap_layout", bootstrap)
        self.assertIn("stack_info->stack_addr != layout.initial_sp", bootstrap)
        self.assertIn(
            "stack_info->stack_info_addr != layout.stack_info_addr", bootstrap
        )
        self.assertIn("*bootstrap_stack_info_addr", bootstrap)
        self.assertIn("*target_sp", bootstrap)

    def test_monitor_stack_has_two_noaccess_guards_and_rw_nx_middle(self) -> None:
        create = function_body(
            self.loader,
            "static unsigned long\ncreate_stack_with_red_zone",
            "static bool stack_layout_sub",
        )
        topology = function_body(
            self.loader,
            "static bool monitor_stack_layout_owned",
            "static bool monitor_entry_owned",
        )

        self.assertIn("unsigned long total_size;", create)
        first_add = create.index(
            "check_add_overflow(size, PAGE_SIZE, &total_size)"
        )
        second_add = create.index(
            "check_add_overflow(total_size, PAGE_SIZE, &total_size)"
        )
        self.assertLess(first_add, second_add)
        self.assertLess(second_add, create.index("vm_mmap(NULL, prefer_addr"))
        self.assertNotIn("size + PAGE_SIZE + PAGE_SIZE", create)
        self.assertIn(
            "vm_mmap(NULL, prefer_addr, total_size, PROT_NONE", create
        )
        self.assertIn("stack_addr = stack_begin + PAGE_SIZE", create)
        self.assertIn(
            "vm_mmap(NULL, stack_addr, size, PROT_READ | PROT_WRITE", create
        )
        self.assertIn("MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED", create)

        for vma in ("low_guard", "stack", "high_guard"):
            self.assertIn(f"{vma} = find_vma", topology)
        self.assertIn("low_guard->vm_end != stack_start", topology)
        self.assertIn(
            "low_guard->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)", topology
        )
        self.assertIn(
            "stack->vm_start != stack_start || stack->vm_end != stack_end",
            topology,
        )
        self.assertIn(
            "(stack->vm_flags & (VM_READ | VM_WRITE)) != (VM_READ | VM_WRITE)",
            topology,
        )
        self.assertIn("stack->vm_flags & VM_SHARED", topology)
        self.assertIn("stack->vm_flags & VM_EXEC", topology)
        self.assertIn("high_guard->vm_start != stack_end", topology)
        self.assertIn("high_guard->vm_end < reservation_end", topology)
        self.assertIn(
            "high_guard->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)", topology
        )

    def test_stack_validation_and_teardown_share_strict_topology_check(self) -> None:
        validate = function_body(
            self.loader,
            "static int nod_validate_monitor_mappings",
            "int\nnod_unmap_monitor_mappings",
        )
        teardown = function_body(
            self.loader,
            "int\nnod_unmap_monitor_mappings",
            "static int\ndo_load_monitor",
        )

        self.assertIn("!monitor_stack_layout_owned(p)", validate)
        self.assertIn(
            "p->stack.stack_start && !monitor_stack_layout_owned(p)", teardown
        )
        self.assertRegex(
            teardown,
            re.compile(
                r"!p->stack\.stack_start\s*&&\s*!monitor_range_owned\(",
                re.DOTALL,
            ),
        )

    def test_failed_stack_unmap_preserves_reservation_identity(self) -> None:
        create = function_body(
            self.loader,
            "static unsigned long\ncreate_stack_with_red_zone",
            "static bool stack_layout_sub",
        )
        plan = function_body(
            self.loader,
            "static int\nplan_separated_stack",
            "static int\ncreate_bootstrap_tbls",
        )
        teardown = function_body(
            self.loader,
            "int\nnod_unmap_monitor_mappings",
            "static int\ndo_load_monitor",
        )
        load = function_body(
            self.loader,
            "int\nnod_load_monitor_regs",
            "int\nnod_load_monitor(struct nod_proc_info *p)",
        )

        create_failure = create[
            create.index("if (BAD_ADDR(addr) || addr != stack_addr)") :
            create.index("return stack_addr;")
        ]
        self.assertRegex(
            create_failure,
            re.compile(
                r"if \(!cleanup_ret\) \{\s*"
                r"\*reservation_addr = 0;\s*"
                r"\*reservation_len = 0;\s*"
                r"\} else \{\s*ret = cleanup_ret;",
                re.DOTALL,
            ),
        )

        plan_failure = plan[
            plan.index("if (ret) {") :
            plan.index("*stack_info_addr = layout.stack_info_addr")
        ]
        self.assertRegex(
            plan_failure,
            re.compile(
                r"if \(!cleanup_ret\) \{\s*"
                r"\*reservation_addr = 0;\s*"
                r"\*reservation_len = 0;.*?"
                r"stack_info->stack_start = 0;\s*"
                r"stack_info->stack_end = 0;\s*\}\s*return ret;",
                re.DOTALL,
            ),
        )

        stack_cleanup = teardown[
            teardown.index("if (ret) {") :
            teardown.index("if (p->monitor_interp_addr")
        ]
        success = stack_cleanup[stack_cleanup.index("} else {") :]
        failure = stack_cleanup[: stack_cleanup.index("} else {")]
        identity_fields = (
            "p->monitor_stack_addr = 0",
            "p->monitor_stack_len = 0",
            "p->stack.stack_start = 0",
            "p->stack.stack_end = 0",
            "p->stack.stack_addr = 0",
            "p->stack.stack_info_addr = 0",
            "p->stack_addr = 0",
            "p->stack_info_addr = 0",
        )
        for field in identity_fields:
            self.assertNotIn(field, failure)
            self.assertIn(field, success)

        rollback = load[
            load.index("} else if (stack_created) {") :
            load.index("vpr_err(", load.index("} else if (stack_created) {"))
        ]
        rollback_failure = rollback[: rollback.index("} else {")]
        rollback_success = rollback[rollback.index("} else {") :]
        self.assertIn("runtime_set_invariant_violation(true)", rollback_failure)
        for field in identity_fields:
            self.assertNotIn(field, rollback_failure)
            self.assertIn(field, rollback_success)

    def test_restore_preserves_full_syscall_return_and_kernel_mapping_identity(self) -> None:
        ioctl_body = function_body(
            self.threadlet,
            "static long nod_bpf_proc_ioctl",
            "static int nod_bpf_proc_mmap",
        )
        restore = ioctl_body[ioctl_body.index("case NOD_IOCTL_RESTORE_CONTEXT:") :]
        self.assertIn("long ret = 0", ioctl_body)
        self.assertIn("(long)p->ctx.regs.ax", restore)
        self.assertNotIn("(int)p->ctx.regs.ax", restore)
        self.assertIn("stack.buffer != (char *)(unsigned long)p->buffer_mapping.addr", restore)
        self.assertIn("stack.stack_addr != p->stack_addr", restore)
        self.assertNotIn("memcpy(&p->stack, &stack", restore)

    def test_data_plane_proc_is_bound_and_has_no_global_mutators(self) -> None:
        open_body = function_body(
            self.threadlet,
            "static int nod_bpf_proc_open",
            "static ssize_t nod_bpf_proc_read",
        )
        self.assertIn("p->status != NOD_IN", open_body)
        self.assertIn("!p->monitor_module_ref_held", open_body)

        ioctl_body = function_body(
            self.threadlet,
            "static long nod_bpf_proc_ioctl",
            "static int nod_bpf_proc_mmap",
        )
        self.assertRegex(
            ioctl_body,
            re.compile(
                r"case NOD_IOCTL_CLEAR_BUFFER:\s*"
                r"case NOD_IOCTL_READ_BUFFER_COUNT_INFO:.*?"
                r"ret = -EOPNOTSUPP;",
                re.DOTALL,
            ),
        )
        self.assertIn("g_data_proc_accepting", ioctl_body)
        self.assertIn("threadlet_proc_destroy", self.threadlet)


if __name__ == "__main__":
    unittest.main()
