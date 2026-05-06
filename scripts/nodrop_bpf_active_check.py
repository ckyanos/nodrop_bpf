#!/usr/bin/env python3
"""Validate the active NoDrop BPF filler manifest."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
NODROP_ROOT = Path("/root/test/NoDrop")
ACTIVE = REPO / "bpf/kernel/nodrop_bpf_active_fillers.h"
FILLER_IDS = REPO / "bpf/kernel/nodrop_bpf_tables/filler_ids.h"
USER = REPO / "bpf/user/nodrop.c"
SYSCALL_TABLE = REPO / "bpf/kernel/syscall_table.h"
DATAPLANE = REPO / "bpf/lkm/kmodule/nod_bpf_dataplane.c"
NODROP_FILLERS_H = NODROP_ROOT / "kmodule/fillers.h"
NODROP_FILLERS_C = NODROP_ROOT / "kmodule/fillers.c"
NODROP_FILLERS_TABLE = NODROP_ROOT / "kmodule/fillers_table.c"
BAD_PATTERNS = (
    "ringbuf__",
    "auxmap__",
    "nod_bpf_emit_event_data(",
    "nod_bpf_emit_hybrid_kfunc(",
    "nod_bpf_fill_header(",
    "proc_misc",
    '"impl/',
    '"helpers/',
    "file_event_helpers",
    "process_event_helpers",
    "socket_event_helpers",
)
REAL_TAIL_CALLED = {
    "proc_startupdate",
    "sys_generic",
    "sys_accept",
    "sys_accept4",
    "sys_access",
    "sys_bpf",
    "sys_brk_munmap_mmap",
    "sys_chmod",
    "sys_connect",
    "sys_copy_file_range",
    "sys_creat",
    "sys_empty",
    "sys_eventfd",
    "sys_execve",
    "sys_execveat",
    "sys_fchmod",
    "sys_fchmodat",
    "sys_fcntl",
    "sys_flock",
    "sys_futex",
    "sys_getresuid_and_gid",
    "sys_getrlimit_setrlrimit",
    "sys_getsockopt",
    "sys_linkat",
    "sys_llseek",
    "sys_lseek",
    "sys_mkdirat",
    "sys_mount",
    "sys_mprotect",
    "sys_openat",
    "sys_openat2",
    "sys_open",
    "sys_pipe",
    "sys_poll",
    "sys_pread",
    "sys_preadv",
    "sys_ptrace",
    "sys_pwrite",
    "sys_pwritev",
    "sys_quotactl",
    "sys_prlimit",
    "sys_readv_preadv",
    "sys_read",
    "sys_recv",
    "sys_recvfrom",
    "sys_recvmsg",
    "sys_renameat",
    "sys_renameat2",
    "sys_sendfile",
    "sys_send",
    "sys_sendmsg",
    "sys_sendto",
    "sys_semctl",
    "sys_semget",
    "sys_semop",
    "sys_setns",
    "sys_setsockopt",
    "sys_shutdown",
    "sys_socket_bind",
    "sys_socketpair",
    "sys_symlinkat",
    "sys_unlinkat",
    "sys_ppoll",
    "sys_nanosleep",
    "sys_write",
    "sys_writev",
    "sys_unshare",
}
TAIL_SHELL_PATTERNS = (
    "NOD_BPF_ENTER_TAIL_PROG(",
    "NOD_BPF_EXIT_TAIL_PROG(",
    "NOD_BPF_EXACT_TAIL_PROG(",
    "NOD_BPF_EXACT_AUTOFILL_TAIL_PROG(",
    "nod_bpf_store_syscall_event_args(",
    "nod_bpf_emit_syscall_event(",
)


def fail(msg: str) -> None:
    print(f"NoDrop BPF active check failed: {msg}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    text = ACTIVE.read_text()
    rows = re.findall(
        r"\bFN\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*,\s*"
        r'"([^"]+)"\s*,\s*"([^"]+)"\s*\)',
        text,
    )
    if not rows:
        fail("active manifest has no rows")

    fillers = [row[0] for row in rows]
    if len(fillers) != len(set(fillers)):
        dup = sorted({filler for filler in fillers if fillers.count(filler) > 1})
        fail(f"duplicate NoDrop fillers in active manifest: {','.join(dup)}")
    filler_ids_text = FILLER_IDS.read_text()
    known_fillers = set(re.findall(r"\bNODROP_BPF_FILLER_([A-Za-z0-9_]+),", filler_ids_text))
    unknown = sorted(set(fillers) - known_fillers)
    if unknown:
        fail(f"active manifest contains non-NoDrop filler names: {','.join(unknown)}")
    nodrop_fillers_h = NODROP_FILLERS_H.read_text()
    nodrop_filler_order = set(re.findall(r"\bFN\(([A-Za-z0-9_]+)\)", nodrop_fillers_h))
    not_in_nodrop_order = sorted(set(fillers) - nodrop_filler_order)
    if not_in_nodrop_order:
        fail(
            "active manifest contains fillers outside NoDrop FILLER_LIST_MAPPER: "
            f"{','.join(not_in_nodrop_order)}"
        )

    nodrop_fillers_c = NODROP_FILLERS_C.read_text()
    missing_functions = sorted(
        filler for filler in set(fillers)
        if f"f_{filler}(struct event_filler_arguments *args)" not in nodrop_fillers_c
    )
    if missing_functions:
        fail(
            "active manifest contains fillers without NoDrop fillers.c implementation: "
            f"{','.join(missing_functions)}"
        )

    nodrop_fillers_table = NODROP_FILLERS_TABLE.read_text()
    unused_in_event_table = sorted(
        filler for filler in set(fillers)
        if f"FILLER_REF({filler})" not in nodrop_fillers_table
    )
    if unused_in_event_table:
        fail(
            "active manifest contains fillers not referenced by NoDrop fillers_table.c: "
            f"{','.join(unused_in_event_table)}"
        )

    stems = [row[1] for row in rows]
    includes = re.findall(r'#include "nodrop_bpf_tail_called/([A-Za-z0-9_]+)\.bpf\.c"', text)
    if set(includes) != set(stems):
        fail(
            "program include set does not match active manifest: "
            f"missing={sorted(set(stems) - set(includes))} "
            f"extra={sorted(set(includes) - set(stems))}"
        )

    active_dir_files = {
        path.stem.replace(".bpf", "")
        for path in (REPO / "bpf/kernel/nodrop_bpf_tail_called").glob("*.bpf.c")
    }
    if active_dir_files != set(stems):
        fail(
            "active tail directory does not match manifest: "
            f"missing={sorted(set(stems) - active_dir_files)} "
            f"extra={sorted(active_dir_files - set(stems))}"
        )

    for _, stem, enter, exit_ in rows:
        tail_file = REPO / f"bpf/kernel/nodrop_bpf_tail_called/{stem}.bpf.c"
        if not tail_file.exists():
            fail(f"active tail file is missing: {tail_file}")
        tail_text = tail_file.read_text()
        for bad in BAD_PATTERNS:
            if bad in tail_text:
                fail(f"active tail file {tail_file} contains forbidden token {bad}")
        if stem in REAL_TAIL_CALLED:
            for shell in TAIL_SHELL_PATTERNS:
                if shell in tail_text:
                    fail(f"real tail-called file {tail_file} still contains shell token {shell}")
            if 'SEC("tp_btf/sys_enter")' not in tail_text or 'SEC("tp_btf/sys_exit")' not in tail_text:
                fail(f"real tail-called file {tail_file} must define explicit enter/exit SEC programs")
            if f"BPF_PROG({enter}" not in tail_text or f"BPF_PROG({exit_}" not in tail_text:
                fail(f"real tail-called file {tail_file} must define explicit BPF_PROG enter/exit")
        exact_macro = (
            f"NOD_BPF_EXACT_TAIL_PROG({stem}" in tail_text
            or f"NOD_BPF_EXACT_AUTOFILL_TAIL_PROG({stem}" in tail_text
        )
        if enter not in tail_text and not exact_macro:
            fail(f"{tail_file} does not define {enter}")
        if exit_ not in tail_text and not exact_macro:
            fail(f"{tail_file} does not define {exit_}")

    for support_file in (REPO / "bpf/kernel/nodrop_bpf_tail_called").glob("*.h"):
        support_text = support_file.read_text()
        for bad in BAD_PATTERNS:
            if bad in support_text:
                fail(f"active support file {support_file} contains forbidden token {bad}")

    user_text = USER.read_text()
    if "NODROP_BPF_ACTIVE_FILLERS(NOD_TAIL_BIND)" not in user_text:
        fail("bpf/user/nodrop.c does not bind tail programs from active manifest")

    syscall_text = SYSCALL_TABLE.read_text()
    if "event_dispatch_table.h" in syscall_text or "syscall_table_entries.h" in syscall_text:
        fail("syscall_table.h still includes old hand-written dispatch/syscall table")

    dataplane_text = DATAPLANE.read_text()
    submit_raw = re.search(
        r"int\s+nod_bpf_dataplane_submit_raw\s*\([^)]*\)\s*\{(?P<body>.*?)\n\}",
        dataplane_text,
        re.S,
    )
    if not submit_raw:
        fail("BPF kfunc dataplane submit function is missing")
    if "nod_bpf_get_or_create_current()" not in submit_raw.group("body"):
        fail("BPF kfunc dataplane submit must lazily create proc_info for direct kfunc events")

    print(
        f"NoDrop BPF active check passed: "
        f"active_fillers={len(rows)} real_tail_called={len(REAL_TAIL_CALLED)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
