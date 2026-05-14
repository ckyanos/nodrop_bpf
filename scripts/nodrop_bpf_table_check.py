#!/usr/bin/env python3
#
# Verify the generated NoDrop BPF table snapshot bundled in this repository.

import argparse
import json
from pathlib import Path


REQUIRED_AUDIT_KEYS = [
    "events",
    "event_fillers",
    "events_without_filler",
    "syscalls",
    "dynamic_params",
    "fillers",
]

REQUIRED_HEADERS = [
    "event_schema.h",
    "event_filler_table.h",
    "syscall_event_table.h",
    "dynamic_params.h",
    "flags_table.h",
    "filler_ids.h",
    "table_meta.h",
]

GENERATED_MARKER = "Bundled NoDrop BPF table snapshot. Do not edit."


def require_non_empty_list(audit, key, errors):
    if not isinstance(audit[key], list) or not audit[key]:
        errors.append(f"audit {key} must be a non-empty list")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="kmodule/bpf/generated")
    args = ap.parse_args()

    out = Path(args.out_dir)
    audit_path = out / "table_audit.json"
    if not audit_path.exists():
        raise SystemExit(f"missing audit file: {audit_path}")
    audit = json.loads(audit_path.read_text())

    errors = []

    for key in REQUIRED_AUDIT_KEYS:
        if key not in audit:
            errors.append(f"missing audit key: {key}")

    if not errors:
        for key in ("events", "event_fillers", "syscalls", "fillers"):
            require_non_empty_list(audit, key, errors)

    for name in REQUIRED_HEADERS:
        path = out / name
        if not path.exists():
            errors.append(f"missing generated header: {path}")
        else:
            txt = path.read_text()
            if GENERATED_MARKER not in txt:
                errors.append(f"missing generated marker: {path}")

    if not errors:
        event_names = [row.get("event") for row in audit["events"]]
        if len(event_names) != len(set(event_names)):
            errors.append("duplicate event entries in audit")
        filler_events = [row.get("event") for row in audit["event_fillers"]]
        if len(filler_events) != len(set(filler_events)):
            errors.append("duplicate event filler entries in audit")
        syscall_names = [row.get("syscall") for row in audit["syscalls"]]
        if len(syscall_names) != len(set(syscall_names)):
            errors.append("duplicate syscall entries in audit")

    if errors:
        for err in errors:
            print(f"ERROR: {err}")
        raise SystemExit(1)

    print(
        "NoDrop BPF table check passed: "
        f"events={len(audit['events'])} fillers={len(audit['event_fillers'])} "
        f"syscalls={len(audit['syscalls'])}"
    )
    if audit.get("events_without_filler"):
        print("AUDIT: events_without_filler=" + ",".join(audit["events_without_filler"]))
    for row in audit["events"]:
        if row.get("parsed_nparams") != row["nparams"]:
            print(f"AUDIT: {row['event']} nparams={row['nparams']} parsed={row.get('parsed_nparams')}")
    for row in audit["event_fillers"]:
        if row.get("parsed_autofill_args", row["n_autofill_args"]) != row["n_autofill_args"]:
            print(
                f"AUDIT: {row['event']} n_autofill_args={row['n_autofill_args']} "
                f"parsed={row.get('parsed_autofill_args')}"
            )


if __name__ == "__main__":
    main()
