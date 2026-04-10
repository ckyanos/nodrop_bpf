#!/usr/bin/env python3
import re
import sys
from pathlib import Path


def parse_kmodule_events(path: Path):
    txt = path.read_text()
    pattern = re.compile(
        r"\[(NODE_[A-Z0-9_]+)\]\s*=\s*\{\"([^\"]+)\"\s*,.*?,\s*([0-9]+)\s*,",
        re.M,
    )
    out = {}
    for event_id, name, nparams in pattern.findall(txt):
        out[event_id] = {"name": name, "nparams": int(nparams)}
    return out


def parse_defs(path: Path):
    txt = path.read_text()
    pattern = re.compile(r"X\((NODE_[A-Z0-9_]+),\s*([0-9]+)\)")
    out = {}
    for event_id, nparams in pattern.findall(txt):
        out[event_id] = {"nparams": int(nparams)}
    return out


def normalize_event_name(event_id: str):
    for prefix in ("NODE_SYSCALL_", "NODE_SOCKET_"):
        if event_id.startswith(prefix):
            event_id = event_id[len(prefix) :]
            break
    event_id = event_id.lower()
    event_id = re.sub(r"_[0-9]+$", "", event_id)
    return event_id


def main():
    repo = Path(__file__).resolve().parents[1]
    kmodule = parse_kmodule_events(repo / "kmodule/tables/events_table.c")
    defs = parse_defs(repo / "bpf/common/event_table_defs.h")

    missing = sorted(set(kmodule) - set(defs))
    nparam_mismatch = []
    name_mismatch = []

    for event_id in sorted(set(kmodule) & set(defs)):
        kn = kmodule[event_id]["nparams"]
        dn = defs[event_id]["nparams"]
        if kn != dn:
            nparam_mismatch.append((event_id, kn, dn))
        expected_name = normalize_event_name(event_id)
        if kmodule[event_id]["name"] != expected_name:
            # legacy/event aliases may intentionally differ
            name_mismatch.append((event_id, kmodule[event_id]["name"], expected_name))

    print(f"kmodule_events={len(kmodule)} defs_events={len(defs)}")
    print(f"missing_in_defs={len(missing)}")
    for x in missing:
        print(f"MISSING {x}")

    print(f"nparams_mismatch={len(nparam_mismatch)}")
    for event_id, kn, dn in nparam_mismatch:
        print(f"NPARAM_MISMATCH {event_id} kmodule={kn} defs={dn}")

    # informational only
    print(f"name_mismatch_info={len(name_mismatch)}")

    if missing or nparam_mismatch:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
