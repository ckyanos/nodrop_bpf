#!/usr/bin/env python3
#
# Synchronize NoDrop kmod source tables into NoDrop BPF runtime tables.
# This is intentionally a small C-initializer parser, not a hand-written
# projection table.

import argparse
import hashlib
import json
import re
from pathlib import Path


NODROP_ROOT = Path("/root/test/NoDrop")
OUT_DIR = Path("kmodule/bpf/generated")
MAX_PARAMS = 32
MAX_AUTOFILL = 8


def read(path):
    return Path(path).read_text()


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//.*", "", text)
    return text


def split_top(text, sep=","):
    out = []
    start = 0
    brace = bracket = paren = 0
    in_string = False
    esc = False
    for i, ch in enumerate(text):
        if in_string:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            brace += 1
        elif ch == "}":
            brace -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            bracket -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == sep and brace == 0 and bracket == 0 and paren == 0:
            item = text[start:i].strip()
            if item:
                out.append(item)
            start = i + 1
    item = text[start:].strip()
    if item:
        out.append(item)
    return out


def outer_brace(text):
    text = text.strip()
    if not text.startswith("{"):
        raise ValueError(f"expected braced initializer: {text[:80]}")
    depth = 0
    in_string = False
    esc = False
    for i, ch in enumerate(text):
        if in_string:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[1:i], text[i + 1 :]
    raise ValueError(f"unclosed initializer: {text[:80]}")


def array_body(text, symbol):
    m = re.search(rf"\b{re.escape(symbol)}\b[^\n=]*=\s*\{{", text)
    if not m:
        raise ValueError(f"array not found: {symbol}")
    start = text.find("{", m.start())
    body, _ = outer_brace(text[start:])
    return body


def parse_designated_entries(text, symbol):
    body = array_body(strip_comments(text), symbol)
    entries = []
    i = 0
    n = len(body)
    while i < n:
        while i < n and body[i].isspace() or (i < n and body[i] == ","):
            i += 1
        if i >= n:
            break
        if body[i] != "[":
            i += 1
            continue
        end = body.find("]", i)
        key = body[i + 1 : end].strip()
        eq = body.find("=", end)
        brace = body.find("{", eq)
        init, rest = outer_brace(body[brace:])
        entries.append((key, init.strip()))
        i = brace + len(init) + 2
        while i < n and body[i] not in "[":
            i += 1
    return entries


def unquote(s):
    s = s.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


def parse_param(init):
    body, _ = outer_brace(init.strip())
    fields = split_top(body)
    name = unquote(fields[0]) if fields else ""
    typ = fields[1].strip() if len(fields) > 1 else "PT_NONE"
    fmt = fields[2].strip() if len(fields) > 2 else "PF_NA"
    info = fields[3].strip() if len(fields) > 3 else ""
    ninfo = fields[4].strip() if len(fields) > 4 else "0"
    return {
        "name": name,
        "type": typ,
        "fmt": fmt,
        "info": info,
        "ninfo": ninfo,
    }


def parse_event_table(text):
    events = {}
    for event, init in parse_designated_entries(text, "g_event_info"):
        fields = split_top(init)
        if len(fields) < 4:
            raise ValueError(f"bad event entry {event}: {init[:120]}")
        nparams = int(fields[3].strip())
        params = []
        if len(fields) >= 5:
            params_body, _ = outer_brace(fields[4].strip())
            for p in split_top(params_body):
                params.append(parse_param(p))
        parsed_nparams = len(params)
        params = params[:nparams]
        events[event] = {
            "event": event,
            "name": unquote(fields[0]),
            "category": fields[1].strip(),
            "flags": fields[2].strip(),
            "nparams": nparams,
            "parsed_nparams": parsed_nparams,
            "params": params,
        }
    return events


def parse_autofill_arg(init):
    body, _ = outer_brace(init.strip())
    fields = split_top(body)
    arg = {"id": fields[0].strip() if fields else "0", "default": "0"}
    if len(fields) > 1:
        arg["default"] = fields[1].strip()
    return arg


def parse_filler_table(text):
    fillers = {}
    for event, init in parse_designated_entries(text, "g_nod_events"):
        fields = split_top(init)
        m = re.match(r"FILLER_REF\(([^)]+)\)", fields[0].strip())
        if not m:
            raise ValueError(f"{event}: missing FILLER_REF")
        row = {
            "event": event,
            "filler": m.group(1),
            "n_autofill_args": 0,
            "paramtype": "APT_REG",
            "autofill_args": [],
        }
        if len(fields) >= 4:
            row["n_autofill_args"] = int(fields[1].strip())
            row["paramtype"] = fields[2].strip()
            args_body, _ = outer_brace(fields[3].strip())
            row["autofill_args"] = [parse_autofill_arg(x) for x in split_top(args_body)]
            parsed = len(row["autofill_args"])
            row["parsed_autofill_args"] = parsed
            while len(row["autofill_args"]) < row["n_autofill_args"]:
                row["autofill_args"].append({"id": "0", "default": "0"})
            row["autofill_args"] = row["autofill_args"][: row["n_autofill_args"]]
        fillers[event] = row
    return fillers


def parse_fillers_h(text):
    m = re.search(r"#define\s+FILLER_LIST_MAPPER\(FN\)(.*?)(?=\n\s*#define|\n\s*enum|\Z)", text, re.S)
    if not m:
        raise ValueError("FILLER_LIST_MAPPER not found")
    return re.findall(r"FN\(([^)]+)\)", m.group(1))


def parse_syscall_table(text):
    text = strip_comments(text)
    rows = []
    for m in re.finditer(
        r"\[([^\]]+?)\s*-\s*SYSCALL_TABLE_ID0\]\s*=\s*\{([^,{}]+(?:\|[^,{}]+)*),\s*([A-Z0-9_]+)\s*\}",
        text,
    ):
        rows.append(
            {
                "syscall": m.group(1).strip(),
                "flags": " ".join(m.group(2).split()),
                "event": m.group(3).strip(),
            }
        )
    return rows


def checksum(paths):
    h = hashlib.sha256()
    for p in paths:
        h.update(str(p).encode())
        h.update(read(p).encode())
    return h.hexdigest()


def emit_header_prelude(guard):
    return [
        "/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */",
        "/* Generated by scripts/nodrop_bpf_table_sync.py. Do not edit. */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        '#include "../../../include/nodrop_bpf/shared_defs.h"',
        "",
    ]


def c_id(expr):
    expr = expr.strip()
    return expr.replace("AF_ID_RETVAL", "NOD_BPF_AF_ID_RETVAL").replace(
        "AF_ID_USEDEFAULT", "NOD_BPF_AF_ID_USEDEFAULT"
    )


def emit_filler_ids(fillers):
    lines = emit_header_prelude("NODROP_BPF_TABLES_FILLER_IDS_H_")
    lines += ["enum nodrop_bpf_filler_id {"]
    for f in fillers:
        lines.append(f"\tNODROP_BPF_FILLER_{f},")
    lines += ["\tNODROP_BPF_FILLER_MAX,", "};", "", "#endif"]
    return "\n".join(lines) + "\n"


def emit_event_schema(events):
    lines = emit_header_prelude("NODROP_BPF_TABLES_EVENT_SCHEMA_H_")
    lines += [
        "#define NODROP_BPF_MAX_EVENT_PARAMS 32",
        "",
        "struct nodrop_bpf_param_schema {",
        "\tunsigned char type;",
        "\tunsigned char fmt;",
        "\tunsigned char ninfo;",
        "};",
        "",
        "struct nodrop_bpf_event_schema {",
        "\tunsigned char nparams;",
        "\tstruct nodrop_bpf_param_schema params[NODROP_BPF_MAX_EVENT_PARAMS];",
        "};",
        "",
        "static const struct nodrop_bpf_event_schema nodrop_bpf_event_schema[NODE_EVENT_MAX] = {",
    ]
    for event in sorted(events, key=lambda e: events[e]["event"]):
        row = events[event]
        lines.append(f"\t[{event}] = {{")
        lines.append(f"\t\t.nparams = {row['nparams']},")
        if row["params"]:
            lines.append("\t\t.params = {")
            for i, p in enumerate(row["params"]):
                lines.append(
                    f"\t\t\t[{i}] = {{ .type = {p['type']}, .fmt = {p['fmt']}, .ninfo = {p['ninfo']} }},"
                )
            lines.append("\t\t},")
        lines.append("\t},")
    lines += ["};", "", "#endif"]
    return "\n".join(lines) + "\n"


def emit_event_filler_table(events, filler_rows):
    lines = emit_header_prelude("NODROP_BPF_TABLES_EVENT_FILLER_TABLE_H_")
    lines += [
        '#include "filler_ids.h"',
        "",
        "#define NODROP_BPF_MAX_AUTOFILL_ARGS 8",
        "#define NOD_BPF_AF_ID_RETVAL -1",
        "#define NOD_BPF_AF_ID_USEDEFAULT -2",
        "",
        "enum nodrop_bpf_autofill_paramtype {",
        "\tNODROP_BPF_APT_REG = 0,",
        "\tNODROP_BPF_APT_SOCK = 1,",
        "};",
        "",
        "struct nodrop_bpf_autofill_arg {",
        "\tshort id;",
        "\tlong long default_val;",
        "};",
        "",
        "struct nodrop_bpf_event_filler_row {",
        "\tunsigned short filler_id;",
        "\tunsigned short n_autofill_args;",
        "\tunsigned short paramtype;",
        "\tstruct nodrop_bpf_autofill_arg autofill_args[NODROP_BPF_MAX_AUTOFILL_ARGS];",
        "};",
        "",
        "static const struct nodrop_bpf_event_filler_row nodrop_bpf_event_filler_table[NODE_EVENT_MAX] = {",
    ]
    for event in events:
        row = filler_rows.get(event)
        if not row:
            continue
        paramtype = row["paramtype"].replace("APT_REG", "NODROP_BPF_APT_REG").replace(
            "APT_SOCK", "NODROP_BPF_APT_SOCK"
        )
        lines.append(f"\t[{event}] = {{")
        lines.append(f"\t\t.filler_id = NODROP_BPF_FILLER_{row['filler']},")
        lines.append(f"\t\t.n_autofill_args = {row['n_autofill_args']},")
        lines.append(f"\t\t.paramtype = {paramtype},")
        if row["autofill_args"]:
            lines.append("\t\t.autofill_args = {")
            for i, a in enumerate(row["autofill_args"]):
                lines.append(
                    f"\t\t\t[{i}] = {{ .id = {c_id(a['id'])}, .default_val = {a['default']} }},"
                )
            lines.append("\t\t},")
        lines.append("\t},")
    lines += ["};", "", "#endif"]
    return "\n".join(lines) + "\n"


def emit_syscall_table(rows):
    lines = emit_header_prelude("NODROP_BPF_TABLES_SYSCALL_EVENT_TABLE_H_")
    lines += [
        "#ifdef __TARGET_ARCH_x86",
        "#include <asm/unistd_64.h>",
        "#else",
        "#include <asm/unistd.h>",
        "#endif",
        "",
        "#define UF_USED (1U << 0)",
        "#define UF_NEVER_DROP (1U << 1)",
        "#define UF_ALWAYS_DROP (1U << 2)",
        "#define UF_SIMPLEDRIVER_KEEP (1U << 3)",
        "#define NODROP_BPF_SYSCALL_TABLE_SIZE 512",
        "",
        "struct nodrop_bpf_syscall_event_row {",
        "\tunsigned int flags;",
        "\tunsigned short event_type;",
        "};",
        "",
        "static const struct nodrop_bpf_syscall_event_row nodrop_bpf_syscall_event_table[NODROP_BPF_SYSCALL_TABLE_SIZE] = {",
    ]
    for row in rows:
        lines.append(f"#ifdef {row['syscall']}")
        lines.append(
            f"\t[{row['syscall']}] = {{ .flags = {row['flags']}, .event_type = {row['event']} }},"
        )
        lines.append("#endif")
    lines += ["};", "", "#endif"]
    return "\n".join(lines) + "\n"


def emit_dynamic_params(dynamic_params):
    lines = emit_header_prelude("NODROP_BPF_TABLES_DYNAMIC_PARAMS_H_")
    lines += [
        "struct nodrop_bpf_dynamic_param_row {",
        "\tunsigned char type;",
        "\tunsigned char fmt;",
        "};",
        "",
    ]
    for name, rows in dynamic_params.items():
        lines.append(f"static const struct nodrop_bpf_dynamic_param_row {name}[] = {{")
        for idx, row in rows:
            lines.append(f"\t[{idx}] = {{ .type = {row['type']}, .fmt = {row['fmt']} }},")
        lines.append("};")
        lines.append("")
    lines.append("#endif")
    return "\n".join(lines) + "\n"


def parse_dynamic_params(text):
    out = {}
    for m in re.finditer(r"const\s+struct\s+nod_param_info\s+(\w+)\[[^\]]+\]\s*=\s*\{", strip_comments(text)):
        name = m.group(1)
        start = text.find("{", m.start())
        body, _ = outer_brace(strip_comments(text[start:]))
        rows = []
        for idx, init in parse_designated_entries(f"const x y[] = {{{body}}};", "y"):
            fields = split_top(init)
            # Dynamic rows look like {{0}, PT_*, PF_*}
            rows.append((idx, {"type": fields[1].strip(), "fmt": fields[2].strip()}))
        out[name] = rows
    return out


def emit_flags_stub():
    lines = emit_header_prelude("NODROP_BPF_TABLES_FLAGS_TABLE_H_")
    lines += [
        "/* Flags are preserved by symbolic table references in table_audit.json.",
        " * Runtime BPF conversion helpers will add compact tables only when an",
        " * active filler needs them.",
        " */",
        "",
        "#endif",
    ]
    return "\n".join(lines) + "\n"


def emit_meta(paths, audit):
    lines = emit_header_prelude("NODROP_BPF_TABLES_TABLE_META_H_")
    lines += [
        f"#define NODROP_BPF_TABLE_SYNC_SHA256 \"{checksum(paths)}\"",
        f"#define NODROP_BPF_TABLE_EVENT_COUNT {len(audit['events'])}",
        f"#define NODROP_BPF_TABLE_FILLER_COUNT {len(audit['fillers'])}",
        f"#define NODROP_BPF_TABLE_SYSCALL_COUNT {len(audit['syscalls'])}",
        "",
        "#endif",
    ]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nodrop-root", default=str(NODROP_ROOT))
    ap.add_argument("--out-dir", default=str(OUT_DIR))
    args = ap.parse_args()

    root = Path(args.nodrop_root)
    out = Path(args.out_dir)
    paths = {
        "events": root / "kmodule/tables/events_table.c",
        "dynamic": root / "kmodule/tables/dynamic_params_table.c",
        "flags": root / "kmodule/tables/flags_table.c",
        "fillers_table": root / "kmodule/fillers_table.c",
        "syscall_table": root / "kmodule/syscall_table.c",
        "fillers_h": root / "kmodule/fillers.h",
    }
    out.mkdir(parents=True, exist_ok=True)

    events = parse_event_table(read(paths["events"]))
    filler_rows = parse_filler_table(read(paths["fillers_table"]))
    fillers = parse_fillers_h(read(paths["fillers_h"]))
    syscalls = parse_syscall_table(read(paths["syscall_table"]))
    dynamic_params = parse_dynamic_params(read(paths["dynamic"]))

    missing_fillers = sorted(set(filler_rows) - set(events))
    missing_events = sorted(set(events) - set(filler_rows))
    if missing_fillers:
        raise SystemExit(f"event/filler mismatch: filler rows without schema={missing_fillers}")

    audit = {
        "source_sha256": checksum(paths.values()),
        "sources": {k: str(v) for k, v in paths.items()},
        "fillers": fillers,
        "events": [events[k] for k in sorted(events.keys())],
        "event_fillers": [filler_rows[k] for k in sorted(filler_rows.keys())],
        "events_without_filler": missing_events,
        "syscalls": syscalls,
        "dynamic_params": dynamic_params,
    }

    (out / "table_audit.json").write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n")
    (out / "filler_ids.h").write_text(emit_filler_ids(fillers))
    (out / "event_schema.h").write_text(emit_event_schema(events))
    (out / "event_filler_table.h").write_text(emit_event_filler_table(events, filler_rows))
    (out / "syscall_event_table.h").write_text(emit_syscall_table(syscalls))
    (out / "dynamic_params.h").write_text(emit_dynamic_params(dynamic_params))
    (out / "flags_table.h").write_text(emit_flags_stub())
    (out / "table_meta.h").write_text(emit_meta(paths.values(), audit))


if __name__ == "__main__":
    main()
