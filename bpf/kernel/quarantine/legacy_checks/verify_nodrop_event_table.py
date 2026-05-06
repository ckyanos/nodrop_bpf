#!/usr/bin/env python3
"""Verify the BPF event table mirrors NoDrop's source tables."""

from __future__ import annotations

import re
import sys
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]


Param = tuple[str, str, str, str, str]


def split_c_args(text: str) -> list[str]:
    args: list[str] = []
    current: list[str] = []
    depth = 0
    in_string = False
    escaped = False

    for char in text:
        if in_string:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue

        if char == '"':
            in_string = True
            current.append(char)
            continue
        if char == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
            continue
        current.append(char)
        if char in "({[":
            depth += 1
        elif char in ")}]":
            depth -= 1

    if current or text.strip():
        args.append("".join(current).strip())
    return args


def strip_outer_braces(text: str) -> str:
    text = text.strip()
    if not text.startswith("{") or not text.endswith("}"):
        raise ValueError(f"expected braced initializer: {text[:80]}")
    return text[1:-1].strip()


def strip_macro_call(text: str, macro: str) -> str:
    prefix = f"{macro}("
    text = text.strip()
    if not text.startswith(prefix) or not text.endswith(")"):
        raise ValueError(f"expected {macro} call: {text[:80]}")
    return text[len(prefix):-1].strip()


def unquote(text: str) -> str:
    text = text.strip()
    if not text.startswith('"') or not text.endswith('"'):
        return text
    return text[1:-1].replace('\\"', '"').replace("\\\\", "\\")


def parse_event_schema() -> dict[str, tuple[int, tuple[Param, ...]]]:
    text = (REPO / "kmodule/tables/events_table.c").read_text()
    out: dict[str, tuple[int, tuple[Param, ...]]] = {}
    for line in text.splitlines():
        event_match = re.match(r"\s*\[(NODE_[A-Z0-9_]+)\]\s*=", line)
        if not event_match:
            continue

        event = event_match.group(1)
        init = line.split("=", 1)[1].strip()
        if init.endswith(","):
            init = init[:-1].rstrip()
        fields = split_c_args(strip_outer_braces(init))
        nparams = int(fields[3])
        params: list[Param] = []
        if nparams:
            param_init = strip_outer_braces(fields[4])
            current: list[str] = []
            depth = 0
            in_string = False
            escaped = False
            groups: list[str] = []

            for char in param_init:
                if in_string:
                    current.append(char)
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == '"':
                        in_string = False
                    continue
                if char == '"':
                    in_string = True
                    current.append(char)
                    continue
                if char == "{":
                    depth += 1
                if depth:
                    current.append(char)
                if char == "}":
                    depth -= 1
                    if depth == 0:
                        groups.append("".join(current).strip())
                        current = []

            for group in groups[:nparams]:
                parts = split_c_args(strip_outer_braces(group))
                info = parts[3].strip() if len(parts) >= 4 else ""
                ninfo = parts[4].strip() if len(parts) >= 5 else "0"
                params.append((unquote(parts[0]), parts[1].strip(), parts[2].strip(), info, ninfo))
        out[event] = (nparams, tuple(params))
    return out


def parse_autofill_args(text: str, bpf_style: bool = False) -> tuple[tuple[str, str], ...]:
    args: list[tuple[str, str]] = []
    for item in re.findall(r"\{\s*([^{}]*)\s*\}", text):
        if not item.strip():
            continue
        parts = [part.strip() for part in item.split(",")]
        arg_id = parts[0]
        default = parts[1] if len(parts) > 1 and parts[1] else "0"
        if not bpf_style:
            arg_id = arg_id.replace("AF_ID_RETVAL", "NOD_BPF_AF_ID_RETVAL")
            arg_id = arg_id.replace("AF_ID_USEDEFAULT", "NOD_BPF_AF_ID_USEDEFAULT")
        args.append((arg_id, default))
    while len(args) < 8:
        args.append(("0", "0"))
    return tuple(args[:8])


def split_macro_args(text: str) -> list[str]:
    return split_c_args(text)


def parse_nodrop_fillers() -> dict[str, tuple[str, int, str, tuple[tuple[str, str], ...]]]:
    text = (REPO / "kmodule/fillers_table.c").read_text()
    out: dict[str, tuple[str, int, str, tuple[tuple[str, str], ...]]] = {}
    skip_ifdef_arm = False
    use_else_arm = True

    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("#ifdef _64BIT_ARGS_SINGLE_REGISTER"):
            skip_ifdef_arm = True
            use_else_arm = False
            continue
        if skip_ifdef_arm and line.startswith("#else"):
            use_else_arm = True
            continue
        if skip_ifdef_arm and line.startswith("#endif"):
            skip_ifdef_arm = False
            use_else_arm = True
            continue
        if skip_ifdef_arm and not use_else_arm:
            continue

        match = re.match(
            r"\[(NODE_[A-Z0-9_]+)\]\s*=\s*\{FILLER_REF\(([^)]+)\)(.*)\},",
            line,
        )
        if not match:
            continue
        event, filler, rest = match.group(1), match.group(2), match.group(3).strip()
        n_autofill = 0
        paramtype = "NOD_BPF_APT_REG"
        autofill_args = tuple([("0", "0")] * 8)
        if rest.startswith(","):
            detail = re.match(r",\s*(\d+)\s*,\s*(APT_[A-Z]+)\s*,", rest)
            if not detail:
                raise ValueError(f"cannot parse NoDrop autofill detail for {event}: {rest}")
            n_autofill = int(detail.group(1))
            paramtype = f"NOD_BPF_{detail.group(2)}"
            autofill_args = parse_autofill_args(rest)
        out[event] = (f"NOD_BPF_NOD_FILLER_{filler}", n_autofill, paramtype, autofill_args)
    return out


def parse_bpf_params(text: str) -> tuple[Param, ...]:
    body = strip_macro_call(text, "NOD_BPF_PARAMS")
    if not body:
        return tuple()
    params: list[Param] = []
    for raw in split_c_args(body):
        parts = split_c_args(strip_macro_call(raw, "NOD_BPF_PARAM"))
        params.append((unquote(parts[0]), parts[1], parts[2], unquote(parts[3]), parts[4]))
    return tuple(params)


def parse_bpf_table() -> dict[str, tuple[str, int, int, str, tuple[tuple[str, str], ...], tuple[Param, ...]]]:
    text = (REPO / "bpf/kernel/event_table.h").read_text()
    out: dict[str, tuple[str, int, int, str, tuple[tuple[str, str], ...], tuple[Param, ...]]] = {}
    for line in text.splitlines():
        macro = re.match(
            r"\s*\[(NODE_[A-Z0-9_]+)\]\s*=\s*NOD_BPF_EVENT_SCHEMA\((.*)\),",
            line,
        )
        if macro:
            args = split_macro_args(macro.group(2))
            out[macro.group(1)] = (
                f"NOD_BPF_NOD_FILLER_{args[0]}",
                int(args[1]),
                0,
                "NOD_BPF_APT_REG",
                tuple([("0", "0")] * 8),
                parse_bpf_params(args[2]),
            )
            continue

        macro_af = re.match(
            r"\s*\[(NODE_[A-Z0-9_]+)\]\s*=\s*NOD_BPF_EVENT_SCHEMA_AF\((.*)\),",
            line,
        )
        if macro_af:
            args = split_macro_args(macro_af.group(2))
            autofill_text = args[4]
            out[macro_af.group(1)] = (
                f"NOD_BPF_NOD_FILLER_{args[0]}",
                int(args[1]),
                int(args[2]),
                args[3],
                parse_autofill_args(autofill_text, bpf_style=True),
                parse_bpf_params(args[5]),
            )
            continue

        match = re.match(
            r"\s*\[(NODE_[A-Z0-9_]+)\]\s*=\s*\{(NOD_BPF_NOD_FILLER_[^,]+),\s*(\d+),\s*(\d+),\s*(NOD_BPF_APT_[^,]+),\s*(.*)\}\s*,",
            line,
        )
        if match:
            out[match.group(1)] = (
                match.group(2),
                int(match.group(3)),
                int(match.group(4)),
                match.group(5),
                parse_autofill_args(match.group(6), bpf_style=True),
                tuple(),
            )
    return out


def parse_bpf_event_values() -> dict[str, int]:
    text = (REPO / "bpf/common/shared_defs.h").read_text()
    return {
        match.group(1): int(match.group(2))
        for match in re.finditer(r"\b(NODE_[A-Z0-9_]+)\s*=\s*(\d+)", text)
    }


def parse_bpf_dispatch_events() -> set[str]:
    text = (REPO / "bpf/kernel/event_dispatch_table.h").read_text()
    return {
        match.group(1)
        for match in re.finditer(r"NOD_BPF_EVENT_DISPATCH_ENTRY\((NODE_[A-Z0-9_]+),", text)
    }


def verify_no_bpf_local_event_dispatch(errors: list[str]) -> None:
    values = parse_bpf_event_values()
    max_event = values["NODE_EVENT_MAX"]
    checked_files = [
        REPO / "bpf/kernel/event_dispatch_table.h",
        REPO / "bpf/kernel/syscall_table_entries.h",
    ]

    for path in checked_files:
        text = path.read_text()
        for match in re.finditer(r"\b(NODE_[A-Z0-9_]+)\b", text):
            event = match.group(1)
            value = values.get(event)
            if value is not None and value >= max_event:
                line = text.count("\n", 0, match.start()) + 1
                rel = path.relative_to(REPO)
                errors.append(f"{rel}:{line}: BPF-local event {event}={value} is outside NODE_EVENT_MAX")


def main() -> int:
    event_schema = parse_event_schema()
    nodrop = parse_nodrop_fillers()
    bpf = parse_bpf_table()
    dispatch = parse_bpf_dispatch_events()

    errors: list[str] = []
    for event, (expected_nparams, expected_params) in sorted(event_schema.items()):
        if event not in bpf:
            errors.append(f"missing BPF event table entry from g_event_info: {event}")
            continue
        bpf_nparams = bpf[event][1]
        bpf_params = bpf[event][5]
        if bpf_nparams != expected_nparams:
            errors.append(f"{event}: nparams {bpf_nparams} != {expected_nparams}")
        if len(bpf_params) != expected_nparams:
            errors.append(f"{event}: listed params {len(bpf_params)} != nparams {expected_nparams}")
        if bpf_params != expected_params:
            errors.append(f"{event}: params {bpf_params} != {expected_params}")

    for event, (filler, n_autofill, paramtype, autofill_args) in sorted(nodrop.items()):
        if event not in bpf:
            errors.append(f"missing BPF event table entry: {event}")
            continue
        bpf_filler, bpf_nparams, bpf_autofill, bpf_paramtype, bpf_autofill_args, _ = bpf[event]
        if bpf_filler != filler:
            errors.append(f"{event}: filler {bpf_filler} != {filler}")
        if bpf_autofill != n_autofill:
            errors.append(f"{event}: n_autofill {bpf_autofill} != {n_autofill}")
        if bpf_paramtype != paramtype:
            errors.append(f"{event}: paramtype {bpf_paramtype} != {paramtype}")
        if bpf_autofill_args != autofill_args:
            errors.append(f"{event}: autofill args {bpf_autofill_args} != {autofill_args}")

    extra = sorted(set(bpf) - set(event_schema))
    if extra:
        errors.append("BPF table has entries not in NoDrop g_event_info: " + ", ".join(extra))
    missing_dispatch = sorted(dispatch - set(bpf))
    if missing_dispatch:
        errors.append("BPF dispatch has no event table entry: " + ", ".join(missing_dispatch))
    verify_no_bpf_local_event_dispatch(errors)

    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1

    legacy_only = len(set(event_schema) - set(nodrop))
    print(
        f"verified {len(bpf)} BPF event table entries and full param schemas against NoDrop g_event_info; "
        f"{len(nodrop)} entries also match g_nod_events, {legacy_only} legacy metadata-only events have BPF fillers"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
