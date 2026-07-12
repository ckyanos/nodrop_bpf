#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import sys


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


payload = json.load(sys.stdin)
command = "\n".join(strings(payload))
allowed = re.search(r"\bmake\s+(?:vm-build|smoke|demo-runtime|bench-smoke|bench)\b", command)
dangerous = re.search(
    r"(?:^|[;&|]\s*|sudo\s+)(?:insmod\b|rmmod\b|modprobe\s+-r\b)"
    r"|/proc/nodrop_bpf|/proc/sysrq-trigger"
    r"|\bbpftool\s+(?:prog\s+load|link\s+create|net\s+attach)\b",
    command,
)
if dangerous and not allowed:
    print(
        "Blocked physical-host kernel action. Use make vm-build/smoke/demo-runtime/bench-* "
        "so the operation runs in a disposable Guest.",
        file=sys.stderr,
    )
    raise SystemExit(2)
