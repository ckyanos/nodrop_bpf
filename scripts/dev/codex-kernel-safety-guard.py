#!/usr/bin/env python3
from __future__ import annotations

import ast
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Iterator


ROOT = Path(
    os.environ.get(
        "NODROP_CODEX_GUARD_ROOT",
        str(Path(__file__).resolve().parents[2]),
    )
).resolve()
COMMAND_KEYS = {"cmd", "command"}
SHELL_NAMES = {"bash", "dash", "sh", "zsh"}
READ_ONLY_COMMANDS = {"awk", "cat", "git", "grep", "ls", "rg", "sed", "stat"}
SYSDIG_FORMAL_TARGETS = {
    "bench",
    "bpf_unified_bench",
    "guest-bench",
    "guest-sysdig-bench-formal",
    "sysdig-bench",
    "sysdig-bench-formal",
}
LUA_FORMAL_TARGETS = {"guest-lua-bench", "lua-bench"}
COMPLETE_SMOKE_TARGETS = {
    "bench-smoke",
    "guest-sysdig-bench-smoke",
    "sysdig-bench-smoke",
}
CONTROLLED_TARGETED_TARGET_PROFILES = {
    "sysdig-targeted-bench-smoke": "burst",
    "sysdig-targeted-bench": "burst",
    "sysdig-targeted-normal-bench-smoke": "normal-1k",
    "sysdig-targeted-normal-bench": "normal-1k",
    "sysdig-targeted-normal-5k-bench-smoke": "normal-5k",
    "sysdig-targeted-normal-5k-bench": "normal-5k",
}
CONTROLLED_TARGETED_TARGETS = set(CONTROLLED_TARGETED_TARGET_PROFILES)
SYSDIG_MODES = {
    "baseline",
    "nodrop-global",
    "sysdig-kmod",
    "sysdig-modern-bpf",
}
SYSDIG_WORKLOADS = {
    "common_event_oracle",
    "io_pwrite_6s",
    "nginx_wrk_6s",
    "redis_get_300k",
    "redis_set_300k",
}
CONTROLLED_TARGETED_MODES = {
    "baseline",
    "nodrop-targeted",
    "sysdig-kmod-filtered",
    "sysdig-modern-bpf-filtered",
}
CONTROLLED_TARGETED_MODE_CSV = (
    "baseline,nodrop-targeted,sysdig-kmod-filtered,sysdig-modern-bpf-filtered"
)
CONTROLLED_TARGETED_WORKLOAD_CSV = "common_event_oracle"
PLACEHOLDERS = {
    "",
    "none",
    "pending",
    "pending implementation",
    "tbd",
    "todo",
    "unknown",
}


class GuardError(RuntimeError):
    pass


def strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def command_values(value: object) -> list[str]:
    commands: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in COMMAND_KEYS and isinstance(item, str):
                commands.append(item)
            else:
                commands.extend(command_values(item))
    elif isinstance(value, list):
        for item in value:
            commands.extend(command_values(item))
    return commands


def decode_js_literal(value: str) -> str:
    if value.startswith("`"):
        return value[1:-1]
    try:
        decoded = ast.literal_eval(value)
    except (SyntaxError, ValueError):
        return value[1:-1]
    return decoded if isinstance(decoded, str) else ""


def command_text(payload: object) -> str:
    commands = command_values(payload)
    if commands:
        return "\n".join(commands)

    flattened = "\n".join(strings(payload))
    if "tools.apply_patch" in flattened and "tools.exec_command" not in flattened:
        return ""
    if "tools.exec_command" in flattened:
        literal_re = re.compile(
            r"\b(?:cmd|command)\s*:\s*"
            r"(?P<literal>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"
        )
        extracted = [
            decode_js_literal(match.group("literal"))
            for match in literal_re.finditer(flattened)
        ]
        if extracted:
            return "\n".join(extracted)
    return flattened


def token_segments(command: str) -> list[list[str]]:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return [[command]]

    segments: list[list[str]] = []
    current: list[str] = []
    for token in tokens:
        if token and set(token) <= {";", "&", "|", "\n"}:
            if current:
                segments.append(current)
                current = []
            continue
        current.append(token)
    if current:
        segments.append(current)
    return segments


def is_assignment(token: str) -> bool:
    return re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", token) is not None


def skip_options(tokens: list[str], index: int, options_with_values: set[str]) -> int:
    while index < len(tokens) and tokens[index].startswith("-"):
        option = tokens[index]
        index += 1
        if option in options_with_values and index < len(tokens):
            index += 1
    return index


def command_index(tokens: list[str]) -> int | None:
    index = 0
    while index < len(tokens) and is_assignment(tokens[index]):
        index += 1
    while index < len(tokens):
        executable = Path(tokens[index]).name
        if executable == "env":
            index = skip_options(tokens, index + 1, {"-C", "-S", "-u"})
            while index < len(tokens) and is_assignment(tokens[index]):
                index += 1
            continue
        if executable == "sudo":
            index = skip_options(tokens, index + 1, {"-C", "-D", "-g", "-h", "-p", "-u"})
            continue
        if executable in {"command", "nohup", "time"}:
            index = skip_options(tokens, index + 1, set())
            continue
        return index
    return None


def invocations(command: str) -> Iterator[tuple[list[str], list[str]]]:
    for segment in token_segments(command):
        index = command_index(segment)
        if index is None:
            continue
        argv = segment[index:]
        executable = Path(argv[0]).name
        if executable in SHELL_NAMES:
            for option_index, option in enumerate(argv[1:], start=1):
                if option.startswith("-") and "c" in option[1:] and option_index + 1 < len(argv):
                    yield from invocations(argv[option_index + 1])
                    break
            continue
        yield segment, argv


def direct_host_action(argv: list[str]) -> str | None:
    executable = Path(argv[0]).name
    if executable in {"insmod", "rmmod"}:
        return executable
    if executable == "modprobe" and any(
        argument in {"-r", "--remove"} for argument in argv[1:]
    ):
        return "modprobe --remove"
    if executable == "bpftool" and argv[1:3] in (
        ["prog", "load"],
        ["link", "create"],
        ["net", "attach"],
    ):
        return "bpftool " + " ".join(argv[1:3])
    if executable not in READ_ONLY_COMMANDS:
        for token in argv[1:]:
            if token == "/proc/sysrq-trigger" or token.startswith("/proc/nodrop_bpf"):
                return token
    return None


def assignment_values(tokens: list[str], key: str) -> list[str]:
    prefix = key + "="
    return [token[len(prefix) :] for token in tokens if token.startswith(prefix)]


def one_literal_value(values: list[str], allowed: set[str]) -> bool:
    return len(values) == 1 and values[0] in allowed


def focused_smoke(all_tokens: list[str]) -> bool:
    return one_literal_value(
        assignment_values(all_tokens, "SYSDIG_BENCH_SMOKE_MODES"), SYSDIG_MODES
    ) and one_literal_value(
        assignment_values(all_tokens, "SYSDIG_BENCH_SMOKE_WORKLOADS"),
        SYSDIG_WORKLOADS,
    )


def controlled_targeted_assignments(
    all_tokens: list[str], target: str
) -> tuple[bool, str | None]:
    """Validate the explicit controlled-targeted Make contract.

    The Make target hard-codes the suite, selector, and workload.  User
    overrides are accepted only for the seed and (for the repeated target)
    the repetition count; accepting a global Sysdig selector here would make
    it possible to silently fall back to the system-global suite.
    """

    def one(key: str) -> str | None:
        values = assignment_values(all_tokens, key)
        if len(values) > 1:
            raise GuardError(f"duplicate controlled targeted assignment: {key}")
        return values[0] if values else None

    controlled = one("CONTROLLED_TARGETED")
    if controlled not in (None, "1"):
        return False, "CONTROLLED_TARGETED must remain 1 for the explicit target"
    smoke = one("CONTROLLED_TARGETED_SMOKE")
    expected_smoke = "1" if target.endswith("-smoke") else "0"
    if smoke not in (None, expected_smoke):
        return False, f"{target} fixes CONTROLLED_TARGETED_SMOKE={expected_smoke}"
    profile = one("CONTROLLED_TARGETED_PROFILE")
    expected_profile = CONTROLLED_TARGETED_TARGET_PROFILES[target]
    if profile not in (None, expected_profile):
        return False, f"{target} fixes CONTROLLED_TARGETED_PROFILE={expected_profile}"
    modes = one("CONTROLLED_TARGETED_MODES")
    if modes not in (None, CONTROLLED_TARGETED_MODE_CSV):
        return False, "controlled targeted modes are fixed"
    workloads = one("CONTROLLED_TARGETED_WORKLOADS")
    if workloads not in (None, CONTROLLED_TARGETED_WORKLOAD_CSV):
        return False, "controlled targeted workload is fixed"
    if one("SYSDIG_BENCH_SMOKE_MODES") not in (None, "") or one(
        "SYSDIG_BENCH_SMOKE_WORKLOADS"
    ) not in (None, ""):
        return False, "controlled targeted target cannot take global Sysdig selections"
    vm = one("VM")
    if vm not in (None, "nodrop-compare-68"):
        return False, "controlled targeted benchmark requires VM=nodrop-compare-68"
    seed = one("BENCH_SEED")
    if seed is not None and not re.fullmatch(r"[0-9]+", seed):
        return False, "BENCH_SEED must be a non-negative integer"
    repeats = one("BENCH_REPEATS")
    if repeats is not None and not re.fullmatch(r"[0-9]+", repeats):
        return False, "BENCH_REPEATS must be a non-negative integer"
    if repeats is not None:
        if target.endswith("-smoke") and repeats != "1":
            return False, "controlled targeted smoke requires BENCH_REPEATS=1"
        if (
            expected_profile in {"normal-1k", "normal-5k"}
            and not target.endswith("-smoke")
            and repeats != "10"
        ):
            return False, "normal-load controlled targeted benchmark requires BENCH_REPEATS=10"
        if not target.endswith("-smoke") and int(repeats) < 10:
            return False, "controlled targeted benchmark requires BENCH_REPEATS>=10"
    return True, None


def controlled_targeted_actions(
    all_tokens: list[str], argv: list[str]
) -> list[tuple[str, str]]:
    executable = Path(argv[0]).name
    if executable in {"gmake", "make"}:
        targets = {
            token
            for token in argv[1:]
            if not is_assignment(token) and not token.startswith("-")
        }
        selected = targets.intersection(CONTROLLED_TARGETED_TARGETS)
        if selected:
            if len(selected) != 1:
                raise GuardError("select exactly one controlled targeted benchmark target")
            target = next(iter(selected))
            valid, reason = controlled_targeted_assignments(all_tokens, target)
            if not valid:
                raise GuardError(reason or "invalid controlled targeted benchmark selection")
            return [("controlled", "controlled-targeted")]
        implicit_values = assignment_values(all_tokens, "CONTROLLED_TARGETED")
        if any(value != "0" for value in implicit_values):
            raise GuardError(
                "CONTROLLED_TARGETED=1 is valid only with an explicit controlled targeted Make target"
            )
    elif executable == "run-vm.sh":
        controlled_values = assignment_values(all_tokens, "CONTROLLED_TARGETED")
        if any(value != "0" for value in controlled_values):
            raise GuardError(
                "controlled targeted runs must use an explicit sysdig-targeted-bench Make target"
            )
    return []


def make_actions(all_tokens: list[str], argv: list[str]) -> list[tuple[str, str]]:
    if Path(argv[0]).name not in {"gmake", "make"}:
        return []
    if any(
        token in {"-n", "--dry-run", "--just-print", "--recon"}
        for token in argv[1:]
    ):
        return []

    targets = set(argv[1:])
    actions: list[tuple[str, str]] = []
    if targets & SYSDIG_FORMAL_TARGETS:
        actions.append(("formal", "formal-sysdig"))
    if targets & LUA_FORMAL_TARGETS:
        actions.append(("formal", "formal-lua"))
    if targets & COMPLETE_SMOKE_TARGETS and not focused_smoke(all_tokens):
        actions.append(("complete-smoke", "complete-smoke"))
    return actions


def runner_actions(all_tokens: list[str], argv: list[str]) -> list[tuple[str, str]]:
    if Path(argv[0]).name != "run-vm.sh":
        return []
    arguments = set(argv[1:])
    actions: list[tuple[str, str]] = []
    if arguments & {"bench", "guest-bench", "guest-sysdig-bench-formal", "sysdig-bench-formal"}:
        actions.append(("formal", "formal-sysdig"))
    if arguments & {"guest-lua-bench", "lua-bench"}:
        actions.append(("formal", "formal-lua"))
    if arguments & {"bench-smoke", "guest-sysdig-bench-smoke", "sysdig-bench-smoke"}:
        if not focused_smoke(all_tokens):
            actions.append(("complete-smoke", "complete-smoke"))
    return actions


def benchmark_actions(all_tokens: list[str], argv: list[str]) -> list[tuple[str, str]]:
    return controlled_targeted_actions(all_tokens, argv) + make_actions(
        all_tokens, argv
    ) + runner_actions(all_tokens, argv)


def run_git_result(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_git(*args: str, check: bool = True) -> str:
    result = run_git_result(*args)
    if check and result.returncode != 0:
        raise GuardError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout.strip()


def validate_active_record() -> None:
    checker = ROOT / "scripts/dev/development_record.py"
    if not checker.is_file():
        raise GuardError("canonical development-record checker is missing")
    result = subprocess.run(
        [sys.executable, str(checker), "check"],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if result.returncode != 0:
        raise GuardError(result.stdout.strip() or "active development record is invalid")


def parse_frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    if not lines or lines[0] != "---":
        raise GuardError("active development record has no YAML frontmatter")
    try:
        end = lines.index("---", 1)
    except ValueError as exc:
        raise GuardError("active development record has unclosed YAML frontmatter") from exc
    metadata: dict[str, str] = {}
    for line in lines[1:end]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition(":")
        if not separator or not key.strip() or not value.strip():
            raise GuardError(f"invalid active-record frontmatter line: {line!r}")
        key = key.strip()
        if key in metadata:
            raise GuardError(f"duplicate active-record frontmatter key: {key}")
        metadata[key] = value.strip().strip('"')
    return metadata


def active_record() -> tuple[str, dict[str, str]]:
    validate_active_record()
    pointer_value = run_git("rev-parse", "--git-path", "nodrop-active-record")
    pointer = Path(pointer_value)
    if not pointer.is_absolute():
        pointer = ROOT / pointer
    if not pointer.is_file():
        raise GuardError("no active development record; run make dev-start or dev-resume")

    relative = pointer.read_text(encoding="utf-8").strip()
    relative_path = Path(relative)
    if relative_path.parts[:2] != ("docs", "development-records"):
        raise GuardError("active record must be under docs/development-records")
    record = (ROOT / relative_path).resolve()
    try:
        record.relative_to(ROOT)
    except ValueError as exc:
        raise GuardError("active development record is outside the repository") from exc
    if not record.is_file():
        raise GuardError(f"active development record is missing: {relative}")
    return relative, parse_frontmatter(record.read_text(encoding="utf-8"))


def evidence_exists(value: str | None) -> bool:
    if value is None or value.strip().lower() in PLACEHOLDERS:
        return False
    path = Path(value)
    if not path.is_absolute():
        path = ROOT / path
    return path.exists()


def full_commit(value: str | None) -> bool:
    return value is not None and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def source_equivalent(commit: str, relative_record: str) -> bool:
    if not full_commit(commit):
        return False
    if run_git_result("cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
        return False
    result = run_git_result(
        "diff",
        "--quiet",
        commit,
        "HEAD",
        "--",
        ".",
        f":(exclude){relative_record}",
    )
    return result.returncode == 0


def clean_worktree() -> bool:
    return not run_git("status", "--porcelain", "--untracked-files=normal")


def parent_metadata(relative: str) -> dict[str, str] | None:
    result = run_git_result("show", f"HEAD^:{relative}")
    if result.returncode != 0 or not result.stdout:
        return None
    return parse_frontmatter(result.stdout)


def complete_smoke_gate(relative: str, metadata: dict[str, str]) -> str | None:
    if metadata.get("benchmark_phase") != "complete-smoke":
        return "benchmark_phase must be complete-smoke"
    if metadata.get("benchmark_failure_gate") != "clear":
        return "benchmark_failure_gate must be clear"
    if metadata.get("benchmark_blocker") != "none":
        return "benchmark_blocker must be none"
    if not evidence_exists(metadata.get("benchmark_focused_evidence")):
        return "benchmark_focused_evidence must exist"
    focused_commit = metadata.get("benchmark_focused_commit", "")
    if not source_equivalent(focused_commit, relative):
        return "focused evidence is not source-equivalent to HEAD"
    if metadata.get("benchmark_candidate_commit") != "SELF":
        return "benchmark_candidate_commit must be SELF in the gate-opening commit"
    if not clean_worktree():
        return "complete comparison smoke requires a clean worktree"
    parent = parent_metadata(relative)
    if parent and (
        parent.get("benchmark_phase") == "complete-smoke"
        and parent.get("benchmark_candidate_commit") == "SELF"
    ):
        return "complete-smoke gate was not opened by the current commit"
    return None


def formal_gate(relative: str, metadata: dict[str, str]) -> str | None:
    if metadata.get("benchmark_phase") != "formal":
        return "benchmark_phase must be formal"
    if metadata.get("benchmark_failure_gate") != "clear":
        return "benchmark_failure_gate must be clear"
    if metadata.get("benchmark_blocker") != "none":
        return "benchmark_blocker must be none"
    if not evidence_exists(metadata.get("benchmark_focused_evidence")):
        return "benchmark_focused_evidence must exist"
    if not evidence_exists(metadata.get("benchmark_complete_smoke_evidence")):
        return "benchmark_complete_smoke_evidence must exist"
    candidate = metadata.get("benchmark_candidate_commit", "")
    complete_commit = metadata.get("benchmark_complete_smoke_commit", "")
    focused_commit = metadata.get("benchmark_focused_commit", "")
    if not full_commit(candidate) or complete_commit != candidate:
        return "formal phase must name the complete-smoke candidate commit"
    if not source_equivalent(focused_commit, relative):
        return "focused evidence is not source-equivalent to HEAD"
    if not source_equivalent(candidate, relative):
        return "complete-smoke candidate is not source-equivalent to HEAD"
    if not clean_worktree():
        return "formal benchmark requires a clean worktree"
    parent = parent_metadata(relative)
    if parent and parent.get("benchmark_phase") == "formal":
        return "formal gate was not opened by the current transition commit"
    return None


def consumed_path() -> Path:
    value = run_git("rev-parse", "--git-path", "nodrop-benchmark-guard-consumed.json")
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def consume_authorizations(record_id: str, keys: list[str]) -> None:
    if len(keys) != len(set(keys)):
        raise GuardError("one command payload cannot repeat a benchmark phase action")
    head = run_git("rev-parse", "HEAD")
    path = consumed_path()
    state: dict[str, object] = {}
    if path.is_file():
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            state = {}
    consumed = set()
    if state.get("head") == head and state.get("record_id") == record_id:
        raw = state.get("consumed", [])
        if isinstance(raw, list):
            consumed = {item for item in raw if isinstance(item, str)}
    overlap = consumed.intersection(keys)
    if overlap:
        raise GuardError(
            "benchmark authorization already consumed for " + ", ".join(sorted(overlap))
        )
    consumed.update(keys)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(
            {"head": head, "record_id": record_id, "consumed": sorted(consumed)},
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def block(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(2)


def main() -> None:
    payload = json.load(sys.stdin)
    command = command_text(payload)
    actions: list[tuple[str, str]] = []
    try:
        for all_tokens, argv in invocations(command):
            dangerous = direct_host_action(argv)
            if dangerous:
                block(
                    "Blocked physical-host kernel action "
                    f"({dangerous}). Use a repository VM-backed Make target so the "
                    "operation runs in a disposable Guest."
                )
            actions.extend(benchmark_actions(all_tokens, argv))

        if not actions:
            return

        relative, metadata = active_record()
        keys: list[str] = []
        for action, key in actions:
            if action == "complete-smoke":
                reason = complete_smoke_gate(relative, metadata)
                if reason:
                    block(
                        "Blocked unscoped Sysdig comparison smoke: "
                        f"{reason}. Record source-bound focused evidence and open "
                        "one clean complete-smoke candidate, or use one literal "
                        "mode and one literal workload for diagnosis."
                    )
            elif action == "formal":
                reason = formal_gate(relative, metadata)
                if reason:
                    block(
                        "Blocked formal benchmark: "
                        f"{reason}. Record source-bound focused and complete-smoke "
                        "evidence, then open a clean formal transition."
                    )
            if action != "controlled":
                keys.append(key)
        if keys:
            consume_authorizations(metadata["record_id"], keys)
    except GuardError as exc:
        block(f"Blocked benchmark phase transition: {exc}")


if __name__ == "__main__":
    main()
