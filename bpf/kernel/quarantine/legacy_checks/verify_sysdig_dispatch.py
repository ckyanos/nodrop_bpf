#!/usr/bin/env python3
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / "bpf" / "kernel"
USER = ROOT / "bpf" / "user"

SYSDIG_ONLY = {
    "NODE_SYSCALL_LLSEEK": "sys_llseek_x",
    "NODE_SYSCALL_GETPID": "sys_autofill",
    "NODE_SYSCALL_GETPPID": "sys_autofill",
    "NODE_SYSCALL_GETTID": "sys_autofill",
    "NODE_SYSCALL_GETPGRP": "sys_autofill",
    "NODE_SYSCALL_GETPGID": "sys_autofill",
    "NODE_SYSCALL_GETSID": "sys_single_x",
    "NODE_SYSCALL_UMASK": "sys_single_x",
    "NODE_SYSCALL_PERSONALITY": "sys_single_x",
    "NODE_SYSCALL_GETPRIORITY": "sys_single_x",
    "NODE_SYSCALL_SETPRIORITY": "sys_single_x",
    "NODE_SYSCALL_GETRUSAGE": "sys_single_x",
    "NODE_SYSCALL_SCHED_YIELD": "sys_single_x",
    "NODE_SYSCALL_TIMES": "sys_single_x",
    "NODE_SYSCALL_UNAME": "sys_single_x",
    "NODE_SYSCALL_GETTIMEOFDAY": "sys_single_x",
    "NODE_SYSCALL_GETRANDOM": "sys_single_x",
    "NODE_SYSCALL_CLOCK_GETTIME": "sys_single_x",
    "NODE_SYSCALL_CLOCK_GETRES": "sys_single_x",
    "NODE_SYSCALL_TIME": "sys_single_x",
    "NODE_SYSCALL_FSYNC": "sys_single_x",
    "NODE_SYSCALL_FDATASYNC": "sys_single_x",
    "NODE_SYSCALL_SYNC": "sys_single_x",
    "NODE_SYSCALL_SYNCFS": "sys_single_x",
    "NODE_SYSCALL_STATFS": "sys_single_x",
    "NODE_SYSCALL_FSTATFS": "sys_single_x",
    "NODE_SYSCALL_TRUNCATE": "sys_single_x",
    "NODE_SYSCALL_FTRUNCATE": "sys_single_x",
    "NODE_SYSCALL_FALLOCATE": "sys_single_x",
    "NODE_SYSCALL_SYNC_FILE_RANGE": "sys_single_x",
    "NODE_SYSCALL_FACCESSAT": "sys_single_x",
    "NODE_SYSCALL_UTIME": "sys_single_x",
    "NODE_SYSCALL_UTIMES": "sys_single_x",
    "NODE_SYSCALL_UTIMENSAT": "sys_single_x",
    "NODE_SYSCALL_READLINK": "sys_single_x",
    "NODE_SYSCALL_READLINKAT": "sys_single_x",
    "NODE_SYSCALL_STATX": "sys_single_x",
    "NODE_SYSCALL_GETCPU": "sys_single_x",
    "NODE_SYSCALL_SYSINFO": "sys_single_x",
    "NODE_SYSCALL_GETGROUPS": "sys_single_x",
    "NODE_SYSCALL_SETGROUPS": "sys_single_x",
    "NODE_SYSCALL_CAPGET": "sys_single_x",
    "NODE_SYSCALL_SCHED_SETAFFINITY": "sys_single_x",
    "NODE_SYSCALL_SCHED_GETAFFINITY": "sys_single_x",
    "NODE_SYSCALL_SET_TID_ADDRESS": "sys_single_x",
    "NODE_SYSCALL_SET_ROBUST_LIST": "sys_single_x",
    "NODE_SYSCALL_GET_ROBUST_LIST": "sys_single_x",
    "NODE_SYSCALL_EPOLL_CTL": "sys_single_x",
    "NODE_SYSCALL_SYSLOG": "sys_single_x",
    "NODE_SYSCALL_PAUSE": "sys_single_x",
    "NODE_SYSCALL_SCHED_SETPARAM": "sys_single_x",
    "NODE_SYSCALL_SCHED_GETPARAM": "sys_single_x",
    "NODE_SYSCALL_SCHED_SETSCHEDULER": "sys_single_x",
    "NODE_SYSCALL_SCHED_GETSCHEDULER": "sys_single_x",
    "NODE_SYSCALL_SCHED_GET_PRIORITY_MAX": "sys_single_x",
    "NODE_SYSCALL_GETITIMER": "sys_single_x",
    "NODE_SYSCALL_SETITIMER": "sys_single_x",
    "NODE_SYSCALL_ALARM": "sys_single_x",
    "NODE_SYSCALL_SCHED_GET_PRIORITY_MIN": "sys_single_x",
    "NODE_SYSCALL_SCHED_RR_GET_INTERVAL": "sys_single_x",
    "NODE_SYSCALL_EXIT": "sys_autofill",
    "NODE_SYSCALL_EXIT_GROUP": "sys_autofill",
}


def norm_event(event: str) -> str:
    event = re.sub(r"_E$", "", event)
    event = re.sub(r"_X$", "", event)
    event = re.sub(r"_[0-9]+$", "", event)
    return event


def load_sysdig_fillers():
    text = (KERNEL / "sysdig_fillers_table.c").read_text()
    table = {}
    for event, filler in re.findall(r"\[PPME_([A-Z0-9_]+)\]\s*=\s*\{FILLER_REF\(([^)]+)\)", text):
        key = norm_event(event)
        score = (2 if event.endswith("_X") else 1, len(event))
        if key not in table or score >= table[key][0]:
            table[key] = (score, filler)
    return {key: filler for key, (_, filler) in table.items()}


def load_nod_filler_list():
    text = (KERNEL / "nod_event_fillers_list.h").read_text()
    return set(re.findall(r"FN\(([A-Za-z0-9_]+)\)", text))


def expected_filler(node: str, sysdig):
    if node in SYSDIG_ONLY:
        return SYSDIG_ONLY[node]
    key = node.replace("NODE_", "")
    return sysdig.get(norm_event(key)) or sysdig.get(key)


def main():
	sysdig = load_sysdig_fillers()
	dispatch = (KERNEL / "event_dispatch_table.h").read_text()
	errors = []
	dispatch_fillers = set()
	for node, filler in re.findall(
		r"NOD_BPF_EVENT_DISPATCH_ENTRY\((NODE_[A-Z0-9_]+),\s*NOD_BPF_FILLER_([a-zA-Z0-9_]+)\)",
		dispatch,
	):
		dispatch_fillers.add(filler)
		expected = expected_filler(node, sysdig)
		if expected is None:
			errors.append(f"{node}: no sysdig filler mapping")
		elif filler != expected:
			errors.append(f"{node}: got {filler}, expected {expected}")

	user = (USER / "nodrop.c").read_text()
	bpf_sources = [(KERNEL / "nodrop.bpf.c").read_text()]
	tail_called_dir = KERNEL / "nod_tail_called"
	if tail_called_dir.exists():
		bpf_sources.extend(path.read_text() for path in sorted(tail_called_dir.glob("*.h")))
		bpf_sources.extend(path.read_text() for path in sorted(tail_called_dir.glob("*.bpf.c")))
	bpf = "\n".join(bpf_sources)
	bindings = re.findall(
		r"NOD_TAIL_BIND\(([^,]+),\s*\"([^\"]+)\",\s*\"([^\"]+)\"\)",
		user,
	)
	bound_fillers = {filler for filler, _, _ in bindings}
	progs = set(
		re.findall(
			r"NOD_BPF_(?:ENTER|EXIT)_TAIL_PROG\((tail_(?:enter|exit)_[^,\s]+)",
			bpf,
		)
	)
	for macro in ("NOD_BPF_EXACT_TAIL_PROG", "NOD_BPF_EXACT_AUTOFILL_TAIL_PROG"):
		for filler in re.findall(rf"{macro}\(([^,\s]+)", bpf):
			progs.add(f"tail_enter_{filler}")
			progs.add(f"tail_exit_{filler}")

	for filler in sorted(dispatch_fillers - bound_fillers):
		errors.append(f"{filler}: dispatch filler has no userspace tail binding")
	for filler, enter, exit in bindings:
		expected_enter = f"tail_enter_{filler}"
		expected_exit = f"tail_exit_{filler}"
		if enter != expected_enter or exit != expected_exit:
			errors.append(
				f"{filler}: binding got {enter}/{exit}, expected {expected_enter}/{expected_exit}"
			)
		if enter not in progs:
			errors.append(f"{filler}: missing BPF program {enter}")
		if exit not in progs:
			errors.append(f"{filler}: missing BPF program {exit}")
	nod_fillers = load_nod_filler_list()
	active_fillers = dispatch_fillers | bound_fillers
	for filler in sorted(active_fillers - nod_fillers):
		errors.append(f"{filler}: active filler missing from nod_event_fillers_list.h")
	for filler in sorted(nod_fillers - active_fillers):
		errors.append(f"{filler}: nod_event_fillers_list.h contains inactive filler")
	if errors:
		print("\n".join(errors))
		raise SystemExit(1)
	print("event_dispatch_table and exact tail bindings match copied sysdig filler table")


if __name__ == "__main__":
    main()
