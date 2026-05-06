# Quarantined NoDrop Tail Files

These files are not part of the active NoDrop BPF build.

They were mechanically split or copied before the active manifest was tied to
NoDrop `FILLER_LIST_MAPPER` filler ids. A file can move back to
`bpf/kernel/nodrop_bpf_tail_called/` only after it is reviewed against NoDrop
`fillers.c`, added to `bpf/kernel/nodrop_bpf_active_fillers.h`, and passes
`scripts/nodrop_bpf_active_check.py`.
