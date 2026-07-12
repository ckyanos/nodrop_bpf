# Userspace Loader Instructions

- Preserve the load sequence: open object, apply configuration, create maps, verify/load programs, install tail fillers, attach, enable kmod runtime, then start recording.
- Keep global, PID, TID, UID, and process-name filter semantics explicit.
- Synchronize ioctl structures and status fields with the shared ABI and control CLI.
- Keep final statistics available on normal exit and failure paths.
- Cleanup only resources owned by the current loader instance; report attach, enable, stop, and cleanup errors.
- Do not reintroduce a userspace event-consumer ring into the active path.

Required validation:

```bash
make build
make check
make smoke VM=kmod-noble-68
```
