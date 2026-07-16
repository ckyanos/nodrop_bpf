English | [简体中文](README.zh-CN.md)

# Published Linux 6.8 results

This directory is reserved for the deterministic, sanitized package generated from clean, conclusive, fully validated benchmark series. It never stores raw `.buf` or `.scap` captures, VM images, or complete lab logs.

No accepted package is included in this checkout yet. `make results-publish` replaces both bilingual index pages with the accepted source commit, environment fingerprints, run counts, and package inventory; subsequent `make results-check` rejects any drift.

After publication, internal-overhead files appear under `internal-overhead/` and global comparison files under `sysdig-comparison/`.
