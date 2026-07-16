[English](README.md) | 简体中文

# Linux 6.8 公开结果

本目录预留给由 clean、conclusive 且通过完整认证的 benchmark series 确定性生成的小型脱敏结果包，不保存原始 `.buf`、`.scap`、VM 镜像或完整实验日志。

当前 checkout 尚未包含 accepted 结果包。`make results-publish` 会用已验收源码提交、环境 fingerprint、运行次数和包清单替换这两个双语索引页；之后 `make results-check` 会拒绝任何漂移。

发布后，内部开销文件位于 `internal-overhead/`，全局对比文件位于 `sysdig-comparison/`。
