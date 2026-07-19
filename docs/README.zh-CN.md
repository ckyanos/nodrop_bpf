[English](README.md) | 简体中文

# NoDrop BPF 文档

文档按受众划分。需要构建、运行或集成 NoDrop BPF 时从用户指南开始；需要修改实现或验证内核路径时使用开发者指南。

## 用户指南

- [用户文档首页](user/README.zh-CN.md)
- [快速开始](user/getting-started.zh-CN.md)
- [使用 NoDrop BPF](user/usage.zh-CN.md)
- [架构](user/architecture.zh-CN.md)
- [Lua 策略](user/lua-policies.zh-CN.md)
- [Falco 集成](user/falco-integration.zh-CN.md)
- [可观测性](user/observability.zh-CN.md)
- [Overhead](user/overhead.zh-CN.md)
- [故障排查](user/troubleshooting.zh-CN.md)

## 开发者指南

- [开发者文档首页](developer/README.zh-CN.md)
- [构建环境](developer/build.zh-CN.md)
- [仓库结构](developer/repository-layout.zh-CN.md)
- [事件开发](developer/event-development.zh-CN.md)
- [内核与 ABI 修改](developer/kernel-and-abi.zh-CN.md)
- [测试](developer/testing.zh-CN.md)
- [虚拟机测试](developer/vm-testing.zh-CN.md)
- [调试](developer/debugging.zh-CN.md)
- [性能测试](developer/benchmarking.zh-CN.md)

## 架构决策

[架构决策索引](decisions/README.md)记录了 typed-kfunc 交接、每线程所有权和同线程 monitor 模型背后的约束。这些文件解释设计决策，不替代当前用户或开发者指南。

## 维护者自动化

仓库维护者和 coding agent 应从 [Agent 与工作流导航](agent/README.md)进入。该入口集中提供内部工作流、开发记录、纠错、Hook、CI 和 Skill 导航，避免这些实现细节进入面向人的主文档导航。

历史材料统一放在 [archive/](archive/README.md)，其中可能包含已经失效的路径或架构描述。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
