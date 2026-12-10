# AGENTS.md

本文件给在本仓库中工作的 AI 编码代理（以及人类贡献者）提供约定。

## 项目简介

portguard 是基于 nftables 的 Linux 入站端口访问控制守护进程（仅 IPv4），配套 CLI `pgctl`。Rust 实现，通过 netlink 直接下发规则，不调用 `iptables` / `nft` 命令。

- 需求规格：`prd.md`（行为有疑问时以它为准）
- 远程管理协议：`protocol.md`
- 架构与模块职责：`README.md` 的“架构”一节

## 语言规范（必须遵守）

代码中的所有文本一律使用英文，包括：

- 注释和文档注释（`//`、`///`、`//!`）
- 日志（`tracing` 的 `info!` / `warn!` / `error!` 等）
- 错误信息（`anyhow!`、`bail!`、`context(...)`、返回给 pgctl 的错误）
- CLI 输出、帮助文本（clap 的 `about` / `help`）、提示和确认信息
- 测试名、断言消息、CI 工作流中的注释
- Git 提交信息

`prd.md`、`protocol.md`、`README.md` 等文档保持中文。新增源码前可用下面的命令确认没有混入中文：

```bash
grep -rnP '[\x{4e00}-\x{9fff}]' src tests .github
```

## 构建与测试

```bash
cargo build                 # 开发构建
cargo test --locked         # 单元测试 + tests/ 下的集成测试
cargo fmt --all             # 提交前格式化
cargo clippy --all-targets  # 提交前检查
```

- 最低 Rust 版本为 1.75（`Cargo.toml` 的 `rust-version`），不要使用更新版本才有的语法或 API。
- 静态构建：`cargo build --release --target x86_64-unknown-linux-musl`（链接参数在 `.cargo/config.toml`）。
- `tests/kernel.rs` 会修改真实的 nftables 状态，默认跳过。只能在隔离的网络命名空间中运行：
  `PORTGUARD_NETNS_TEST=1 unshare -n cargo test --test kernel -- --nocapture`
- 不要在宿主机上直接运行会改动 nftables 或 conntrack 的代码或命令。

## 代码结构

| 路径 | 职责 |
|------|------|
| `src/types.rs` | 核心类型：模式、IP/CIDR、MAC、规则、配置 |
| `src/config.rs` | YAML 解析与校验、原子写回、SHA-256 冲突检测 |
| `src/plan.rs` | 纯计算：配置 + 监听端口 → 期望的内核状态 |
| `src/backend/` | `Backend` trait；`NftBackend` 下发内核，`MemoryBackend` 供测试 |
| `src/netlink.rs` | 手写 `NETLINK_NETFILTER` 消息编码与收发 |
| `src/state.rs` | 提交、重载、回滚 |
| `src/ops.rs` | pgctl 命令的校验与执行 |
| `src/daemon.rs` | tokio 主循环、Unix socket、轮询、信号 |
| `src/proto.rs` | pgctl ↔ 守护进程 JSON 协议 |
| `src/remote/` | 远程管理客户端（实现 `protocol.md`）；`ssh.rs` 采集 SSH 登录事件 |
| `src/auth.rs` | `SO_PEERCRED` + NSS 组权限判定 |
| `src/procfs.rs` / `src/conntrack.rs` / `src/nflog.rs` / `src/samples.rs` | 读取 `/proc`、ctnetlink、NFLOG 采样 |
| `src/bin/` | `portguard` 与 `pgctl` 入口 |

## 关键不变量

修改代码时不要破坏以下行为：

- 只操作自建的 `ip portguard` 表，不改动系统已有的 iptables / nftables / firewalld 规则。
- 本机访问（`lo` 及本机任意网卡 IP）永远放行。
- `protected_ports`（默认 `[22]`）不能被设为 `deny`，本地和远程指令都要校验。
- 同一端口只能有白名单（`deny`）或黑名单（`allow` / `monitor`）之一。
- 提交顺序：校验 → 下发内核 → 写盘；任一步失败都恢复旧策略，内核与文件保持一致。
- 内核更新必须在单个 netlink 事务中完成，失败时旧规则继续生效。
- 整表替换前先读取并累加计数器，`pgctl stats` 的数值不能因替换而丢失。
- `Plan` 保持纯计算，不做 I/O，便于用 `MemoryBackend` 测试。

## 修改约定

- 遵循现有代码风格和模块划分，不做与任务无关的重构。
- 新增或修改行为时，在 `tests/` 或模块内 `#[cfg(test)]` 中补充测试，优先用 `MemoryBackend`。
- 行为变化如果涉及 `prd.md` 或 `protocol.md` 中的规格，同步更新对应文档。
- pgctl 协议（`src/proto.rs` 的 `Request`）与远程协议共用指令集，修改字段时两边保持一致。
- 提交信息使用 Conventional Commits 风格的英文：`feat:`、`fix:`、`docs:`、`ci:` 等。
