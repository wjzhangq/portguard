# portguard

基于 nftables 的 Linux 入站端口访问控制守护进程（仅 IPv4）。每个端口可单独设置放行策略，通过白名单/黑名单按 IP、CIDR 或 MAC 控制访问，并提供流量统计和来源采样。

> **开发状态：** 项目处于早期阶段（见 [prd.md](prd.md) 第 8 节开发计划）。目前已完成配置加载/校验/原子写回、netlink 通信、规则计划、nftables 后端，以及带回滚的提交/重载逻辑（见下文“架构”）。守护进程 `portguard` 和命令行工具 `pgctl` 尚未实现，当前只输出版本号。下文中的命令为规划中的接口。

## 特性

- 通过 netlink（`NETLINK_NETFILTER`）直接下发规则，不依赖 `iptables` 或 `nft` 命令。
- 只操作自建的 `ip portguard` 表，不改动系统已有规则。
- 放行/拒绝判定全部在内核中完成，守护进程不在报文路径上；守护进程崩溃时规则继续生效。
- 每个端口独立配置，同一端口的 TCP 与 UDP 共用策略。
- 本机访问始终放行。
- 配置为 YAML，写回采用临时文件 + rename，并用 SHA-256 检测手工编辑冲突。

## 端口模式

| 模式 | 行为 | 名单 |
|------|------|------|
| `deny` | 只放行白名单中的来源 | 白名单 |
| `allow` | 放行所有来源，黑名单除外 | 黑名单 |
| `monitor` | 同 `allow`，并采样来源 IP/MAC | 黑名单 |

- 同一端口只能有白名单或黑名单之一。
- 黑名单条目可设置过期时间（TTL），由内核自动过期。
- `deny` 端口可设置 `mac_only: true`，只接受 MAC 规则。
- `protected_ports`（默认 `[22]`）强制为 `allow`，防止把自己锁在外面。

## 架构

```
pgctl ──Unix socket──▶ portguard 守护进程（待实现）
                          │
                          ▼
                 State（src/state.rs）        配置文件
                  commit / reload ─────────▶ config.rs：校验、原子写回
                          │
                          ▼
                 Plan（src/plan.rs）          纯计算：配置 → 期望的内核状态
                          │
                          ▼
                 Backend（src/backend/）
                  ├─ NftBackend ──netlink.rs──▶ 内核 nf_tables
                  └─ MemoryBackend（测试用）
```

| 模块 | 职责 |
|------|------|
| `types.rs` | 模式、IP/CIDR、MAC、规则、配置等核心类型 |
| `config.rs` | YAML 解析与校验，临时文件 + rename 原子写回，SHA-256 冲突检测 |
| `plan.rs` | 由配置和监听端口算出每个端口的模式与名单；剔除已过期条目，拒绝重叠的 IP 范围 |
| `backend/` | `Backend` trait：把 `Plan` 应用到内核，失败时之前的规则保持生效 |
| `netlink.rs` | 手写 `NETLINK_NETFILTER` 批量消息编码与收发，不依赖 libnftnl |
| `state.rs` | 当前配置、文件哈希和后端；实现提交、重载、监听端口变更 |

### 内核规则结构

```
table ip portguard
  chain input（hook input，priority 0，policy accept）
    iif lo accept
    ct state established,related accept
    tcp/udp dport <端口> ct state new jump p<端口>    # 每个受管端口两条
  chain p<端口>
    deny：        ip saddr @p<端口>_allow_ip accept      # mac_only 时省略
                  ether saddr @p<端口>_allow_mac accept
                  drop
    allow/monitor：ip saddr @p<端口>_block_ip drop
                  ether saddr @p<端口>_block_mac drop
                  accept
```

- 受管端口 = 配置中的端口 ∪ `protected_ports` ∪ 当前监听端口。
- IP 集合为 interval set，支持 CIDR；黑名单集合带 timeout 标志，过期由内核完成。
- 每条判定规则都带计数器，用于流量统计。

### 下发与一致性

- **整表替换**：端口集合或模式变化时，在一个 netlink 事务中依次发送“新建表、删除表、新建表及全部链/集合/规则”。任一消息失败，内核放弃整个事务，旧表继续生效。整表替换会把计数器清零。
- **增量更新**：端口和模式都不变时，只发送集合元素的删除和新增，不重建链，计数器保留。增量失败（例如元素恰在此时过期）时自动改用整表替换。
- **提交顺序**：`commit` 先校验修改后的配置，再下发内核，最后写盘。写盘失败（包括文件被手工修改）时重新下发旧规则，然后返回错误，内核与文件保持一致。
- **重载**：`reload` 读取文件、计算并下发；任一步失败都保留当前策略。

## 运行要求

- Linux 内核 ≥ 4.10，启用 nf_tables
- root 权限
- 仅支持 IPv4

## 构建

```bash
cargo build --release
```

生成 `target/release/portguard` 和 `target/release/pgctl`。

构建静态链接的单文件二进制（musl，已在 `.cargo/config.toml` 中配置静态链接）：

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## 安装

```bash
sudo install -m 0755 target/release/portguard target/release/pgctl /usr/local/bin/
sudo portguard init-config               # 生成 /etc/portguard/config.yaml（0600），已存在时需加 --force
sudo portguard install-service --enable  # 安装 systemd 服务
```

`install-service` 依次执行：

1. 配置文件不存在时生成默认配置；已存在时先校验，校验失败则中止。
2. 创建配置中的 `read_group` / `admin_group`（系统组），已存在则跳过。
3. 写入 `/etc/systemd/system/portguard.service`，已存在时需加 `--force`。
4. 执行 `systemctl daemon-reload`；加 `--enable` 时再执行 `systemctl enable`，不会立即启动。

可用 `--config`、`--bin`（默认为当前可执行文件）、`--unit-dir` 修改路径。服务的启动命令为 `portguard run --config <配置路径>`。`run` 目前只校验配置后退出，守护进程实现前不要启动该服务。

## 发布

推送以 `v` 开头的 tag 后，GitHub Actions（`.github/workflows/release.yml`）会在 x86_64 和 aarch64 上运行测试，构建静态链接的 musl 版本，并创建 GitHub Release：

```bash
git tag v0.1.0
git push origin v0.1.0
```

Release 附件为 `portguard-<tag>-<target>.tar.gz`（包含 `portguard`、`pgctl` 和 README）及对应的 `.sha256` 文件，target 为 `x86_64-unknown-linux-musl` 或 `aarch64-unknown-linux-musl`。

## 测试

```bash
cargo test
```

默认测试覆盖配置校验、netlink 编码、规则计划、批量消息构造，以及基于 `MemoryBackend` 的提交/回滚/重载策略测试（`tests/policy.rs`），不需要 root，也不会修改系统规则。

真实内核测试（`tests/kernel.rs`）会创建和删除 nftables 表，默认跳过。请在独立网络命名空间中以 root 运行，避免影响宿主机防火墙：

```bash
PORTGUARD_NETNS_TEST=1 unshare -n cargo test --test kernel -- --nocapture
```

## 配置

配置文件路径 `/etc/portguard/config.yaml`：

```yaml
default_mode: monitor           # 未配置端口的默认模式
protected_ports: [22]           # 受保护端口，强制 allow
log_level: info
socket: /run/portguard/portguard.sock
read_group: portguard           # 该组成员可查询
admin_group: portguard-admin    # 该组成员可查询和修改
gateway_macs:
  - 00:00:5e:00:01:01
sample:
  max_sources_per_port: 1000
  max_age: 7d
  rate: 100

ports:
  22:
    mode: allow
    blacklist:
      - ip: 203.0.113.7
        comment: 暴力破解
        expires_at: 2026-12-10T00:00:00Z
  80:
    mode: monitor
  3306:
    mode: deny
    whitelist:
      - ip: 192.168.1.10
        comment: 应用服务器
      - ip: 10.0.0.0/24
      - mac: aa:bb:cc:dd:ee:ff
  5900:
    mode: deny
    mac_only: true
    whitelist:
      - mac: 11:22:33:44:55:66
```

注意：

- 手工编辑后执行 `pgctl reload` 生效；校验失败时保留当前策略。
- 守护进程写回配置时会丢弃 YAML 注释，说明文字请写在 `comment` 字段。
- 文件被手工修改但未 reload 时，守护进程拒绝写回，避免覆盖手工修改。
- 字段与校验规则详见 [prd.md](prd.md) 第 3 节。

## 已规划的 pgctl 命令（待实现）

### 查询

```bash
pgctl list                      # 列出端口
pgctl stats [PORT]              # 流量统计
pgctl samples [PORT]            # 采样数据
pgctl whoami                    # 当前用户权限
```

### 端口配置

```bash
pgctl config get PORT
pgctl config set-mode PORT deny|allow|monitor
pgctl config set-mac-only PORT on|off
pgctl reload                    # 重新加载配置
```

### 白名单

```bash
pgctl whitelist add PORT (--ip IP_OR_CIDR | --mac MAC) [--comment TEXT]
pgctl whitelist rm PORT INDEX
pgctl whitelist rm PORT (--ip | --mac)
pgctl whitelist ls PORT
```

### 黑名单

```bash
pgctl blacklist add PORT (--ip | --mac) [--comment TEXT] [--ttl 1h] [--keep-established]
pgctl blacklist rm PORT INDEX
pgctl blacklist rm PORT (--ip | --mac)
pgctl blacklist ls PORT
```

### 采样控制

```bash
pgctl sample enable PORT
pgctl sample disable PORT       # 已采集的数据保留
pgctl sample clear [PORT]       # 不指定端口则清空全部
pgctl sample rate PORT RATE     # 0 表示不限速
```

采样仅适用于 `monitor` 模式，数据只保存在内存中。

详细说明见 [prd.md](prd.md) 第 6 节 CLI 工具。
