# portguard

基于 nftables 的 Linux 入站端口访问控制守护进程（仅 IPv4）。每个端口可单独设置放行策略，通过白名单/黑名单按 IP、CIDR 或 MAC 控制访问，并提供流量统计和来源采样。

> **开发状态：** 项目处于早期阶段（见 [prd.md](prd.md) 第 8 节开发计划）。目前已完成配置文件加载/校验/原子写回（`src/config.rs`）和 nftables netlink 通信模块（`src/netlink.rs`）。守护进程 `portguard` 和命令行工具 `pgctl` 尚未实现，当前只输出版本号。下文中的命令为规划中的接口。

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

## 测试

```bash
cargo test
```

当前测试只覆盖配置校验和 netlink 消息编码，不需要 root，也不会修改系统规则。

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
