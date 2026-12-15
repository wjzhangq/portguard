# portguard

基于 nftables 的 Linux 入站端口访问控制守护进程（仅 IPv4）。每个端口可单独设置放行策略，通过白名单/黑名单按 IP、CIDR 或 MAC 控制访问，并提供流量统计和来源采样。

> **开发状态：** 守护进程 `portguard run` 和命令行工具 `pgctl` 已实现 PRD 中的全部命令，包括连接统计、monitor 采样、conntrack 断连和按组授权。仍属早期版本，生产使用前请先在测试机上验证。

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
pgctl ──Unix socket──▶ portguard 守护进程（src/daemon.rs、src/ops.rs）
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
| `state.rs` | 当前配置、文件哈希和后端；实现提交、重载、监听端口变更、采样开关 |
| `ops.rs` | pgctl 命令的校验与执行：模式切换、名单增删、`--force` 确认、conntrack 断连、统计累计、审计日志 |
| `daemon.rs` | tokio 主循环：Unix socket 服务、每 2 秒轮询、信号处理、NFLOG 采样线程 |
| `proto.rs` | pgctl 与守护进程之间的 JSON 协议（每个连接一行请求、一行响应） |
| `auth.rs` | `SO_PEERCRED` 取 uid，按 NSS 查询用户组，判定只读/管理权限 |
| `procfs.rs` | 从 `/proc` 读取监听端口、端口对应的进程（含 Docker 容器）、默认网关、ARP 表、全局 IPv6 地址 |
| `conntrack.rs` | ctnetlink：列出和删除 IPv4 连接跟踪记录 |
| `nflog.rs` / `samples.rs` / `access.rs` | 绑定 NFLOG group（自动选择）接收 monitor 采样与访问事件；内存中按端口、IP/MAC 聚合，LRU 淘汰 |
| `remote/` | 远程管理客户端：WebSocket 会话、策略同步、SSH 登录审计、访问事件上报、二进制升级与回滚 |

### 内核规则结构

```
table ip portguard
  chain prerouting（hook prerouting，priority -150，policy accept）
    iif lo accept
    fib daddr type unicast accept                    # 转发到其他主机的流量不管
    ct state established,related accept
    tcp/udp dport <端口> ct state new jump p<端口>    # 每个受管端口两条
  chain p<端口>
    deny：        ip saddr @p<端口>_allow_ip accept      # mac_only 时省略
                  ether saddr @p<端口>_allow_mac accept
                  drop
    allow/monitor：ip saddr @p<端口>_block_ip drop
                  ether saddr @p<端口>_block_mac drop
                  accept
    monitor 端口在每条判定规则前另加一条只记录的规则：
                  [limit rate N/second] log prefix "pg:<端口>:a|b" group <G>
    配置了 server 且 sample.access_rate > 0 时，另加访问事件规则：
                  [limit rate A/second] log prefix "pg:<端口>:x|w|m" group <G>
                  # x=黑名单丢弃，w=白名单放行，m=白名单未命中
```

- 记录规则不带判定，限速未命中时报文继续走后面的判定规则，采样不影响放行/拒绝。
- `access_rate` 是**每条**访问日志规则各自的上限（默认 5 包/秒），不是全局总上限；`0` 关闭访问事件。与 `sample.rate` 的 `0` = 不限速不同。

- 基础链挂在 prerouting（优先级 -150），早于 nat 表的 DNAT（-100）。Docker `-p` 发布的端口按宿主机端口判定，DNAT 到容器之前就会被拦截；只挂 input 时这类流量走 FORWARD，不经过 portguard。
- 受管端口 = 配置中的端口 ∪ `protected_ports` ∪ 当前监听端口。Docker 以 `userland-proxy: false` 运行时宿主机上没有监听，发布端口需要写进 `ports` 才受管。
- IP 集合为 interval set，支持 CIDR；黑名单集合带 timeout 标志，过期由内核完成。
- 每条判定规则都带计数器，用于流量统计。

### 下发与一致性

- **整表替换**：端口集合或模式变化时，在一个 netlink 事务中依次发送“新建表、删除表、新建表及全部链/集合/规则”。任一消息失败，内核放弃整个事务，旧表继续生效。整表替换会把内核计数器清零，守护进程在替换前读取计数器并累加，`pgctl stats` 的数值不受影响（守护进程重启后清零）。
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

可用 `--config`、`--bin`（默认为当前可执行文件）、`--unit-dir` 修改路径。服务的启动命令为 `portguard run --config <配置路径>`。启动服务：`sudo systemctl start portguard`。

## 发布

推送以 `v` 开头的 tag 后，GitHub Actions（`.github/workflows/release.yml`）会在 x86_64 和 aarch64 上运行测试，构建静态链接的 musl 版本，并创建 GitHub Release：

```bash
git tag v0.1.0
git push origin v0.1.0
```

Release 附件包括 `portguard-<tag>-<target>.tar.gz`（包含 `portguard`、`pgctl` 和 README），以及单独的二进制文件 `portguard-<tag>-<target>` 和 `pgctl-<tag>-<target>`，每个附件都有对应的 `.sha256` 文件。target 为 `x86_64-unknown-linux-musl` 或 `aarch64-unknown-linux-musl`。单独下载的二进制需要先 `chmod +x`。

## 测试

```bash
cargo test
```

默认测试覆盖配置校验、netlink 编码、规则计划、批量消息构造、/proc 解析、采样聚合，基于 `MemoryBackend` 的提交/回滚/重载策略测试（`tests/policy.rs`），以及使用模拟 conntrack/ARP/计数器的命令逻辑测试（`tests/ops.rs`），不需要 root，也不会修改系统规则。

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
  rate: 100                     # monitor 采样限速；0 = 不限
  access_rate: 5                # 访问事件每条规则限速；0 = 关闭；需配置 server
server:                         # 远程管理服务端（可选），不配置则不连接
  url: wss://pg.example.com/ws
  insecure: true                # 跳过证书校验（自签名证书时使用，同时作用于远程升级下载）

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
- `server` 段只能在本地配置，服务端无法修改。`url` 必须以 `wss://` 或 `ws://` 开头，`ws://` 仅用于测试；自签名证书的服务端可加 `insecure: true` 跳过证书校验，远程升级的 `https://` 下载同样不再校验证书（下载完成后仍校验 SHA-256）。
- 客户端不携带凭据，服务端按连接网卡的 MAC 识别机器，新机器需管理员批准。远程升级的下载地址必须与 `server.url` 同一主机，`https://` 和 `http://` 都可以；`https://` 连接失败、TLS 失败或握手超过 10 秒时会再试一次 `http://`。配置了 `server` 时配置文件以 0600 权限写回。协议详见 [protocol.md](protocol.md)。
- 字段与校验规则详见 [prd.md](prd.md) 第 3 节。

## pgctl 命令

### 查询

```bash
pgctl list                      # 列出端口
pgctl stats [PORT]              # 流量统计
pgctl samples [PORT]            # 采样数据
pgctl whoami                    # 当前用户权限
pgctl procs [PORT]              # 端口对应的进程（含 Docker 容器）
pgctl proc-find NAME...           # 按名字查询进程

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

所有命令都支持 `--socket PATH`（默认 `/run/portguard/portguard.sock`）和 `--json`（输出原始响应）。需要确认的操作（删除名单的模式切换、空白名单的 deny、封禁网关 MAC、封禁受保护端口上已建立连接的来源）会列出影响并以退出码 1 返回，加 `--force` 后执行。

### 端口对应的进程

```bash
pgctl procs                     # 所有监听端口对应的进程
pgctl procs 8080                # 指定端口对应的进程
```

输出表格包含以下列：PORT（端口）、PROTO（协议）、PID、PPID、CONTAINER（12 位短 ID，宿主机进程为 `-`）、NAME（进程名）、CMDLINE（命令行）。

- 通过 docker-proxy 穿透找到的容器内进程，在 `--json` 输出中 `via_proxy` 为 `true`。
- `procs` 属于只读级别，与 `list`、`stats` 相同。

**已知限制：**

- 若 Docker 以 `userland-proxy: false` 启动，端口只通过 DNAT 转发，宿主机 `/proc` 中查不到对应关系，结果为空并提示 "if it is published by docker with userland-proxy: false, the DNAT target is not visible in /proc"。
- 容器名称需要 docker API 查询，暂不提供；只显示 12 位短 ID。
- 只读级别用户可以看到完整命令行，其中可能包含密码等参数。
- 只在执行命令时查询，不在 2 秒轮询中采集，也不写入审计日志。

## 运行时行为

- **监听端口**：每 2 秒读取 `/proc/net/{tcp,tcp6,udp,udp6}`。只绑定在回环地址上的 socket 不计入；位于 `ip_local_port_range` 内的未连接 UDP socket 视为客户端 socket（如 DNS 查询）不计入，避免受管端口频繁变化。
- **端口进程查询**：`pgctl procs` 从 `/proc/net/{tcp,tcp6,udp,udp6}` 取端口对应的 socket inode，遍历 `/proc/<pid>/fd` 找到持有该 socket 的进程，并从 `/proc/<pid>/cgroup` 解析容器 ID（docker、containerd、podman）。持有者是 docker-proxy 时，从其命令行取 `-container-ip` 和 `-container-port`，用各容器的 `/proc/<pid>/net/fib_trie` 找出拥有该 IP 的容器，再在该容器的网络命名空间中找监听进程。host 网络的容器进程直接持有宿主机 socket，直接标注容器 ID。
- **黑名单过期**：内核按 timeout 删除元素；守护进程发现配置中有已过期条目时写回配置文件将其删除。文件被手工修改且未 reload 时跳过写回，reload 后再处理。
- **断开已建立连接**：通过 ctnetlink 删除 conntrack 记录。MAC 规则按 `/proc/net/arp` 把 MAC 换算成 IP 后匹配。源地址为回环地址或等于目的地址的本机连接不处理。受保护端口的检查只在向受保护端口添加黑名单时进行。
- **采样**：启动时从 NFLOG group 100 开始依次尝试到 199，使用第一个未被占用的 group，日志和 `pgctl config get PORT` 会显示实际使用的号码。其他程序的 log 规则如果也发到这个 group，报文前缀不是 `pg:`，会被忽略。全部被占用或 nfnetlink_log 不可用时，守护进程照常运行，不下发采样规则，`config get` 显示 unavailable 及原因，`pgctl sample` 命令返回错误。`pgctl sample enable/disable/rate` 的设置只在内存中，reload 后保留，守护进程重启后恢复为配置文件中的 `sample.rate`。
- **权限**：每次请求按调用方 uid 重新查询用户组。单个请求不超过 16 KiB、5 秒内必须发送完毕；每个 uid 最多 4 个并发连接，总计 64 个。
- **审计**：修改类命令和被拒绝的请求以 `audit` target 写入日志，包含 uid、用户名、命令以及端口修改前后的规则。
- **单实例**：启动时对 `/run/portguard/portguard.pid` 加排他 `flock` 并写入 PID，已有守护进程在运行时第二个直接报错退出，不会改动内核规则。锁随进程退出（包括崩溃）自动释放，残留的 PID 文件不影响重启。
- **信号**：SIGHUP 重新加载配置；SIGTERM/SIGINT 删除 `ip portguard` 表后退出。守护进程崩溃（包括 SIGKILL）时规则保留，下次启动时整表替换。
- **日志级别**：取配置中的 `log_level`，可用环境变量 `RUST_LOG` 覆盖。修改 `log_level` 或 `socket` 需要重启守护进程。

详细说明见 [prd.md](prd.md) 第 6 节 CLI 工具。
