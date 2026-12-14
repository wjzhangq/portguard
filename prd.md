# 端口访问控制系统 PRD

## 1. 概述

基于 Linux nftables 的端口访问控制守护进程（`portguard`），配套 CLI（`pgctl`）。
功能：实时查看开放端口、按端口统计新建连接数、按来源 IP/MAC 控制端口入站访问、采样分析访问来源。

- 平台：仅 Linux（内核 ≥ 4.10，需 `nf_tables` 模块），守护进程以 root 运行。
- 实现语言：Rust（netlink 下发 nftables 规则，`tokio` 处理 CLI 通信，单一静态二进制部署）。
- 范围：只管理入站访问。出站流量不做过滤。
- 只支持 IPv4。IPv6 流量不经过 `portguard`，不过滤也不统计。启动时检测到全局 IPv6 地址会告警。
- 与 iptables 无关：不调用 iptables 命令，不修改系统已有的 iptables / nftables / firewalld 规则，见 7.1。
- 性能目标：不在意性能影响，重启后统计数据清零。

## 2. 核心概念

**端口是唯一标识。** 不存在策略名称或策略 ID，所有配置都挂在端口号上。
同一端口号的 TCP 与 UDP 共用一份配置。

每个端口的配置：

| 字段 | 说明 |
|------|------|
| `mode` | `deny` / `allow` / `monitor`，见 2.1 |
| `mac_only` | 是否只接受 MAC 规则，默认 `false`，仅 `deny` 模式可用，见 2.3 |
| `whitelist` | 白名单，仅 `deny` 模式可配置 |
| `blacklist` | 黑名单，仅 `allow` / `monitor` 模式可配置 |

### 2.1 端口模式

| 模式 | 行为 | 用途 |
|------|------|------|
| `deny` | 只有命中白名单的请求能访问 | 正式管控 |
| `allow` | 除黑名单外都能访问，不记录来源 | 公开服务，认证由应用层负责 |
| `monitor` | 除黑名单外都能访问，并记录来源 IP/MAC | 采样分析，决定后续开放策略 |

- 未配置过的端口使用全局默认模式 `default_mode`，出厂值为 `monitor`。
- `protected_ports` 配置项定义受保护的端口（默认 `[22]`），这些端口启动时强制设为 `allow` 模式，CLI 不允许修改。保护端口可以配置黑名单。
- **本机访问自己永远放行**：源 IP 为本机任意网卡 IP 的请求直接放行，不受模式和名单影响，见 4.3。

### 2.2 白名单与黑名单互斥

同一端口只能有白名单或黑名单其中一种，由模式决定，两者不共存：

| 模式 | 可配置的名单 |
|------|--------------|
| `deny` | 只能有 `whitelist` |
| `allow` / `monitor` | 只能有 `blacklist` |

- 向 `deny` 端口添加黑名单、或向 `allow` / `monitor` 端口添加白名单，CLI 报错。
- 切换模式时，如果当前名单非空且新模式不使用这种名单（如 `deny` 切到 `allow`），CLI 列出将被删除的规则，需加 `--force` 才执行，执行后清空原名单。`allow` 与 `monitor` 之间切换保留黑名单。
- 配置文件中同一端口同时出现 `whitelist` 和 `blacklist`，或名单与模式不匹配，视为校验失败（见第 3 节）。
- 白名单和黑名单的规则格式相同：每条只包含一项，IP（单 IP 或 CIDR）或 MAC，不支持 IP 与 MAC 组合，可带备注 `comment`。
- 规则按添加顺序编号，从 1 开始。删除时可以按序号，也可以按 IP/MAC 值。删除后后面的规则序号依次前移，CLI 删除时回显被删的规则内容，避免删错。
- 同一端口重复添加相同的 IP 或 MAC 视为已存在，不产生新序号。
- 多条规则之间是"或"关系，命中任意一条即生效。

### 2.3 白名单（deny 模式）

| 规则类型 | 匹配条件 | 典型用途 |
|----------|----------|----------|
| IP | 源 IP 匹配（支持单 IP 或 CIDR） | 限定固定 IP 的服务器 |
| MAC | 源 MAC 匹配 | 限定通过 DHCP 获取地址的电脑，IP 变化不影响 |

- 白名单为空的 `deny` 端口拒绝所有外部访问。
- 删除白名单规则、或把端口切换到 `deny` 时，默认断开不再被允许的来源到该端口的已建立连接，加 `--keep-established` 跳过。

**仅 MAC 认证（`mac_only=true`）：** 适用于只允许指定电脑访问、不信任 IP 的端口。

- 该端口只能添加 MAC 规则，添加 IP 规则时 CLI 报错；开启时如果已有 IP 规则，CLI 列出这些规则并要求先删除。
- 取不到真实 MAC 的请求（经网关转发、无链路层地址）一律拒绝。
- 切换到 `allow` / `monitor` 时 `mac_only` 自动关闭。

### 2.4 黑名单（allow / monitor 模式）

用于公开端口在被攻击时快速封禁来源。

- 可设置有效期（如 `--ttl 1h`），到期自动删除；不设置则永久有效。
- 添加黑名单后，默认立即断开该来源到这个端口的已建立连接（删除对应的 conntrack 记录），否则攻击者已建立的连接不受影响。加 `--keep-established` 可跳过。
- 被黑名单拒绝的请求计入拒绝统计；`monitor` 模式下同时记录到采样中，并标注为黑名单拒绝。
- **22 端口保护：** 添加的黑名单如果覆盖了任何到受保护端口的已建立连接来源 IP，CLI 拒绝执行，需加 `--force` 才能继续。已建立连接通过 conntrack 查询判断。

### 2.5 MAC 规则的限制

只有与本机处于同一二层网段的客户端才能取到真实源 MAC。跨路由器访问时，看到的是网关的 MAC。

- 添加 MAC 白名单时，如果该 MAC 是已识别的网关 MAC（见 4.6），CLI 拒绝添加并提示改用 IP 规则。
- 添加 MAC 黑名单时，如果该 MAC 是网关 MAC，CLI 提示"会封禁网关后面的所有来源"，需加 `--force` 才能继续。
- **MAC 可以伪造**：`mac_only` 主要解决 DHCP 分配 IP 变化的问题，不提供安全认证。同网段内 MAC 伪造与 IP 伪造难度相当。

## 3. 配置文件

配置文件使用 YAML 格式，路径 `/etc/portguard/config.yaml`。

- 守护进程启动时加载。CLI 修改策略后，由守护进程写回该文件（先写临时文件再 rename，避免写到一半断电导致文件损坏）。
- 配置文件只保存策略。采样数据只在内存中，不写入配置文件，也不写入磁盘（见 4.4）。
- 手工编辑后执行 `pgctl reload` 生效。校验失败时保留当前生效的策略，CLI 输出错误位置。启动时校验失败则守护进程拒绝启动。
- **手工编辑冲突检测：** 守护进程记录上次加载或写回时文件的 SHA-256。CLI 修改策略写回前重新计算，如果不一致（有人手工改过但未 reload），拒绝写回并提示先执行 `pgctl reload`，避免覆盖手工修改。
- 写回会丢弃 YAML 注释，文档中说明这一点；需要保留说明文字的请写在 `comment` 字段。

```yaml
default_mode: monitor           # 未配置端口的默认模式：deny / allow / monitor
protected_ports: [22]           # 受保护端口，强制 allow，见 2.1
log_level: info                 # trace / debug / info / warn / error
socket: /run/portguard/portguard.sock   # CLI 通信用的 Unix socket
read_group: portguard           # 该组成员可查询，见第 5 节
admin_group: portguard-admin    # 该组成员可查询和修改
gateway_macs:                   # 手工补充的网关 MAC，自动识别之外的补充，见 4.6
  - 00:00:5e:00:01:01
sample:
  max_sources_per_port: 1000    # 每个端口最多记录的来源数
  max_age: 7d                   # 来源超过该时间未出现即淘汰
  rate: 100                     # monitor 采样：每端口每秒最多记录的新建连接数，0 表示不限
  access_rate: 5                # 访问事件：每条 NFLOG 规则每秒上限；0 关闭。仅配置了 server 时生效

server:                         # 远程管理服务端（可选），不配置则不连接
  url: wss://pg.example.com/ws

ports:
  22:
    mode: allow                 # 受保护端口，固定 allow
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
        comment: 运维电脑
  5900:
    mode: deny
    mac_only: true              # 只接受 MAC 规则
    whitelist:
      - mac: 11:22:33:44:55:66
        comment: 财务电脑
```

端口字段：

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `mode` | string | `default_mode` | `deny` / `allow` / `monitor` |
| `mac_only` | bool | `false` | 只接受 MAC 规则 |
| `whitelist` | list | 空 | 白名单，仅 `deny` 模式可配置 |
| `blacklist` | list | 空 | 黑名单，仅 `allow` / `monitor` 模式可配置 |

规则条目字段：

| 字段 | 类型 | 说明 |
|------|------|------|
| `ip` | string | 单 IP 或 CIDR，仅 IPv4 |
| `mac` | string | MAC 地址，大小写不敏感，统一按小写保存 |
| `comment` | string | 可选备注 |
| `expires_at` | string | 仅黑名单可用，RFC 3339 时间；CLI 的 `--ttl` 换算后写入此字段 |

校验规则：

- 每个条目必须有且只有 `ip` 或 `mac` 之一。
- 列表顺序就是规则序号，第一条为 1。
- 同一端口同时出现 `whitelist` 和 `blacklist` 时校验失败。
- `deny` 端口出现 `blacklist`、`allow` / `monitor` 端口出现 `whitelist` 时校验失败。
- 未写 `mode` 的端口按 `default_mode` 判断名单是否匹配。
- `mac_only: true` 的端口出现 IP 规则时校验失败。
- 22 端口的 `mode` 写成非 `allow` 时，启动或 reload 时改回 `allow` 并记录警告日志，不视为错误。
- 已过期的黑名单条目在加载时直接丢弃。

## 4. 功能需求

### 4.1 实时端口监控

守护进程从 /proc 文件系统读取系统开放端口状态，每 2 秒轮询一次：

- 读取 `/proc/net/tcp`、`tcp6`、`udp`、`udp6`，取 `st=0A`（LISTEN）的 TCP 条目和绑定的 UDP 条目（见 7.3）
- `tcp6` / `udp6` 仍需读取：监听 `[::]` 的双栈 socket 同时接收 IPv4 连接，但只出现在这两个文件中
- 端口开关最多延迟 2 秒反映到 `pgctl list`
- 排查时可直接 `cat /proc/net/tcp` 对照，数据来源一致

CLI 命令：

```bash
# 查看当前开放端口列表
pgctl list

# 输出示例：
# PORT  PROTOCOL  STATE    MODE      RULES        PROCESS
# 22    tcp       open     allow     1 blacklist  sshd(812)
# 80    tcp       open     monitor   -            nginx(2405)[3f2a9c1d0b7e]
# 3306  tcp       open     deny      3 whitelist  mysqld(1033)
```

`PROCESS` 列显示监听该端口的进程：每个进程为 `name(pid)`，容器进程追加 `[<容器 ID>]`，多个进程以逗号连接，没有找到进程时为 `-`。

### 4.2 连接统计

nftables 规则为每个受管端口计数，守护进程通过 netlink 读取计数器。统计单位是**新建连接**（conntrack 状态为 `new` 的首个报文），已建立连接的后续报文不计入。UDP 按 conntrack 流计算。

| 统计项 | 说明 |
|--------|------|
| `allowed` | 放行的新建连接数 |
| `dropped` | 拒绝的新建连接数（白名单未命中或命中黑名单） |
| `blacklisted` | `dropped` 中因黑名单拒绝的部分 |

CLI 命令：

```bash
pgctl stats [PORT]

# 输出示例：
# PORT  MODE     ALLOWED  DROPPED  BLACKLISTED
# 22    allow    990      10       10
# 80    monitor  5000     0        0
# 3306  deny     120      37       0
```

### 4.3 本机访问例外

- 从 `lo` 接口进入的报文直接放行，不受端口模式、白名单、黑名单影响，也不计入统计。本机访问自己的任意网卡 IP 时，Linux 都经 `lo` 投递，所以这条规则覆盖全部本机访问。
- 不按"源 IP 是本机 IP"判断：外部主机可以伪造本机 IP 作为源地址，从物理网卡进入的这类报文按正常策略处理。

### 4.4 采样分析（monitor 模式）

`monitor` 模式用于采样分析访问来源：

- 记录每个请求的源 IP、源 MAC、时间戳（RFC 3339 格式）
- 自动识别网关 MAC（见 4.6）
- 按 IP/MAC 聚合统计（忽略网关 MAC）
- 采样数据仅在内存中保留，允许丢失
- 配置项 `sample.max_sources_per_port` 和 `sample.max_age` 控制内存占用；满时按 LRU 淘汰

CLI 命令：

```bash
# 查看采样数据
pgctl samples [PORT]

# 输出示例：
# PORT  SOURCE_IP     SOURCE_MAC      COUNT  FIRST_SEEN          LAST_SEEN
# 80    192.168.1.50  aa:bb:cc:dd:ee:ff  100  2024-12-09T10:00:00 2024-12-09T12:00:00
# 80    192.168.1.51  ff:ee:dd:cc:bb:aa   50  2024-12-09T11:00:00 2024-12-09T12:00:00
```

### 4.4.1 远程策略下发

配置了 `server` 时，服务端通过 `sync`（整表）或修改类 `cmd`（单条）调整端口策略。客户端：

- 会话循环优先读取服务端消息，避免被定时 `stats_report` / `ports_report` 抢占。
- 收到修改类 `cmd` 后立即校验并提交内核与配置，再 flush 发送 `cmd_result`（含 `messages`；成功时 `result` 为变更后的端口快照）。
- 随后补发 `ports_report` 与 `stats_report`，让服务端刷新全局视图。协议细节见 [protocol.md](protocol.md) 第 8 节。

### 4.4.2 访问事件（远程管理）

配置了 `server` 且 `sample.access_rate > 0` 时，守护进程为每个受管端口安装访问日志规则，把采样到的来源上报给管理服务端（见 [protocol.md](protocol.md) 7.6）：

| 事件 | 前缀 | 含义 |
|------|------|------|
| `blacklist_drop` | `x` | `allow` / `monitor` 端口命中黑名单并丢弃 |
| `whitelist_accept` | `w` | `deny` 端口命中白名单并放行 |
| `whitelist_miss` | `m` | `deny` 端口未命中白名单并丢弃 |

- `access_rate` 是**每条** nftables `log` 规则各自的 `limit`（包/秒），默认 5；`0` 关闭访问事件。这与 `sample.rate` 的 `0` = 不限速不同。
- 同一端口可有多条访问日志规则（例如 deny 的 IP 命中、MAC 命中、未命中），合计上限约为 `access_rate × 规则数`。
- 仅在远程会话已建立（`welcome` 之后）时写入内存；断线期间不缓存。按 `(port, kind, ip, mac)` 聚合，每端口最多 `max_sources_per_port` 条，满时 LRU 淘汰。
- 随每次 `stats_report` 批量上报，无服务端应答；发送中途失败时未发出的事件回灌后重试。
- 同条件下 `stats_report.rule_hits` 记录白名单命中规则的最近放行时间，供服务端为规则续期（见 protocol.md 7.2）。
- monitor 采样增量另以 `samples_events` 上报（不清空 `pgctl samples` 聚合）；另有 `sessions_report`、`egress_summary`、`sampling_health` 等遥测，见 protocol.md 7.8–7.11。

### 4.4.3 端口监听时间与最近访问

`ports_report` 与 `pgctl config get PORT` 的 JSON 输出为每个端口附带三个可选字段（见 [protocol.md](protocol.md) 7.1）：

- `listen_since`：守护进程首次观察到该端口监听的时间。守护进程启动前已在监听的端口取启动后第一次轮询的时间；端口关闭后清除。
- `last_access_at` / `last_access_ip`：最近一次被 NFLOG 记录的外部访问（monitor 采样、黑名单丢弃、白名单放行与未命中）的时间和源 IP。与远程会话无关，断线期间也更新；仅保存在内存中，重启后清空。
- 限制：`allow` 端口被放行的流量不经过任何 log 规则，此类端口的最近访问只反映黑名单丢弃。访问日志规则受 `sample.access_rate` 限速，`access_rate: 0` 时只有 monitor 采样会更新该字段。
- 某个端口的 `last_access_at` 变化后，客户端在下一次 `stats_report` 时补发 `ports_report`。

### 4.5 采样控制

CLI 事件模型（仅 `monitor` 模式）：

| 命令 | 说明 |
|------|------|
| `pgctl sample enable PORT` | 启用采样 |
| `pgctl sample disable PORT` | 禁用采样（已采集的数据保留） |
| `pgctl sample clear [PORT]` | 清空数据；指定端口清该端口，不指定清全部 |
| `pgctl sample rate PORT RATE` | 设置采样速率（默认 0，表示不限速） |

### 4.6 网关 MAC 识别

自动识别网关 MAC：

- 从 `/proc/net/route` 读取默认网关 IP
- 从 `/proc/net/arp` 查出网关 MAC
- 识别结果用于过滤采样数据（聚合时忽略网关 MAC）
- 手工补充的网关 MAC 写在配置文件的 `gateway_macs` 字段

## 5. 权限与安全

普通用户无需 sudo 即可使用 `pgctl` 查询或修改策略，按用户所属组授权。

### 5.1 权限级别

| 级别 | 授权条件 | 可执行操作 |
|------|----------|------------|
| 只读 | root，或属于 `read_group` / `admin_group` | 查询类命令 |
| 管理 | root，或属于 `admin_group` | 查询类和修改类命令 |
| 无权限 | 其他用户 | 连接 socket 后被拒绝，CLI 提示"无权限，需要加入 xxx 组" |

- 组名在配置文件中设置，默认 `portguard` 和 `portguard-admin`。安装包创建这两个组，但不添加任何成员。
- 授权示例：`usermod -aG portguard-admin alice`。守护进程每次请求都按 uid 重新读取组成员关系（见 5.2），加入或移出组后立即生效，用户无需重新登录，也无需重启守护进程。
- `read_group` / `admin_group` 留空表示只有 root 能执行对应级别的操作。

### 5.2 身份校验

- CLI 与守护进程通过 Unix socket 通信。socket 文件属主 `root:root`，权限 `0666`，任何本地用户都能连接，权限完全由守护进程判断。
- 守护进程通过 `SO_PEERCRED` 获取调用方的 uid，再按 uid 查询该用户的主组和补充组（NSS），据此判断权限级别。不信任 CLI 自己上报的身份。
- 这样 `admin_group` 成员不需要同时加入 `read_group`。
- 守护进程限制单个连接的请求大小和每个 uid 的并发连接数，防止无权限用户占满资源。

### 5.3 命令权限

| 命令 | 级别 |
|------|------|
| `list` / `stats` / `samples` / `whoami` / `procs` | 只读 |
| `config get` / `whitelist ls` / `blacklist ls` | 只读 |
| `config set-mode` / `config set-mac-only` | 管理 |
| `whitelist add/rm` / `blacklist add/rm` | 管理 |
| `sample enable/disable/clear/rate` | 管理 |
| `reload` | 管理 |

### 5.4 审计

- 所有修改类操作写入守护进程日志：时间、uid、用户名、命令、修改前后的规则内容。
- 被拒绝的请求（无权限、校验失败）同样记录。

## 6. CLI 工具

修改类命令由守护进程执行并写回配置文件，CLI 本身不读写配置文件。`PORT` 参数为端口号。

### 6.1 查询

```bash
pgctl list                      # 开放端口，见 4.1
pgctl stats [PORT]              # 流量统计，见 4.2
pgctl samples [PORT]            # 采样数据，见 4.4
pgctl whoami                    # 当前用户的权限级别
```

### 6.1.1 端口对应的进程

```bash
pgctl procs [PORT]              # 监听端口对应的进程，含 Docker 容器内的进程
pgctl proc-find NAME...           # 按名字查询进程


# 输出示例：
# PORT  PROTO  PID   PPID  CONTAINER     NAME          CMDLINE
# 8080  tcp    1234  1     -             docker-proxy  /usr/bin/docker-proxy -proto tcp ...
# 8080  tcp    5678  5650  3f2a9c1d0b7e  nginx         nginx: master process ...
```

- 只读取 `/proc`，不依赖 docker CLI、nsenter 或 ss。
- 端口 → socket inode → 持有进程（`/proc/<pid>/fd`），容器 ID 取自 `/proc/<pid>/cgroup`。
- 持有者为 docker-proxy 时，按其 `-container-ip`、`-container-port` 参数和各容器的 `/proc/<pid>/net/fib_trie` 找到目标容器，再查容器内的监听进程。host 网络的容器进程直接标注容器 ID。
- 不指定端口时列出所有监听端口。

已知限制：

- Docker 配置 `userland-proxy: false` 时端口只通过 DNAT 转发，`/proc` 中查不到对应关系，结果为空并给出提示。
- 不提供容器名称（需要 docker API），只显示 12 位短 ID。
- `procs` 为只读级别，只读用户可以看到完整命令行，其中可能包含密码等参数。
- 只按需查询，不在 2 秒轮询中采集，也不写入审计日志。

### 6.2 端口配置

```bash
pgctl config get PORT
pgctl config set-mode PORT deny|allow|monitor   # 22 端口不可修改
pgctl config set-mac-only PORT on|off
pgctl reload                                    # 重新加载配置文件
```

切换到 `deny` 时，如果该端口白名单为空，CLI 提示"将拒绝所有外部访问"，需加 `--force`。

### 6.3 白名单

```bash
pgctl whitelist add PORT (--ip IP_OR_CIDR | --mac MAC) [--comment TEXT]
pgctl whitelist rm PORT INDEX
pgctl whitelist rm PORT (--ip IP_OR_CIDR | --mac MAC)
pgctl whitelist ls PORT

# 输出示例：
# INDEX  TYPE  VALUE              COMMENT
# 1      ip    192.168.1.10       应用服务器
# 2      ip    10.0.0.0/24
# 3      mac   aa:bb:cc:dd:ee:ff  运维电脑
```

### 6.4 黑名单

```bash
pgctl blacklist add PORT (--ip IP_OR_CIDR | --mac MAC) [--comment TEXT] [--ttl 1h] [--keep-established] [--force]
pgctl blacklist rm PORT INDEX
pgctl blacklist rm PORT (--ip IP_OR_CIDR | --mac MAC)
pgctl blacklist ls PORT         # 额外显示 EXPIRES 列
```

### 6.5 采样

命令见 4.5。

## 7. 系统实现

### 7.1 nftables 集成

不调用 iptables 命令，不修改系统已有规则：

- 通过 netlink（`NETLINK_NETFILTER`）直接下发规则，不依赖 `nft` 命令。
- 只操作自建的 `ip portguard` 表（仅 IPv4），启动时创建，退出时删除，不改动其他表。
- 放行/拒绝判定全部在内核中由 nftables 完成，守护进程只负责下发规则、读取计数器和接收采样日志，不在报文路径上。
- 守护进程崩溃时规则保持原样继续生效，不会导致断网或放开管控；守护进程正常退出时删除整张表。升级和回滚退出时不删除表（规则在重启期间继续生效），新版本启动时整表替换。
- 白名单、黑名单用 nftables set 存放（IP 用 `flags interval` 支持 CIDR，MAC 用 `ether_addr` 类型），增删条目只更新 set 元素，不重建链。
- 黑名单 TTL 使用 set 元素的 `timeout`，由内核自动过期。
- 本机访问按 `iif lo` 放行（见 4.3）。
- 基础链挂在 `prerouting` 钩子，优先级 -150（`mangle`）：晚于 conntrack（-200），早于 nat 表的 DNAT（`dstnat`，-100）。Docker `-p 宿主机端口:容器端口` 发布的端口在 DNAT 之前按**宿主机端口**判定，与本机进程监听的端口使用同一套模式和名单、同一组计数器。
- `fib daddr type unicast accept`：目的地址经路由转发到其他主机的流量不属于本机入站，直接放过，不影响本机作为路由器转发的流量。目的地址是本机（含广播）的流量才按端口判定。

```nft
table ip portguard {
    set p3306_allow_ip  { type ipv4_addr; flags interval; }
    set p3306_allow_mac { type ether_addr; }
    set p22_block_ip    { type ipv4_addr; flags interval, timeout; }

    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iif lo accept
        fib daddr type unicast accept
        ct state established,related accept
        ct state new tcp dport vmap { 22 : jump p22, 80 : jump p80, 3306 : jump p3306 }
    }

    chain p3306 {   # deny 模式
        ip saddr @p3306_allow_ip counter accept
        ether saddr @p3306_allow_mac counter accept
        counter drop
    }

    chain p22 {     # allow 模式
        ip saddr @p22_block_ip counter drop
        counter accept
    }

    chain p80 {     # monitor 模式
        limit rate 100/second log group 100
        counter accept
    }
}
```

- 每条 `counter` 对应 4.2 中的一个统计项，守护进程通过 netlink 读取。
- UDP 端口使用同样结构的 `udp dport` 分派规则。

### 7.2 采样数据接入

`monitor` 模式的采样与访问事件共用 NFLOG（自动选择空闲 group）送到守护进程：

- 报文的副本送入用户态；判定规则上的访问日志是只记录、不改 verdict，原报文继续走后续规则。
- 从 NFLOG 消息中读取源 IP、目的端口、链路层源 MAC，以及前缀中的种类字母（`a`/`b` monitor 采样，`x`/`w`/`m` 访问事件）。
- `pgctl sample rate` 对应 monitor 规则中的 `limit rate`；`sample disable` 删除该端口的 monitor `log` 规则。
- `sample.access_rate` 对应访问事件规则中的 `limit rate`；配置了 `server` 且速率大于 0 时才会安装。

### 7.3 系统状态来源

只读的系统状态统一从 `/proc` 读取，不需要额外的 netlink 解析代码，普通用户也能直接查看同样的数据，方便排查：

| 用途 | 来源 |
|------|------|
| 监听端口（4.1） | `/proc/net/tcp`、`tcp6`、`udp`、`udp6`，取 `st=0A`（LISTEN）的 TCP 条目和绑定的 UDP 条目 |
| 默认网关 IP（4.6） | `/proc/net/route` |
| 网关 MAC（4.6） | `/proc/net/arp` |

- `/proc` 不推送变化事件，守护进程每 2 秒轮询一次，端口开关最多延迟 2 秒反映到 `pgctl list`。
- 写操作（nftables 规则、删除 conntrack 记录）和计数器读取走 netlink。

### 7.4 内存管理

- 采样数据仅在内存中保留，允许丢失。
- 每个端口的来源数达到 `sample.max_sources_per_port` 后按 LRU 淘汰。
- 运行时目录 `/run/portguard/` 只存放 socket 和 PID 文件。

## 8. 开发计划

**开发顺序调整说明：** 配置加载、日志、权限校验、审计等基础设施应优先实现，再开发功能。

### 阶段 1：基础设施

- [ ] Rust 项目初始化与静态编译
- [ ] 配置文件加载与校验（YAML 解析、schema 校验）
- [ ] 日志系统（journald 输出，level 控制）
- [ ] Unix socket 服务端（`SO_PEERCRED` 权限校验）
- [ ] 审计日志（记录所有修改操作）

### 阶段 2：nftables 核心

- [ ] nftables 表/链初始化与删除
- [ ] nftables 规则下发（netlink）
- [ ] 计数器读取（conntrack 新建连接统计）
- [ ] `/proc` 状态读取（监听端口、网关 MAC）

### 阶段 3：基本策略

- [ ] 端口模式实现（deny/allow/monitor）
- [ ] 白名单匹配（IP/MAC）
- [ ] CLI 基础命令（list/stats/samples/whoami）

### 阶段 4：高级特性

- [ ] 黑名单功能与 TTL 自动过期
- [ ] conntrack 断连（删除黑名单/白名单规则时）
- [ ] 网关 MAC 识别
- [ ] 采样分析（monitor 模式）

### 阶段 5：完善与测试

- [ ] 单元测试
- [ ] 集成测试
- [ ] 安全审计

## 9. 风险与限制

### 9.1 性能影响

- 判定在内核中完成，已建立连接直接放行，只有新建连接经过端口分派和 set 查找，开销很小
- `monitor` 采样与访问事件均受各自规则上的 `limit rate` 限制，高并发时采样数据不完整，统计计数不受影响
- NFLOG 套接字溢出（`ENOBUFS`）时部分采样丢失，计入访问事件的 `dropped`

### 9.2 内存限制

- 采样数据与访问事件仅在内存中保留，重启丢失；访问事件在断线期间也不缓存
- 大规模采样可能占用较多内存

### 9.3 网络限制

- 仅支持 Linux
- 二层网段限制：跨路由器访问时 MAC 识别不准确
- 仅支持 IPv4：如果主机启用了 IPv6，受管端口可以通过 IPv6 绕过管控。需要管控的主机应关闭 IPv6，或另行配置 IPv6 防火墙
- Docker 发布端口：默认的 docker-proxy 会在宿主机监听发布端口，端口自动成为受管端口。Docker 以 `userland-proxy: false` 运行时宿主机没有监听，发布端口必须写进 `ports` 才受管控，否则即使 `default_mode: deny` 也不拦截
- 外部访问 Docker 发布端口的流量在 DNAT 前判定（见 7.1）；只拦截发往本机地址的流量，直接访问容器 IP（经本机转发）不受管控

### 9.4 权限要求

- 守护进程必须以 root 运行
- CLI 工具需要与守护进程通信的权限
