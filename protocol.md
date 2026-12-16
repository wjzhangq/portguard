# portguard 远程管理协议（WebSocket，v1）

本文定义 portguard 守护进程（下称“客户端”）与远程管理服务（下称“服务端”）之间的 WebSocket 协议。客户端主动连接服务端，上报端口信息，接收并执行服务端下发的策略和指令。

基本原则：

- **服务端是策略的权威来源。** 每次连接（包括重连）成功后，客户端先按顺序补传离线期间的本地操作，服务端合并后下发完整策略，客户端用它整体替换本地策略。
- **服务端知道所有修改。** pgctl 的修改立即在本地生效，同时记入操作日志，按顺序同步到服务端；连不上时在重连后补传。
- **内核规则不依赖连接。** 断线期间客户端继续执行最后一次生效的策略，规则留在内核中。
- **本地安全约束优先于远程指令。** `protected_ports` 只能是 `allow` 或 `monitor`、网关 MAC 不可加入名单等校验，对远程指令同样生效。
- 指令集与 pgctl 一致（见 `src/proto.rs` 的 `Request`），字段名和取值相同。

## 1. 传输层

| 项       | 约定                                                         |
| -------- | ------------------------------------------------------------ |
| URL      | `wss://<host>/ws`                                            |
| 加密     | 可选                                                         |
| 帧类型   | 只用文本帧，每帧一条 UTF-8 JSON 消息。收到二进制帧时以 `1003` 关闭 |
| 单帧上限 | 1 MiB。超限时接收方以 `1009` 关闭                            |
| 心跳     | 客户端每 20 秒发送 WebSocket Ping；60 秒内未收到任何帧（含 Pong）即视为断线并重连。服务端同样可以发送 Ping，客户端自动回复 Pong |
| 处理顺序 | 客户端按收到的顺序逐条处理服务端消息，一条处理完再处理下一条。会话循环**优先读取服务端帧**（`sync` / `cmd`），再处理定时上报与本地事件，避免策略下发被 `stats_report` 等拖慢。`upgrade` 在回复 `cmd_result` 后即算处理完，下载和替换在会话循环之外进行，见 8.6 节 |

### 1.1 客户端配置

在 `/etc/portguard/config.yaml` 中新增 `server` 段。该段只在本地配置，服务端不能修改：

```yaml
server:
  url: wss://pg.example.com/ws
```

- 不配置 `server` 段时，守护进程不连接服务端，行为与现在相同。
- 客户端没有凭据。服务端用连接网卡的 MAC 标识机器，新机器须经管理员批准，见第 3 节。

## 2. 消息格式

所有消息使用统一的信封：

```json
{
  "type": "cmd",
  "id": "9f1c2e7a-...",
  "ts": "2026-12-09T08:00:00Z",
  "data": { }
}
```

| 字段       | 类型   | 说明                                                         |
| ---------- | ------ | ------------------------------------------------------------ |
| `type`     | string | 消息类型，见下表                                             |
| `id`       | string | 发送方生成的唯一 ID（建议 UUID）。需要应答的消息，应答中用 `reply_to` 引用它 |
| `reply_to` | string | 仅应答消息有，等于被应答消息的 `id`                          |
| `ts`       | string | 发送时间，RFC 3339 UTC                                       |
| `data`     | object | 消息体，结构由 `type` 决定                                   |

接收方忽略不认识的字段，以便协议向后兼容地增加字段。收到不认识的 `type` 时，若该消息需要应答，则回复错误码 `unknown_type`，否则忽略。

### 2.1 消息类型一览

| 方向  | `type`         | 是否应答      | 说明                                  |
| ----- | -------------- | ------------- | ------------------------------------- |
| C → S | `hello`        | `welcome` / `pending` | 连接后的第一条消息，上报客户端信息 |
| S → C | `pending`      | 否            | 该 MAC 待管理员批准，连接保持         |
| S → C | `welcome`      | 否            | 确认会话，下发运行参数                |
| S → C | `sync`         | `sync_result` | 下发完整策略，客户端整体替换          |
| C → S | `sync_result`  | 否            | 策略应用结果                          |
| S → C | `cmd`          | `cmd_result`  | 单条指令（查询或修改）                |
| C → S | `cmd_result`   | 否            | 指令执行结果                          |
| C → S | `op`           | `op_ack`      | 本地操作（pgctl、reload）同步到服务端 |
| S → C | `op_ack`       | 否            | 服务端确认已记录本地操作              |
| C → S | `ports_report` | 否            | 端口信息全量上报                      |
| C → S | `procs_report` | 否            | 进程信息全量上报                      |
| C → S | `stats_report` | 否            | 流量统计上报                          |
| C → S | `event`        | 否            | 客户端事件（如采样不可用）            |
| C → S | `ssh_events`   | `ssh_ack`     | SSH 登录事件批量上报，见 7.5 节       |
| S → C | `ssh_ack`      | 否            | 服务端确认已记录 SSH 事件             |
| C → S | `access_events`| 否            | 访问事件批量上报，见 7.6 节           |
| C → S | `samples_events`| 否           | monitor 采样增量上报，见 7.8 节       |
| C → S | `sessions_report`| 否          | 入站会话摘要，见 7.9 节               |
| C → S | `egress_events`| 否            | 对外异常告警批量上报，见 7.7 节       |
| C → S | `egress_summary`| 否           | 出站流量摘要，见 7.10 节              |
| C → S | `sampling_health`| 否          | NFLOG / 访问日志健康度，见 7.11 节    |
| C → S | `metrics_report` | 否          | 主机监控快照，见 7.12 节              |
| 双向  | `error`        | 否            | 协议级错误，通常随后关闭连接          |

远程升级不是单独的消息类型。服务端用 `cmd`（`cmd` 为 `upgrade`）下发，客户端用 `cmd_result` 立即接受或拒绝，之后用 `event` 报告进度和终态，见 8.6 节。

### 2.2 错误对象

应答失败时，`data` 中带 `error` 对象：

```json
{ "ok": false, "error": { "code": "need_force", "message": "port 8080 whitelist is empty, ..." } }
```

| `code`                             | 含义                                                        |
| ---------------------------------- | ----------------------------------------------------------- |
| `invalid_argument`                 | 参数不合法（端口越界、IP/MAC 格式错误、模式与名单不匹配等） |
| `need_force`                       | 仅因缺少 `force: true` 被拒绝，对应 pgctl 的 `--force` 确认 |
| `protected_port`                   | 操作违反 `protected_ports` 约束                             |
| `not_managed`                      | 端口既未配置也未监听                                        |
| `not_found`                        | 名单中没有指定的规则                                        |
| `unavailable`                      | 功能当前不可用（如 NFLOG 采样不可用）                       |
| `revision_mismatch`                | 指令的 `revision` 不等于客户端当前修订号加 1，见第 6 节     |
| `not_synced`                       | 客户端尚未成功应用 `sync`，拒绝修改类指令                   |
| `not_approved`                     | 该 MAC 尚未批准，服务端忽略 `hello` 以外的业务消息          |
| `rejected`                         | 该 MAC 已被管理员拒绝，随后以 `4011` 关闭                   |
| `unknown_type` / `unknown_command` | 不认识的消息类型或指令                                      |
| `unsupported_arch`                 | `upgrade` 的 `args.arch` 与本机编译架构不一致，下载前由 `cmd_result` 返回。`force` 不能跳过 |
| `internal`                         | 客户端内部错误（如内核下发失败），之前的策略保持生效        |

下载失败和校验失败不走 `cmd_result`。客户端已经用 `cmd_result` 接受升级之后，用 `upgrade_failed` 事件报告，`stage` 分别为 `download` 和 `verify`，见 8.6 节。

## 3. 认证流程

客户端连接服务端时不携带凭据。服务端用 `hello.mac`（客户端连接服务端所用网卡的 MAC 地址）唯一标识一台客户端，每台客户端有独立的策略和修订号。`client_ip`、`hostname`、`machine_id` 只用于展示和审计。

服务端为每个 MAC 维护审批状态：

| 状态       | 含义                         | 服务端对 `hello` 的处理                                  |
| ---------- | ---------------------------- | -------------------------------------------------------- |
| （未知）   | 该 MAC 第一次连接            | 新建记录，状态设为 `pending`，回复 `pending`             |
| `pending`  | 等待管理员审批               | 更新上报的主机名、IP 等信息，回复 `pending`，保持连接   |
| `approved` | 管理员已批准                 | 回复 `welcome`，进入正常流程                             |
| `rejected` | 管理员已拒绝                 | 发送 `error`（`code: rejected`）后以 `4011` 关闭        |

```
客户端                                              服务端
  │  TLS 握手 + HTTP Upgrade（不带凭据）               │
  │ ◀───────────────────────────────── 101 Switching   │
  │  hello（mac、hostname、client_ip ...）             │
  │ ─────────────────────────────────────────────────▶ │ 校验协议版本，查 MAC 状态
  │ ◀──────────────────────────────────────── pending  │ 新 MAC 或待审批
  │  ping / pong（只保持心跳）                         │
  │ ◀────────────────────────────────────────────────▶ │ 管理员在后台批准
  │ ◀──────────────────────────────────────── welcome  │ 含 acked_seq、ssh_acked_seq
  │  op ...（补传 seq > acked_seq 的本地操作）         │
  │ ─────────────────────────────────────────────────▶ │
  │ ◀───────────────────────────────────────── op_ack  │
  │ ◀─────────────────────────────────────────── sync  │ 完整策略
  │  sync_result                                       │
  │ ─────────────────────────────────────────────────▶ │
  │  ports_report、procs_report、stats_report、        │
  │  ssh_events（补传 seq > ssh_acked_seq）            │
  │ ─────────────────────────────────────────────────▶ │
  │ ◀──────────────────────────────────── cmd ...      │ 进入正常会话
```

已批准的 MAC 跳过 `pending`，服务端收到 `hello` 后直接回复 `welcome`。

1. 升级成功后，客户端必须在 10 秒内发送 `hello`，否则服务端以 `4001` 关闭连接。
2. `pending` 期间客户端只收发心跳，不发送 `op`、各类 report 和 `ssh_events`；本地操作和 SSH 事件照常落盘，批准后补传。服务端收到 `hello` 以外的业务消息时回复 `error`（`code: not_approved`）并忽略该消息。
3. 管理员批准后，服务端在同一连接上发送 `welcome`，`reply_to` 为原 `hello` 的 `id`。管理员拒绝时，服务端发送 `error`（`code: rejected`）后以 `4011` 关闭。
4. 服务端收到 `hello.last_seq` 之前的全部 `op`（首次接入时为快照，见 3.4 节）后才下发 `sync`；收到 `sync_result` 之前不得下发修改类 `cmd`。
5. 同一 MAC 已有在线连接（包括 `pending` 连接）时，新连接取代旧连接，服务端以 `4003` 关闭旧连接。这通常发生在网络切换后重连、旧连接还没超时的时候。
6. 会话期间管理员撤销批准或删除该客户端，服务端以 `4004` 关闭连接。客户端重连后重新进入 `pending`。
7. 同一 MAC 上报的 `machine_id` 或 `hostname` 与记录不同时，服务端照常处理，但在后台标记“身份变化”，提示管理员核对，见第 9 节。

### 3.1 `hello`

```json
{
  "type": "hello",
  "id": "h-1",
  "ts": "2026-12-09T08:00:00Z",
  "data": {
    "protocol": 1,
    "agent_version": "0.3.0",
    "arch": "amd64",
    "hostname": "web-01",
    "mac": "00:16:3e:01:02:03",
    "client_ip": "10.0.0.5",
    "interfaces": [
      { "name": "eth0", "mac": "00:16:3e:01:02:03", "ipv4": ["10.0.0.5/24"] },
      { "name": "eth1", "mac": "00:16:3e:01:02:04", "ipv4": ["192.168.10.5/24"] }
    ],
    "gateway_macs": ["00:00:5e:00:01:01"],
    "docker_nets": ["172.17.0.0/16"],
    "machine_id": "4c4c4544004e3510804bb4c04f334d32",
    "boot_id": "b7e3...",
    "kernel": "6.12.113+deb13-amd64",
    "revision": 41,
    "last_seq": 128,
    "ssh_last_seq": 2051,
    "capabilities": {
      "sampling": true,
      "nflog_group": 3,
      "conntrack": true,
      "rule_hits": true,
      "procs_report": true,
      "ssh_audit": true,
      "upgrade": true,
      "access_events": true,
      "samples_events": true,
      "sessions_report": true,
      "egress_events": true,
      "egress_summary": true,
      "sampling_health": true
    },
    "protected_ports": [22],
    "commands": ["list","stats","samples","config_get","set_mode","set_mac_only","list_add","list_rm","list_ls","procs","egress","proc_find","metrics","metrics_interval","upgrade"]
  }
}
```

| 字段                    | 说明                                                         |
| ----------------------- | ------------------------------------------------------------ |
| `protocol`              | 客户端实现的协议版本                                         |
| `hostname`              | 必填。本机主机名，用于展示和审计                             |
| `mac`                   | 必填。`client_ip` 所在网卡的 MAC 地址，小写、冒号分隔。服务端用它唯一标识客户端 |
| `client_ip`             | 必填。当前 WebSocket 连接的 TCP 本机地址（`getsockname`），即能连到服务端的网卡 IP。用于展示和审计 |
| `interfaces`            | 可选。本机全部网卡（不含回环），仅供展示。变化时发送 `interfaces_changed` 事件 |
| `gateway_macs`          | 可选。探测到的默认网关 MAC 与配置 `gateway_macs` 合并后的列表（小写、冒号分隔）。变化时发送 `topology_changed` 事件 |
| `docker_nets`           | 可选。探测到的 Docker 桥接网段（`a.b.c.d/len`）。变化时与 `gateway_macs` 一并出现在 `topology_changed` 中 |
| `machine_id`            | `/etc/machine-id`，用于审计。同一 MAC 的 `machine_id` 变化时服务端标记“身份变化” |
| `boot_id`               | `/proc/sys/kernel/random/boot_id`，变化表示主机重启过，统计计数器从 0 开始 |
| `revision`              | 客户端最后一次应用的服务端策略修订号；从未同步过为 `0`       |
| `last_seq`              | 本地操作日志中最大的序号；没有过本地操作为 `0`，见第 6 节    |
| `capabilities.sampling` | NFLOG 采样是否可用；不可用时附带 `sampling_unavailable` 字符串说明原因 |
| `capabilities.rule_hits` | 是否在 `stats_report` 中上报白名单规则命中，见 7.2 节；与 `access_events` 同条件（NFLOG 可用且 `access_rate > 0`） |
| `capabilities.procs_report` | 是否主动发送 `procs_report`，见 7.4 节                  |
| `ssh_last_seq`          | 本地 SSH 事件日志中最大的序号；没有过事件为 `0`，见 7.5 节   |
| `capabilities.ssh_audit` | 能否采集 SSH 登录事件；不能时附带 `ssh_audit_unavailable` 字符串说明原因 |
| `capabilities.access_events` | 是否开启访问事件上报，见 7.6 节；需要 NFLOG 采样可用、`sample.access_rate > 0` 且配置了远程服务器 |
| `capabilities.samples_events` | 是否上报 monitor 采样增量，见 7.8 节；需要 NFLOG 采样可用 |
| `capabilities.sessions_report` | 是否上报入站会话摘要，见 7.9 节（依赖 conntrack） |
| `capabilities.egress_events` | 是否上报对外异常告警，见 7.7 节；需要本地配置 `egress.enabled: true` 且 conntrack 事件订阅成功 |
| `capabilities.egress_summary` | 是否上报出站流量摘要，见 7.10 节；与 `egress_events` 同条件 |
| `capabilities.sampling_health` | 是否在每次 `stats_report` 后发送 `sampling_health`，见 7.11 节 |
| `protected_ports`       | 本地配置的受保护端口，只读                                   |
| `commands`              | 客户端接受的全部远程 `cmd` 名（见第 8 节），不含仅本地可用的 `whoami`、`reload`。`upgrade` 一直列出，能否真正升级仍看 `capabilities.upgrade`。每次连接都发送，服务端以最新一次 `hello` 为准。缺少该字段视为旧客户端，按基线集合处理：`list`、`stats`、`samples`、`config_get`、`list_ls`、`procs`、`egress`、`set_mode`、`set_mac_only`、`list_add`、`list_rm`、`sample_enable`、`sample_disable`、`sample_rate`、`sample_clear`、`upgrade`。`metrics` 和 `metrics_interval` 不在基线集合中，见 8.8 节 |
| `agent_version`         | 必填。版本号本身，例如 `0.3.0`。与 `portguard --version` 打印的 `portguard 0.3.0` 里的版本号相同，不要带 `portguard ` 前缀 |
| `arch`                  | 必填。编译目标，只能是 `amd64` 或 `arm64`。`x86_64-unknown-linux-musl` 报 `amd64`，`aarch64-unknown-linux-musl` 报 `arm64`。不要报 `uname -m` 的 `x86_64` 或 `aarch64`。缺字段、空字符串或其他取值时，服务端把该客户端视为不支持远程升级 |
| `capabilities.upgrade`  | 能否替换自身二进制，见 8.6 节。只有同时满足「由 systemd 启动」（进程环境里有 `INVOCATION_ID`）和「可执行文件所在目录可写」时才为 `true`。为 `false` 时必须带 `upgrade_unavailable`，内容是原因，例如 `not running under systemd` 或 `executable directory is not writable`。服务端只在该项为 `true` 且 `arch` 为 `amd64` 或 `arm64` 时提供升级 |

### 3.2 `welcome`

```json
{
  "type": "welcome",
  "id": "w-1",
  "reply_to": "h-1",
  "ts": "2026-12-09T08:00:00Z",
  "data": {
    "protocol": 1,
    "client_id": "agt_7Hk2...",
    "acked_seq": 125,
    "ssh_acked_seq": 2040,
    "stats_interval_secs": 60,
    "metrics_interval_secs": 0,
    "snapshot_required": false
  }
}
```

`acked_seq` 是服务端已记录的该客户端最大操作序号，客户端随后补传 `seq` 大于它的操作。

`ssh_acked_seq` 是服务端已保存的该客户端最大 SSH 事件序号，客户端随后补传 `seq` 大于它的事件，见 7.5 节。

`snapshot_required` 为 `true` 时表示服务端没有该客户端的策略，见 3.4 节。省略等同于 `false`。

`metrics_interval_secs` 是该客户端的主机监控主动上报间隔，只能是 `0`、`300` 或 `3600` 秒。`0` 表示不发送 `metrics_report`。客户端每次收到 `welcome` 后按这个值重置定时器。省略等同于 `0`。见 7.12 节和 8.8 节。

服务端不支持客户端的 `protocol` 时，发送 `error`（`code: unsupported_protocol`，`data.supported: [1]`）后以 `4008` 关闭。

客户端用 `welcome.ts` 估算与服务端的时钟偏差，偏差超过 30 秒时记录警告。名单过期时间使用绝对时间，时钟偏差会导致提前或推迟过期。

### 3.3 `pending`

服务端收到未批准 MAC 的 `hello` 时回复 `pending`：

```json
{
  "type": "pending",
  "id": "p-1",
  "reply_to": "h-1",
  "ts": "2026-12-09T08:00:00Z",
  "data": {
    "client_id": "agt_7Hk2...",
    "status": "pending",
    "message": "waiting for administrator approval"
  }
}
```

客户端收到 `pending` 后在日志中提示“等待管理员审批”，保持连接并继续心跳，直到收到 `welcome` 或连接被关闭。`pending` 不是错误，客户端不重连。连接断开后客户端按第 4 节重连，重新发送 `hello`。

### 3.4 首次接入

该 MAC 首次被批准、服务端还没有它的策略时，直接下发 `sync` 会清空客户端现有规则。此时：

1. `welcome` 带 `snapshot_required: true`，`acked_seq` 等于 `hello.last_seq`，客户端不补传之前的操作。
2. 客户端在操作日志中追加一条 `source: "snapshot"` 的操作（`seq = last_seq + 1`），内容是当前完整本地策略，并立即发送。
3. 服务端把快照保存为该客户端的策略，修订号设为 `hello.revision + 1`，回复 `op_ack` 后下发 `sync`。

## 4. 断线重连

### 4.1 指数退避

客户端在以下情况重连：连接或 TLS 握手失败、HTTP 升级被拒、连接被关闭、心跳超时。

```
attempt = 0
loop:
    连接服务端
    if 会话建立（sync 成功）且连接保持超过 60 秒:
        attempt = 0
    delay = min(cap, base * 2^attempt)
    sleep(random_uniform(delay / 2, delay))   # 抖动，避免大量客户端同时重连
    attempt += 1
```

| 参数         | 值                                    |
| ------------ | ------------------------------------- |
| `base`       | 1 秒                                  |
| `cap`        | 60 秒；关闭码 `4011` 时为 300 秒      |
| 计数清零条件 | 会话建立后连接保持 60 秒以上          |

计数只在连接稳定一段时间后才清零，防止服务端“接受后立刻断开”时客户端退化为每秒重连。

`pending` 期间连接保持不断，不触发重连；它不算会话建立，不清零计数。

服务端关闭连接时可以在 `error` 消息中带 `retry_after_secs`（如服务端维护），客户端本次等待时间取 `max(retry_after_secs, delay)`。

### 4.2 断线期间

- 内核规则保持最后一次生效的状态，黑名单 TTL 由内核继续计时。
- pgctl 仍可在本地查询和修改策略。修改立即生效，并追加到操作日志（见 6.1 节），重连后补传。
- 统计和采样数据不缓存补发。统计是累计值，重连后的第一次上报自然包含断线期间的增量；采样数据本来就保存在客户端内存中。

### 4.3 重连后以服务端为准

每次会话建立，顺序固定为：

1. 客户端按 `seq` 顺序补传 `seq > welcome.acked_seq` 的本地操作。
2. 服务端按顺序把这些操作合并进自己的策略（见 6.2 节），逐条或批量回复 `op_ack`。
3. 服务端下发完整的 `sync`，客户端用它整体替换本地策略。

断线期间服务端发出但未收到应答的 `cmd`，服务端不重发，最终结果由这次 `sync` 决定。

### 4.4 关闭码

| 关闭码          | 发起方 | 含义                                            | 客户端处理                              |
| --------------- | ------ | ----------------------------------------------- | --------------------------------------- |
| `1000`          | 双方   | 正常关闭（如守护进程退出）                      | 退避重连                                |
| `1001`          | 服务端 | 服务端重启或下线                                | 退避重连                                |
| `1003` / `1009` | 双方   | 帧类型不支持 / 帧过大                           | 退避重连                                |
| `4001`          | 服务端 | 未在 10 秒内发送 `hello`，或 `hello` 不合法     | 退避重连                                |
| `4003`          | 服务端 | 同一 MAC 的新连接取代了本连接                   | 退避重连                                |
| `4004`          | 服务端 | 会话期间管理员撤销了批准或删除了该客户端        | 退避重连，重连后进入 `pending`          |
| `4008`          | 服务端 | 协议版本不支持                                  | 退避重连，`cap` 为 300 秒，日志提示升级 |
| `4009`          | 双方   | 心跳超时                                        | 退避重连                                |
| `4011`          | 服务端 | 该 MAC 已被管理员拒绝                           | 退避重连，`cap` 为 300 秒，日志提示已拒绝 |

客户端不会因为任何关闭码永久停止重连。管理员重新批准或服务端升级后，客户端无需重启即可自动恢复。

## 5. 策略同步

### 5.1 `sync`

服务端在会话建立后、以及任何需要整体对齐策略的时候发送 `sync`。

```json
{
  "type": "sync",
  "id": "s-1",
  "ts": "2026-12-09T08:00:01Z",
  "data": {
    "revision": 42,
    "policy": {
      "default_mode": "allow",
      "gateway_macs": ["00:11:22:33:44:55"],
      "sample": { "max_sources_per_port": 1000, "max_age": "7d", "rate": 100, "access_rate": 5 },
      "ports": [
        {
          "port": 8080,
          "mode": "deny",
          "mac_only": false,
          "whitelist": [
            { "ip": "10.0.0.0/24", "comment": "office" },
            { "mac": "aa:bb:cc:dd:ee:01" }
          ]
        },
        {
          "port": 9000,
          "mode": "monitor",
          "blacklist": [
            { "ip": "203.0.113.7", "comment": "scanner", "expires_at": "2026-12-10T00:00:00Z" }
          ],
          "sampling": { "enabled": true, "rate": 50 }
        }
      ]
    }
  }
}
```

`policy` 字段：

| 字段                              | 说明                                                         |
| --------------------------------- | ------------------------------------------------------------ |
| `default_mode`                    | 未配置端口的模式，`deny` / `allow` / `monitor`               |
| `gateway_macs`                    | 额外的网关 MAC，与自动探测的网关 MAC 合并                    |
| `sample`                          | 采样参数，含义同配置文件的 `sample` 段（含 `access_rate`）   |
| `ports[].port`                    | 端口号 1-65535。用数组而非对象，因为 JSON 对象的键只能是字符串 |
| `ports[].mode`                    | 省略时使用 `default_mode`                                    |
| `ports[].mac_only`                | 仅 `deny` 模式有效，默认 `false`                             |
| `ports[].whitelist` / `blacklist` | 规则数组，同一端口只能有其中之一。规则为 `{ip}` 或 `{mac}`，可带 `comment`；黑名单规则可带 `expires_at`（RFC 3339 UTC） |
| `ports[].sampling`                | 仅 `monitor` 端口有效。`enabled` 默认 `true`，`rate` 为每秒采样上限，`0` 表示不限，`null` 或省略表示使用 `sample.rate` |

`server`、`socket`、`read_group`、`admin_group`、`log_level`、`protected_ports` 只在本地配置，不出现在 `policy` 中。

### 5.2 应用规则

1. **整体替换。** `policy` 中没有列出的端口，其本地配置被删除，回到 `default_mode`。黑白名单、`mac_only`、采样设置都以 `sync` 为准。
2. **原子性。** 客户端先校验整个 `policy`，再按“先内核、后磁盘”的顺序提交（同 `State::commit`）。任何一步失败，都保留之前的策略，返回失败的 `sync_result`。
3. **不需要 `force`。** `sync` 代表服务端已确认的最终状态，pgctl 中需要 `--force` 的确认（如切换到白名单为空的 `deny`）不再拦截。
4. **本地约束照常生效：**
   - `protected_ports` 中的端口只能是 `allow` 或 `monitor`。`sync` 要求 `deny` 时，客户端改为 `allow` 并在 `warnings` 中说明，不视为失败。
   - 网关 MAC 出现在名单中、IP 范围重叠、模式与名单类型不匹配等校验错误，导致整个 `sync` 失败。
   - 已过期的黑名单条目被丢弃，并写入 `warnings`。
5. **已建立连接的处理。** 新策略拒绝的来源，其已建立连接通过 conntrack 断开，与 pgctl 不带 `--keep-established` 时相同。服务端可以在 `data` 中设置 `"keep_established": true` 保留这些连接。
6. **成功后**，客户端把 `revision` 保存到状态文件 `/var/lib/portguard/remote.json`。
7. **写回配置文件。** 客户端把策略写回 `config.yaml`，作为离线和重启后的本地缓存。守护进程启动时先按本地文件执行，连上服务端后再以 `sync` 为准。

### 5.3 `sync_result`

```json
{
  "type": "sync_result",
  "id": "r-1",
  "reply_to": "s-1",
  "ts": "2026-12-09T08:00:01Z",
  "data": {
    "ok": true,
    "revision": 42,
    "warnings": ["port 22 is protected, mode deny changed to allow"],
    "messages": ["port 8080: closed 3 established connection(s)"]
  }
}
```

失败时 `ok` 为 `false`，带 `error` 对象，`revision` 是客户端仍在使用的旧修订号。这时客户端处于“未同步”状态：查询类指令正常执行，修改类指令返回 `not_synced`，直到服务端发来能成功应用的 `sync`。

## 6. 修订号与本地操作同步

### 6.1 修订号

服务端为每台客户端维护一个单调递增的策略修订号 `revision`。策略每改变一次就加 1，不论改动来自服务端的 `cmd` 还是客户端的 `op`。客户端把当前修订号保存在 `/var/lib/portguard/remote.json`，重启后保留。

- `sync` 和 `op_ack` 携带修订号，客户端收到后直接采用。
- 修改类 `cmd` 携带 `revision`（修改后的修订号），它必须等于客户端当前修订号加 1。否则客户端拒绝执行，返回 `revision_mismatch`，服务端应改发 `sync`。
- 修改类 `cmd` 成功后，客户端把当前修订号更新为 `revision`；失败时（包括 `need_force`）不变，服务端也不递增。

### 6.2 操作日志

pgctl 的修改类命令和 `pgctl reload` 执行成功后，立即在本地生效，然后追加到操作日志 `/var/lib/portguard/oplog.jsonl`。执行失败的命令不记录；服务端下发的 `cmd` 也不记录，因为服务端已经知道。

每条操作有一个客户端分配的序号 `seq`，从 1 开始严格递增，重启后继续计数，不复用。

- **已连接**：写入日志后立即发送 `op`。
- **未连接**：只写日志，重连后按 `seq` 顺序补传 `seq > welcome.acked_seq` 的操作。
- 收到 `op_ack` 后，删除 `seq <= acked_seq` 的日志条目。
- 日志超过 10000 条时，客户端把整个日志替换为一条 `source: "snapshot"` 的操作，内容是当前完整策略，避免日志无限增长。
- 服务端在 `welcome` 中要求快照时，也追加一条 `snapshot` 操作，见 3.4 节。

### 6.3 `op`

```json
{
  "type": "op",
  "id": "o-126",
  "ts": "2026-12-09T09:00:03Z",
  "data": {
    "seq": 126,
    "at": "2026-12-09T09:00:00Z",
    "source": "pgctl",
    "user": "alice",
    "base_revision": 41,
    "request": {
      "cmd": "list_add", "port": 9000, "kind": "blacklist", "target": { "ip": "203.0.113.9" },
      "comment": "scan", "ttl_secs": 3600, "keep_established": false, "force": false
    },
    "expires_at": "2026-12-09T10:00:00Z"
  }
}
```

| 字段            | 说明                                                         |
| --------------- | ------------------------------------------------------------ |
| `seq`           | 操作序号                                                     |
| `at`            | 操作在本地生效的时间；`ts` 是消息发送时间，补传时两者不同    |
| `source`        | `pgctl`、`reload` 或 `snapshot`                              |
| `user`          | 执行 pgctl 的本地用户名；`reload` 由信号触发时为 `null`      |
| `base_revision` | 操作执行时客户端的修订号                                     |
| `request`       | 仅 `source` 为 `pgctl` 时有，结构同 `proto.rs` 的 `Request`  |
| `expires_at`    | 仅带 `ttl_secs` 的 `list_add` 有。服务端使用这个绝对时间，补传延迟不会延长过期时间 |
| `policy`        | `source` 为 `reload` 或 `snapshot` 时有，是操作后的完整策略，结构同 5.1 节。手工编辑配置文件无法拆成单条命令，因此传快照 |

### 6.4 `op_ack`

```json
{
  "type": "op_ack",
  "id": "a-9",
  "ts": "2026-12-09T09:00:03Z",
  "data": {
    "acked_seq": 127,
    "revision": 43,
    "results": [
      { "seq": 126, "accepted": true },
      { "seq": 127, "accepted": false, "reason": "port 8080 is deny on server, it has no blacklist" }
    ]
  }
}
```

服务端可以逐条确认，也可以收到若干条后批量确认。`acked_seq` 表示该序号及之前的操作都已记录。

### 6.5 服务端合并规则

1. 按 `seq` 顺序处理。`seq <= acked_seq` 的操作是重复补传，直接再次确认，不重复应用。
2. 所有操作都要记录，包括被拒绝的，供审计查看。
3. 把操作应用到服务端保存的策略上，校验规则与客户端相同，但不再检查 `force`（本地已经确认过）。成功则修订号加 1，`accepted: true`；与服务端当前策略冲突则 `accepted: false`，修订号不变。
4. 以下情况服务端在 `op_ack` 之后必须下发 `sync`：
   - 有操作被拒绝；
   - 某条操作的 `base_revision` 不等于服务端应用它之前的修订号，说明服务端的修改与本地操作交错发生；
   - 处于重连后的补传阶段（见 4.3 节）。
5. 其他情况下不需要 `sync`，客户端采用 `op_ack.revision` 即可，此时双方策略一致。

交错的例子：客户端修订号为 41 时执行了本地操作 126；同一时刻服务端已下发 `cmd`（`revision: 42`）。客户端先执行本地操作、再执行 `cmd`，修订号变为 42。服务端收到操作 126 时发现 `base_revision` 41 不等于 42，于是在 42 之上应用操作得到 43，确认后下发 `sync`（`revision: 43`），双方回到一致状态。

## 7. 客户端上报

### 7.1 `ports_report`

端口信息的全量快照。发送时机：

- `sync_result` 之后立即发送一次；
- 监听端口集合变化时（守护进程每 2 秒检查一次），合并 2 秒内的变化后发送；
- 策略变化后（`sync`、修改类 `cmd`、本地修改）；
- 每次 `stats_report` 时，若任一端口的 `last_access_at` 与上一次 `ports_report` 不同，则随后发送一次；
- 每 300 秒兜底发送一次。

```json
{
  "type": "ports_report",
  "id": "p-1",
  "ts": "2026-12-09T08:00:02Z",
  "data": {
    "revision": 42,
    "ports": [
      {
        "port": 22, "tcp": true, "udp": false, "open": true,
        "mode": "allow", "configured": false, "protected": true, "mac_only": false,
        "whitelist": 0, "blacklist": 0, "sampling": null
      },
      {
        "port": 9000, "tcp": true, "udp": true, "open": true,
        "mode": "monitor", "configured": true, "protected": false, "mac_only": false,
        "whitelist": 0, "blacklist": 1,
        "binds": ["0.0.0.0", "10.0.0.5"],
        "sampling": { "enabled": true, "rate": 50, "nflog_group": 3, "unavailable": null },
        "listen_since": "2026-12-09T07:12:40Z",
        "last_access_at": "2026-12-09T07:59:58Z", "last_access_ip": "203.0.113.7"
      }
    ]
  }
}
```

`ports` 包含所有受管端口：已配置的端口和正在监听的端口（同 `pgctl list`）。

| 字段                      | 说明                                                         |
| ------------------------- | ------------------------------------------------------------ |
| `tcp` / `udp`             | 该端口是否有 TCP / UDP 监听                                  |
| `open`                    | 是否有任一协议在监听                                         |
| `binds`                   | 可选。非回环 IPv4 绑定地址列表（去重排序）；`0.0.0.0` 表示 `INADDR_ANY`（含 IPv6 `::` / IPv4-mapped）。仅纯 IPv6 监听时省略或为空。`pgctl config get` 的 `PortInfo` 同字段 |
| `mode`                    | 当前生效的模式（已应用 `default_mode` 和 `protected_ports`） |
| `configured`              | 策略中是否显式配置了该端口                                   |
| `whitelist` / `blacklist` | 名单条目数；完整名单用 `config_get` 查询                     |
| （无进程信息）            | `ports_report` 不含监听进程。进程信息由 `procs_report` 单独上报（见 7.4 节），也可用 `procs` 指令即时查询（见 8.5 节） |
| `sampling`                | 非 `monitor` 端口为 `null`；字段同 `proto.rs` 的 `SampleState` |
| `listen_since`            | 可选，RFC 3339 UTC。守护进程首次观察到该端口处于监听的时间（2 秒轮询粒度）；守护进程启动时已在监听的端口取启动后第一次检查的时间，不是进程启动时间。端口关闭后清除，重新监听时重新计时。未监听时省略 |
| `last_access_at` / `last_access_ip` | 可选。最近一次被 NFLOG 记录的外部访问的时间和源 IPv4，包括被本机拒绝的访问（黑名单丢弃、白名单未命中）。来源为 `monitor` 端口的采样，以及 `sample.access_rate > 0` 时的访问日志规则，因此受采样限速影响。`allow` 端口上被放行的流量不记录，此类端口只反映黑名单丢弃。忽略 Docker 内部网段来源。保存在内存中，守护进程重启后清空；没有记录时省略 |

旧版本客户端不发送这三个字段，服务端应按缺省处理。

### 7.2 `stats_report`

每隔 `welcome.stats_interval_secs` 秒（默认 60）发送一次。

```json
{
  "type": "stats_report",
  "id": "t-1",
  "ts": "2026-12-09T08:01:00Z",
  "data": {
    "boot_id": "b7e3...",
    "stats": [
      { "port": 8080, "mode": "deny", "allowed": 1520, "dropped": 37, "blacklisted": 0 },
      { "port": 9000, "mode": "monitor", "allowed": 88231, "dropped": 0, "blacklisted": 12 }
    ],
    "rule_hits": [
      { "port": 8080, "kind": "whitelist", "target": { "mac": "aa:bb:cc:dd:ee:01" }, "last_hit": "2026-12-09T08:00:41Z" }
    ]
  }
}
```

计数是新建连接数的累计值，与 `pgctl stats` 相同。服务端用相邻两次上报的差值计算速率。`boot_id` 变化或某个计数变小时，说明计数器已重置，服务端应把新值视为从 0 开始。

`rule_hits` 仅在 `capabilities.rule_hits` 为 `true` 时发送，只包含上次上报以来放行过新建连接的白名单规则。`last_hit` 为该规则最近一次放行的时间（RFC 3339 UTC）。服务端用它为有访问的规则续期。

### 7.3 `event`

客户端上报以下事件：

| `event`                | 时机                                                         | 附加字段      |
| ---------------------- | ------------------------------------------------------------ | ------------- |
| `sampling_unavailable` | NFLOG 采样从可用变为不可用                                   | `reason`      |
| `sampling_available`   | 采样恢复可用                                                 | `nflog_group` |
| `apply_failed`         | 周期任务（如监听端口变化后重算规则）下发内核失败，旧规则仍生效 | `error`       |
| `shutdown`             | 守护进程正常退出前。`reason` 为 `upgrade` 时表示因远程升级退出，并带 `upgrade_id`，见 8.6 节 | `reason`、`upgrade_id` |
| `upgrade_progress`     | 升级进入 `download`、`verify`、`selftest`、`install` 时各发一次 | `upgrade_id`、`stage`；`download` 可带 `bytes`、`total` |
| `upgrade_failed`       | 替换完成前失败，旧二进制继续运行                             | `upgrade_id`、`from`、`to`、`stage`、`error` |
| `upgrade_succeeded`    | 新版本第一次 `sync_result` 成功之后                          | `upgrade_id`、`from`、`to` |
| `upgrade_rolled_back`  | 回滚后的旧版本在 `welcome` 之后发送                          | `upgrade_id`、`from`、`to`、`stage`、`error` |
| `interfaces_changed`   | 网卡或地址变化，合并 2 秒内的变化后发送                      | `interfaces`，结构同 `hello.interfaces` |
| `topology_changed`     | 默认网关 MAC 或 Docker 桥接网段变化，合并 2 秒内的变化后发送 | `gateway_macs`、`docker_nets`，结构同 `hello` 同名字段 |

服务端不回应 `event`。本地策略修改不走 `event`，走 `op`（见第 6 节）。

### 7.4 `procs_report`

监听端口对应进程的全量快照，让服务端能看到每个端口由哪个进程打开。仅在 `hello.capabilities.procs_report` 为 `true` 时发送；不认识该消息的服务端直接忽略，不影响兼容性。

发送时机：

- `sync_result` 之后的第一条 `ports_report` 之后立即发送一次；
- 监听的 (端口, 协议, pid, start_time) 集合变化时，复用 `ports_report` 的 2 秒检查，合并 2 秒内的变化后发送（可与 `ports_report` 同一轮发出）；`start_time` 用于区分 PID 复用；
- 每 300 秒兜底发送一次。

```json
{
  "type": "procs_report",
  "id": "q-1",
  "ts": "2026-12-09T08:00:02Z",
  "data": {
    "procs": [
      {
        "port": 22, "proto": "tcp", "pid": 812, "ppid": 1,
        "name": "sshd", "cmdline": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
        "container": null, "via_proxy": false,
        "start_time": "2026-12-09T01:00:00.120Z"
      },
      {
        "port": 8080, "proto": "tcp", "pid": 2405, "ppid": 2380,
        "name": "nginx", "cmdline": "nginx: master process nginx -g daemon off;",
        "container": "3f2a9c1d0b7e", "via_proxy": true,
        "start_time": "2026-12-09T06:30:11.450Z"
      }
    ],
    "truncated": false
  }
}
```

| 字段        | 说明                                                         |
| ----------- | ------------------------------------------------------------ |
| `procs`     | 全部监听端口（即 `ports_report` 中 `open` 为 `true` 的端口）的进程行。行结构、排序、去重和长度限制同 8.5 节的 `ProcRow` |
| `truncated` | 行数超过上限被截断时为 `true`                                |

- 每次最多 1024 行，超出时按 8.5 节的顺序保留前 1024 行并设 `truncated: true`。服务端丢弃超过 1024 行的报告。
- 没有找到进程的监听端口不出现在 `procs` 中。
- 服务端只在内存中保存最后一次报告，与 `ports_report` 相同，断线后清除。
- `pgctl list` 增加 `PROCESS` 列，显示同一数据：每个进程为 `name(pid)`，容器进程追加 `[<container>]`，多个进程以逗号连接。

### 7.5 SSH 登录审计

客户端采集本机 sshd 的登录结果（成功和失败），上报服务端。服务端按客户端（MAC）保存，供管理员在后台按机器查看 SSH 登录日志列表。仅在 `hello.capabilities.ssh_audit` 为 `true` 时发送。

采集与落盘：

- 来源：journald（`_COMM=sshd`）；没有 journald 时读 `/var/log/auth.log` 或 `/var/log/secure`。解析 `Accepted <method> for <user> from <ip> port <port>`、`Failed <method> for [invalid user] <user> from ...`、`Invalid user <user> from ...` 等行。
- 客户端记录读取位置（journald cursor 或文件 inode + 偏移），重启后从上次位置继续，不重复采集。
- 事件追加到 `/var/lib/portguard/sshlog.jsonl`，每行一条。`seq` 从 1 开始严格递增，重启后不复用，与操作日志的 `seq`（第 6 节）相互独立。
- 本地最多保留 100000 条未确认事件，超出时丢弃最旧的条目，丢弃数累加到下一批的 `dropped`。

发送：

- 事件产生后 1 秒内合并发送，每批最多 500 条，按 `seq` 升序。
- 会话建立后，客户端在 `welcome` 之后补传 `seq > welcome.ssh_acked_seq` 的事件，可与 `op` 补传交错，两者互不依赖。
- `pending` 期间只落盘，不发送。

```json
{
  "type": "ssh_events",
  "id": "e-1",
  "ts": "2026-12-09T08:00:03Z",
  "data": {
    "dropped": 0,
    "events": [
      {
        "seq": 2041, "at": "2026-12-09T07:58:10Z", "result": "success",
        "user": "deploy", "src_ip": "10.0.0.20", "src_port": 51234,
        "method": "publickey", "key_fingerprint": "SHA256:3x9k...", "sshd_pid": 30211
      },
      {
        "seq": 2042, "at": "2026-12-09T07:59:01Z", "result": "failure",
        "user": "admin", "src_ip": "203.0.113.7", "src_port": 40022,
        "method": "password", "reason": "invalid_user", "sshd_pid": 30240
      }
    ]
  }
}
```

| 字段              | 说明                                                         |
| ----------------- | ------------------------------------------------------------ |
| `dropped`         | 自上一批以来因本地超限丢弃的事件数                           |
| `seq`             | 事件序号                                                     |
| `at`              | sshd 日志中的事件时间（RFC 3339 UTC）                        |
| `result`          | `success` 或 `failure`                                       |
| `user`            | 登录用户名，最长 64 字节，超出截断                           |
| `src_ip` / `src_port` | 来源地址和端口                                           |
| `method`          | `password` / `publickey` / `keyboard-interactive` / `gssapi-with-mic` / `none`；无法识别时为 `unknown` |
| `key_fingerprint` | 仅 `publickey` 成功时出现                                    |
| `reason`          | 仅失败时出现：`invalid_user` / `bad_password` / `bad_key` / `other` |
| `sshd_pid`        | 处理该连接的 sshd 进程号                                     |

服务端保存后回复 `ssh_ack`：

```json
{ "type": "ssh_ack", "id": "k-1", "reply_to": "e-1", "ts": "2026-12-09T08:00:03Z", "data": { "acked_seq": 2042 } }
```

- 客户端删除 `seq <= acked_seq` 的本地条目。
- 服务端按 `(client_id, seq)` 去重，收到重复补传时直接再次确认。
- 服务端持久化全部事件，保留时长由服务端配置决定。

### 7.6 访问事件

访问事件批量上报当前客户端在上次 `stats_report` 以来的端口访问情况，包括：

- **黑名单丢弃**（`blacklist_drop`）：`allow` 或 `monitor` 端口，来源在黑名单中，被丢弃。
- **白名单未命中**（`whitelist_miss`）：`deny` 端口，来源不在白名单中，被丢弃。
- **白名单命中**（`whitelist_accept`）：`deny` 端口，来源在白名单中，被放行。

消息格式：

```json
{
  "type": "access_events",
  "id": "ae-1",
  "ts": "2026-12-09T08:00:00Z",
  "data": {
    "dropped": 12,
    "events": [
      {
        "port": 80,
        "kind": "blacklist_drop",
        "ip": "1.2.3.4",
        "mac": "aa:bb:cc:dd:ee:ff",
        "samples": 5,
        "sample_rate": 5,
        "first_seen": "2026-12-09T07:59:10Z",
        "last_seen": "2026-12-09T07:59:55Z"
      },
      {
        "port": 22,
        "kind": "whitelist_miss",
        "ip": "5.6.7.8",
        "samples": 3,
        "sample_rate": 5,
        "first_seen": "2026-12-09T07:59:20Z",
        "last_seen": "2026-12-09T07:59:40Z"
      }
    ]
  }
}
```

| 字段 | 说明 |
| ---- | ---- |
| `dropped` | 本周期内无法归因到具体 `(kind, ip, mac)` 的丢失次数（例如 NFLOG 套接字 `ENOBUFS` 溢出，或发送失败回灌时再次被挤出的条目），所有端口合计。分块时只有第一块带实际值，后续块为 `0` |
| `events` | 访问事件数组，按 `port` 升序、同端口内按 `samples` 降序排列 |
| `port` | 端口号 |
| `kind` | `blacklist_drop` / `whitelist_miss` / `whitelist_accept` |
| `ip` | 来源 IPv4 地址 |
| `mac` | 来源 MAC 地址，可选。没有 MAC 或 MAC 为网关时省略该字段 |
| `samples` | 采样计数（实际被打上 NFLOG 标记的数据包数量）。由于内核 `limit` 表达式的每秒上限机制，该数值反映采样后的计数，而非原始总次数。|
| `sample_rate` | 产生该组合时，对应内核 NFLOG 规则的 `limit` 速率（包/秒/规则），等于当时的 `sample.access_rate` |
| `first_seen` | 该 `(port, kind, ip, mac)` 组合首次被采样的时间（UTC，ISO 8601） |
| `last_seen` | 该 `(port, kind, ip, mac)` 组合最后一次被采样的时间（UTC，ISO 8601） |

说明：

- `samples` 是采样后的计数，不是原始总次数；原始总次数无法从客户端获知。服务端应将 `samples` 视为带固定速率的采样值，而非估计值。精确的每端口总次数（新建连接数）仍在 `stats_report` 的 `blacklisted` / `allowed` / `dropped` 字段中上报。
- `access_rate`（默认 5）是**每条**访问日志 nftables 规则各自的 `limit`（包/秒），不是进程级全局上限。`deny` 端口可有 IP 命中、MAC 命中、未命中最多三条规则，`allow` / `monitor` 端口的黑名单命中可有 IP / MAC 两条；因此单端口合计采样上限约为 `access_rate × 规则数`。`sample_rate` 字段报告的是单条规则的配置值。
- 每个端口最多记录 `max_sources_per_port` 个不同的 `(kind, ip, mac)` 组合（默认 1000）。端口已满时按 LRU（最久未见）淘汰，与 monitor 采样一致；已有组合继续累加。
- 事件仅在已建立的远程会话中记录；断线期间和守护进程重启期间的事件不缓存，永久丢失。
- 事件在每次 `stats_report` 时发送，与 `ssh_events` 不同，**不等待服务端应答**（`access_events` 消息无应答）。同一次发送若中途失败，未发出的事件会回灌到内存，随下次 `stats_report` 再发。
- 每条消息最多 1000 条事件，超出时分多条消息发送；只有第一条带实际的 `dropped`，后续为 `0`。本周期没有事件且 `dropped` 为 `0` 时不发送。
- 网关 MAC（检测到的和配置的）上报时省略 `mac`。来源属于检测到的 Docker 桥接子网时不记录。
- `sample.access_rate` 为 `0` 时关闭访问事件（与 `sample.rate` 的 `0` = 不限速含义不同）。可通过本地配置或 `sync` 的 `policy.sample.access_rate` 修改。

### 7.7 对外异常告警

客户端检测本机发起的对外连接中的两类异常，只告警，不阻断出站流量，也不改动 nftables 规则：

- **SSH 爆破**（`ssh_brute_force`）：短时间内反复连接同一外部 IP 的 22 端口。客户端订阅 conntrack 新连接事件，按目的 IP 维护滑动窗口，窗口内新连接数达到阈值即告警；同一目的 IP 告警后进入冷却期（等于窗口长度），期间不重复告警。
- **长连接**（`long_conn`）：到外部 IP 的 TCP 连接持续超过阈值。客户端每 60 秒 dump 一次 conntrack 表，按五元组记录首次看到的时间，持续超过阈值且仍为 ESTABLISHED 的连接告警一次。告警时客户端按五元组在 `/proc/net/tcp` 中找到对应的 socket，并记录持有它的进程（`procs`）。

“对外连接”指源地址为本机 IP、目的地址不是本机 IP 且不在白名单中的连接。默认白名单为 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、100.64.0.0/10、169.254.0.0/16、127.0.0.0/8，加上本地配置的 `egress.allow`。

消息格式：

```json
{
  "type": "egress_events",
  "id": "ee-1",
  "ts": "2026-12-09T08:00:00Z",
  "data": {
    "dropped": 0,
    "events": [
      {
        "seq": 41,
        "kind": "ssh_brute_force",
        "dst": "203.0.113.5",
        "dport": 22,
        "count": 5,
        "ts": "2026-12-09T07:59:58Z"
      },
      {
        "seq": 42,
        "kind": "long_conn",
        "dst": "198.51.100.10",
        "dport": 443,
        "duration": 3630,
        "procs": [
          {
            "pid": 4321, "ppid": 1, "name": "curl",
            "cmdline": "curl -sS https://198.51.100.10/feed", "container": null
          }
        ],
        "ts": "2026-12-09T08:00:10Z"
      }
    ]
  }
}
```

| 字段       | 说明 |
| ---------- | ---- |
| `dropped`  | 还没发出就被挤出本地告警日志的告警数。分块时只有第一块带实际值，后续块为 `0` |
| `events`   | 告警数组，按 `seq` 升序 |
| `seq`      | 告警序号，从 1 开始递增；守护进程重启后重新从 1 开始 |
| `kind`     | `ssh_brute_force` / `long_conn` |
| `dst`      | 目的 IPv4 地址 |
| `dport`    | 目的端口。`ssh_brute_force` 固定为 `22`，`long_conn` 为连接的实际端口 |
| `count`    | 仅 `ssh_brute_force`：告警时窗口内到该目的 IP 的新连接数 |
| `duration` | 仅 `long_conn`：告警时连接已持续的秒数 |
| `procs`    | 仅 `long_conn`：发起连接（持有该 socket）的进程数组，字段 `pid`、`ppid`、`name`、`cmdline`、`container` 与 `ports_report` 的 `procs` 相同。在告警时查询一次；连接已关闭、socket 不可见等原因找不到时省略该字段 |
| `ts`       | 告警时间（UTC，ISO 8601） |

说明：

- 告警在每次 `stats_report` 时发送，与 `access_events` 相同，**不等待服务端应答**。
- 每条消息最多 1000 条告警，超出时分多条消息发送；只有第一条带实际的 `dropped`，后续为 `0`。没有新告警且 `dropped` 为 `0` 时不发送。
- 客户端记录已发出的最大 `seq`，同一进程内不会重发，断线重连后也不会。断线期间产生的告警在重连后补发；某条消息发送失败时，未发出的告警随下次 `stats_report` 再发。
- 告警只保存在内存中，最多 1000 条，超出时淘汰最旧的。告警不落盘，守护进程重启后丢失；长连接的计时也从头开始。
- 检测器最多跟踪 10000 个目的 IP（SSH 爆破）和 10000 条连接（长连接）。
- 阈值在本地配置中设置，默认值：`egress.ssh_window` 60 秒、`egress.ssh_threshold` 5 次、`egress.long_conn` 1 小时。`egress.enabled: false` 时关闭检测并清空跟踪状态。
- 服务端也可以用 `egress` 指令即时查询最近的告警（见 8.2 节），返回 `EgressInfo`：

| 字段          | 说明 |
| ------------- | ---- |
| `enabled`     | 本地配置是否开启对外异常检测 |
| `total`       | 守护进程启动以来产生的告警总数 |
| `dropped`     | 因本地告警日志已满而淘汰的告警数 |
| `unavailable` | 可选。conntrack 事件订阅失败的原因；此时 SSH 爆破检测不可用，长连接检测不受影响 |
| `alerts`      | 最近的告警，从旧到新，元素结构同上文 `events`。返回最新的 `limit` 条，默认 100 |

### 7.8 `samples_events`

monitor 端口采样来源的**增量**上报（相对 `pgctl samples` 使用的内存聚合不清除）。仅在远程会话已建立且 `capabilities.samples_events` 为 `true` 时记录；断线期间不缓存。

```json
{
  "type": "samples_events",
  "id": "se-1",
  "ts": "2026-12-09T08:01:00Z",
  "data": {
    "dropped": 0,
    "events": [
      {
        "port": 9000,
        "ip": "198.51.100.23",
        "mac": null,
        "count": 12,
        "blacklisted": 0,
        "first_seen": "2026-12-09T08:00:10Z",
        "last_seen": "2026-12-09T08:00:55Z"
      }
    ]
  }
}
```

| 字段 | 说明 |
| ---- | ---- |
| `dropped` | 本周期内因每端口来源上限被挤出 pending 的条数；分块时只有第一块带实际值 |
| `events` | 按 `port` 升序、同端口内按 `count` 降序 |
| 其余字段 | 同 8.4 节采样行（`ip` / `mac` / `count` / `blacklisted` / `first_seen` / `last_seen`） |

- 每次 `stats_report` 之后发送，不等待应答；发送失败时未发出的事件回灌，随下次再发。
- 每条消息最多 1000 条；没有事件且 `dropped` 为 0 时不发送。
- 网关 MAC 与 Docker 内网过滤规则同 `pgctl samples` / `access_events`。

### 7.9 `sessions_report`

入站会话摘要：对各监听端口统计 conntrack 中的入站连接。仅在 `capabilities.sessions_report` 为 `true` 时发送；每次 `stats_report` 之后发送一次。

```json
{
  "type": "sessions_report",
  "id": "sr-1",
  "ts": "2026-12-09T08:01:00Z",
  "data": {
    "ports": [
      { "port": 22, "tcp_established": 3, "udp": 0, "sources": 2 },
      { "port": 53, "tcp_established": 0, "udp": 5, "sources": 4 }
    ]
  }
}
```

| 字段 | 说明 |
| ---- | ---- |
| `tcp_established` | 目的端口为该监听端口、目的地址为本机、状态为 ESTABLISHED 的 TCP 连接数 |
| `udp` | 目的端口为该监听端口的 UDP 流数量 |
| `sources` | 上述连接中不重复的源 IPv4 数 |
| （回环 / 本机到本机） | 不计入 |

### 7.10 `egress_summary`

出站流量摘要：自上次上报以来新建的出站连接，以及当前 ESTABLISHED 出站 TCP 快照。仅在 `capabilities.egress_summary` 为 `true`（与 `egress_events` 同条件）时发送；每次 `stats_report` 之后发送。

```json
{
  "type": "egress_summary",
  "id": "es-1",
  "ts": "2026-12-09T08:01:00Z",
  "data": {
    "interval_secs": 60,
    "new_tcp": 42,
    "new_udp": 8,
    "established": 15,
    "by_dport": [
      { "dport": 443, "new_tcp": 30, "new_udp": 0, "established": 10 },
      { "dport": 53, "new_tcp": 0, "new_udp": 8, "established": 0 }
    ]
  }
}
```

| 字段 | 说明 |
| ---- | ---- |
| `interval_secs` | 距上次 `take` 的秒数；进程内第一次为 `0` |
| `new_tcp` / `new_udp` | 本周期内新建的出站 TCP / UDP 连接数（全部目的端口，不只 SSH） |
| `established` | 最近一次 conntrack 扫描时仍为 ESTABLISHED 的出站 TCP 数 |
| `by_dport` | 按活跃度（`new_tcp + new_udp + established`）取前 20 个目的端口 |

“出站”判定同 7.7 节。本消息只做计数，不产生告警。

### 7.11 `sampling_health`

NFLOG / 访问日志健康度，每次 `stats_report` 之后发送（`capabilities.sampling_health` 恒为 `true`）。

```json
{
  "type": "sampling_health",
  "id": "sh-1",
  "ts": "2026-12-09T08:01:00Z",
  "data": {
    "available": true,
    "nflog_group": 3,
    "access_rate": 5,
    "access_events_enabled": true,
    "overruns": 0
  }
}
```

| 字段 | 说明 |
| ---- | ---- |
| `available` | NFLOG 是否可用（已绑定 group 且未停采） |
| `nflog_group` | 当前 group；不可用时省略或为 `null` |
| `access_rate` | 当前 `sample.access_rate` |
| `access_events_enabled` | `available && access_rate > 0` |
| `overruns` | 自上次上报以来 NFLOG 套接字 `ENOBUFS` 次数（不含 LRU 淘汰）；独立于 `access_events.dropped` |

### 7.12 `metrics_report`

主机监控快照。`metrics_interval_secs` 大于 0 时，客户端按该间隔主动发送；为 0 时不主动发送。服务端也可以用 `metrics` 指令随时要一份，见 8.8 节。两种途径的数据字段相同。服务端只保留每台最新一份，不保存历史。不认识该消息的服务端直接忽略。

上报和查询都不为了凑差值而睡眠。守护进程在内存里保留上一份 `/proc/stat`、磁盘扇区和网卡字节计数；没有上一份时，`cpu.usage` 和各速率为 `null`。每一次采集（定时上报或 `metrics` 查询）都用当前读数更新这份记忆。查询不重置上报定时器，但会挪动差值的起点，因此下一次速率覆盖的是「距上一次采集」的时间，不一定等于汇报间隔。CPU 的 `total` 增量为 0，或速率的时间间隔为 0 时，对应字段为 `null`。

```json
{
  "type": "metrics_report",
  "id": "hm-1",
  "ts": "2026-12-16T02:00:00Z",
  "data": {
    "collected_at": "2026-12-16T02:00:00Z",
    "boot_id": "b7e3...",
    "cpu": { "load1": 0.12, "load5": 0.2, "load15": 0.18, "usage": 0.34 },
    "memory": { "total_bytes": 8000000000, "available_bytes": 2000000000 },
    "swap": { "total_bytes": 4000000000, "free_bytes": 4000000000 },
    "disks": {
      "hardware_bytes": 512000000000,
      "read_bps": 4096,
      "write_bps": 8192,
      "filesystems": [
        {
          "mount": "/", "fstype": "ext4", "dev": "8:1",
          "size_bytes": 80000000000, "used_bytes": 20000000000, "avail_bytes": 56000000000
        }
      ],
      "block_devices": [{ "name": "sda", "size_bytes": 512000000000 }]
    },
    "network": {
      "rx_bytes": 1000, "tx_bytes": 500,
      "rx_bps": 100, "tx_bps": 40,
      "rx_bytes_today": 100, "tx_bytes_today": 40,
      "day": "2026-12-16",
      "nics": [
        { "name": "eth0", "rx_bytes": 1000, "tx_bytes": 500, "rx_bps": 100, "tx_bps": 40 }
      ]
    },
    "gpus": [
      {
        "vendor": "nvidia", "index": 0, "name": "NVIDIA GeForce RTX 4090",
        "mem_total_bytes": 25769803776, "mem_used_bytes": 1073741824,
        "power_watts": 42.5, "power_limit_watts": 450
      }
    ]
  }
}
```

| 字段 | 说明 |
| ---- | ---- |
| `collected_at` | 采集时刻，RFC 3339 |
| `boot_id` | `/proc/sys/kernel/random/boot_id`，可省略 |
| `cpu.load1` / `load5` / `load15` | `/proc/loadavg` 前三列 |
| `cpu.usage` | `1 - Δ(idle+iowait) / Δtotal`。`total` 只加 `user + nice + system + idle + iowait + irq + softirq + steal`（`guest` 已含在 `user` 里，不要再加）。没有上一份采样或 `Δtotal` 为 0 时为 `null`。结果夹到 0 到 1 |
| `memory` | `/proc/meminfo` 的 `MemTotal`、`MemAvailable`，单位是 kB，上报前乘 1024 变成字节 |
| `swap` | `SwapTotal`、`SwapFree`，同样从 kB 换成字节 |
| `disks.hardware_bytes` | `/sys/block/*/size` 乘 512。排除名字以 `loop`、`ram`、`zram`、`dm-` 开头的块设备。`/sys/block` 下列出的是整盘，不含分区 |
| `disks.filesystems` | `/proc/self/mountinfo` 配合 `stat` / `statvfs`。`fstype` 只能是 `ext4`、`xfs`、`btrfs`、`zfs`、`f2fs`。按 `st_dev` 去重，同一设备保留路径更短的挂载点。`size_bytes = f_blocks * f_frsize`，`used_bytes = (f_blocks - f_bfree) * f_frsize`，`avail_bytes = f_bavail * f_frsize`。`dev` 为 `major:minor` |
| `disks.read_bps` / `write_bps` | `/proc/diskstats` 里，名字属于上面整盘集合的行。第 6 列是读扇区、第 10 列是写扇区（从 1 开始数，第 3 列是设备名），每扇区按 512 字节。速率是两次采样的差值除以间隔。没有上一份或间隔为 0 时为 `null`。不要把分区行再加一遍 |
| `network` | `/proc/net/dev`。排除 `lo`，以及名字以 `veth`、`docker`、`br-`、`virbr`、`cni`、`flannel`、`cali`、`kube`、`tun`、`tap`、`wg`、`dummy` 开头的网卡。累计值是当前合计，速率是差值；没有上一份或间隔为 0 时速率为 `null` |
| `rx_bytes_today` / `tx_bytes_today` / `day` | 客户端本地时区当天的物理网卡入站、出站字节。`day` 为 `YYYY-MM-DD`。日基准写在 `/var/lib/portguard/metrics-day.json`（可用 `PORTGUARD_STATE_DIR` 改目录），守护进程重启后续计。`boot_id` 变化，或合计计数变小（回绕、网卡消失）时，把基准改成当前合计，当天已累计的部分从这一刻重新算 |
| `gpus` | 每张卡一条。`vendor` 为 `nvidia` 或 `amd`。没有可用数据时为 `[]`，这次上报仍然成功。显存读不到的卡略过。`power_watts` 和 `power_limit_watts` 读不到时为 `null` |
| `gpus`（NVIDIA） | `nvidia-smi --query-gpu=index,name,memory.total,memory.used,power.draw,power.limit --format=csv,noheader,nounits`，超时 3 秒。显存按 MiB 乘 `1024 * 1024` 换成字节。超时、失败或没有卡时该厂商为空 |
| `gpus`（AMD） | 先 `amd-smi metric --json`，名字和功耗上限再从 `amd-smi static --json` 补，各超时 3 秒。JSON 兼容 `gpu_data` 包裹和裸数组，数值兼容 `{value, unit}` 与裸数字；没写单位的显存按 MiB。`amd-smi` 不在、超时、失败或 JSON 无法解析时再试一次 `rocm-smi --showmeminfo vram --showpower --json`。两样都失败则没有 AMD 项。名字读不到时为 `AMD GPU` |

内存、磁盘、显存的使用率由服务端按字节计算，客户端不必上报这三个百分比：内存是 `1 - available/total`，磁盘是各文件系统 `Σused / Σsize`（按文件系统算，不能按物理盘算），显存是 `Σmem_used / Σmem_total`。分母为 0 或没有 GPU 时，服务端把对应百分比留空。

数组上限：文件系统、块设备、网卡各 64 条，GPU 16 条。客户端发送前按名字截断到上限。超出、字节数为负、`cpu.usage` 不在 0 到 1、或文件系统类型不对时，服务端丢弃整份报文，不替换已保存的快照。

把间隔从 0 改成非 0 只启动定时器，不立刻补发一份。

采集整次失败时（读取卡住超过 12 秒，或采集过程异常退出），客户端丢掉这一次：不发送 `metrics_report`，`cmd metrics` 返回 `unavailable` 且 `result` 为 `null`。已经在跑的采集继续占着采样锁，后来的调用直接跳过，直到它结束。这种失败不断开连接，也不影响同步、策略和其他上报。读个别文件失败或 GPU 工具失败不算整次失败，能读到的字段照常填，GPU 用空数组。

## 8. 服务端指令


### 8.1 `cmd` 与 `cmd_result`

```json
{
  "type": "cmd",
  "id": "c-17",
  "ts": "2026-12-09T08:05:00Z",
  "data": {
    "cmd": "list_add",
    "revision": 43,
    "operator": "bob@example.com",
    "args": {
      "port": 8080, "kind": "whitelist", "target": { "ip": "10.0.2.0/24" },
      "comment": "vpn", "keep_established": false, "force": false
    }
  }
}
```

```json
{
  "type": "cmd_result",
  "id": "r-17",
  "reply_to": "c-17",
  "ts": "2026-12-09T08:05:00Z",
  "data": {
    "ok": true,
    "revision": 43,
    "messages": ["added to whitelist of port 8080 as #2: 10.0.2.0/24 (vpn)"],
    "result": {
      "type": "port",
      "port": 8080,
      "mode": "deny",
      "configured": true,
      "protected": false,
      "mac_only": false,
      "open": true,
      "sampling": null,
      "whitelist": [
        {"index": 1, "ip": "10.0.0.0/8", "mac": null, "comment": null, "expires_at": null},
        {"index": 2, "ip": "10.0.2.0/24", "mac": null, "comment": "vpn", "expires_at": null}
      ],
      "blacklist": []
    }
  }
}
```

- `cmd` 和 `args` 的字段与 `src/proto.rs` 的 `Request` 一致：`cmd` 是变体名（snake_case），`args` 是变体的字段。`upgrade` 和 `metrics_interval` 是例外，它们不在 `Request` 里。`upgrade` 见 8.6 节，`metrics_interval` 见 8.8 节。
- `revision` 只用于修改类指令，必须等于客户端当前修订号加 1，见第 6 节。`upgrade`、`metrics`、`metrics_interval` 不带 `revision`，也不改修订号。
- `operator` 是服务端操作人，写入客户端审计日志，调用方记为 `remote:<operator>`。
- `cmd_result.data` 对应 pgctl 的 `Response`：`ok`、`error`、`messages`，查询结果放在 `result` 中，结构同 `proto.rs` 的 `Data`。
- `revision` 是执行后客户端的当前修订号。
- **指令过滤：** 服务端只下发 `hello.commands` 中列出的指令。旧客户端缺少该字段时，按基线集合处理（`list`、`stats`、`samples`、`config_get`、`list_ls`、`procs`、`egress`、`set_mode`、`set_mac_only`、`list_add`、`list_rm`、`sample_enable`、`sample_disable`、`sample_rate`、`sample_clear`、`upgrade`）。`metrics` 和 `metrics_interval` 不在这个基线集合里。
- **尽快执行与回传：** 收到修改类 `cmd` 后，客户端先校验并提交到内核与配置文件，再立即发送并 flush `cmd_result`（不缓冲等待后续上报）。成功且针对单一端口时，`result` 带上变更后的端口快照（`type: "port"`，同 `config_get`），便于服务端在 UI 中立刻展示生效结果。随后再发送 `ports_report` 和 `stats_report` 刷新全局视图；这两份上报失败不影响已返回的 `cmd_result`。
- 客户端 30 秒内未返回 `cmd_result` 时，服务端可认为该指令结果未知，下发 `sync` 对齐状态。`upgrade` 的这 30 秒只覆盖接受或拒绝；下载和替换的结果走 `event`，不占用这 30 秒。

### 8.2 查询类指令

会话建立后即可执行，“未同步”状态下也可执行。

| `cmd`        | `args`                                | `result.type`                                  |
| ------------ | ------------------------------------- | ---------------------------------------------- |
| `list`       | 无                                    | `ports`，行结构同 `PortRow`                    |
| `stats`      | `port?`                               | `stats`，行结构同 `StatRow`                    |
| `samples`    | `port?`、`limit?`、`offset?`、`sort?` | `samples`，见 8.4 节                           |
| `config_get` | `port`                                | `port`，结构同 `PortInfo`，含完整黑白名单      |
| `list_ls`    | `port`、`kind`                        | `rules`，行结构同 `RuleRow`，`index` 从 1 开始 |
| `procs`      | `port?`                               | `procs`，行结构同 `ProcRow`，见 8.5 节         |
| `egress`     | `limit?`                              | `egress`，结构同 `EgressInfo`，见 7.7 节       |
| `proc_find`  | `names: [string]`                     | `proc_find`，见 8.7 节                         |
| `metrics`    | 无                                    | `metrics`，字段同 7.12 节的 `data`，见 8.8 节  |

### 8.3 修改类指令

必须带 `revision`；“未同步”状态下返回 `not_synced`。

| `cmd`            | `args`                                                       | 说明                                                         |
| ---------------- | ------------------------------------------------------------ | ------------------------------------------------------------ |
| `set_mode`       | `port`、`mode`、`force`、`keep_established`                  | 切换模式。受保护端口只能切换为 `allow` 或 `monitor`，切换为 `deny` 返回 `protected_port`。会清空原名单，或切换到白名单为空的 `deny` 时，需 `force: true`，否则返回 `need_force` |
| `set_mac_only`   | `port`、`on`                                                 | 仅 `deny` 端口。打开时若白名单中有 IP 规则，返回 `invalid_argument` |
| `list_add`       | `port`、`kind`、`target`、`comment?`、`ttl_secs?`、`keep_established`、`force` | 添加规则。`ttl_secs` 只用于黑名单。黑名单覆盖受保护端口的现有连接，或 MAC 不在 ARP 表中时，需 `force` |
| `list_rm`        | `port`、`kind`、`sel`、`keep_established`                    | 删除规则。`sel` 为 `{"index": 2}` 或 `{"value": {"ip": "10.0.0.5"}}` |
| `sample_enable`  | `port`                                                       | 打开 `monitor` 端口的采样                                    |
| `sample_disable` | `port`                                                       | 关闭 `monitor` 端口的采样                                    |
| `sample_rate`    | `port`、`rate`                                               | 设置每秒采样上限，`0` 表示不限                               |
| `sample_clear`   | `port?`                                                      | 清空采样数据；不带 `port` 时清空所有端口。不改变策略，不需要修订号 |

`target` 取值为 `{"ip": "<IPv4 或 CIDR>"}` 或 `{"mac": "<MAC>"}`，`kind` 取值为 `whitelist` 或 `blacklist`。

`need_force` 的处理：服务端把 `error.message` 展示给操作人，确认后带 `force: true` 重发同一条修改（`revision` 不变，`id` 换新）。

`sample_enable`、`sample_disable`、`sample_rate` 在 pgctl 中是运行时设置，不写入配置文件。远程下发时它们属于服务端策略（`ports[].sampling`），会递增修订号，并在下次 `sync` 中体现。

以下 pgctl 命令不支持远程调用：

| `cmd`    | 原因                                                         |
| -------- | ------------------------------------------------------------ |
| `whoami` | 远程调用方的身份由 MAC 确定，没有本地 uid                  |
| `reload` | 远程会话期间策略以服务端为准；需要整体刷新时，服务端直接发 `sync` |

收到这两条指令时，客户端返回 `unknown_command`。

### 8.4 查询采样数据

服务端可以随时主动查询 `monitor` 端口的采样数据。采样数据只保存在客户端内存中，每端口最多 `sample.max_sources_per_port` 条（LRU 淘汰），超过 `sample.max_age` 的来源被清除，守护进程重启后丢失。

请求：

```json
{
  "type": "cmd",
  "id": "c-20",
  "ts": "2026-12-09T08:10:00Z",
  "data": { "cmd": "samples", "args": { "port": 9000, "limit": 500, "offset": 0, "sort": "count" } }
}
```

| 参数     | 默认     | 说明                                                         |
| -------- | -------- | ------------------------------------------------------------ |
| `port`   | 全部端口 | 只查一个端口                                                 |
| `limit`  | 1000     | 本页最多返回条数，上限 5000                                  |
| `offset` | 0        | 跳过的条数，用于分页                                         |
| `sort`   | `count`  | `count`：按报文数降序（同 `pgctl samples`）；`last_seen`：按最近出现时间降序 |

应答：

```json
{
  "type": "cmd_result",
  "id": "r-20",
  "reply_to": "c-20",
  "ts": "2026-12-09T08:10:00Z",
  "data": {
    "ok": true,
    "revision": 43,
    "result": {
      "type": "samples",
      "total": 1287,
      "samples": [
        {
          "port": 9000, "ip": "198.51.100.23", "mac": null,
          "count": 5521, "blacklisted": 0,
          "first_seen": "2026-12-08T02:11:09Z", "last_seen": "2026-12-09T08:09:58Z"
        }
      ]
    }
  }
}
```

| 字段          | 说明                                               |
| ------------- | -------------------------------------------------- |
| `total`       | 满足条件的总条数，服务端据此决定是否继续翻页       |
| `mac`         | 报文无 MAC 或来自网关 MAC 时为 `null`              |
| `count`       | 采样到的报文数（受 `rate` 限速，不等于真实连接数） |
| `blacklisted` | 其中命中黑名单的报文数                             |

分页之间采样数据会继续变化，同一来源可能在两页中重复或被跳过。需要一致的快照时，服务端应一次取完（`limit` 不小于 `total`）。

### 8.5 查询端口进程

服务端用 `procs` 查询监听端口对应的进程名、命令行和容器，与 `pgctl procs [PORT]` 相同。它是查询类指令，不带 `revision`，“未同步”状态下也可执行。

`procs` 返回即时扫描结果，适合刷新单个端口。支持 `capabilities.procs_report` 的客户端另外会周期性主动上报全部监听端口的进程，见 7.4 节；两者的行结构相同，本节是 `ProcRow` 的唯一定义。

请求：

```json
{
  "type": "cmd",
  "id": "c-21",
  "ts": "2026-12-09T08:12:00Z",
  "data": { "cmd": "procs", "args": { "port": 8080 } }
}
```

| 参数   | 默认         | 说明         |
| ------ | ------------ | ------------ |
| `port` | 全部监听端口 | 只查一个端口 |

应答：

```json
{
  "type": "cmd_result",
  "id": "r-21",
  "reply_to": "c-21",
  "ts": "2026-12-09T08:12:00Z",
  "data": {
    "ok": true,
    "revision": 43,
    "result": {
      "type": "procs",
      "procs": [
        {
          "port": 8080, "proto": "tcp", "pid": 2311, "ppid": 1102,
          "name": "docker-proxy",
          "cmdline": "/usr/bin/docker-proxy -proto tcp -host-ip 0.0.0.0 -host-port 8080 -container-ip 172.17.0.2 -container-port 80",
          "container": null, "via_proxy": false
        },
        {
          "port": 8080, "proto": "tcp", "pid": 2405, "ppid": 2380,
          "name": "nginx", "cmdline": "nginx: master process nginx -g daemon off;",
          "container": "3f2a9c1d0b7e", "via_proxy": true
        }
      ]
    }
  }
}
```

| 字段        | 说明                                                         |
| ----------- | ------------------------------------------------------------ |
| `proto`     | `tcp` 或 `udp`。同一端口两种协议都在监听时，各自返回一组行   |
| `pid` / `ppid` | 进程号和父进程号（宿主机 PID 命名空间）                  |
| `name`      | 进程名，取自 `/proc/<pid>/stat` 的 comm 字段，内核截断为最多 15 字节 |
| `cmdline`   | 命令行，参数之间以空格连接，最长 256 字节；内核线程等无命令行时为空字符串 |
| `container` | 12 位短容器 ID（docker、containerd、podman）；宿主机进程为 `null` |
| `via_proxy` | `true` 表示该进程是通过 docker-proxy 的 `-container-ip`、`-container-port` 找到的容器内进程，不直接持有宿主机 socket |
| `start_time` | 进程启动时间（RFC 3339 UTC）。与 `pid` 一起唯一标识一个进程实例；PID 被复用时可区分。变化时 `procs_report` 会重新上报 |

- 行的顺序：按端口、协议排序；同一端口内先列直接持有 socket 的宿主机进程（含 docker-proxy），再列 `via_proxy` 为 `true` 的容器内进程。
- 多个进程共享同一个 socket（如 fork 出的 worker）时，每个进程一行。
- 指定的 `port` 没有找到进程时，`procs` 为空数组，`ok` 仍为 `true`，`messages` 中带提示。常见原因是 Docker 以 `userland-proxy: false` 运行，端口只通过 DNAT 转发，`/proc` 中看不到对应关系。
- 进程名只是 `/proc` 中的快照，进程可能在扫描期间退出；客户端跳过已退出的进程，不报错。
- 不提供容器名称（需要调用 docker API），只返回短 ID。

### 8.6 升级客户端

服务端让客户端下载新的 `portguard` 二进制并替换自身。升级不修改策略，没有对应的 pgctl 指令，不写入操作日志，也不改变修订号。它使用已有的 `cmd` / `cmd_result`，长过程用 `event` 汇报。没有单独的 `upgrade` 消息类型。

服务端只在下面三条都成立时下发：

- `hello.arch` 是 `amd64` 或 `arm64`
- `hello.capabilities.upgrade` 为 `true`
- 升级包的 `arch` 等于 `hello.arch`，且 `version` 与 `hello.agent_version` 不同；版本相同时必须带 `force: true`（重新安装）

缺 `arch`、`arch` 不是这两个字符串、或 `capabilities.upgrade` 不为 `true` 的客户端，后台显示为不支持远程升级，服务端不下发。`force` 不能代替这三项。进程里没有升级代码时，任何指令都无法把升级能力装进去。

**升级包**

- 管理员按 `(version, arch)` 上传。`arch` 只能是 `amd64` 或 `arm64`。
- 文件是单个 ELF 可执行文件，就是新的 `portguard`。不是 `tar.gz`，也不包含 `pgctl`。客户端下载后直接执行它做自测，再替换正在运行的 `portguard`。
- 服务端计算文件的 `sha256` 和 `size`，下发时原样带给客户端。最大 64 MiB。

**下发时机**

- 本次会话的 `sync_result` 为 `ok: true` 之后才能下发。离线客户端排队，重连并且 `sync_result` 成功后再发。
- 同一客户端同时只有一个未结束的升级（排队、已接受、下载中、重启中、等待确认）。
- 只有还在排队、尚未写入 WebSocket 的任务可以取消。客户端已经用 `cmd_result` 接受之后，必须跑完并发送终态事件。

**请求**

```json
{
  "type": "cmd",
  "id": "c-30",
  "ts": "2026-12-11T08:00:00Z",
  "data": {
    "cmd": "upgrade",
    "operator": "alice",
    "args": {
      "upgrade_id": "upg_91",
      "version": "0.4.0",
      "arch": "amd64",
      "url": "https://pg.example.com/download/upgrade/Zq3...",
      "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "size": 7340032,
      "force": false
    }
  }
}
```

不带 `revision`。`args` 里不认识的字段忽略，以便以后加字段。

| 参数         | 说明                                                         |
| ------------ | ------------------------------------------------------------ |
| `upgrade_id` | 必填。服务端分配的任务 ID。此后每条升级事件都原样带回       |
| `version`    | 必填。新版本号，等于新二进制 `portguard --version` 打印的 `portguard <version>` 中的 `<version>`，也等于新进程 `hello.agent_version` |
| `arch`       | 必填。`amd64` 或 `arm64`，必须等于本机编译架构，也就是本进程 `hello.arch` |
| `url`        | 必填。下载地址，`http://` 或 `https://` 都可以，不再因会话是 `wss://` 而拒绝 `http://`。主机必须与 `server.url` 的主机相同。`https://` 在 TCP 连接失败、TLS 握手失败或握手超过 10 秒、且尚未收到正文时，客户端会把同一路径改成 `http://` 再试一次（未写端口时改为 80，URL 里写了端口则沿用，包括显式的 `:443`）。客户端配置了 `server.insecure: true` 时，`https://` 下载不校验证书 |
| `sha256`     | 必填。文件的 SHA-256，64 位十六进制，大小写都接受            |
| `size`       | 必填。文件字节数，1 到 64 MiB，必须等于 HTTP `Content-Length` |
| `force`      | 可选，默认 `false`。只表示允许重新安装与当前 `agent_version` 相同的版本。不能跳过架构检查，也不能让 `capabilities.upgrade` 为 `false` 的进程执行升级 |

`url` 的 token 是随机 32 字节的 base64url，绑定 `client_id` 和 `upgrade_id`。默认 1 小时后失效，最多下载 3 次。下载接口没有别的凭据。过期、次数用尽或主机不符都是下载失败。

**立即应答**

校验参数后、开始下载之前，客户端回复 `cmd_result`。下载放在会话循环之外，这条连接继续处理心跳和其他消息；升级进行中再收到 `upgrade` 时返回 `unavailable`。

接受：

```json
{ "ok": true, "revision": 45, "messages": [], "result": { "state": "accepted", "upgrade_id": "upg_91" } }
```

拒绝时 `ok` 为 `false`，`result` 省略，`error.code` 为：

| `code`             | 何时                                                         |
| ------------------ | ------------------------------------------------------------ |
| `invalid_argument` | 缺字段、`url` 协议不对、`sha256` 不是 64 位十六进制、`size` 越界；或者 `force` 不为 `true` 且 `version` 等于当前版本 |
| `unsupported_arch` | `args.arch` 不是 `amd64`/`arm64`，或不等于本机编译架构       |
| `unavailable`      | `capabilities.upgrade` 为 `false`，或已有升级在执行、等待确认 |

`capabilities.upgrade` 为 `false` 时，`error.message` 带上 `upgrade_unavailable` 的原文。

**下载和替换**

客户端进入一个阶段时发送 `upgrade_progress`，然后做该阶段的工作。`download` 可以多次发送，用 `bytes` 和 `total` 报告进度。

| `stage`    | 客户端做什么                                                 |
| ---------- | ------------------------------------------------------------ |
| `download` | 下载到 `<可执行文件>.new`。最多跟随 3 次重定向，每一次都重新检查主机，`http://` 和 `https://` 都允许。`https://` 连接失败、TLS 握手失败或握手超过 10 秒、且尚未写入正文时，再试一次 `http://`。只接受 HTTP 200 和 `Content-Length`，不接受分块传输。整个下载（含这一次降级）最长 300 秒 |
| `verify`   | 字节数等于 `size`，SHA-256 等于 `sha256`。否则删除 `.new`    |
| `selftest` | 给 `.new` 加上执行权限，运行 `<文件> --version`，标准输出必须是 `portguard <version>`（版本号与 `args.version` 一致）。超过 10 秒或进程起不来则失败。架构不对的 ELF 会在这里失败 |
| `install`  | 把当前二进制硬链接为 `<可执行文件>.old`（跨文件系统时复制），写入 `<状态目录>/upgrade.json`，再把 `.new` 原子重命名为可执行文件 |

任一步失败：删除 `.new`，发送 `upgrade_failed`，旧版本继续运行，规则和二进制都不变。

安装成功后发送 `shutdown`，`reason` 为 `upgrade`，并带 `upgrade_id`，然后以退出码 75 退出。这次退出不删除 nftables 表，规则在重启期间继续生效。systemd 按 `Restart=on-failure` 拉起新进程。

**确认和回滚**

标记文件至少记录 `upgrade_id`、`from`、`to`、`sha256`、旧文件路径、阶段、启动次数和确认截止时间。

- 新进程每启动一次，标记里的启动次数加 1。第 4 次启动视为新版本反复崩溃，回滚，`stage` 为 `start`。
- 新版本第一次 `sync_result` 为 `ok: true` 后确认：删除 `.old`，把标记改为已成功，发送 `upgrade_succeeded`；**发送成功后才删除标记**。这是唯一的成功信号。若发送前崩溃，下次 `welcome` 会凭标记重发。`hello.agent_version` 变成目标版本还不算成功。
- 新进程启动后 120 秒内没有成功 `sync_result`，回滚，`stage` 为 `confirm`。
- 回滚把 `.old` 换回可执行文件，标记改为已回滚，再以退出码 75 退出。旧版本收到 `welcome` 后发送 `upgrade_rolled_back`，然后删除标记，不必等 `sync`。

断线时未发出的升级事件留在本地（进度/失败在内存，成功与回滚凭标记文件），下次会话在 `welcome` 之后补发。每条都带原来的 `upgrade_id`。

**事件字段**

```json
{ "event": "upgrade_progress", "upgrade_id": "upg_91", "stage": "download", "bytes": 1048576, "total": 7340032 }
```

```json
{ "event": "upgrade_failed", "upgrade_id": "upg_91", "from": "0.3.0", "to": "0.4.0", "stage": "verify", "error": "sha256 mismatch" }
```

```json
{ "event": "shutdown", "reason": "upgrade", "upgrade_id": "upg_91" }
```

```json
{ "event": "upgrade_succeeded", "upgrade_id": "upg_91", "from": "0.3.0", "to": "0.4.0" }
```

```json
{ "event": "upgrade_rolled_back", "upgrade_id": "upg_91", "from": "0.3.0", "to": "0.4.0", "stage": "start", "error": "upgrade did not complete" }
```

`from` 是替换前的 `agent_version`，`to` 是 `args.version`。`upgrade_failed` 和 `upgrade_rolled_back` 的 `stage` 是 `download`、`verify`、`selftest`、`install`、`start`、`confirm` 之一。

服务端按 `upgrade_id` 更新同一条任务，不要求 `from` 与下发时记下的原版本逐字相同：

| 收到 | 任务状态 |
| ---- | -------- |
| `cmd_result` 接受 | 已接受，展示 `accepted` |
| `upgrade_progress` | 仍在进行，展示其中的 `stage` |
| `shutdown` 且 `reason` 为 `upgrade` | 重启中 |
| `upgrade_succeeded` | 成功。只有这条把任务标成成功 |
| `upgrade_failed` 或 `upgrade_rolled_back` | 失败，保留 `stage` 和 `error` |
| `cmd_result` 拒绝，或 30 秒内没有 `cmd_result` | 失败。30 秒内无应答视为客户端没有执行这条指令 |
| 已接受后超过下载和确认时限仍无终态事件 | 结果未知，保留最后一次 `stage` |

### 8.7 按名字查询进程

服务端按进程名查询客户端上正在运行的进程，得到 PID 和启动时间（用于判断进程是否在运行、是否重启过）。这是只读查询，不需要 `revision`，未同步时也可用。一次请求可以带多个名字。本地对应 `pgctl proc-find NAME...`（read 权限）。

**请求**

```json
{ "cmd": "proc_find", "args": { "names": ["nginx", "sshd", "systemd-journald"] } }
```

| 参数    | 说明 |
| ------- | ---- |
| `names` | 必填。1~64 个名字；每个名字 1~64 字节，不能含 `/` 或 NUL。违反时返回 `invalid_argument` |

**结果**

```json
{
  "ok": true,
  "messages": [],
  "result": {
    "type": "proc_find",
    "results": [
      {
        "name": "nginx",
        "truncated": false,
        "procs": [
          {
            "pid": 812,
            "ppid": 1,
            "name": "nginx",
            "cmdline": "nginx: master process /usr/sbin/nginx",
            "container": null,
            "start_time": "2026-12-01T03:12:45.31Z"
          }
        ]
      },
      { "name": "sshd", "truncated": false, "procs": [] },
      { "name": "systemd-journald", "truncated": false, "procs": [ ... ] }
    ]
  }
}
```

| 字段         | 说明 |
| ------------ | ---- |
| `name`       | 请求中的名字 |
| `truncated`  | 匹配的进程超过 256 个时为 `true`，只返回 PID 最小的 256 个 |
| `procs[].pid` / `ppid` | 进程 ID 与父进程 ID |
| `procs[].name` | `/proc/<pid>/stat` 中的 `comm`（内核截断到 15 字节） |
| `procs[].cmdline` | 完整命令行，参数以空格连接；内核线程为空字符串 |
| `procs[].container` | 容器短 ID（来自 cgroup），不在容器中为 `null` |
| `procs[].start_time` | 进程启动时间，RFC 3339 UTC |

**规则**

- 精确匹配、区分大小写。`comm` 等于名字，或 `cmdline` 第一个参数（argv0）的 basename 等于名字，即算命中。后者用于超过 15 字节的名字。
- 只扫进程，不扫线程。
- `results` 的顺序与请求的 `names` 一致，重复的名字去重。找不到的名字返回空 `procs`，不算错误。
- 每个名字内按 `pid` 升序。
- `start_time` = `/proc/stat` 的 `btime` + `/proc/<pid>/stat` 第 22 字段 `starttime`（单位 clock tick）/ `sysconf(_SC_CLK_TCK)`。`(pid, start_time)` 唯一标识一个进程实例，PID 被复用时可以区分。
- 进程可能在扫描期间退出，客户端跳过已退出的进程，不报错。

### 8.8 主机监控

`metrics` 和 `metrics_interval` 不在旧客户端的基线指令集合里。`hello.commands` 没有列出的那一项，服务端不下发。两条指令都不带 `revision`，未同步时也可以执行。本地 `pgctl metrics` 是只读查询（read 权限），字段同下面的 `result`。`metrics_interval` 只存在于远程会话，不写入配置文件，也没有对应的 pgctl 子命令。

**查询当前快照**

```json
{ "cmd": "metrics" }
```

`cmd_result.result` 是 7.12 节的 `data`，并多一个 `"type": "metrics"`。其余字段与 `metrics_report.data` 相同，不能省。

服务端校验通过后用它替换该客户端的最新快照。查询不重置上报定时器，也不立刻再发一份 `metrics_report`。采集失败时 `ok` 为 `false`，`error.code` 为 `unavailable`，`result` 为 `null`，已保存的快照保持不变。

**设置主动上报间隔**

```json
{ "cmd": "metrics_interval", "args": { "secs": 300 } }
```

| 参数 | 说明 |
| ---- | ---- |
| `secs` | 只能是 `0`、`300` 或 `3600`。其他值返回 `invalid_argument` |

`0` 停止定时上报。改成非 0 只启动定时器，不立刻补发 `metrics_report`。成功时 `result` 为 `null`。服务端在收到成功的 `cmd_result` 之后才把间隔写入数据库。客户端离线时服务端只写数据库，下次 `welcome.metrics_interval_secs` 带上该值。在线但 `commands` 没有 `metrics_interval` 时，服务端不写数据库。

## 9. 安全约定

- MAC 地址可以被伪造，管理员审批是唯一的访问控制。管理员批准前应核对 `hostname`、`client_ip`、`machine_id` 与预期一致。
- 建议 `/ws` 只对内网开放，或通过 TLS 加网络层访问控制保护，减少伪造 MAC 接入的机会。
- 访问事件（`access_events`）与 monitor 采样增量（`samples_events`）会将来源 IP 和 MAC 地址上报至服务端，服务端据此建立端口访问的源地址画像。管理员应关注此数据的隐私影响并配置相应的访问控制与保留策略。
- `sessions_report` 上报各监听端口的入站连接数与不重复源地址数，不含完整五元组；仍属主机流量元数据，保留策略应与访问事件一并考虑。
- `egress_summary` 按目的端口聚合出站新建/已建立连接数，不含目的 IP；比 `egress_events` 更粗，但仍反映本机对外通信模式。
- 同一 MAC 上报的 `machine_id` 或 `hostname` 发生变化时，服务端在后台标记“身份变化”，提示可能被冒充。
- 管理员撤销批准或删除客户端后，服务端应立即以 `4004` 关闭该 MAC 的在线连接。
- 服务端校验 `ssh_events` 的字段：`user` 最长 64 字节，`key_fingerprint` 最长 128 字节，IP 和端口格式合法，每批最多 500 条；不合法的事件丢弃并记录日志，其余照常保存和确认。
- 服务端同样校验 `access_events` / `samples_events` 中的 IP/MAC 格式、端口范围和 `kind`（若有）取值。非法事件丢弃，其余照常保存。
- 服务端校验 `egress_events` 中 `dst` 的 IPv4 格式、`dport` 范围和 `kind` 取值。非法事件丢弃，其余照常保存。
- 服务端校验 `metrics_report` 和 `cmd metrics` 的结果：字节数非负、`cpu.usage` 在 0 到 1、数组长度不超过 7.12 节的上限、文件系统类型和网卡字段合法。整份不合法则丢弃，不替换已保存的快照。`gpus` 为空数组表示没有可用的显卡数据，不算失败。`vendor` 是客户端附加字段，旧服务端忽略不认识的字段。
- 对外异常告警（`egress_events`）会把本机连接的外部目的地址，以及长连接发起进程的命令行上报至服务端，管理员应同样关注其隐私影响和保留策略。
- 远程指令不能绕过本地安全约束：`protected_ports` 只能在本地修改，受保护端口不能设为 `deny`；网关 MAC 永远不能加入名单。策略指令里的 `force` 只能跳过 pgctl 中同样可以用 `--force` 跳过的确认。升级指令里的 `force` 只允许重新安装同一版本，不能跳过架构检查，也不能让不支持升级的进程执行升级。
- 客户端校验服务端消息中的所有字段（端口范围、IP/MAC 格式、名单类型、字符串长度）。`comment` 最长 256 字节，单个端口的名单最多 10000 条，超出时返回 `invalid_argument`。
- 所有远程修改与 pgctl 修改一样写入客户端审计日志，记录 `operator`、`cmd`、`revision` 和修改前后的名单。服务端记录收到的每条 `op`，包括被拒绝的。
- 远程升级（8.6 节）只校验 sha256，不做签名。sha256 来自服务端，只能发现传输损坏，不能证明文件来源可信：服务端被攻破或下载链路被篡改时，攻击者可以向客户端推送以 root 运行的任意二进制。客户端在替换前必须跑通 `--version` 自测。
- 强烈建议 `/ws` 和升级下载地址都启用 TLS。客户端拒绝主机与 `server.url` 不同的下载地址，也不跟随跨主机重定向。
- 下载 token 是一次性凭据：随机 32 字节，绑定 `client_id` 和 `upgrade_id`，过期或用满次数后失效。服务端日志不记录完整 token。
- 服务端为每次升级写审计：`operator`、客户端、`from_version` / `to_version`、`arch`、结果和失败阶段。

## 10. 完整会话示例

```
C→S  hello        {protocol:1, mac:"00:16:3e:01:02:03", hostname:"web-01",
                   client_ip:"10.0.0.5", revision:41, last_seq:125, ssh_last_seq:2040,
                   commands:["list", ..., "metrics", "metrics_interval", "upgrade"], ...}
S→C  pending      {client_id:"agt_7Hk2", status:"pending"}
     …… 只收发心跳；管理员在后台核对并批准 ……
S→C  welcome      {client_id:"agt_7Hk2", acked_seq:125, ssh_acked_seq:2040, stats_interval_secs:60, metrics_interval_secs:0}
S→C  sync         {revision:42, policy:{...}}
C→S  sync_result  {ok:true, revision:42}
C→S  ports_report {revision:42, ports:[...]}
C→S  procs_report {procs:[...], truncated:false}
C→S  stats_report {stats:[...]}
C→S  ssh_events   {dropped:0, events:[{seq:2041, result:"success", ...}, {seq:2042, result:"failure", ...}]}
S→C  ssh_ack      {acked_seq:2042}
S→C  cmd          {cmd:"set_mode", revision:43,
                   args:{port:8080, mode:"deny", force:false, keep_established:false}}
C→S  cmd_result   {ok:false, revision:42, error:{code:"need_force", message:"..."}}
S→C  cmd          {cmd:"set_mode", revision:43, args:{..., force:true}}
C→S  cmd_result   {ok:true, revision:43, messages:[...],
                   result:{type:"port", port:8080, mode:"deny", whitelist:[], ...}}
C→S  ports_report {revision:43, ports:[...]}
C→S  stats_report {stats:[...]}
S→C  cmd          {cmd:"samples", args:{port:9000, limit:500}}
C→S  cmd_result   {ok:true, result:{type:"samples", total:1287, samples:[...]}}
     …… 网络中断；本地执行 pgctl，记为操作 126、127 ……
     …… 客户端 1s、2s、4s …… 后重连 ……
C→S  hello        {revision:43, last_seq:127, ssh_last_seq:2045, ...}
S→C  welcome      {acked_seq:125, ssh_acked_seq:2042, ...}   # 已批准，直接 welcome
C→S  ssh_events   {events:[{seq:2043, ...}, {seq:2044, ...}, {seq:2045, ...}]}
S→C  ssh_ack      {acked_seq:2045}
C→S  op           {seq:126, base_revision:43, source:"pgctl", request:{...}}
C→S  op           {seq:127, base_revision:43, source:"pgctl", request:{...}}
S→C  op_ack       {acked_seq:127, revision:45, results:[...]}
S→C  sync         {revision:45, policy:{...}}       # 合并后以服务端为准
C→S  sync_result  {ok:true, revision:45}
     …… 管理员在后台触发升级到 0.4.0 ……
S→C  cmd          {cmd:"upgrade", operator:"alice",
                   args:{upgrade_id:"upg_91", version:"0.4.0", arch:"amd64",
                         url:"https://pg.example.com/download/upgrade/Zq3...",
                         sha256:"9b1e...", size:7340032, force:false}}
C→S  cmd_result   {ok:true, revision:45, result:{state:"accepted", upgrade_id:"upg_91"}}
C→S  event        {event:"upgrade_progress", upgrade_id:"upg_91", stage:"download", bytes:1048576, total:7340032}
C→S  event        {event:"upgrade_progress", upgrade_id:"upg_91", stage:"verify"}
C→S  event        {event:"upgrade_progress", upgrade_id:"upg_91", stage:"selftest"}
C→S  event        {event:"upgrade_progress", upgrade_id:"upg_91", stage:"install"}
C→S  event        {event:"shutdown", reason:"upgrade", upgrade_id:"upg_91"}
     …… 进程以退出码 75 退出，systemd 拉起 0.4.0 ……
C→S  hello        {agent_version:"0.4.0", arch:"amd64", revision:45, ...}
S→C  welcome      {acked_seq:127, ...}
S→C  sync         {revision:45, policy:{...}}
C→S  sync_result  {ok:true, revision:45}
C→S  event        {event:"upgrade_succeeded", upgrade_id:"upg_91", from:"0.3.0", to:"0.4.0"}
```
