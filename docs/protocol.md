# intrax 线路协议参考

> 当前版本（v0.19.x）：控制/数据线路协议仍为 **v1.4**。v0.19 新增可选能力 `EXT_FLOW_ROUTING = 4`、`OpenFlow` 的非 critical TLV tag `3 = OF_TRANSPORT_HINT`，以及 `TunnelSpec` 的非 critical TLV tag `8 = SPEC_DATA_TRANSPORT`、`9 = SPEC_TRAFFIC_CLASS`；未改变帧格式或版本号。
> - v0.15 客户端零信任接入/证书轮换使用独立 TLS 1.3 TCP 监听、ALPN `intrax-enroll` 与单请求/响应 JSON，不属于本文控制/数据面帧协议（不改变控制面协商）。
> - HTTP/3 访客终结（QUIC/h3）、HTTP/2/h2c、上游 TLS/连接池、ACME DNS-01、OIDC、分享、Inspector、告警签名等均为服务端本地或 HTTP 层能力，线协议仍 v1.4。
> - v0.16 反向代理适配（独立监听绑定、可信代理 X-Forwarded-Proto/X-Request-Id、TCP PROXY protocol v1/v2）同样只涉及服务端配置与本地 TCP/HTTP 行为，未新增帧/TLV/能力位。
> - v0.17 服务目录远程配置使用扩展消息 `RemoteConfig`/`RemoteConfigResult` 与扩展 ID `3 = EXT_REMOTE_CONFIG`；仅双方能力交集包含该扩展时服务端才向稳定 `client_id` 会话下发，旧端不协商则不发送/不期待，静态隧道保持原行为。
> - v0.19 数据面路由提示只在双方能力交集包含 `EXT_FLOW_ROUTING=4` 时发送，取值 `0=Mux`、`1=Direct`、`2=MuxBulk`。旧端忽略未知非 critical TLV，继续 mux/逐流回退。
> - `FlowClosed` 复用既有消息类型（由 `HelloResponse.server_version >= 0.12.0` 门控）；旧客户端/旧服务端按 `v1.4` 协商规则保持兼容。

本文件描述 intrax 控制面/数据面的线路格式。实现以 `crates/intrax-core` 为准。

## 1. 帧

每个消息编码为一帧：

```
+--------+---------+---------+-------+
| len u32| ver u8  | mtype   | flags |
|  (BE)  |         | u16(BE) |  u8   |
+--------+---------+---------+-------+
|            body (len bytes)        |
+------------------------------------+
```

- 头长固定 8 字节；`FRAME_HEADER_LEN = 8`。
- `FRAMING_VERSION = 1`；版本不符返回 `UnsupportedFramingVersion`。
- `MAX_FRAME_BODY = 64 KiB`；超过即拒绝（防内存放大 DoS）。UDP 最大帧体 65513 < 64 KiB。
- `flags`：bit0 `ACK_REQUIRED`、bit1 `ERROR`（`Error` 消息置位）、bit2 `EXTENSION`。
- body 为 TLV 序列。

## 2. TLV

```
+--------+--------+----------+---------+
| tag u16| flags  | len u16  | value   |
|  (BE)  |  u8    |  (BE)    | len 字节 |
+--------+--------+----------+---------+
```

- `flags` 的 critical 位：未知 **critical** tag → `UnsupportedField`；未知非 critical tag → 忽略。
- 字符串/字节向量以 `u16` 长度前缀（`put_str`/`read_str`）。
- 嵌套 TLV（如 `OT_SPEC`、`TO_KEY`）的值本身是编码后的 TLV 序列。

## 3. 消息类型（mtype）

| mtype | 名称 | 方向 | 说明 |
|-------|------|------|------|
| 0x0001 | `Hello` | C→S | version、token、capabilities、可选 client_id（tag 4，v1.1 非 critical）、可选 client_version/platform/transport（tag 5/6/7，v1.2 非 critical） |
| 0x0002 | `HelloResponse` | S→C | 协商版本、session id、可选 error、可选 server_version/platform（tag 5/6，v1.2 非 critical） |
| 0x0003 | `OpenTunnel` | C→S | 隧道规格 `spec` |
| 0x0004 | `TunnelOpened` | S→C | `tunnel_key` 或 error（如端口冲突 code=4） |
| 0x0005 | `TunnelClosed` | C→S | 关闭隧道（服务端校验 owner） |
| 0x0006 | `OpenFlow` | S→C | 请求客户端为 `stream_id` 开数据流 |
| 0x0007 | `FlowClosed` | 双向 | 流结束 |
| 0x0008 | `Heartbeat` | C→S | 保留 |
| 0x0009 | `Ping` | 双向 | 保活 |
| 0x000A | `Pong` | 双向 | 保活应答 |
| 0x000B | `Error` | 双向 | `code` + `message` |
| 0x000C | `DataOpen` | C→S | 数据连接首帧：`stream_id`、`tunnel_key`、`tunnel_type` |
| 0x0101 | `RemoteConfig` | S→C | v0.17（`EXT_REMOTE_CONFIG`）：`revision` + 服务目录条目（`service_id` + `TunnelSpec`，最多 128） |
| 0x0102 | `RemoteConfigResult` | C→S | v0.17：`revision`、`applied` 服务 id 列表、`rejected[{service_id, reason}]` |

关键 TLV tag 见 `crates/intrax-core/src/tags.rs`。

## 4. 隧道键与选择器

- `TunnelType`：1 `tcp`、2 `udp`、3 `http`、4 `https`。
- `TunnelSelector`：`Port(u16)` 或 `Domain(String)`（域名为小写）。
- 规则：`tcp`/`udp` 用 `Port`（`public_port`）；`http`/`https` 用 `Domain`。
- 键字符串（指标/面板 id）：`{type}:{port|domain}`，如 `tcp:2222`、`http:a.example.com`。

## 5. 版本与能力协商

- `Hello.version`（major.minor）与服务端取：major 必须相等，minor 取较小值；否则 `VersionMismatch`。
- 当前协议版本：`1.4`（`PROTO_MINOR = 4`）。
  - v1.1 新增可选 `Hello.client_id`（TLV tag 4，非 critical，UTF-8 1..64 字节，字符集 `[A-Za-z0-9._-]`，首字符字母/数字）。
  - v1.2 新增可选展示元数据（全部非 critical，仅用于面板展示，不参与认证/权限）：
    - `Hello`：tag 5 `client_version`（UTF-8，≤32 字节，字符集 `[A-Za-z0-9._+-]`）、tag 6 `client_platform`（`<os>/<arch>`，≤64 字节，字符集 `[A-Za-z0-9._/+\-]`）、tag 7 `client_transport`（`tcp`/`quic`）。
    - `HelloResponse`：tag 5 `server_version`、tag 6 `server_platform`。
  - v1.3 新增可选数据面多路复用能力：`Capabilities.extensions` 扩展 ID `1 = EXT_DATA_MUX`；
    `HelloResponse` tag 8 `mux_token` 为 16 字节会话绑定 token（非 critical，仅双方协商 v1.3 且启用 mux 时下发）。
  - v1.4 新增可选隧道分组能力：`Capabilities.extensions` 扩展 ID `2 = EXT_TUNNEL_GROUP`；`TunnelSpec` 新增可选非 critical TLV tag `7 = SPEC_GROUP`（UTF-8 1..64 字节，`[A-Za-z0-9._-]`，UDP 隧道禁止使用）；带 `group` 的注册要求双方协商版本 ≥1.4 且具备该扩展，否则返回 `ERR_TUNNEL_GROUP=15`（fail-closed，不静默降级）；非分组隧道仍兼容 v1.3。
  - v0.17 新增可选远程配置能力：`Capabilities.extensions` 扩展 ID `3 = EXT_REMOTE_CONFIG`（协议版本仍 `1.4`；能力交集不含该 ID 时服务端不发送 `RemoteConfig`，旧客户端/旧服务端行为不变）。
  - v0.19 新增可选流路由能力：`Capabilities.extensions` 扩展 ID `4 = EXT_FLOW_ROUTING`。`OpenFlow` tag 3 为 1 字节提示，未知或非法长度按未提供忽略。`TunnelSpec` tag 8 接受 `auto|mux|direct`，tag 9 接受 `standard|interactive|bulk`，非法值或重复 tag 拒绝。提示只用于性能路由，不参与鉴权。
  - 空值、超长、非法字符/未知 transport 等非法可选字段按“未提供”忽略；TLV 结构损坏/重复 tag/未知 critical 仍按既有协议错误处理。v1.0/v1.1 对端忽略未知非 critical tag 并协商到较低 minor。
- `capabilities` 交集决定可用传输（`tcp`/`quic`）、隧道类型与扩展 ID。
- 远程配置扩展消息 TLV（`0x0101`/`0x0102`，tags 见 `crates/intrax-core/src/tags.rs`）：
  - `RemoteConfig`：`RC_REVISION=1`（u64）；重复 `RC_ENTRY=2`，值为嵌套 TLV（`RCE_SERVICE_ID=1` UTF-8 1..64 `[A-Za-z0-9._-]` + `RCE_SPEC=2` 编码后的 `TunnelSpec` 嵌套 TLV）。缺失/重复 `revision`、非法 id、缺失 id/spec、spec 校验失败、超过 128 条或未知 critical tag 返回 `InvalidData`/`UnsupportedField`。
  - `RemoteConfigResult`：`RR_REVISION=1`（u64）；重复 `RR_APPLIED=2`（服务 id 字符串）；重复 `RR_REJECTED=3`，值为嵌套 TLV（`RRE_SERVICE_ID=1` + `RRE_REASON=2`，reason ≤256 字节，超长解码拒绝，编码截断）。各类列表最多 128 条。
  - 语义：服务端在会话建立后下发当前 revision 全量列表，目录变更后向在线目标会话推送；客户端按 diff 发送 `OpenTunnel`/`TunnelClosed` 并回报结果（`applied` 含已存在且未变的条目；冲突/非法条目放 `rejected`，不影响其他条目与本地隧道）。客户端不持久化远程配置，重连后重新同步；服务端只在内存保留最近结果。详见 [usage.md](usage.md) 的「服务目录与远程客户端配置」。

- `HelloResponse.error.code` 稳定值：`1` 认证失败、`2` 版本不匹配、`6` 客户端数超限、`7` 未知 critical 字段、`8` `client_id` 非法、`9` 同 `client_id` 接管等待旧会话清理超时、`10` 握手认证限速、`11` identity 绑定不匹配。v1.3 新增错误码常量 `12` `ERR_CLIENT_UNKNOWN`、`13` `ERR_CLIENT_REVOKED`（registry 模式对外统一返回 `1` 避免枚举，审计 `session.auth_failed` 细分原因，稳定码保留给测试/审计）、`14` `ERR_TUNNEL_ACL`（`TunnelOpened.error`，客户端 `allow_tunnels` 拒绝）、v1.4 新增 `15` `ERR_TUNNEL_GROUP`（`TunnelOpened.error`：协议/能力不支持分组、组名不一致、成员已满、同 owner 重复、TCP 分组缺显式 `public_port` 等）。其余错误沿用 `IntraxError::code()`（`100` 通用非法数据）。

## 6. ALPN

- 控制连接：`intrax-ctl`
- 逐流数据连接：`intrax-data`
- 访客 HTTPS 终结（v0.11）：`h2`、`http/1.1`（`[http2] enabled=false` 时仅 `http/1.1`）；HTTP 明文 h2c 使用 prior knowledge 前言（默认关闭）
- 数据面多路复用连接（协议 v1.3）：`intrax-mux`
- 客户端注册/续期独立监听（v0.15）：`intrax-enroll`（仅 TLS 1.3，单请求/响应 JSON，非控制/数据面连接）

TLS 1.3（ring 提供者；启用 tls12）。控制与数据均要求 mTLS（CA 校验客户端证书）。

## 7. 流生命周期

1. 访客连接服务端公网端口 → 服务端 `begin_flow`：登记 `pending[stream_id] = (owner, tx)`，经控制通道发 `OpenFlow`。
2. 客户端连本地服务并回开数据连接，发 `DataOpen`（首帧）。**v0.11.3 起**客户端严格按此顺序执行：本地拨号（10s 超时）成功后才打开数据连接，因此服务端收到 `DataOpen` 即表示本地服务已接受连接；拨号失败或超时时客户端仍打开数据连接并立即关闭，以 EOF 通知服务端（兼容旧版服务端，线协议不变）。v0.11.2 及更早的客户端先打开数据连接再拨号，服务端不能据此判断本地服务是否可达。
3. 服务端数据 accept：按 `stream_id` 取 pending，**校验 `DataOpen.tunnel_key` 的 owner 与会话一致**，匹配则转发（`relay`，双向至各自结束，支持 half-close），否则丢弃。
4. 结束发 `FlowClosed`。

`stream_id` 等待有 10s 超时；会话结束清理其 `pending`。

v0.19 客户端等待 mux `OpenAck` 的总预算为 2 秒，超时后清理本地 pending/stream 并发送 `Reset(MUX_ERR_CANCELLED)`，随后仍可用同一 `stream_id` 建立逐流 `DataOpen`。服务端以先到且匹配 owner/tunnel key 的合法数据流为准，迟到竞争方被拒绝。

## 8. 计量方向

- `egress`：服务端 → 访客（从隧道读到、写向访客 socket）= 计费方向。
- `ingress`：访客 → 服务端。

面板与 Prometheus 均按此命名（`bytes_egress`/`bytes_ingress`），旧 `in`/`out` 作为别名保留。


## 9. 数据面多路复用（协议 v1.3）

- 仅 TCP 传输启用（QUIC 原生每流 `bi` 流已复用连接）；双方 `data_mux = "auto"` 且协商 v1.3 时启用。
- 持久数据连接 ALPN=`intrax-mux` 的 TLS 1.3 mTLS 连接；连接首帧 `Bind` 携带
  `session_id u64 + mux_token[16] + max_streams u32 + initial_connection_window u32`；服务端回 `BindAck`
  （`connection_id u32 + max_streams u32 + initial_connection_window u32`）。首帧/鉴权失败发 `Goaway(code)` 并关闭。
- 帧格式（10 字节头 + payload ≤ 64 KiB）：

```
+ stream_id u32(BE) | type u8 | flags u8 | len u32(BE) | payload[len]
```

- `type`：`1=Bind`、`2=BindAck`、`3=Open`（payload=TunnelKey TLV 序列）、`4=OpenAck`
  （payload=`initial_stream_window u32`）、`5=Data`、`6=WindowUpdate`（payload=`increment u32`，
  `stream_id=0` 表示连接级窗口）、`7=Fin`、`8=Reset`（payload=错误码 `u32`）、`9=Goaway`
  （payload=错误码 `u32`）、`10=Ping`。
- `flags`：bit0 `FIN`、bit1 `ACK`、bit2 `ERR`；错误码常量见 `intrax-core::mux`（1 protocol、
  2 flow_control、3 stream_limit、4 unknown_stream、5 cancelled、6 auth、7 internal）。
- v0.19 只调整用户态队列与写入边界：控制帧高优先，DATA/FIN 按流有界公平调度，单次写入不超过 32 KiB；帧格式、窗口和错误码不变。
- 流控初始窗口：单流 256 KiB、连接 4 MiB；`stream_id` 由服务端 `OpenFlow` 分配，客户端只能对
  pending stream 发 `Open`，服务端校验控制会话/mux token/owner/tunnel key 后回 `OpenAck`。
