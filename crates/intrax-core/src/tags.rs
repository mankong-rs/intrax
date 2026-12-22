// 消息类型（核心 < 0x0100，扩展 >= 0x0100）
pub const MTYPE_HELLO: u16 = 0x0001;
pub const MTYPE_HELLO_RESPONSE: u16 = 0x0002;
pub const MTYPE_OPEN_TUNNEL: u16 = 0x0003;
pub const MTYPE_TUNNEL_OPENED: u16 = 0x0004;
pub const MTYPE_TUNNEL_CLOSED: u16 = 0x0005;
pub const MTYPE_OPEN_FLOW: u16 = 0x0006;
pub const MTYPE_FLOW_CLOSED: u16 = 0x0007;
pub const MTYPE_HEARTBEAT: u16 = 0x0008;
pub const MTYPE_PING: u16 = 0x0009;
pub const MTYPE_PONG: u16 = 0x000A;
pub const MTYPE_ERROR: u16 = 0x000B;
pub const MTYPE_DATA_OPEN: u16 = 0x000C;
pub const MTYPE_EXT_BASE: u16 = 0x0100;
/// v0.17（协议 v1.4 扩展能力 EXT_REMOTE_CONFIG）：服务端下发远程服务配置。
pub const MTYPE_REMOTE_CONFIG: u16 = 0x0101;
/// v0.17（协议 v1.4 扩展能力 EXT_REMOTE_CONFIG）：客户端返回应用结果。
pub const MTYPE_REMOTE_CONFIG_RESULT: u16 = 0x0102;

// Hello
pub const HELLO_VERSION: u16 = 1;
pub const HELLO_TOKEN: u16 = 2;
pub const HELLO_CAPABILITIES: u16 = 3;
/// 可选稳定客户端身份（协议 v1.1，非 critical）；UTF-8 字符串，1..=64 字节。
pub const HELLO_CLIENT_ID: u16 = 4;
/// 可选客户端版本（协议 v1.2，非 critical）；UTF-8，最多 32 字节。
pub const HELLO_CLIENT_VERSION: u16 = 5;
/// 可选客户端平台 `<os>/<arch>`（协议 v1.2，非 critical）；UTF-8，最多 64 字节。
pub const HELLO_CLIENT_PLATFORM: u16 = 6;
/// 可选客户端传输方式 `tcp`/`quic`（协议 v1.2，非 critical）。
pub const HELLO_CLIENT_TRANSPORT: u16 = 7;

// HelloResponse
pub const HR_NEGOTIATED_VERSION: u16 = 1;
pub const HR_SESSION_ID: u16 = 2;
pub const HR_ERR_CODE: u16 = 3;
pub const HR_ERR_MSG: u16 = 4;
/// 可选服务端版本（协议 v1.2，非 critical）；UTF-8，最多 32 字节。
pub const HR_SERVER_VERSION: u16 = 5;
/// 可选服务端平台 `<os>/<arch>`（协议 v1.2，非 critical）；UTF-8，最多 64 字节。
pub const HR_SERVER_PLATFORM: u16 = 6;
/// 可选 mux 会话绑定 token（协议 v1.3，非 critical）；固定 16 字节原始值。
pub const HR_MUX_TOKEN: u16 = 8;

// OpenTunnel
pub const OT_SPEC: u16 = 1;

// TunnelOpened
pub const TO_KEY: u16 = 1;
pub const TO_ERR_CODE: u16 = 2;
pub const TO_ERR_MSG: u16 = 3;

// TunnelClosed
pub const TC_KEY: u16 = 1;

// OpenFlow
pub const OF_STREAM_ID: u16 = 1;
pub const OF_KEY: u16 = 2;
/// v0.19（协议 v1.4 可选扩展）：服务端对本次 flow 的传输建议（1 字节枚举）。
pub const OF_TRANSPORT_HINT: u16 = 3;

// FlowClosed
pub const FC_STREAM_ID: u16 = 1;

// Heartbeat / Ping / Pong
pub const HB_SEQ: u16 = 1;
pub const PING_SEQ: u16 = 1;
pub const PONG_SEQ: u16 = 1;

// Error
pub const ERR_CODE: u16 = 1;
pub const ERR_MSG: u16 = 2;

// DataOpen
pub const DO_STREAM_ID: u16 = 1;
pub const DO_KEY: u16 = 2;
pub const DO_TUNNEL_TYPE: u16 = 3;

// TunnelSpec 嵌套
pub const SPEC_TYPE: u16 = 1;
pub const SPEC_LOCAL_HOST: u16 = 2;
pub const SPEC_LOCAL_PORT: u16 = 3;
pub const SPEC_PUBLIC_PORT: u16 = 4;
pub const SPEC_DOMAIN: u16 = 5;
pub const SPEC_TLS_TERMINATE: u16 = 6;
/// v0.11（协议 v1.4）：隧道组名（UTF-8 1..=64，[A-Za-z0-9._-]；非 critical）。
pub const SPEC_GROUP: u16 = 7;
/// v0.19（协议 v1.4 可选扩展）：`auto|mux|direct`。
pub const SPEC_DATA_TRANSPORT: u16 = 8;
/// v0.19（协议 v1.4 可选扩展）：`standard|interactive|bulk`。
pub const SPEC_TRAFFIC_CLASS: u16 = 9;

// TunnelKey 嵌套
pub const KEY_TYPE: u16 = 1;
pub const KEY_PORT: u16 = 2;
pub const KEY_DOMAIN: u16 = 3;

// RemoteConfig（v0.17）
pub const RC_REVISION: u16 = 1;
/// 重复 TLV：每个服务条目为嵌套 TLV 列表（RCE_SERVICE_ID + RCE_SPEC）。
pub const RC_ENTRY: u16 = 2;
pub const RCE_SERVICE_ID: u16 = 1;
pub const RCE_SPEC: u16 = 2;

// RemoteConfigResult（v0.17）
pub const RR_REVISION: u16 = 1;
/// 重复 TLV：已应用的服务 id（UTF-8 字符串）。
pub const RR_APPLIED: u16 = 2;
/// 重复 TLV：被拒绝的服务条目（嵌套：RRE_SERVICE_ID + RRE_REASON）。
pub const RR_REJECTED: u16 = 3;
pub const RRE_SERVICE_ID: u16 = 1;
pub const RRE_REASON: u16 = 2;
