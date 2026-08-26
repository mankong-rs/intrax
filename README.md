# intrax

内网穿透 / 反向隧道工具：将内网服务通过一条受 TLS 保护的控制通道暴露到公网服务器。
支持 TCP、UDP（含 QUIC 原生 datagram）、HTTP/HTTPS（按域名路由 + 服务端 TLS 终结）。

- 传输层：`tcp` 或 `quic`（QUIC 下 UDP 隧道走原生 datagram，零额外封装）
- 加密：双向 TLS（mTLS），客户端必须持有 CA 签发的客户端证书
- Linux 增强：kTLS Phase A（内核 TLS ULP 激活）、可选 io_uring splice 零拷贝

---

## 1. 构建

```bash
# 本机原生构建
cargo build --release -p intrax-server -p intrax-client

# macOS → Linux 交叉编译（需 zig + cargo-zigbuild）
cargo zigbuild --release --target x86_64-unknown-linux-gnu -p intrax-server -p intrax-client
# 启用 io_uring splice 卸载
cargo zigbuild --release --target x86_64-unknown-linux-gnu -p intrax-server --features io-uring

# 发布（cargo-dist，见第 6 节）
cargo dist build --tag=v0.1.0
```

产物：`target/{debug,release}/intrax-server` 与 `target/{debug,release}/intrax-client`。

---

## 2. 生成证书与 Token

证书体系由一条命令一次性生成（自带自签名 CA，签发服务端 + 客户端证书）：

```bash
intrax-server gencert ./certs
# 生成：
#   ca.crt         共享根 CA（双方都要用）
#   server.crt/server.key   服务端身份（仅服务端用）
#   client.crt/client.key   客户端身份（仅客户端用）
#   token.txt      注册 Token（非证书）
```

- 服务端需要：`ca.crt`、`server.crt`、`server.key`、`token.txt`
- 客户端需要：`ca.crt`、`client.crt`、`client.key`、`token.txt`

`ca.crt` 在两端必须是同一次 `gencert` 产出的同一文件（服务端用它校验客户端证书，客户端用它校验服务端）。
把 `token.txt` 的内容填到 **服务端和客户端配置里相同的 `token` 字段**。

---

## 3. 服务端配置（`server.toml`）

字段（严格模式，`deny_unknown_fields`，只允许下列键）：

| 字段              | 类型    | 说明                                     |
| ----------------- | ------- | ---------------------------------------- |
| `bind`            | string  | 监听地址，如 `0.0.0.0`                   |
| `control_port`    | u16     | 控制/数据复用端口（TLS，ALPN 区分）      |
| `tls_cert_path`   | string  | 服务端证书                               |
| `tls_key_path`    | string  | 服务端私钥                               |
| `ca_cert_path`    | string  | 根 CA（用于校验客户端证书，强制 mTLS）   |
| `token`           | string  | 注册 Token，须与客户端一致               |
| `transport`       | string  | `tcp`（默认）或 `quic`                   |
| `http_port`       | u16?    | 访客侧 HTTP 监听端口（域名路由用）       |
| `https_port`      | u16?    | 访客侧 HTTPS 监听端口（TLS 终结用）      |
| `https_cert_path` | string? | HTTPS 终结证书；缺省复用 `tls_cert_path` |
| `https_key_path`  | string? | HTTPS 终结私钥；缺省复用 `tls_key_path`  |
| `dashboard_port`  | u16?    | metrics 仪表盘端口                       |

示例：

```toml
bind = "0.0.0.0"
control_port = 7000
ca_cert_path   = "/opt/intrax/certs/ca.crt"
tls_cert_path = "/opt/intrax/certs/server.crt"
tls_key_path  = "/opt/intrax/certs/server.key"
token = "粘贴 token.txt 的内容"
transport = "tcp"

# 可选：访客侧 HTTP/HTTPS 终结
# http_port = 8080
# https_port = 8443
# dashboard_port = 9000
```

启动：

```bash
intrax-server server.toml
# 期望输出：intrax-server control listening on 0.0.0.0:7000
```

---

## 4. 客户端配置与端口转发（`client.toml`）

隧道在**客户端**声明。服务端按 `type` 路由：

- `tcp` / `udp` → 按 `public_port` 路由：服务端在 `public_port` 上监听，访客流量经隧道转发到客户端本地的 `local_host:local_port`
- `http` / `https` → 按 `domain`（Host 头）路由：需服务端开启 `http_port`/`https_port`，访客打到该端口，按域名匹配

字段：

| 字段               | 类型   | 说明                   |
| ------------------ | ------ | ---------------------- |
| `server_addr`      | string | 服务端地址/IP          |
| `server_port`      | u16    | 服务端 `control_port`  |
| `token`            | string | 与服务端一致           |
| `client_cert_path` | string | 客户端证书             |
| `client_key_path`  | string | 客户端私钥             |
| `ca_cert_path`     | string | 根 CA                  |
| `transport`        | string | `tcp`（默认）或 `quic` |
| `tunnels`          | list   | 见下                   |

`tunnels[].` 字段：`type`(`tcp`/`udp`/`http`/`https`)、`local_host`、`local_port`、`public_port`(tcp/udp 必填)、`domain`(http/https 必填)、`tls_terminate`(默认 false)。

启动：

```bash
intrax-client client.toml
```

### 示例 1：TCP 端口转发（暴露本地 SSH）

```toml
server_addr = "203.0.113.10"
server_port = 7000
token = "粘贴 token.txt 的内容"
client_cert_path = "certs/client.crt"
client_key_path  = "certs/client.key"
ca_cert_path     = "certs/ca.crt"
transport = "tcp"

[[tunnels]]
type = "tcp"
local_host = "127.0.0.1"
local_port = 22
public_port = 2222
```

访问 `服务端:2222` → 隧道 → 本地 `127.0.0.1:22`。

### 示例 2：UDP 转发

```toml
[[tunnels]]
type = "udp"
local_host = "127.0.0.1"
local_port = 53
public_port = 5353
```

`transport = "quic"` 时 UDP 载荷走原生 QUIC datagram；`transport = "tcp"` 时按流转发。

### 示例 3：HTTPS 按域名路由 + 服务端终结 TLS

```toml
[[tunnels]]
type = "https"
domain = "app.example.com"
local_host = "127.0.0.1"
local_port = 8443
tls_terminate = true
```

- `tls_terminate = true`：服务端用 `https_cert_path`/`https_key_path`（缺省复用服务端证书）终结访客 TLS，转发明文给本地服务。
- `tls_terminate = false`：原样透传加密字节，由本地服务自行终结 TLS。

服务端须同时配置 `https_port`（访客流量入口）。

---

## 5. Linux 部署要点

- **防火墙**：开放 `control_port`（客户端↔服务端复用通道），以及所有对外 `public_port` / `http_port` / `https_port`。
- **kTLS（Phase A）**：服务端在 Linux 上自动对数据套接字启用 `tls` ULP。要做真实网卡卸载先 `sudo modprobe tls`；未加载模块时 `setsockopt` 返回 `ENOPROTOOPT`，安全回退到用户态 TLS，无需任何操作。
- **io_uring splice**：仅当二进制以 `--features io-uring` 构建时启用，否则回退普通拷贝。
- **特权端口（<1024）**：以 root 运行、前置反向代理，或 `setcap`。

### systemd 单元（示例）

```ini
[Unit]
Description=intrax server
After=network.target

[Service]
ExecStart=/opt/intrax/intrax-server /opt/intrax/server.toml
WorkingDirectory=/opt/intrax
Restart=on-failure
User=intrax

[Install]
WantedBy=multi-user.target
```

---

## 6. 发布（cargo-dist）

仓库已配置 cargo-dist（`dist-workspace.toml`）。推送版本 tag 即触发 GitHub Release 构建：

```bash
git tag v0.1.0
git push origin v0.1.0
```

CI（`.github/workflows/ci.yml`）在每次 PR/推送到 `main` 时跑 `fmt` / `clippy -D warnings` / `test`；
Release 工作流（`.github/workflows/release.yml`）在打 tag 时构建 `aarch64`/`x86_64` 的 Linux、macOS，以及 `x86_64-pc-windows-msvc` 的 Windows 二进制，附 shell 安装脚本与校验和。

> **Windows 支持**：代码无 Unix 专属假设，Windows 可原生构建运行。仅 `kTLS`（Phase A）与 `io_uring` splice 为 Linux 专有，在 Windows 上安全回退（用户态 TLS / 普通拷贝），功能不受影响。
