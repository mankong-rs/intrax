# nginx 反向代理示例（v0.16）

本目录提供 `nginx + intrax` 的配置样例，适用于云主机只部署 `nginx` 与 `intrax-server`、PVE 侧运行 `intrax-client` 的场景。

## 文件

- `intrax-http.conf.example`：nginx 80/443 终结公网 TLS 后回源到 intrax `http_port`（示例端口 `18080`），传递 `Host`、`X-Forwarded-For`、`X-Forwarded-Proto` 与 `X-Request-Id`。
- `intrax-stream.conf.example`：nginx `stream` 转发 Kubernetes API/数据库等 TCP 隧道到 intrax 内网 `public_port`，启用 `proxy_protocol on`（nginx 默认发送 PROXY v1；intrax v0.16.1 兼容 v1/v2）。

## 使用前提

1. nginx 编译/加载了 `ngx_stream_module`（`nginx -V` 查看 `--with-stream` 或动态模块）。
2. intrax-server 配置：

   ```toml
   http_port = 18080
   # 可选：仅监听回环，公网入口全部交给 nginx
   http_bind = "127.0.0.1"

   [access]
   trusted_proxies = ["127.0.0.1/32", "::1/128"]
   proxy_protocol = true   # 仅当 nginx stream 启用 proxy_protocol on 时开启

   # 也可按 TCP 隧道覆盖：只对 nginx stream 接入的隧道开启（直连隧道不受影响）
   # [access.tunnels."tcp:16443"]
   # proxy_protocol = true
   ```

3. nginx `stream` 转发目标（如 `127.0.0.1:16443`）对应客户端隧道 `public_port`；HTTP 隧道在客户端配置为 `type = "http"`，由 nginx 终结公网 TLS，intrax 根据可信 `X-Forwarded-Proto: https` 向上游传递正确协议与 Secure Cookie。
4. 证书由 nginx 管理；intrax 内部的 mTLS 证书与公网 HTTPS 证书相互独立。

完整语义、信任边界与防火墙建议见仓库 `docs/usage.md` 的「独立监听绑定与反向代理前置（v0.16）」。
