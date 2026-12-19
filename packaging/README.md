# intrax 配置示例包

本说明随对应版本 Release 的 `intrax-config-examples.tar.gz` 发布，版本号见 `VERSION`；仓库内副本位于
`packaging/README.md`。

## 文件

| 文件 | 用途 |
| --- | --- |
| `server.toml.example` | 服务端配置示例（复制为 `/var/lib/intrax/server.toml`） |
| `client.toml.example` | 客户端配置示例（复制为 `/var/lib/intrax/client.toml`） |
| `intrax-server.service` / `intrax-client.service` | systemd 单元示例 |
| `README.md` | 本部署说明 |
| `VERSION` | 与发布版本一致的版本号 |

## Linux 部署步骤

1. 创建运行用户与目录（配置目录需可由运行用户写回，面板修改 `[limits]`/隧道时会原子保存）：
   ```bash
   sudo useradd --system --home-dir /var/lib/intrax --shell /usr/sbin/nologin intrax
   sudo install -d -o intrax -g intrax -m 750 /var/lib/intrax
   sudo install -d -o root -g intrax -m 750 /etc/intrax/certs
   ```
2. 将证书/token 放到 `/etc/intrax/certs/`（私钥与 token 文件 `chmod 600`），
   将 `server.toml` / `client.toml` 放到 `/var/lib/intrax/`，按实际环境修改地址、端口与路径。
3. 安装 systemd 单元：
   ```bash
   sudo install -m 644 intrax-server.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now intrax-server
   ```
   客户端同理使用 `intrax-client.service`。监听 `<1024` 端口需要额外 capability（如
   `AmbientCapabilities=CAP_NET_BIND_SERVICE`）或前置代理，不建议直接以 root 运行。
4. 首次生成测试证书可使用：
   ```bash
   intrax-server gencert /etc/intrax/certs
   ```
   生产环境请使用正规 PKI；证书与 token 需定期轮换。`gencert` 同时写出 `ca.key`（0600），
   供 `[enrollment]` 签发/轮换客户端证书；`ca.key` 只留在服务端/离线备份，不得分发给客户端。
   客户端零信任接入与证书自动轮换见配置示例中的 `[enrollment]` / `[rotation]` 注释。
5. 部署前可用以下命令校验配置与文件：
   ```bash
   intrax-server config validate --config /var/lib/intrax/server.toml --check-files
   intrax-client config validate --config /var/lib/intrax/client.toml --check-files
   ```

## 配置与安全要点

- 示例配置为严格模式（`deny_unknown_fields`）；字段、默认值、热更新与重启边界见 `docs/usage.md`
  与 `README.md`。
- 云主机前置 nginx/反向代理时，可使用 `control_bind`/`http_bind`/`https_bind`/`tunnel_bind`
  独立监听，并通过 `[access] trusted_proxies`、`proxy_protocol`（支持按 TCP 隧道规则覆盖）信任代理头；修改监听地址需重启。
  nginx 配置样例见 `packaging/nginx/README.md`（不随 `intrax-config-examples.tar.gz` 打包）。
- Linux 平台加速（可选）见配置示例中的 `[linux]` 注释，默认关闭；`io-uring` feature 为实验模块，
  不参与生产数据面。
- 启用 `[enrollment]` 前需配置 `[auth] mode="registry"`、`registry_file`、`token_file` 与
  `ca_key_path`；`[rotation]` 默认关闭，开启后按 `[[servers]]` priority 依次尝试续期服务端。
  `[share]`/`[inspector]`/`[oidc]`/`[acme]`/`[enrollment]` 等配置变更需重启；可热更新字段见
  `docs/usage.md`。

## Kubernetes Connector（v0.17+）

- 客户端镜像 Dockerfile：`packaging/docker/Dockerfile.client`（本目录文件不随 `intrax-config-examples.tar.gz` 打包）。
- Helm Chart：`packaging/helm/intrax-connector/`，含 `values.yaml`、`examples/values-production.yaml` 与 README；
  可在集群内运行 connector 直接访问 ClusterIP/Service DNS，并由服务端 v0.17 服务目录远程下发隧道。
  详见 [helm/intrax-connector/README.md](helm/intrax-connector/README.md)。

## 更多文档

- 仓库文档：`docs/usage.md`（使用指南）、`docs/protocol.md`（协议参考）、`docs/development-workflow.md`（开发与发布流程）、`docs/roadmap.md`（路线图）、`CHANGELOG.md`、`SECURITY.md`、`README.md`。
