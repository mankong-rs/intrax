# intrax 配置示例包

本目录来自对应版本 Release 的 `intrax-config-examples.tar.gz`，版本号见 `VERSION`。

## 文件

- `server.toml.example`：服务端配置示例（复制到 `/var/lib/intrax/server.toml`）
- `client.toml.example`：客户端配置示例（复制到 `/var/lib/intrax/client.toml`）
- `intrax-server.service` / `intrax-client.service`：systemd 单元示例
- `VERSION`：与发布版本一致的版本号

## Linux 部署建议

1. 创建运行用户与目录：
   ```bash
   sudo useradd --system --home-dir /var/lib/intrax --shell /usr/sbin/nologin intrax
   sudo install -d -o intrax -g intrax -m 750 /var/lib/intrax
   sudo install -d -o root -g intrax -m 750 /etc/intrax/certs
   ```
2. 将证书/Token 放到 `/etc/intrax/certs/`（建议私钥与 token 文件 `chmod 600`），
   将 `server.toml` / `client.toml` 放到 `/var/lib/intrax/`：
   面板增删改隧道与限额会原子写回配置文件，因此配置目录必须是运行用户可写的。
3. 安装 systemd 单元：
   ```bash
   sudo install -m 644 intrax-server.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now intrax-server
   ```
   客户端同理使用 `intrax-client.service`。端口 <1024 需要额外 capability（例如
   `AmbientCapabilities=CAP_NET_BIND_SERVICE`）或前置代理，不建议直接以 root 运行。
4. 首次生成测试证书可使用：
   ```bash
   intrax-server gencert /etc/intrax/certs
   ```
   生产环境请使用正规 PKI；证书与 token 需定期轮换。`gencert` 同时写出 `ca.key`（0600）供
   v0.15 `[enrollment]` 签发客户端证书；`ca.key` 只留在服务端/离线备份，不得分发给客户端。
   客户端证书自动轮换见配置示例中的 `[enrollment]` / `[rotation]` 注释与 `docs/usage.md`。
5. Linux 平台加速（可选）见配置示例中的 `[linux]` 注释。完整说明见仓库 `docs/usage.md`
   与 `README.md`。`[share]`/`[inspector]` 配置变更需重启；运行期可热更新字段与重启边界见 `docs/usage.md`。
