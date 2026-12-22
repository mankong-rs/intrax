# intrax Connector Helm Chart

在 Kubernetes 集群内运行 `intrax-client`，把集群内 Service/ClusterIP/DNS 目标接入 intrax。
配合 v0.17 服务目录，服务端面板/API/CLI 统一管理服务并远程下发给 connector，新增服务无需重启 connector。

## 前置

1. 服务端已安装并启用 `/api/v1/services`（v0.17+，协议 v1.4 + `EXT_REMOTE_CONFIG`）；
2. 已有服务端证书（`ca.crt`）、客户端证书/私钥（`client.crt`/`client.key`）与客户端 token；
3. 镜像由仓库 `packaging/docker/Dockerfile.client` 构建并推送到镜像仓库：
   ```bash
   docker build -f packaging/docker/Dockerfile.client -t <registry>/intrax-client:0.20.0 .
   docker push <registry>/intrax-client:0.20.0
   ```
   多架构可用 `docker buildx build --platform linux/amd64,linux/arm64 ...`。
   若使用 registry 凭据，设置 `imagePullSecrets`。

## 安装

```bash
# 1) 证书 Secret
kubectl -n intrax create secret generic intrax-client-certs \
  --from-file=ca.crt=/etc/intrax/certs/ca.pem \
  --from-file=client.crt=/etc/intrax/certs/client.crt \
  --from-file=client.key=/etc/intrax/certs/client.key

# 2) 客户端配置 Secret（推荐；避免 token 出现在 values/Helm release 里）
#    先按需生成带 dashboard_token 的 client.toml，确保 dashboard_port=7600、dashboard_bind="0.0.0.0"。
kubectl -n intrax create secret generic k8s-connector-config \
  --from-file=client.toml=./client.toml \
  --from-file=dashboard-token=./dashboard-token.txt

# 3) 安装
helm upgrade --install k8s-connector ./packaging/helm/intrax-connector \
  -n intrax --create-namespace \
  -f packaging/helm/intrax-connector/examples/values-production.yaml
```

也可以不创建 `existingSecret`，只传 `server.addr/server.port/clientId/token`，由 chart 生成
`client.toml` 与 `dashboard_token` 的 Secret：

```bash
helm upgrade --install k8s-connector ./packaging/helm/intrax-connector -n intrax --create-namespace \
  --set server.addr=intrax.example.com \
  --set server.port=7000 \
  --set clientId=k8s-connector \
  --set token='<client-token>'
```

`clientId` 必填且每个 connector 唯一（相同 id 的新连接会接管旧会话）；每个 clientId 只运行 1 个副本。

## 远程服务下发表演

1. `kubectl -n intrax get pods` 确认 connector Ready，`/readyz` 通过；
2. 服务端 Services 页面新增服务：
   - `client_id`: `k8s-connector`
   - `tunnel_type`: `http` / `https` / `tcp`
   - `local_host`: `my-service.default.svc.cluster.local`（或 `127.0.0.1` 访问同 Pod）
   - `local_port`: Service 端口
3. 服务端推送 `RemoteConfig`，connector 自动注册隧道，页面显示已应用；
4. 删除/修改服务同样即时生效，无需 Helm upgrade 或重启。

集群内 DNS 解析与网络策略由集群本身控制；connector 只需要出站访问服务端控制端口（TCP 7000 或 QUIC UDP）。

## 探针与监控

- 容器内客户端面板默认监听 `0.0.0.0:7600`，`/healthz`、`/readyz` 公开用于 liveness/readiness；
- chart 不创建对外 Service；`service.enabled=true` 仅创建 ClusterIP Service 供集群内 `/metrics` 抓取；
- `/metrics` 需要 token（`dashboard_token`）。`serviceMonitor.enabled=true` 会创建 `ServiceMonitor`，
  使用 `serviceMonitor.authorization.secretName`（默认 chart 配置 Secret 或 `existingSecret`）中的
  `dashboard-token` key 作为 Bearer 凭证；需要集群已安装 Prometheus Operator CRD；
- 关闭 dashboard（`dashboard.enabled=false`）时不会附加 HTTP 探针，也不支持 ServiceMonitor。

## 证书自动轮换

`[rotation]` 默认关闭。启用需服务端 `[enrollment]`，且设置：

```yaml
certs:
  writable: true
  # 推荐：持久化轮换后的证书；否则使用 emptyDir，Pod 重建后从 Secret 重新填充
  existingClaim: intrax-client-certs-pvc
rotation:
  enabled: true
  port: 7443
dashboard:
  token: "<dashboard-token>"
```

`certs.writable=true` 时 initContainer 会把证书 Secret 复制到可写卷（已存在则不覆盖，以保留轮换结果），
主容器以非 root UID 10001 运行。若未设置 `existingClaim`，轮换结果仅保存在 Pod 生命周期内。
若使用 `existingSecret`，chart 不会生成 `client.toml`；请自行在客户端的 `client.toml` 中配置
`[rotation]`/dashboard token，并确保 Secret 同时包含 `client.toml`（以及 ServiceMonitor 需要的
`dashboard-token` key）。

## 兼容旧服务端 / 本地静态隧道

无法使用远程配置时，可设置 `clientToml` 为完整原始配置（支持 `[[servers]]` 多服务端、`[[tunnels]]`、
`rotation` 等全部客户端配置）；此时 `server/clientId/token/certs/dashboard` 生成逻辑跳过。
原始配置必须自行配置 `dashboard_port=7600`、`dashboard_bind="0.0.0.0"`、`dashboard_token`
（或设置 `dashboard.enabled=false` 关闭探针）以匹配 chart。

## 验证模板

```bash
helm lint packaging/helm/intrax-connector
helm template k8s-connector packaging/helm/intrax-connector \
  --set server.addr=intrax.example.com --set clientId=k8s-connector --set token=test > /tmp/intrax-connector.yaml
```
