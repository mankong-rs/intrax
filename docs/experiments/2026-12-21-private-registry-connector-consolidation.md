# 私有镜像仓库切换与 Connector 合并验收

本次运维保持已发布的 intrax 0.17.1，不部署 v0.18 开发代码。用户确认将旧宿主机 client 的剩余隧道迁入 Kubernetes，只保留 k8s-connector。

## 镜像切换

- 从运行节点导出现有 linux/amd64 OCI 镜像，通过本机已登录的 Apple container 加载、重新标记并推送到用户指定私有仓库。未重新编译或变更二进制。
- Helm release k8s-connector 从 revision 2 升至 3，image.repository 指向私有仓库的 intrax-client，tag 保持 0.17.1，pullPolicy 从 Never 改为 Always。
- 使用节点已有的 registry 认证配置，无需读取或复制密码。Kubernetes 事件确认从私有仓库拉取成功，Pod 就绪、重启次数 0。部署限定现有 amd64 节点，未声称提供 ARM64 镜像。
- 私有仓库地址保存在实际 Helm values，不写入仓库通用默认值。镜像 index digest 为 sha256:f16b7dad95c21b0b9a18d58e41cbbdddbc3f3547373d0e0c7a24605627eb66c8。

## 合并过程

现场核对得到当前状态为 Connector 承载 10 个托管服务，旧 pve-gw 另有 4 条本地隧道。历史发布记录中的 10 条旧宿主机隧道不代表此次现场状态。

从 Connector 的网络命名空间验证 Kubernetes API、宿主机管理面、OpenWrt 与 Pod 自身面板的 TCP 可达性，全部成功。检查服务端注册表确认 k8s-connector 的允许隧道范围覆盖迁入条目。

在仓库外以 0700 目录、0600 文件备份旧 client.toml、Kubernetes Secret、Helm values 与 Secret data 回滚文件。保留 Connector 的 client_id、控制面 token 与证书，把旧 client 的 4 个本地 tunnels 加入现有配置 Secret，同时保留原 client 面板 token，并同步 dashboard-token 键。新配置通过 intrax-client config validate --config 检查后应用。

停止并禁用旧 intrax-client systemd 服务，重启 Connector Deployment。服务端的静态访问规则、访客 CIDR、上游 TLS 和公网入口保持原样。保留旧配置与凭据供回滚，不删除证书。

## 验收结果

| 检查 | 结果 |
|---|---|
| Connector Deployment | 1/1 Ready，Running，0 restarts |
| 服务端在线客户端 | 仅 k8s-connector |
| 注册隧道 | 14 条，包含迁入的 4 条本地隧道与原 10 个托管服务 |
| 托管服务回执 | 全部 applied |
| 旧宿主机 client | inactive、disabled |
| PVE / OpenWrt / client 公网 HTTPS | 均返回 200 |
| client 状态 API | 原面板 token 可用，身份为 k8s-connector，14 条隧道 |
| 应用 API 就绪检查 / 对象存储管理面 / 消息队列管理面 | 均返回 200 |
| S3 匿名入口 | 返回预期 403 |
| 公网 Kubernetes API | 通过原 nginx 公网入口，保留 CA 与服务器名称验证，返回集群版本 |
| PostgreSQL / MySQL / Redis / RabbitMQ | 公网协议探测收到上游响应，未提交数据库凭据或业务写操作 |
| MongoDB | hello 探测收到响应 |
| Connector 最近日志 | 20 行，0 WARN / ERROR |

一次 Kubernetes API 探测误用了内部隧道端口，发生超时。核对 nginx stream 配置后改用原公网入口，验证通过；没有变更监听、防火墙或 TLS 校验。

现有 Secret 的引用方式与固定单副本保留。后续 Helm 升级应复用实际部署 values，避免恢复默认镜像来源或重置配置。私网地址、仓库账号、token、证书与运维备份均未写入本仓库。
