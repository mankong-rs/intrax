# Changelog

本项目主要版本变更记录；详细设计/验证见 `docs/superpowers/specs/` 与 `docs/experiments/`。

## v0.20.1（2026-12-23）

v0.20.0 HTTP 访问方中断计数修复补丁。线协议、配置结构和默认值不变。

- **访客中断不再计为隧道故障**：HTTP/1.1 响应发送遇到 `Broken pipe`、`Connection reset`、`Connection aborted` 或 `Not connected` 时，按访问方主动取消处理。隧道流按成功结束，不计入 `errors`，也不触发成员健康失败。
- **连接池边界**：访问方中断后仍会丢弃无法确认已完整消费的上游连接，避免把半读连接放回复用池；HTTP/2 与 HTTP/3 访客到 HTTP/1.1 上游路径同步避免访客写失败触发上游失败计数。
- **回归测试**：新增 16 MiB 响应访问方 RST 中断的 HTTP 终结代理 e2e，验证隧道 `errors=0` 且 Inspector 记录正常状态；完整工作区测试为 652 passed / 0 failed / 4 ignored。
- **验证**：见 [v0.20.1 验证记录](docs/experiments/2026-12-23-v0.20.1-http-disconnect-validation.md)。

## v0.20.0（2026-12-22）

运行时功能热开关版本。线协议保持 v1.4，配置结构与默认值保持兼容。

- **服务端 Settings 运行时功能卡片**：管理员可在 Web 控制台直接开关和调整 Share 链接与请求观测 Inspector，保存后立即应用并写回 `server.toml`；viewer 只读，旧后端显示不可用提示。
- **Share 热更新**：`enabled`、`max_ttl_secs`、`session_ttl_secs`、`max_sessions` 可热切换；关闭会清空内存会话并保留 `shares.json`，重新开启会加载并校验注册表（损坏时拒绝开启）。`registry_file`、`cookie_secure`、公开端口仍为启动期字段。
- **Inspector 热更新**：`enabled`、`max_events`、`capture_headers`、`strip_query` 可热切换；关闭会清空内存事件，调低缓冲上限会裁剪最旧事件并计入淘汰计数，关闭 Header 捕获会清除当前事件中的请求/响应 Header。
- **配置写回与热加载**：新增 `GET/PUT /api/v1/runtime-features`；PUT 使用串行写锁、预检运行服务与注册表、保留 TOML 注释及其它配置段，并拒绝覆盖磁盘上已并发修改的可热更新字段（409）。SIGHUP 与 `POST /api/v1/config/reload` 同步热应用 Share/Inspector，仅对重启期字段给出 warnings；变更记录 `config.runtime_features_update` 审计。
- **文档与验证**：设计见 [v0.20.0 设计](docs/superpowers/specs/2026-12-22-v0.20-runtime-feature-toggles-design.md)，验证结果见 [v0.20.0 验证记录](docs/experiments/2026-12-22-v0.20-runtime-feature-toggles-validation.md)。

## v0.19.2（2026-12-22）

v0.19.1 面板与转发收口补丁。线协议、配置结构和默认值不变。

- **面板指标页**：新增 `/observability` 内置页面，使用当前登录 Bearer token 读取受保护的 `/metrics` 并展示文本，支持手动刷新与错误提示；侧边栏和顶部“指标”入口不再裸跳转因缺少 Authorization 而空白。
- **Mux 面板补齐**：心跳超时与连接淘汰计数从连接池/运行态透传到客户端和服务器 `/api/v1/system`，并在 System 页 Mux 卡片显示。
- **System 页布局**：卡片统一 `min-w-0`，字段值、Linux 快路径禁用原因和网格列允许收缩/换行；快路径计数改为随容器宽度 2/3/4 列，避免长文本把卡片撑出面板。
- **管理 API 凭据**：管理 token 表单的 Label 与 Input 使用统一纵向间距，修复文字和输入框粘连。
- **正常断连日志**：用户态和 kTLS/splice relay 将 `BrokenPipe`、`ConnectionReset`、`ConnectionAborted`、`NotConnected` 识别为对端正常断连，不再输出 Connector `relay failed` WARN，也不把访问方主动终止记为隧道/成员失败；超时、TLS 和协议错误仍按失败处理。
- **验证**：见[验证记录](docs/experiments/2026-12-22-v0.19.2-panel-metrics-validation.md)。

## v0.19.1（2026-12-22）

v0.19.0 生产 mux 长连接活性热修。线协议、配置结构和默认值不变，兼容 v0.19.0 及旧端点。

- **mux 数据连接心跳**：两端每 15 秒发送带 8 字节递增序号的 `Ping`，5 秒内未收到匹配 `Ping ACK` 就关闭连接并累计 `intrax_mux_ping_timeout_total`；收到 ACK 只更新活性状态，不再回显 ACK。
- **连接池熔断与淘汰**：单次开流在首个超时或断连连接上立即停止，只淘汰该连接；连续两次失败后进入 30 秒熔断，期间请求直接回退逐流数据连接，冷却后仅放行一个新建连接探针。新建立连接优先服务当前请求，连接满载仍可切换其它 mux 连接。
- **观测**：新增 `intrax_mux_ping_timeout_total`、`intrax_mux_connections_evicted_total`，客户端 `/metrics` 与服务端 Prometheus 均可采集。
- **验证**：见[验证记录](docs/experiments/2026-12-22-v0.19.1-mux-liveness-validation.md)。

## v0.19.0（开发中，2026-12-22）

媒体数据面可靠性与出口可观测版本。线协议保持 v1.4，新增路由能力通过可选扩展协商，旧端保持原行为。

- **mux 调度重构**：控制帧进入独立高优先有界队列，DATA/FIN 按流排队并公平轮转，每流最多 256 个待发帧，底层单次写入不超过 32 KiB。窗口许可随帧入队，取消或重置时自动归还，writer 成功写出后才消耗额度。
- **打开超时与回退**：客户端等待 `OPEN_ACK` 的单次总预算为 2 秒，池内连接分享剩余时间。超时会清理 pending/stream 状态并发送 `RESET`，全部 mux 连接失败后由既有逐流 `DataOpen` 接管，不把单次 mux 超时直接记为成员不健康。
- **流路由能力**：新增 `EXT_FLOW_ROUTING=4` 与可选 `OpenFlow.transport_hint`。服务/隧道支持 `data_transport="auto|mux|direct"` 与 `traffic_class="standard|interactive|bulk"`，`auto` 下 Range、Upgrade 与 bulk 走直连，显式 bulk+mux 在连接数大于 1 时使用独立池。客户端与服务端旧版本忽略未知可选 TLV。
- **托管服务能力**：`ManagedService`、API、CLI、Services 页与客户端 Tunnels 页支持路由字段，托管服务新增 `upstream_pool="off|on"`，仅允许 HTTP/HTTPS 终结服务开启。Range/Upgrade 开启上游连接池时跳过旧连接复用，避免复用可能来自 mux 的上游连接。
- **数据面修复**：客户端注册期间收到 `OpenFlow` 时按序缓存，修复多条 UDP 隧道并发注册丢流。周期健康探针改为优雅半关闭，探针桥接任务不再直接 abort，避免 Connector 收到无 `close_notify` 的 EOF 并累计误报。共享令牌桶按未来可用时间串行预留并发请求，修复多路流同时取令牌时覆盖未来槽位、突破隧道 `egress_bps` 的问题；800KB/s 参考/600KB/s 限速实测由异常 1.16MB/s 恢复为约 601KB/s。
- **容量与观测**：新增可选 `[capacity].public_egress_bps`，System 页显示实测出口/入口、参考容量与利用率，80%/95% 给出提示。Services 页与 API 显示服务实测吞吐、`egress_bps` 上限、活跃流、请求数、响应字节与近 512 样本 TTFB p50/p95。Prometheus 增加 `intrax_http_response_duration_seconds` 直方图、`intrax_http_response_bytes_total`、mux queue depth、control frames、flow-control stalls 与 open timeout 指标。
- **验证结果**：macOS 本地 `fmt`、`clippy -D warnings`、635 passed / 4 ignored / 0 failed、`cargo deny check`、前端 25 files / 89 tests 与生产构建、Helm lint/template、`cargo dist plan --tag=v0.19.0`、`cargo dist generate --check` 通过；配置归档两次生成一致，SHA-256 `c200d215bc7687df837bcad6ff0ded80523074751367c6f0b86db16ef3a7e3f1`，`VERSION=0.19.0`。Linux x86_64 实机 `fmt`/`clippy`/`cargo test` 为 662 passed / 4 ignored / 0 failed，kTLS/splice 测试实际执行无 skip。Linux x86_64 与 ARM64 二进制 smoke、容量参考/限速、v0.18 三组合 TCP/HTTP/Range/模拟 K8s API/UDP 兼容、三种 mux 路径的 4MB/64MB Range 各 100 次和 30 分钟 1/8/32 路混合负载均通过；混合负载 9003/9003 API 为 200，P95 最高 8.979ms，Range 全为 206 且 SHA/Content-Range 无错，mux 0 打开超时/0 回退、队列清空。
- **发布前待完成**：24 小时纯周期健康探针仍在 ARM64 测试机运行；跨公网云主机↔K8s 生产拓扑、最终 SHA 跨平台 CI、`scripts/release-preflight.sh v0.19.0`、tag 与 Release 资产校验尚未执行。`data_mux` 默认值仍为 `off`，在长时门禁与生产验证全部通过前不改为 `auto`。

## v0.18.0（2026-12-21，已发布）

服务治理与自动发布版本，合并原拟 v0.18/v0.19/v0.20 范围；线协议保持 v1.4，新增能力默认关闭，既有配置行为保持兼容。

- **服务健康检查**：`services.json` 可选 HTTP/TCP 上游健康配置、手动检查与有界周期探测，结果绑定 service revision、Connector owner 与注册实例；Services 页和 Prometheus 分别展示配置回执、上游健康、HTTP 状态与耗时。
- **管理面身份与权限**：viewer/operator/admin、显式服务/客户端/域名/端口 scope、可撤销/到期的 API token、独立管理面 OIDC 与本地 IdP 登录、角色绑定编辑、CSRF/会话撤销及恢复凭据；范围身份只能访问自身可见服务与身份信息。
- **外部发布检查**：默认关闭的 `[service_publication]`、显式入口区域/地址/CA 和 service `publication.mode="external"`，校验配置回执、DNS 地址、TLS 链/域名与 HTTP 路由；支持既有通配解析、nginx 和外部证书管理器的只读复用。
- **托管业务 DNS**：A/AAAA/CNAME 的 Cloudflare、AliDNS、DNSPod 适配层；管理端本地授权固定 service/client/host/zone/target/TTL，默认只读预览，显式 `apply` 才创建。持久化所有权日志保存记录 ID、策略、代次与退避；写入前后复核服务版本、入口 TLS/HTTP、厂商精确回读和公网解析。支持对唯一且字段完全一致的既有记录进行全局 admin 预览/确认接管，不自动改写不一致记录。
- **受控清理与保留清单**：删除服务默认保留 DNS。显式 `allow_cleanup` 后，全局 admin 可确认删除仍与所有权快照一致的单条记录；目录变化、服务重建、手工修改或厂商替换 ID 会拒绝/撤销任务。支持重启恢复、随机抖动退避与厂商限流提示。关闭自动化时仍提供只读所有权清单。
- **域名切换准备与旧域名退场**：同一服务的不同主机可共存精确授权；`preprovision=true` 允许 admin 在切域前准备新 DNS，并让原生 ACME 提前覆盖新 SAN。切换后只有当前路由新域名发布 `ready`、旧域名无活动路由且替换授权有效时才可确认清理旧域名；服务离线、状态过期或目录变化会取消删除意图。
- **原生 ACME 集成**：`certificate="acme"` 仅用于显式授权的 managed HTTPS 终结服务，共享证书动态扩展当前路由和预创建主机；校验私钥配对、有效期、DNS SAN、安装失败回滚、证书指纹及热加载重试，不为重载失败重复下单，移除域名按正常续期缩容，不自动吊销。
- **备份恢复与维护工具**：`state-backup`/`state-restore` 保存服务目录、DNS 所有权和发布观测，不包含 token、证书、私钥、凭据或配置；恢复前验证全部结构和 SHA-256，保留所有权但把待删除意图降级为保留并要求重新确认。
- **Windows 测试修复**：UDP e2e 改用真实 UDP socket 绑定与端口选择，避免 Windows 保留端口范围导致 TCP 端口转 UDP bind 返回 `10013`；HTTP/3 CONNECT 拒绝用例兼容 Windows 下服务端先以 `NO_ERROR` 停止请求体发送方向的时序。
- **真实 DNS 与 ACME 验收**：AliDNS、Cloudflare、DNSPod 均通过隔离区真实业务记录生命周期、ACME staging DNS-01 签发、TXT 清理、续期与 TLS 热替换。真实测试修复了 AliDNS 受限 Key 查询接口、DNSPod TC3 时间戳与重复 Host 头、以及 DNSPod 记录缺失 `Locked` 字段的兼容问题。详见[AliDNS/staging](docs/experiments/2026-12-21-v0.18-live-alidns-staging-validation.md)、[Cloudflare/staging](docs/experiments/2026-12-21-v0.18-live-cloudflare-acme-validation.md)与[DNSPod/staging](docs/experiments/2026-12-21-v0.18-live-dnspod-validation.md)。
- **外部 OIDC 与 M4 联调**：独立 Dex v2.46.1 经公网 HTTPS 完成 Discovery、JWKS、授权码/PKCE、真实 subject 绑定、viewer/admin 角色、缺少 CSRF 拒绝、绑定变更后旧会话失效及退出；无本地 tunnels 的 Connector 完成受限 operator 创建、原生 ACME staging、托管 Cloudflare DNS、健康检查故障/恢复、token 撤销、删除与受控 DNS 清理。详见[外部 IdP](docs/experiments/2026-12-21-v0.18-live-external-idp-validation.md)与[M4 综合验收](docs/experiments/2026-12-21-v0.18-live-m4-validation.md)。
- **长时健康检查验收**：AArch64 上 128 项快速成功分别运行两个 30 分钟周期，两次均保持 128/128 healthy，P99 为 24.412/27.749 ms，相对 36.250 ms 基线未增加；x86_64 全超时运行 30 分钟，最终 128 项完整记录 `timeout`，停止耗时 3 ms 且未强制终止。两次成功场景各有少量业务请求达到 2 秒客户端超时（3/89,259、2/88,610），作为残余尾部延迟风险记录。详见[健康检查长时验收](docs/experiments/2026-12-21-v0.18-health-soak-validation.md)。
- **本地验证**：Rust 622 passed / 0 failed / 4 ignored（新增真实业务 DNS 生命周期测试默认 ignored），前端 88 tests；格式、Clippy、依赖审计、前端构建、dist plan/generate、配置归档确定性（本地归档 SHA-256 `fe377afe9fdd370b6067b9cba6aef24296b02cf35332d797564b6776b3e734ea`、`VERSION=0.18.0`）与 Helm lint/template 通过。
- **发布 CI 去重**：CI 改为只在最终 commit 冻结后由 `workflow_dispatch` 或 draft PR 转为 ready for review 触发一次；fast-forward 合入 `main` 保持同一 SHA，不再因 `main` push 重跑整套 11 个作业。发布 preflight 改为校验精确 HEAD SHA 已有一条完整成功 CI。
- **发布结果**：最终 SHA `6e004dc23f5b678565792eb17a40504fef27fccb` 只运行一次 `CI`（run `50909306924`，11/11 成功），`scripts/release-preflight.sh v0.18.0` 通过。tag `v0.18.0` 保持指向该 SHA，Release run `50912165258` 全绿、28 个资产、非草稿/非预发布；发布资产 `intrax-config-examples.tar.gz` 校验通过（SHA-256 `5577de404fe469f94f6b037e34a745c401e7061552ad105f8e8a537af1819a3f`，`VERSION=0.18.0`）。

## v0.17.1（2026-12-20）

v0.17.0 补丁：修复纯远程托管客户端（无本地静态 `[[tunnels]]`）配置解析失败，导致 Kubernetes Connector Pod CrashLoop 的问题（线协议仍 v1.4；默认值不变）：

- **客户端配置解析**：`crates/intrax-control/src/config_file.rs` 的 `ClientToml.tunnels` 增加 `#[serde(default)]`，允许配置省略 `[[tunnels]]` 或写 `tunnels = []`；本地静态隧道解析/写入与校验行为不变。新增单测 `parse_client_toml_allows_no_local_tunnels` 覆盖省略与显式空列表两种写法。
- **Helm Chart**：生成 `client.toml` 显式写入 `tunnels = []`（同时兼容 v0.17.0 客户端）；Chart `version`/`appVersion`、`values-production.yaml` 镜像标签与文档示例更新为 `0.17.1`。
- **文档**：`docs/usage.md` 补充远程托管客户端可省略 `[[tunnels]]`，以及 `client`/`service` CLI 离线语义与运行用户（避免 root 原子重写 `clients.json`/`services.json` 后服务端无法读取/热加载）说明；README/roadmap/验证记录同步。
- **发现与验证**：v0.17.0 发布后在 homelab K8s 部署 Connector Helm Chart（导入非 root 静态测试镜像到 `k8s-w6`）时发现 Pod 报 `missing field tunnels`；临时在 Secret 配置追加 `tunnels = []` 验证了 Connector 连接、`/readyz`、服务目录远程下发/删除与 ClusterIP `icu-api.default.svc.cluster.local:8080` 路由均正常。v0.17.1 重新构建镜像/升级并复验，详见 `docs/experiments/2026-12-20-v0.17.1-connector-empty-tunnels-validation.md`。

## v0.17.0（2026-12-20）

服务目录、远程客户端配置与 Kubernetes Connector（线协议仍 v1.4，新增可选能力扩展 `EXT_REMOTE_CONFIG`；所有既有配置默认值不变）：

- **服务目录**：新增 `intrax-control/src/services.rs`，在 `<server.toml 同目录>/services.json`（version=1，0600 原子写）维护 `ManagedService`（`id`/`name`/`client_id`/`tunnel_type`(仅 tcp/http/https)/`local_host`/`local_port`/`public_port`/`domain`/`tls_terminate`/`group`/`allow_cidrs`/`deny_cidrs`/`upstream_scheme`/`upstream_sni`/`upstream_ca_cert_path`/`proxy_protocol`）；复用 `TunnelSpec` 与 `TunnelAccessRule` 校验，`upstream_ca_cert_path` 限制在 `tls_cert_path` 所在证书目录内且可解析；同一 id/隧道键唯一，与静态 `[access.tunnels]` 同键的创建/更新返回 400；每次成功变更递增 `revision`，写盘失败不修改内存。
- **协议扩展（兼容旧端）**：新增 `EXT_REMOTE_CONFIG=3`、消息 `MTYPE_REMOTE_CONFIG=0x0101`（`revision` + ≤128 条 `service_id`/`TunnelSpec`）与 `MTYPE_REMOTE_CONFIG_RESULT=0x0102`（`revision`/`applied`/`rejected[{service_id,reason}]`）及 TLV codec/非法输入拒绝；仅当客户端与服务端能力交集包含该扩展时服务端在会话建立后下发当前配置，变更后推送给在线目标客户端，离线客户端重连重新同步；旧客户端/旧服务端不协商，静态隧道行为不变。
- **客户端应用**：初始注册期间暂存的 `RemoteConfig` 在本地隧道注册完成后统一应用；远程与本地 `client.toml` 隧道并存，本地/远程同键冲突、远程条目间冲突或非法条目计入 `rejected` 且保留本地隧道；其余按 diff 发送 `OpenTunnel`/`TunnelClosed`（未变更条目保持不中断流），不写回 `client.toml`；回报结果并把远程托管隧道在 `ClientState`/客户端面板标记 `managed`（Tunnels 页「服务端托管」、编辑/删除禁用，本地面板修改托管隧道被拒绝）。
- **服务端访问策略与结果**：`ServerCore::access_rule` 优先合并服务目录规则（访客 CIDR/上游 HTTPS/SNI/CA/`proxy_protocol`）；现有 mTLS/token/`allow_tunnels` 仍在 `OpenTunnel` 阶段生效；`RemoteConfigResult` 记录每客户端最近结果并审计 `service.config.result`。
- **面板 API/CLI/审计**：`GET/POST /api/v1/services`、`PUT/DELETE /api/v1/services/{id}`、`GET /api/v1/services/export`、`POST /api/v1/services/import`（Bearer 鉴权，viewer 只读/admin 可写；返回 `key`/`client_online`/`status`(offline/applied/pending/rejected)/`reject_reason`/`last_result`）；写操作审计 `service.create`/`service.update`/`service.delete`/`service.import`；新增 `intrax-server service list|get|add|update|remove|export|import` CLI（`--file` JSON 或关键参数，支持 `--config`/`--out`）。服务端启动时加载服务目录并注入 `ServerCore` 与 dashboard。
- **前端 Services 页**：服务端侧边栏新增 Services 页面（列表/客户端在线状态/类型入口/目标/ACL 与上游 TLS 摘要/应用状态与拒绝原因），支持新建/编辑/删除、复制连接摘要、导出/导入 JSON 与错误提示；admin 写、viewer 只读；中英文完整覆盖；客户端 Tunnels 页展示托管只读标记。
- **Kubernetes Connector**：新增 `packaging/docker/Dockerfile.client`（多阶段构建非 root UID 10001 客户端镜像，暴露 7600）与 `packaging/helm/intrax-connector/` Helm Chart（单个 clientId 单副本、Deployment `Recreate`、`/healthz`/`/readyz` 探针、非 root/只读根文件系统、可选 ClusterIP Service 与 ServiceMonitor Bearer 抓取、`existingSecret`/`clientToml` 兼容旧服务端、`rotation.enabled` 需 `certs.writable=true` 可写卷/可选 PVC、`values-production.yaml` 示例与 README）。
- **测试**：新增 core 远程配置 codec/上限测试、`ServiceCatalog` 校验/CRUD/原子写/权限/导入导出/冲突测试、握手能力协商测试、`v017_services_e2e`（远程 HTTP 服务初始下发、更新/ACL/上游切换、删除、重连重发与本地冲突拒绝）、dashboard services API/审计测试、前端 Services/ClientTunnels 托管测试；Helm lint/template 校验与生成 `client.toml` 核对。验证记录见 `docs/experiments/2026-12-20-v0.17-managed-services-validation.md`。
- **文档**：README、`docs/usage.md`（服务目录/远程配置/CLI/Kubernetes Connector/排障）、`docs/protocol.md`（扩展消息 TLV/能力位）、`docs/roadmap.md`、`SECURITY.md`、`packaging/README.md`、客户端示例与设计文档同步；线协议值保持 v1.4，`data_mux`/`[linux]`/`upstream_pool` 默认仍关闭。

## v0.16.2（2026-12-20）

v0.16.1 补丁：修复面板 `dashboard_token` 首屏无输入入口，以及 HTTP 隧道请求结束时客户端日志刷 `relay failed` WARN 的问题（线协议仍 v1.4；配置默认值不变）：

- **前端 token 引导**：将启动 bootstrap 抽到 `web/src/lib/bootstrap.ts`；`GET /api/v1/meta` 失败（如未带 token 返回 401）进入 unknown 状态时，`App` 直接显示 `dashboard_token` 输入表单（「保存并重试」），写入 `localStorage["intrax_token"]` 后重新执行 bootstrap，无需先进入 Settings；保留中英文提示，并新增 `web/src/App.test.tsx` 覆盖保存与带 Bearer 重试。
- **HTTP 隧道优雅关闭**：`crates/intrax-control/src/upstream.rs` 的 `BridgeTasks` 为 `UpstreamConn` 增加 graceful 模式；连接结束时先关闭 duplex 客户端侧，短暂等待桥接 reader/writer task 读到 EOF 并调用 `DataWrite::shutdown()` 发送 TLS `close_notify`（500ms 超时兜底 abort），避免服务端直接 drop 导致客户端 relay 收到 `unexpected EOF` 并刷 `WARN relay failed`；`ProbeIo` 保持立即 abort。新增 `graceful_bridge_drop_waits_for_writer_shutdown` 单测。
- **最近事件与轮询负载优化**：客户端 Overview 最近事件卡片改为固定最大高度内滚动、仅展示最新 10 条并对长消息做两行截断（hover 查看全文），避免长日志把页面无限拉高；`/api/v1/status` 内嵌事件由最近 100 条降为 20 条（完整日志继续走 `/api/v1/logs`），降低每秒轮询经隧道的响应体积；新增 `ClientOverview` 前端测试与 `snapshot_events_are_capped_for_status_polling` 单测。
- **兼容性与文档**：后端鉴权、角色、限速、配置字段与协议不变，既有 API 客户端无影响；README、usage 与故障排查补充首屏 token 输入说明；验证记录见 `docs/experiments/2026-12-20-v0.16.2-panel-token-and-http-close-validation.md`。
- **验证与发布**：本地 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked --no-fail-fast` **562 passed / 0 failed / 2 ignored**（2 ignored 为既有真实外部 DNS/RFC2136 验收）、`cargo deny check`、`cargo dist plan --tag=v0.16.2`/`generate --check`、配置归档确定性（本地 SHA-256 `446c26f74c29abd5bd3571af27a4dd5e96946019845782978200987524970a89`，`VERSION=0.16.2`）、前端 `npm run check`/`test`（22 files/71 tests）/`build` 均通过；分支 CI `50530000641`（`fix/dashboard-token-login`）与 `50532679496`（`fix/http-flow-close-notify`）均 11/11 全绿；合并 main（`f10f0a9`）后 main CI `50533368967` 首次 Windows 两处时序测试失败、`gh run rerun --failed` 后 11/11 全绿；`scripts/release-preflight.sh v0.16.2` 通过；tag `v0.16.2` → `f10f0a9d235c5a063332f9b2d8eea8f2de616483`；Release `50535000817` 全绿/28 资产、非草稿/非预发布，发布配置归档校验 OK（SHA-256 `dce64050ea1e60f4f9bfc6a6a624bc5882b9f12a0eda0c549403f6bbe25d1387`、`VERSION=0.16.2`）；已升级云主机与 PVE 二进制并恢复 `dashboard_token`，验证两端无 token 401/带 token 200 为 `0.16.2`、首屏 bundle 含 token 输入标记、8 次客户端面板请求后新增 WARN 为 0、客户端 status `connected`/8 隧道/0 事件、kubectl 9 节点与静态页 200 正常。
- **未改变/未执行**：线协议仍 v1.4；各配置默认值不变；M1 性能门禁/soak/默认值决策仍挂起。

## v0.16.1（2026-12-20）

v0.16.0 补丁：修复 TCP PROXY protocol 与 nginx 默认发送版本不兼容（线协议仍 v1.4；默认值不变）：

- **PROXY protocol v1 支持**：新增 v1 文本头解析（`PROXY TCP4|TCP6 <src> <dst> <sport> <dport>\r\n`、`PROXY UNKNOWN\r\n`，单行上限 108 字节，保留后续载荷字节）并与既有 v2 二进制头（PROXY IPv4/IPv6、LOCAL、TLV、1024 上限）统一入口 `read_proxy_header`。修复 v0.16.0 仅接受 v2、导致 nginx 开源版 `stream` 的 `proxy_protocol on`（默认发送 v1）全部被 `access.denied reason="proxy_protocol"` 拒绝的问题。
- **校验/测试**：新增 v1 IPv4/IPv6/UNKNOWN/载荷保留/畸形行/超长/截断单测，扩展 `v016_gateway_proxy_e2e` 覆盖同一 TCP 隧道 v1+v2+per-tunnel `proxy_protocol=false` 直连；`cargo test --workspace --locked --no-fail-fast` 重跑通过。
- **文档**：README、usage、SECURITY、protocol、packaging 示例与 nginx 说明更新为 PROXY protocol v1/v2（nginx 默认 v1）；新增 `docs/experiments/2026-12-20-v0.16.1-proxy-protocol-v1-validation.md`。
- **验证与发布**：本地 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked --no-fail-fast` **560 passed / 0 failed / 2 ignored**、`cargo deny check`、`cargo dist plan --tag=v0.16.1`/`generate --check`、配置归档确定性（本地 SHA-256 `123103ba8073eacaac2cca142226cbc0995d070447156ffb2532481d1ddf574f`，`VERSION=0.16.1`）、前端 `npm run check`/`test`（20 files/69 tests）/`build` 均通过；分支 CI `50524811806` 与 main CI `50525457032` **11/11 全绿**；`scripts/release-preflight.sh v0.16.1` 通过；tag `v0.16.1` → `f2759118e9443185486ea530793af3378e1930a4`；Release `50526643094` 全绿/28 资产，发布配置归档校验 OK（SHA-256 `27159d9259304fb1110338bab2b8a02d7ea093c7b470c52e960064f07798deda`）；已升级云主机与 PVE 二进制并验证 nginx PROXY v1 下 kubectl/Web/数据库与真实源 IP ACL。
- **未改变/未执行**：协议仍 v1.4；`[enrollment]`/`[rotation]`/`[http3]`/`data_mux`/`[linux]`/`upstream_pool` 默认值不变；M1 性能门禁/soak/默认值决策仍挂起。

## v0.16.0（2026-12-19）

v0.16 反向代理/网关后端适配（线协议保持 v1.4，无新帧/TLV/能力位；新增配置项默认保持旧行为）：

- **独立监听绑定**：服务端新增可选 `control_bind`/`http_bind`/`https_bind`/`tunnel_bind`，分别控制 mTLS 控制面、`http_port`（含 ACME HTTP-01 启动监听）、`https_port`（含 `[http3]` UDP）与 TCP/UDP 隧道 `public_port` 监听地址；`control_bind`/`http_bind`/`https_bind` 缺省沿用 `bind`，`tunnel_bind` 缺省保持 `0.0.0.0`；控制面监听支持 IPv4/IPv6 字面量解析；字段非空校验，变更需重启并在 reload warnings 中提示。
- **可信代理协议头**：`[access] trusted_proxies` 同时作为可信代理边界；仅直连对端命中该列表时接受 `X-Forwarded-Proto`（取最右侧合法 `http`/`https`，否则回退监听器协议）与合法 `X-Request-Id`（1..=128 个 `[A-Za-z0-9._:-]` 字符）。有效外部协议用于上游 `X-Forwarded-Proto`、OIDC 回调 `redirect_uri`、Cookie `Secure` 自动判断与 Inspector/审计 scheme；路由仍按监听器协议（`http_port` 匹配 `http:*`，`https_port` 匹配 `https:*`），`Alt-Svc` 仍只由真实 HTTPS 监听器注入。可信 `X-Request-Id` 用于上游/响应头、Inspector 与审计关联（Inspector 关闭时仍透传）；非可信来源伪造头继续被忽略/剥离。
- **TCP PROXY protocol v2**：新增 `[access] proxy_protocol = false`；开启时校验 `trusted_proxies` 非空，TCP 隧道仅接受来自可信代理且 5 秒内携带合法 PROXY v2 头（支持 PROXY IPv4/IPv6 TCP 与 LOCAL、跳过 TLV、单头上限 1024 字节）的连接，按提取的源 IP 执行 `[access.tunnels]` IP ACL，并记录 `access.denied` reason=`proxy_protocol` 指标/审计；非法/超时/非可信来源拒绝且不触达后端。UDP 不支持；v0.16 支持按 TCP 隧道规则 `[access.tunnels."tcp:<port>"] proxy_protocol = true|false` 覆盖全局（None 继承；仅 tcp 规则允许；任一为 true 需 `trusted_proxies` 非空），便于混用代理隧道与直连隧道。
- **配置样例与文档**：新增 `packaging/nginx/`（HTTP/HTTPS 反代与 stream/PROXY protocol 示例及说明）；同步更新 `packaging/server.toml.example`、`README.md`、`docs/usage.md`、`docs/protocol.md`、`SECURITY.md` 与 `packaging/README.md`；新增设计文档 `docs/superpowers/specs/2026-12-19-v0.16-gateway-proxy-support-design.md`。
- **测试与本地门禁**：新增 `access` 可信代理头单测、`proxy_protocol` 解析单测、配置/TOML 解析单测（含 per-tunnel 覆盖与 IPv6 控制面 bind）与 `v016_gateway_proxy_e2e`（可信代理头/Inspector scheme/请求 ID、非可信来源剥离、可信 `X-Forwarded-Proto=https` 驱动分享 Cookie Secure、TCP PROXY v2 源 IP ACL/非合法头拒绝计数与 per-tunnel `proxy_protocol=false` 直连豁免）；本地 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked --no-fail-fast` **558 passed / 0 failed / 2 ignored**（ignored 为既有真实外部 DNS/RFC2136 验收）、`cargo deny check`、`cargo dist plan --tag=v0.16.0`、`cargo dist generate --check` 通过；配置示例归档两次生成 SHA-256 一致 `af444cb02de1bd2d70710104669411d9d5e7d74f4fe1650b800bfde4d467a210`（`VERSION=0.16.0`）；前端 `npm run check`/`test`（20 files / 69 tests）/`build` 通过。
- **CI / 预检 / 发布**：分支提交 `cb53058` CI run `50504286837` 与最终分支提交 `8a15749` CI run `50507314269` 均 **11/11 全绿**；合并 `main`（fast-forward `8a15749`）后 main CI run `50508569459` **11/11 全绿**；`scripts/release-preflight.sh v0.16.0` 通过（本地归档 SHA-256 `af444cb02de1bd2d70710104669411d9d5e7d74f4fe1650b800bfde4d467a210`）；tag `v0.16.0` → `8a15749858bd2167cc4f03a0f946724e58abfbe8`；Release run `50509610283` 全绿、**28 资产**，GitHub Release 非草稿/非预发布，`intrax-config-examples.tar.gz` 发布包校验 OK（SHA-256 `bd02da79803869097d5c2471e76bd07954a0c2e42c547e694bf5f838df4a6f50`）、`VERSION=0.16.0`。
- **未改变/未执行**：协议保持 v1.4；既有默认值（`[enrollment]`/`[rotation]`/`[http3]` 关闭、`data_mux`/`[linux]`/`upstream_pool` 默认 `off`、`proxy_protocol=false`）不变；M1 完整性能门禁/soak/默认值决策继续挂起；未执行真实 nginx 二进制/公网多机验收；本地 demo 未在本轮更新。

## v0.15.2（2026-12-19）

v0.15 轮换可靠性与可观测性补强（协议仍 v1.4；默认值与配置结构不变）：

- **多服务端证书续期回退**：`intrax-client renew` 与 `[rotation]` 后台任务改为按 `[[servers]]` priority 顺序尝试所有已配置服务端，每个服务端使用自身 `token`（或顶层 token），`[rotation].server_name` 可选覆盖全部；主服务端续期失败自动尝试备用服务端，全部失败才返回错误（错误不含 token/私钥/CSR）；旧证书在成功前保持不动。
- **失败快速重试**：轮换失败保留旧文件后，下次检查最多等待 60 秒（`min(check_interval_secs, 60)`），成功后恢复配置检查周期；`[rotation]` SIGHUP/状态行为保持。
- **客户端轮换指标**：`/metrics` 与 OTLP 新增 `intrax_client_cert_rotation_enabled`、`_failed`、`_last_check_timestamp_seconds`、`_last_success_timestamp_seconds`、`_cert_not_after_timestamp_seconds`（OTLP `intrax.client.cert_rotation.*`），与面板 `rotation` 状态同源。
- **服务端 Enrollment 摘要与指标**：`/api/v1/system.enrollment` 新增 `cert_validity_days`/`token_default_ttl_secs`/`max_tokens`/`max_connections`，System Enrollment 卡片展示这些策略字段；Prometheus 新增 `intrax_enrollment_clients_with_cert` 与 `intrax_enrollment_clients_expiring_soon`。
- **测试**：新增多服务端 token 失效回退 E2E（自动轮换与手动 `renew` CLI）、客户端轮换 Prometheus/OTLP 指标单测、失败重试间隔单测、Enrollment 摘要策略字段与 gauge 断言；本地 Rust `cargo test --workspace --locked --no-fail-fast` **546 passed / 0 failed / 2 ignored**（ignored 为真实外部 DNS/RFC2136 验收），前端 **20 files / 69 tests**（`npm run check`/`test`/`build` 通过），fmt/clippy/deny/dist/配置归档确定性通过（归档 SHA-256 `69d1d0ccde4fd32e45b941ef2ceaaad41c8318cb667f8778a0c4abbfa81b0f4c`，`VERSION=0.15.2`）；分支 CI run `50490357364` 与 main CI run `50490977969` 均 **11/11 全绿**（含 Windows 与 `web e2e`）；`scripts/release-preflight.sh v0.15.2` 通过；tag `v0.15.2` → `eba35c3`；Release run `50492001019` **全绿**、**28 资产**、配置归档 `.sha256` 校验 OK（发布包 SHA-256 `aeee42c87642c7e11655e0d53085948f4d2b4d03b5cfcdd28b5c61cf8db01bf6`）、`VERSION=0.15.2`；本地 demo 已更新 v0.15.2 并验证轮换/Enrollment 指标与 System 策略字段。
- **未改变/未执行**：协议保持 v1.4；`[enrollment]`/`[rotation]` 默认关闭、`[http3]`/`data_mux`/`[linux]`/`upstream_pool` 默认不变；M1 完整性能门禁/30 分钟 soak/双源与默认值决策继续挂起；不做多边缘/外部 CA/HSM 等；真实外部 DNS/IdP/公网多机未执行。

## v0.15.1（2026-12-19）

v0.15 收口补强：Enrollment 连接层可观测/限速、算法与安全测试、客户端轮换面板可见性与 CLI/面板细节完善（协议仍 v1.4；`[enrollment]`/`[rotation]` 默认仍关闭，其余默认值不变）：

- **连接层安全与可观测**：Enrollment TLS 握手失败、ALPN 不匹配/缺失（含 rustls `NoApplicationProtocol` 归类）、损坏/超长帧、超时计入 `intrax_enroll_total{result="denied|error"}`、`client.enroll` 审计（`reason=alpn|tls_handshake|invalid_frame|timeout`）并按来源 IP 计失败限速（连接上限拒绝计入 `result="error"` 指标）；响应写出失败不重复计数；`internal` 错误对外统一返回 `internal enrollment error`（详细原因仅写日志/审计）；Prometheus 新增设计命名别名 `intrax_enroll_tokens_active`。
- **算法覆盖**：测试验证 ECDSA P-384、Ed25519 客户端 CSR 可签发并校验配对，Ed25519 CA 可通过 CA 签名者校验；静态 RSA-2048 CSR 返回 `UnsupportedKey` 拒绝。
- **客户端 CLI/配置校验**：`intrax-client enroll` 在联网/消费令牌前拒绝 `--enrollment-port 0`、`--control-port 0`，成功输出下一步操作提示（不打印 token/私钥）；`config validate --check-files` 的 `[rotation]` 告警显示实际剩余天数。
- **客户端面板轮换可见性**：`ClientState` 新增 `RotationStatus`（enabled/port/server_name/renew_before_days/check_interval_secs + last_check_at/last_success_at/last_error/last_cert_not_after）；SIGHUP 热更新配置；轮换任务记录检查/成功/失败（错误脱敏本地证书/私钥/CA 路径与 token）；客户端 `/api/v1/system` 返回 `rotation`；System 页新增「客户端证书自动轮换」卡片（中英文）；修复客户端 System 页误显示服务端 Enrollment 兼容空卡片（仅 server 角色渲染）。
- **面板与 i18n 细节**：Clients 凭据表证书到期列增加剩余天数；注册令牌表新增 `allow_tunnels`/`client_expires_at` 列与一次性令牌复制反馈（「令牌已复制」）；中英文词典同步（前端 **69 tests**）。
- **测试与本地门禁**：新增连接失败审计/指标/限速 E2E、generic internal 错误单测、RotationStatus/脱敏单测、客户端 dashboard 轮换状态 E2E 与前端 System 测试；本地 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked --no-fail-fast` **542 passed / 0 failed / 2 ignored**（ignored 为真实外部 DNS/RFC2136 验收）、`cargo deny check`、`cargo dist plan --tag=v0.15.1`/`generate --check`、配置归档确定性（`TAR=gtar scripts/package-config-examples.sh` 两次 SHA-256 一致 `355444c05aadf6637a565537cd38d2ccb4aa381fbdaa8d1a22d4429683748c4c`，`VERSION=0.15.1`）、前端 `npm run check`/`test`（20 files/69 tests）/`build` 均通过；分支 CI run `50484386536` 与 main CI run `50484972631` 均 **11/11 全绿**（含 Windows 与 `web e2e`）；`scripts/release-preflight.sh v0.15.1` 通过；tag `v0.15.1` → `724b40c`；Release run `50485925818` **全绿**、**28 资产**、配置归档 `.sha256` 校验 OK（发布包 SHA-256 `9e1a4443f3e691132bae80ed319edfa7597c3903066730006a2bb24cdf3e50fb`）、`VERSION=0.15.1`；本地 demo 已真实启用 enrollment 并验证自动轮换与面板 API（详见验证记录）。
- **未改变/未执行**：线协议保持 v1.4；`[enrollment]`/`[rotation]` 默认关闭，`[http3]`/`data_mux`/`[linux]`/`upstream_pool` 默认值不变；M1 完整性能门禁/30 分钟 soak/默认值决策继续挂起；不做外部 CA/HSM、管理员 OIDC/RBAC、远程配置、多边缘；真实外部 DNS/IdP/公网多机未执行；本地 Playwright 仍因浏览器缓存未跑（以 CI `web e2e` 为准）。

## v0.15.0（2026-12-19）

客户端零信任接入、一次性注册与证书自动轮换（协议仍 v1.4；`[enrollment] enabled=false`、`[rotation] enabled=false`，`[http3] enabled=false`、`data_mux`/`[linux]`/`upstream_pool` 默认仍 `off`）：

- **CA/CSR 与证书签发（M0）**：`intrax-io::cert` 新增 CA 私钥/证书配对与算法校验（已启用 Unix 权限位校验，`ca_key_path` 含组/其他位直接失败）、`ca.key` 加载与 `validate_ca_signer_pem/files`、CSR 解析/验签与按服务端规则重建的客户端证书签发（忽略 CSR DN/扩展，固定 `CN=client_id`、`IsCa::NoCa`、`KeyUsage=DigitalSignature`、`EKU=ClientAuth`、随机 16 字节序列号，仅接受 ECDSA P-256/P-384、Ed25519 客户端公钥）、TLS 1.3 only Enrollment 服务端/客户端配置（ALPN `intrax-enroll`，服务端可选客户端证书）；`gencert` 新增 `ca.key` 并把 `*.key`/`token.txt` 权限收紧为 0600，服务端证书 SAN 增加 `localhost`/`127.0.0.1`/`::1`。
- **配置与令牌存储（M1）**：新增 `[enrollment]`（默认关闭，`enabled=true` 强制 `auth.mode="registry"`、`registry_file` 非空、`port` 非 0 且不与 control/http/https/dashboard 冲突，要求 `token_file`/`ca_key_path` 且不得与 CA/注册表/审计/账本/share 路径重复；`cert_validity_days=90`、`token_default_ttl_secs=1800`、`max_tokens=1000`、`max_connections=64`、`handshake_timeout_secs=10`）与客户端 `[rotation]`（默认关闭，`renew_before_days=14`、`check_interval_secs=3600`；`enabled=true` 要求 `client_id` 与 `port`）；`enrollment.json` 0600 原子写，令牌格式 `enr_<12 hex id>_<43 char base64url secret>` 仅存 `SHA-256(salt || secret)`，支持 TTL/1..=10 次使用/撤销/容量清理；`intrax-server enroll create|list|revoke` CLI、`config validate --check-files` 校验 CA 私钥权限/配对与 `token_file` 位置/可写/格式；TOML 路径统一经 `toml_path_value` 转义。
- **Enrollment TLS 监听与首次注册（M2）**：独立 TLS 1.3 + ALPN `intrax-enroll` TCP 监听，单连接单请求/响应（4 字节大端长度 + JSON，请求 ≤16 KiB/响应 ≤32 KiB，总超时与并发连接信号量），来源 IP 60s/10 次失败限速封禁 60s；`mode=enroll` 拒绝携带客户端证书，校验一次性令牌后签发证书并写入 `clients.json`（含新每客户端 token 哈希/指纹/`cert_not_after`），成功消费令牌并 `AuthRegistry.reload()`；`--replace` 令牌替换已有客户端并触发旧会话踢除回调；`intrax-client enroll` CLI 本地生成 P-256 密钥/CSR、写入 `client.crt`/`client.key`/`client.token`（0600/0644，拒绝覆盖，目标预检查）、可选生成含 `[rotation]` 的 `client.toml`，支持 `--token`/`--token-file`/`INTRAX_ENROLL_TOKEN` 与服务端名称校验。
- **证书轮换与自动续期（M3）**：`mode=renew` 要求当前客户端证书 mTLS + 每客户端 token + 注册表当前指纹匹配（活跃/未撤销/未过期），重签后原子更新 `clients.json` 指纹与 `cert_not_after`；普通续期不踢活跃会话、旧证书无法新建控制连接；客户端 `intrax-client renew --config client.toml [--port]` 校验新证书/私钥配对并原子替换文件；`[rotation]` 后台任务启动即检查、到期前自动续期、更新 `ClientState` 证书状态/告警并调用 `ClientHandle::reconnect()`；SIGHUP 热更新 `[rotation]` 并唤醒任务；失败保留旧文件并 warning 重试。
- **可观测与面板（M4）**：`clients.json` 新增可选 `cert_not_after`（旧文件兼容）；服务端 API `GET/POST /api/v1/enrollment/tokens`、`POST /api/v1/enrollment/tokens/{id}/revoke`（viewer 只读 403/admin 写，未启用 501；列表不含明文 token/hash）、`/api/v1/system.enrollment` 摘要；Prometheus `intrax_enrollment_*`/`intrax_enroll_total`/`intrax_client_cert_rotations_total`、OTLP 同步指标；审计 `enrollment_token.create/revoke`、`client.enroll`、`client.cert_rotated`；前端 Clients 页新增「注册令牌」tab（创建一次性令牌/复制/撤销、viewer 只读、旧后端 501 提示）与凭据表证书到期徽标（正常/即将到期/已过期），System 页新增 Enrollment 卡片（旧后端兼容空态），Audit 页 action 过滤新增相关动作；中英文词典同步（前端 67 tests）。
- **文档与验证**：新增 `docs/experiments/2026-12-19-v0.15-client-enrollment-validation.md`，更新 `README.md`、`docs/usage.md`、`docs/roadmap.md`、`packaging/*.toml.example` 与 `packaging/README.md`、v0.15 设计状态。本地门禁：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked --no-fail-fast` **537 passed / 0 failed / 2 ignored**、`cargo deny check`、`cargo dist plan --tag=v0.15.0`/`generate --check`、配置归档确定性（`TAR=gtar scripts/package-config-examples.sh` 两次 SHA-256 一致 `e7a0b5f82263e36577f2020c81acc48bd2337801cb6d936d637d2e1318c7992b`，`VERSION=0.15.0`）、前端 `npm run check`/`test`（20 files/67 tests）/`build` 均通过；分支 CI run `50479083177` 与 main CI run `50479827689` 均 **11/11 全绿**（含 Windows 测试与 `web e2e`）；`scripts/release-preflight.sh v0.15.0` 通过；tag `v0.15.0` → `522c532`；Release run `50480583249` 全绿、**28 资产**、配置归档 `.sha256` 校验 OK、`VERSION=0.15.0`；本地 demo 已更新 v0.15.0。
- **未改变/未执行**：线协议保持 v1.4；`data_mux`、`[linux] ktls/zero_copy`、`[http3]`、`upstream_pool` 默认值不变；M1 完整性能门禁/30 分钟 soak/双机链路与默认值决策继续挂起；不做外部 CA/HSM、管理员 OIDC/RBAC、远程配置、多边缘、QUIC/HTTP3 enrollment；不执行真实长时性能/公网多机验收。

## v0.14.0（2026-12-19）

前端面板多语言支持与简体中文界面（协议仍 v1.4；配置结构/默认值不变，`[http3] enabled=false`、`data_mux`/`[linux]`/`upstream_pool` 默认仍 `off`）：

- **轻量 i18n 层（无新增前端依赖）**：新增 `web/src/i18n/messages.ts`（`zh-CN` / `en` 词典，键与占位符强类型对齐）与 `web/src/i18n/index.ts`（`translate` 插值、`useI18n`、Zustand store、`initI18n`、语言检测与持久化）；不手写 shadcn 组件，语言菜单使用现有 `DropdownMenu`。
- **语言检测与切换**：优先读取 `localStorage["intrax_locale"]`，否则按 `navigator.languages`（`zh*` → `zh-CN`、`en*` → `en`，其余回退 `en`）；`index.html` 首屏脚本同步 `<html lang>` 避免闪烁，`initI18n()` 在启动时应用并同步语言。Header 新增语言按钮（简体中文 / English），切换即时重渲染并写入本地存储，同时更新 `document.documentElement.lang`。
- **全量界面覆盖**：服务端面板（Overview / Tunnels / Clients / Shares / Inspector / Traffic / Limits / Audit / System / Settings）与客户端面板（Overview / Tunnels / Logs / System / Settings）的导航、标题、表单标签/占位符、表格表头、状态徽章、空态、Toast/Alert、按钮、无障碍 aria/title 与图表文案全部本地化；公共组件（站点 Header、Sidebar、ConnBar、DataTable、ErrorState/ErrorBoundary、图表、版本偏差徽章、System 卡片）同步迁移。技术标识（配置键/API 字段名、`action`/`outcome` 等枚举值、CSV 列名与导出文件名）保持机器可读不变。
- **测试与文档**：新增 `i18n.test.tsx` 与 `locale-switcher.test.tsx`，覆盖词典键/占位符一致性、插值、浏览器/stored 检测、持久化与 `<html lang>` 同步、响应式切换及 Header 语言菜单；既有前端测试默认固定 `zh-CN` 并更新本地化断言（前端 **60 tests**）；Playwright 配置固定 `locale=zh-CN`。设计见 `docs/superpowers/specs/2026-12-19-v0.14-frontend-i18n-design.md`，验证记录见 `docs/experiments/2026-12-19-v0.14-frontend-i18n-validation.md`。
- **验证与发布**：本地 Rust workspace **515 passed / 0 failed / 2 ignored**、fmt/clippy/deny/dist plan+generate/配置归档确定性通过；分支 CI `50465910534` 与 main CI `50466575620` 均 **11/11 全绿**（含 Windows 与 `web e2e`）；`scripts/release-preflight.sh v0.14.0` 通过；tag `v0.14.0` → `63c3f86`；Release run `50467416801` 全绿、**28 资产**，配置归档 `.sha256` 校验 OK、`VERSION=0.14.0`。本地 Playwright E2E 因本机 Chromium 缓存版本不匹配未运行（CI `web e2e` 通过）。
- **未改变/未执行**：Rust 业务代码、线协议 v1.4 与所有配置默认值不变；M1 完整性能门禁/30 分钟 soak/双机链路与默认值决策继续挂起；真实 DNS 服务商/RFC2136/BIND/Windows DNS、真实外部 IdP 验收仍未执行。

## v0.13.2（2026-12-19）

v0.13.x 补丁完善（协议仍 v1.4；配置结构/默认值不变，`[http3] enabled=false`、`data_mux`/`[linux]`/`upstream_pool` 默认仍 `off`）：

- **HTTP/3 优雅关闭末包交付修复**：在途请求全部完成（或收到对端关闭）后，先等待最多 500ms（`H3_CLOSE_FLUSH_GRACE`）再发送 QUIC `CONNECTION_CLOSE`；超时强制中止在途请求时仍立即关闭。修复 quinn `Connection::close` 立即关闭可能丢弃已入队但未交付客户端的末段响应（客户端偶发 `Remote(ApplicationClose(0x0))` 而收不到响应）。
- **HTTP/3 请求头数量边界对齐**：`parse_h3_request` 允许 99 个请求头 + 综合 Host（共 100 段），第 100 个请求头返回 431，与 HTTP/2 上限一致（修正此前少 1 个头的边界偏差）。
- **Alt-Svc 注入补齐**：HTTP/2 WebSocket（RFC 8441 Extended CONNECT）200 响应经 `h2_ws_response_headers` 同样应用 `apply_alt_svc_header`（尊重已有 `Alt-Svc`、`remove_response_headers` 与 `set_response_headers`），并新增 `alt_svc_injection_respects_existing_remove_and_policy` 单测覆盖 h2 响应头与 h1 `rewrite_response_head`。
- **测试与验证**：
  - 新增 `h3_graceful_shutdown_completes_inflight_request` e2e：请求已转发到慢后端（400ms）时触发 shutdown，验证在途响应 200/body 完整送达后关闭、监听停止且 `active_streams` 归零；
  - 新增 `h3_oidc_full_login_callback_session_spoof_and_logout` e2e + `tests/support/mock_idp.rs`（EdDSA JWT/PKCE/Discovery/JWKS/Token）：h3 上完整 OIDC 重定向、登录、回调 302+Cookie、会话访问、伪造身份头剥离、state 重放 400、登出、Inspector 脱敏；
  - 新增 `parse_h3_accepts_99_headers_and_rejects_100` 单测；
  - **ARM64 Debian 13 实机 VM 验证**：同步源码与 `web/dist`（含 `.intrax-inputs`）后执行 fmt/clippy/workspace tests 通过（**542 passed，0 failed，2 ignored**；含 VM 内核 kTLS/io_uring 平台测试；详见 v0.13.2 验证记录）。
- **未改变/未执行**：M1 完整性能矩阵/30 分钟 soak/默认值决策继续挂起；真实 DNS 服务商、真实 RFC2136/BIND/Windows DNS 验收未执行；本地 `curl` 无 HTTP/3 支持，`curl --http3` 不适用。

## v0.13.1（2026-12-19）

v0.13.0 发布后的补丁完善（协议仍 v1.4；配置默认值不变，`[http3] enabled=false`、`data_mux`/`[linux]`/`upstream_pool` 默认仍 `off`）：

- **ACME RFC 2136 provider 补强**：
  - `present`/`cleanup` 在任何网络发送前校验记录名位于 `[acme.dns] zone` 之下，越界返回明确错误（如 `rfc2136 record ... is outside configured zone ...`）。
  - UDP UPDATE 请求 ID 改为系统随机 16 位（`ring::rand::SystemRandom`，0 重试/失败退化递增），避免并发请求响应错配。
  - 新增与 mock ACME CA 的完整签发 e2e（`tests/v0121_acme_rfc2136_e2e.rs`，跨平台）：通配符+根域首次签发、`acme.dns_present`/`acme.dns_cleanup` 审计、`intrax_acme_dns_operations_total{provider="rfc2136",result="ok"} 4`、present 精确 Delete+Add 与 cleanup 精确 Delete（6 次 UPDATE 事件）、共享 zone 文件清理为空、mock ACME ES256 验签/CSR SAN 校验通过；注入 RCODE REFUSED 验证错误映射且不产生证书/不残留记录。
  - 独立 mock UDP RFC2136/TSIG 服务器（`tests/support/mock_rfc2136.rs`，独立解析/验签/签名）作为 e2e 对端；新增越界记录、TC 截断、缺失/错误环境变量（不泄漏值）与 missing env 诊断单测。
- **告警 webhook 签名测试**：新增 2 次 500 后成功的重试 mock 测试，逐次独立重算 `sha256=HMAC-SHA256(secret, "{ts}.{body}")` 并确认请求体一致。
- **HTTP/3 取消清理**：新增 h3 访客在流式请求中途 reset（`H3_REQUEST_CANCELLED`）e2e，验证在途流 `active_streams` 归零、上游转发中止且同一 QUIC/h3 连接后续普通请求仍成功。
- **验证记录**：`docs/experiments/2026-12-19-v0.13.1-http3-ops-completion-validation.md`；`curl 8.14.1` 本地未编译 HTTP/3（`curl -V` 无 HTTP3 协议/特性），`curl --http3` 不适用，h3 由 `h3` 测试客户端与 `intrax-bench` 覆盖。
- **未改变/未执行**：线协议、配置文件结构、默认值不变；M1 完整性能矩阵/30 分钟 soak/默认值决策继续挂起；真实 DNS 服务商、真实 RFC2136/BIND/Windows DNS 验收仍按用户决定未执行（`#[ignore]` 保留）。

## v0.13.0（2026-12-19）

HTTP/3 访客终结、ACME RFC 2136 DNS-01 与告警 webhook 签名（协议仍为 v1.4；新能力默认安全关闭）：

- **HTTP/3 终结（M0–M4）**：
  - 新增依赖 `h3 = "=0.0.9"`、`h3-quinn = "=0.0.12"`（复用 workspace `quinn 0.11`/`rustls 0.23`，无重复主版本）。
  - 共享访客流转发抽象（`http_visitor.rs`）：h2 与 h3 复用请求体/trailers/响应/错误映射/上游 h1（含 TLS/连接池）与 h2（含 gRPC）转发，h2 行为与既有测试保持；h3 仅支持普通 HTTP 请求（`CONNECT` 405、Extended CONNECT `:protocol` 501；不支持 h3 上游/h3 WebSocket/0-RTT/datagram/WebTransport）。
  - 新增 `[http3]` 配置：`enabled`（默认 false；启用需 `https_port` 且 `port == https_port`）、`port`(443)、`max_concurrent_streams`(128, 1..=1024)、`max_connections`(1024, 1..=65535)、`idle_timeout_secs`(30, 5..=300)、`advertise_alt_svc`(true)；请求头大小复用 `[http2] max_header_list_size`；`[http3]` 其他字段需重启。
  - QUIC 监听（`Server::bind_http3`/`run_with_shutdown` 绑定 UDP，失败使启动失败）：TLS 1.3 only + ALPN `h3`，证书复用 HTTPS 有效终结证书（ACME 同源）；连接上限信号量 + `Incoming::refuse`、握手/HTTP3 初始化超时 10s、空闲超时、优雅关闭（GOAWAY 后等待在途请求至多 5s 再关闭）；`ReloadableHttp3Config` + `TlsReload.http3` 接入 ACME/面板/SIGHUP 证书热替换（新连接用新证书、旧连接保持，构建失败保留旧配置）。
  - `Alt-Svc: h3=":<port>"; ma=86400` 仅监听成功且 `advertise_alt_svc=true` 时注入 HTTPS h1/h2 响应（含策略/Share/OIDC 本地响应）；已有 Alt-Svc 不覆盖，尊重 `remove_response_headers` 的 `alt-svc`；plain HTTP/h2c 与 h3 自身响应不追加；关闭时逐字节保持旧行为。
  - 指标与 API：Prometheus `intrax_http3_enabled`、`intrax_http3_connections_active`、`intrax_http3_connections_total{result="accepted|closed|rejected|handshake_failed"}`、`intrax_http3_streams_active`（请求计数复用 `intrax_http_requests_total`）；OTLP `intrax.http3.enabled`/`connections_active`/`connections_total`/`streams_active`；`/api/v1/system.http3` 与 System 页面「HTTP/3」状态卡片（shadcn Card/Badge，旧后端兼容）；Inspector `protocol="h3"`。
  - `intrax-bench`：`target --proto h3`（QUIC TLS1.3 + h3，GET 确定性负载/POST 回显校验）与 `load --workload h3`（连接复用 + `--streams-per-conn` 并发流、延迟/校验/JSON 输出）；`bench-run.py`/`bench-linux-fastpath-matrix.py` 支持 `h3` 工作负载（服务端自动写入 `[http3]`）。
- **ACME DNS-01 `rfc2136` provider（M5）**：
  - `[acme] dns_provider="rfc2136"` + 必填 `[acme.dns] zone` + `[acme.dns.rfc2136] server`（host[:port]，缺省 53，仅 UDP）、`tsig_key_name`、`tsig_algorithm`（hmac-sha1/hmac-sha256 默认/hmac-sha512）、`tsig_secret_env`（环境变量名为 base64 密钥，不落配置/日志）、`ttl`(60, 1..=86400)；`[acme.dns.rfc2136]` 与其他 provider 组合校验报错。
  - RFC 2136 UDP UPDATE（present：精确删除同名同值 TXT + 新增 TXT；cleanup：精确删除 TXT）与 RFC 8945 TSIG 请求签名/响应 MAC/时间窗口（fudge 300s）/RCODE 校验；UDP 超时/网络错误最多重试 3 次并受 `dns_timeout_secs` 总时长约束，TC 截断按错误处理（不回落 TCP），RCODE/TSIG 失败不重试；`missing_env_vars`/`config validate --check-files` 报告缺失密钥变量名；状态/指标/审计/cleanup 告警沿用既有路径。无新依赖（`ring` HMAC）。真实 BIND/Windows DNS 验收未执行（本地 mock UDP RFC 2136/TSIG 测试与固定 golden 向量覆盖）。
- **告警 webhook HMAC 签名（M6）**：
  - `[alerts] webhook_secret_env`（可选环境变量名，校验合法性）；配置后启动时读取密钥，缺失/空值启动失败并指出变量名，`--check-files` 输出 warning；未配置时行为与请求不变。
  - 投递/重试追加 `X-Intrax-Timestamp: <unix_seconds>` 与 `X-Intrax-Signature: sha256=<hex(HMAC-SHA256(secret, "{timestamp}.{raw_body}"))>`（每次重试重新生成时间戳/签名），密钥不写日志/审计/配置/状态 API。
- **配置、文档与前端**：`packaging/server.toml.example` 增加 `[http3]`/`[acme.dns.rfc2136]`/`webhook_secret_env`；`README.md`、`docs/usage.md`（HTTP/3 使用与排查、rfc2136、签名验证示例、故障排查）、`docs/roadmap.md`、`docs/protocol.md`（仍 v1.4 注记）同步；System 页新增 HTTP/3 卡片，`web/src/lib/api.ts` 同步 `Http3Status`。
- **验证与未执行项（如实记录）**：详见 `docs/experiments/2026-12-19-v0.13-http3-ops-validation.md`。默认 `[http3] enabled=false`、`data_mux`、`[linux] ktls/zero_copy`、`upstream_pool` 默认值保持 `off`；M1 完整性能门禁矩阵/30 分钟 soak/默认值决策继续挂起；真实 DNS 服务商与真实 RFC2136/BIND/Windows DNS 验收未执行；ARM64 kTLS/splice 对照未执行。

## v0.12.0（2026-12-19）

HTTP 数据面补全、ACME DNS-01 与可观测扩展（协议仍为 v1.4；新增能力默认安全关闭）：

- **上游 TLS 与本地拨号（M4.1）**：
  - `[access.tunnels]` 新增 `upstream_scheme`（`http` 默认 / `https`）、`upstream_sni`、`upstream_ca_cert_path`（PEM 信任根，缺省内置根证书，无跳过校验开关）；`upstream_scheme="https"` 时服务端在隧道 flow 上完成上游 TLS 握手（HTTP/1.1 与 h2 上游），ALPN 随 `upstream_http2`（`true` 仅 `h2`、`false` 仅 `http/1.1`），不匹配返回 502 并计 `intrax_http_upstream_alpn_mismatch_total{tunnel,protocol="h2"}`。
  - 客户端新增 `local_dial_timeout_secs`（1..=60，默认 10）；本地拨号失败/超时后对新服务端（`HelloResponse.server_version >= 0.12.0`）直接发送 `FlowClosed` 通知，服务端无需等待数据连接；协议保持 v1.4（无新增 TLV/能力位，旧客户端/服务端兼容）。`config validate --check-files` 校验上游 CA 文件。
- **LB 可观测性与探测补强（M2）**：
  - `[lb] health_success_threshold`（1..=10，默认 1）抑制探测抖动；`[lb.tunnels]` 新增 `health_http_version`（auto/http1/h2）/`health_scheme`（http/https，复用上游 TLS 与 CA）/`health_host`/`health_method`（GET/HEAD）/`health_grpc_service`（gRPC `grpc.health.v1.Health/Check`，期望 200 + `grpc-status: 0`）。
  - 新增探测延迟直方图 `intrax_lb_probe_duration_seconds{tunnel,le}` 与成员 `last_probe_latency_ms`；OTLP 新增 5 个 `intrax.lb.*` 指标（members/members_healthy/health_checks_total/selections_total/health_transitions_total）；健康转换环形事件（200 条）经 `GET /api/v1/lb/events?limit=1..=200` 暴露；`[alerts] lb_transitions`（默认 true）/`lb_min_interval_secs`（默认 60）触发 `lb.member_unhealthy`/`lb.member_recovered`/`lb.no_healthy_member` 告警（独立限频窗口与 dedupe）；面板 Tunnels 成员 Sheet 展示探测延迟与最近健康转换。
- **ACME DNS-01 内置 DNS Provider（M3）**：
  - 新增 `[acme] dns_provider`（`hook` 默认 / `cloudflare` / `alidns` / `dnspod`）、`dns_timeout_secs`（1..=300，默认 30）与 `[acme.dns] zone`（内置 provider 托管区，缺省逐级推断）；内置 provider 仅支持 `dns-01`，凭据仅从环境变量读取（`INTRAX_CF_API_TOKEN`；`INTRAX_ALICLOUD_ACCESS_KEY_ID`+`INTRAX_ALICLOUD_ACCESS_KEY_SECRET`；`INTRAX_TENCENTCLOUD_SECRET_ID`+`INTRAX_TENCENTCLOUD_SECRET_KEY`），HMAC-SHA1 / TC3-HMAC-SHA256 签名、统一出站 HTTP（有限重试含 `Retry-After`）、缺环境变量清晰报错；`check-files` 警告缺失环境变量。
  - `dns_apply` 记录 `intrax_acme_dns_operations_total{provider,result}`、审计 `acme.dns_present`/`acme.dns_cleanup`、cleanup 失败告警 `acme.dns_cleanup_failed`；`/api/v1/system.acme` 状态新增 `dns_provider`。新增进程内 mock ACME CA（RFC 8555 + 真实 ES256 JWS 验签 + UDP DNS 应答器 + CSR SAN 核对）与 7 个 DNS-01 全流程 e2e：通配符首次签发/热替换、短有效期续期、present 失败保留旧证书并 cleanup 已 present 挑战、present 超时 kill、TXT 不匹配（订单 invalid + 问题类型）、传播等待、JWS 验签拒绝可读错误。`#[ignore]` 真实服务商验收测试存在但本次未执行（无凭据）。
- **上游连接复用池（M4.2）**：
  - 新增 `[upstream_pool]`（`max_idle_per_tunnel`=8 / `max_conns_per_tunnel`=64 / `max_streams_per_conn`=100 / `idle_timeout_secs`=60 / `max_lifetime_secs`=600 / `drain_timeout_secs`=5）与按隧道 `[access.tunnels] upstream_pool = "off"|"on"`（默认 off）：h2 上游单连接多路复用（并发流取配置与上游 SETTINGS 较小值）；HTTP/1.1 上游 keep-alive 独占借出且仅完整响应、上游未要求关闭且无残留字节时归还；达到上限最多等待 `drain_timeout_secs` 后开溢出连接；连接级错误立即淘汰且只计一次成员被动失败；幂等请求在复用连接写请求头失败时新连接重试一次；101/Upgrade 不归还；成员移除/会话断开/访问规则热更新排空连接。池化连接占用客户端 flow 名额并沿用统一计量。
  - 观测：Inspector 事件 `upstream_reused`；Prometheus `intrax_http_upstream_pool_connections{tunnel,state}`、`intrax_http_upstream_reuse_total{tunnel,reused}`；前端 Inspector 详情展示。
- **h2 WebSocket（RFC 8441，M4.3）**：
  - `[http2] enable_connect_protocol`（默认 false，广告 `SETTINGS_ENABLE_CONNECT_PROTOCOL`）与 `websocket_idle_timeout_secs`（10..=86400，默认 3600）；`:method=CONNECT` + `:protocol=websocket` 按 GET 评估访问策略，校验 `:authority`/`:path`/`sec-websocket-key`（base64 16 字节）/`sec-websocket-version: 13`，禁止 `content-length`/连接相关头；其他 `:protocol` 501，未开启 405。
  - 转换矩阵：h2 访客 → HTTP/1.1 上游（合成 Upgrade 并转发访客 key，101→h2 200；按 RFC 8441 响应不包含 `Sec-WebSocket-Accept`）；h2 访客 → h2 上游（要求上游广告 Extended CONNECT，否则 502 明确原因）；HTTP/1.1 访客 → h2 上游（翻译为 Extended CONNECT，101 的 `Sec-WebSocket-Accept` 按访客 key 计算）。回传上游选定 `sec-websocket-protocol`/`sec-websocket-extensions`；空闲超时关闭；连接不进入连接池。
  - 指标 `intrax_websocket_streams_active`、`intrax_websocket_streams_total{tunnel,visitor,h2_upstream,result}`；Inspector 记录 `upgrade=websocket`、h2 访客 `method=CONNECT`。
- **CONNECT 隧道（固定目标，M4.4）**：
  - `[http2] enable_connect_tunnel`（默认 false）与 `[access.tunnels."tcp:<port>"] connect_hosts`（精确或 `*.` 通配，小写，空拒绝）：无 `:protocol` 的 h2 CONNECT 与 HTTP/1.1 CONNECT 按 `:authority=host[:port]`（缺省 443）映射到已注册 `tcp:<port>` 隧道；非正向代理，不解析/拨号任意地址。
  - 访问控制按该隧道规则评估 CIDR、每访客限速（429 + `Retry-After`）与 Basic Auth（`Proxy-Authorization` 或 `Authorization`，401 + `Proxy-Authenticate`）；`require_share`/`require_oidc` 返回 403；错误码 400/401/403/404/405/429/502/503。h2 返回 200 / HTTP/1.1 返回 `200 Connection Established` 后原始字节转发，半关闭映射为写侧 shutdown/END_STREAM，h2 同一连接支持并发 CONNECT 流；按 TCP 隧道 flow 计量并写 `connect.open` 审计（tunnel/authority/host/port/visitor_ip）。
- **配置、文档与前端**：`packaging/server.toml.example`、`README.md`、`docs/usage.md`、`docs/roadmap.md` 同步新配置/行为/限制；Inspector 前端类型与详情新增 `upstream_reused`/`upgrade`；协议参考注明线协议仍 v1.4（上述均为 HTTP 层/服务端本地能力，无 wire 变更）。
- **验证与未执行项（如实记录）**：
  - 本地通过：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`（**476 passed，0 failed，1 ignored** —— 仅 `dns_provider::tests::live_provider_acceptance`，需真实服务商凭据）、前端 `npm run check`/`test`（18 文件 52 tests）/`build`。
  - **未执行/挂起**：按用户 2026-12-19 指示，M1 完整 §4.4 性能门禁矩阵、30 分钟混合 soak、双机链路与默认值决策挂起未跑（仅保留 §7.0 并发建流前后对比实测记录于 `docs/experiments/2026-12-19-v0.12-perf-gate.md`）；`upstream_pool`/`data_mux`/`[linux] ktls/zero_copy` 默认值均保持 `off`（未做第二次默认值决策）；真实 DNS 服务商验收未执行（无凭据）；Pebble 冒烟（可选）未执行；ARM64 kTLS/splice 对照未执行（UTM Debian 13 内核 6.12.122 `online_rekey=false` 无法测在线换钥/splice 对比，仅执行 ARM64 全量 cargo 门禁）；HTTP/3 按决定延后至 v0.13.0。
  - 详细验证记录见 `docs/experiments/2026-12-19-v0.12-perf-gate-dataplane-validation.md`。

## v0.11.3（2026-12-19）

- **修复（客户端，行为变更）**：客户端收到 `OpenFlow` 后改为**先完成本地目标拨号、再打开数据流**（拨号在独立任务中执行，不阻塞控制循环；本地拨号超时 10 秒）。此前数据流先于本地拨号打开，服务端“数据流已打开”并不代表本地服务可达：TCP 主动健康探测在数据流打开后 150ms 内无数据即判健康，后端拒绝连接或不可达时仍可能被判为健康（Windows 上连接被拒约需 2 秒才返回，必现；Linux/macOS 上“不可达/拨号挂起”同样误判）。修复后探测在三个平台均能正确摘除宕机成员。
- **兼容**：线协议保持 v1.4，无需同时升级服务端。拨号失败或超时时客户端仍会打开数据连接并立即关闭（以 EOF 通知服务端），旧版服务端行为与此前一致；新版服务端配旧版客户端时探测语义不变（需升级客户端才生效）。本地拨号超过 10 秒（含 DNS 解析卡住）的 flow 现在会失败，而不是无限等待。
- **测试**：修复 Windows 上其余的跨平台用例：`intrax-core` 的 `config::tests::v011_defaults_and_feature_validation` 硬编码 `/usr/local/bin/hook` 作为 `dns_hook`（`Path::is_absolute()` 在 Windows 上为 false）；守卫测试新增一条规则，`dns_hook` 直接写 `"/...` 字面量即失败。CI 的 `cargo test` 改为 `--no-fail-fast`，一次暴露全部失败用例（本次 Windows 全套 45 个测试二进制 414 项仅剩该 1 条）。新增 `local_dial_failure_closes_visitor_flow`（拨号被拒 → 访客 flow 以 EOF 结束）与 `tcp_probe_marks_unreachable_backend_unhealthy`（后端不可达 → 主动探测判定不健康；修复前失败）。v0.11.2 的 CI 与 Release 均因该 Windows 失败未通过，`v0.11.2` Release 未发布。不移动 `v0.11.0`/`v0.11.1`/`v0.11.2` tag。

## v0.11.2（2026-12-19）

- **修复**：`config_file` v0.11 DNS-01 配置解析单测在 Windows 上使用 `/usr/local/bin/hook`，被 `Path::is_absolute()` 判定为非绝对路径；测试按平台生成 TOML 转义后的绝对 `dns_hook` 路径（仅测试修复，产品代码不变）。不移动 `v0.11.0`/`v0.11.1` tag。

## v0.11.1（2026-12-19）

- **修复**：Windows CI 上 `intrax-client/intrax-server config validate` 单元测试夹具在 TOML 基本字符串中直接写入反斜杠路径导致解析失败；改用转义后的 TOML 路径（仅测试修复，产品行为不变）。
- CI 其余平台与 v0.11.0 Release 构建继续验证；不移动 `v0.11.0` tag。

## v0.11.0（2026-12-18）

HTTP/2/gRPC 终结、隧道分组高可用、ACME DNS-01 与实时观测自动化（协议升级 v1.4，兼容 v1.3）：

- **HTTP/2/gRPC 终结（M1）**：新增 `[http2]` 配置（TLS ALPN `h2`+`http/1.1` 默认开启，`enable_h2c` 默认关闭、`max_concurrent_streams`/`max_header_list_size`/`upstream_handshake_timeout_secs`）；h2 流逐请求复用路由/策略/Share/OIDC/Header 改写/Inspector/流量计数与准入，默认翻译 HTTP/1.1 上游（chunked/CL/trailers/HEAD/204/101 映射）；按隧道 `[access.tunnels] upstream_http2=true` 走 h2c 上游支持 gRPC 双向流/trailers（`application/grpc` 且未开启返回 502）；不实现 HTTP/3/h2 WebSocket/CONNECT/上游 TLS h2。
- **隧道分组与健康检查（M2）**：协议 v1.4 新增 `EXT_TUNNEL_GROUP` 能力位、`SPEC_GROUP` TLV（`TunnelSpec.group`）与 `ERR_TUNNEL_GROUP=15`；同键多客户端 `group` 成员注册/冲突/满员/离开生命周期，TCP 分组需显式 `public_port`、UDP 拒绝；`[lb] strategy=round_robin|least_connections`、被动失败阈值/冷却/half-open 单试探、可选主动 TCP 建流与 HTTP(S) health_path 探测（绕过策略/配额/账本/Inspector）；全不健康 fail-closed（HTTP 503/TCP 关闭，限频审计 `lb.no_healthy_member`）；成员加入/离开/健康状态审计、Prometheus `intrax_lb_*` 指标与 `/api/v1/tunnels` 成员健康快照；面板 Tunnels 页 group 徽标/健康摘要/成员 Sheet、ClientTunnels group 输入；v1.3 客户端/服务端非分组兼容且分组 fail-closed。
- **ACME DNS-01（M3）**：`[acme] challenge="dns-01"` + 本地 `dns_hook` 可执行（固定 argv `present|cleanup <dns_name> <txt_value>` 与 `INTRAX_ACME_*` 环境变量、无 shell、单次超时 kill、传播等待、cleanup 兜底）、通配符域校验（仅 dns-01、无 http_port 要求）；状态快照新增 `challenge`/`dns_hook_configured`。
- **Inspector/追踪/导出/CLI（M4）**：Inspector 完成后事件广播 SSE `GET /api/v1/inspector/stream`（过滤、Last-Event-ID 续传/resync、15s keepalive、并发上限 32、lagged 不阻塞热路径）；`GET /api/v1/inspector/export?format=csv|jsonl` 服务端导出；`[telemetry] trace_context=off|propagate|generate` 自实现 W3C traceparent/tracestate 校验与上游注入、Inspector `trace_id` 与 OTel span 关联；`intrax-server/client config validate --config ... [--check-files]`；前端 Inspector 实时流开关/trace_id 过滤/详情/服务端导出、System ACME challenge 展示。
- **协议/兼容**：协议当前版本 v1.4（v1.3 及更早客户端协商降级，非分组功能行为不变）；`data_mux` 与 `[linux] ktls/zero_copy` 默认仍为 `off`；`[http2] enable_h2c`、`upstream_http2`、`[lb] health_interval_secs`、`trace_context` 默认安全关闭/off；`[http2] enabled` 默认 true 仅影响 HTTPS ALPN 协商且自动回退 http/1.1。
- **验证**：本地 fmt/clippy/test（411 项）、cargo-deny、cargo-dist plan/generate、前端 check/test/build、配置示例归档确定性；PVE x86_64 与 ARM64 Debian 13 全量 fmt/clippy/workspace tests 通过；详见 `docs/experiments/2026-12-18-v0.11-http2-tunnel-groups-validation.md`。

## v0.10.0（2026-12-18）

身份感知访客认证与完整 HTTP/1.1 终结代理（协议仍为 v1.3，默认安全关闭 OIDC；HTTP 终结行为升级）：

- **完整 HTTP/1.1 终结代理（HTTP/HTTPS 终结路径，行为升级）**：
  - 访客连接支持 HTTP/1.1 keep-alive 多请求复用（HTTP/1.0 需 `Connection: keep-alive`，空闲 60s 关闭）；每个请求重新执行路由、IP CIDR、方法白名单、每访客请求限速、Basic Auth、分享会话/兑换、OIDC 会话与准入配额检查，并生成独立 16 hex `X-Request-Id`、Inspector 事件与计数；`Connection: close`、不可复用响应或 Upgrade 后关闭连接。
  - 每个上游请求使用独立 flow 并发送 `Connection: close`（移除 `Keep-Alive`/`Proxy-Connection`），剥离访客伪造的 `X-Forwarded-For`/`X-Real-IP`/`X-Forwarded-Proto`/`X-Request-Id` 后注入可信值与上游改写头；上游响应剥离逐跳头并注入本次 `X-Request-Id` 与 `Connection: keep-alive|close`，Inspector 记录最终响应头。
  - 严格请求/响应头解析（16 KiB / 100 Header 上限；拒绝 `Content-Length`+`Transfer-Encoding`、冲突的 `Content-Length`、obs-fold/非法 Header/缺失或重复 Host 等 → 400；不支持的 HTTP 版本 505；非 `100-continue` Expect 417；非 chunked Transfer-Encoding 501）；流式转发 `Content-Length` 与 `chunked` 请求/响应体（chunk extension/trailers、HEAD/1xx/204/304 无 body），`Expect: 100-continue` 由代理回 100 并剥离上游 `Expect`；`101 Switching Protocols`（WebSocket 等）在策略放行后双向原始字节透传（支持 half-close）；建流/上游失败/响应分帧错误返回 502 或关闭连接并记录 Inspector error。
  - HTTP/HTTPS 终结统一走用户态逐请求代理（不再进入 splice 快路径）；TCP/UDP 与 HTTPS 透传路径不变；既有 mTLS/协议 v1.3/客户端兼容不变。
- **路径前缀/通配符路由与 Header/响应策略**：
  - HTTP/HTTPS 隧道 `domain` 支持路径前缀（`app.example.com/docs`，最长前缀优先、段边界匹配、区分大小写、禁止 `..`/query/fragment/反斜杠/控制字符）与通配符（`*.example.com`，匹配子域不匹配裸域、最长后缀优先）；精确 host 优先于通配符，精确 host 已存在但路径不匹配时不回退通配符；HTTP 与 HTTPS 路由按端口/隧道类型隔离；同 host 下 `tls_terminate` 必须一致，HTTPS 透传禁止路径前缀。旧服务端不会匹配带 `/` 或 `*.` 的 Host（失败关闭）。
  - `[access.tunnels]` 新增 `set_request_headers`/`remove_request_headers`/`set_response_headers`/`remove_response_headers`：大小写不敏感去重、禁止逐跳/帧界定/转发敏感头、值 ≤4096 可打印 ASCII、每类 ≤64 项；应用顺序与同名替换；非法/非 HTTP 键/透传隧道在配置或注册时拒绝（reload 后既有透传隧道命中 fail-closed）。
  - 保留命名空间（分享/OIDC）相对隧道路径前缀执行：`/docs` 隧道为 `/docs/.well-known/intrax/{share,oidc}/...`，分享链接自动含前缀；`require_share` 支持根精确 host 与路径前缀隧道（通配符拒绝，链接需具体主机）；`require_oidc` 支持根精确、路径前缀与通配符隧道；`next`/分享 `path_prefix` 必须位于隧道前缀内，Inspector 带前缀保留路径同样脱敏。
- **访客 OIDC/SSO 认证（`[oidc]`，默认关闭；`require_oidc` 按隧道启用）**：
  - 配置 `enabled`/`issuer_url`/`client_id`/`client_secret_env`/`scopes`/`allowed_emails`/`allowed_domains`/`allowed_groups`/`groups_claim`/`session_ttl_secs`/`max_sessions`/`cookie_secure`；`[share]` 新增 `public_http_port`/`public_https_port` 把非默认公开端口写入分享链接；启用时校验 issuer（HTTPS，`http://` 仅 loopback 测试）、scopes 含 `openid`、env 名/白名单/TTL/会话上限；`require_oidc` 需 `oidc.enabled=true`。
  - 保留端点 `/.well-known/intrax/oidc/{login,callback,logout}`：Discovery/JWKS 缓存（1h，未知 kid 刷新一次）、Authorization Code + PKCE(S256)、一次性 state/nonce（内存有界 TTL 300s）、可选 client secret Basic 认证（仅环境变量读取）、ID Token 验签（ring 实现 RS256/RS384/RS512、ES256/ES384、EdDSA；拒绝 none/HS*）与 iss/aud/exp/nbf/nonce/sub 校验、邮箱/域名/组白名单（多白名单 AND、组声明支持点路径）。
  - 成功创建内存有界会话（`max_sessions`、`session_ttl_secs`）并下发 `intrax_oidc` Cookie（HttpOnly/SameSite=Lax/Secure 策略）；失败通用响应 + 按 IP 限速（20 次/60s 封禁 60s）；回调错误/撤销/过期/重放处理；id_token/code/state/client secret 不进入日志/审计/Inspector，OIDC/分享保留路径统一脱敏。
  - 已认证请求向上游注入 `X-Intrax-Oidc-Subject`/`X-Intrax-Oidc-Email`/`X-Intrax-Oidc-Groups` 可信身份头：始终剥离访客伪造的 `X-Intrax-Oidc-*`，Header 策略禁止设置/移除这些头，仅注入可打印 ASCII 非空值。
  - 状态/可观测：`/api/v1/system.oidc` 快照与 System 页「访客 OIDC/SSO」卡片；Prometheus `intrax_oidc_enabled`/`intrax_oidc_sessions_active`/`intrax_oidc_logins_total{result}` 与 OTLP `intrax.oidc.*`；审计 `oidc.login`/`oidc.logout`/`oidc.metadata_error`（失败告警）；Inspector 新增 `oidc_redirect`/`deny_oidc` 决策。
- **前端面板**：
  - Inspector 页新增精确 status code 过滤、当前过滤结果 JSON/CSV 导出与 OIDC 决策项；System 页新增 OIDC 状态卡片（issuer/client/白名单计数/sessions/TTL/cookie_secure）；客户端 Tunnels 表单提示路径前缀与通配符域名语法；`api.ts` 同步 `OidcStatus`/`SystemInfo.oidc`。
- **文档与配置**：`server.toml.example`/`client.toml.example`、`README.md`、`docs/usage.md` 同步 `[oidc]`、Header 策略、路径/通配符路由、完整 HTTP/1.1 代理语义与限制；新增设计与验证记录。
- **验证与已知限制**：本地门禁（fmt/clippy `-D warnings`/workspace tests/deny/前端 check/test/build/dist plan+generate/配置归档确定性）、PVE x86_64 与 ARM64 复验记录见 `docs/experiments/2026-12-18-v0.10-oidc-http-proxy-validation.md`。不包含 HTTP/2/gRPC 终结与上游连接复用、隧道分组负载均衡/健康检查、客户端 enrollment/证书轮换、管理员 OIDC/RBAC、分享 passcode/二维码、Inspector 正文捕获/重放、ACME DNS-01；OIDC 仅支持单 IdP、无 refresh token/end_session、会话仅内存；分享不支持通配符隧道（链接需具体主机，路径前缀隧道已支持）；非标准端口需显式配置 `[share] public_http_port/public_https_port`；OIDC 身份头仅注入可打印 ASCII 值；`data_mux` 与 `[linux] ktls/zero_copy` 默认仍为 `off`，完整 §7.2 门禁、ACME 外部真实签发、GPG Secrets 等既有未完成项不变。

## v0.9.0（2026-12-18）

访客安全分享、访问策略升级与 HTTP 请求观测（竞品调研后的访问/可观测增强）：

- **HTTP 访问策略 v2（可选，默认行为兼容）**：
  - `[access.tunnels]` 新增 `allow_methods`（大写 HTTP method 白名单，405 + `Allow`）、`rate_limit_rps`/`rate_limit_burst`（按 tunnel+访客 IP 的请求令牌桶，429 + `Retry-After`，有界桶表）、`require_share`（要求有效分享会话）；仅 HTTP/HTTPS 终结生效，非 HTTP 键/HTTPS 透传配置在注册/校验时拒绝。
  - 新增 `[access] trusted_proxies` 可信反向代理/CDN CIDR：仅对来自可信代理的 HTTP/HTTPS 终结请求解析 `X-Forwarded-For`（从右向左跳过可信代理取首个非可信地址，失败回退对端 IP）作为有效访客 IP，统一用于 IP ACL、请求限速、分享兑换限速/审计、Inspector `client_ip` 与上游 `X-Forwarded-For`/`X-Real-IP` 注入；直连访客 XFF 仍被剥离，HTTPS 透传仍按对端 IP 处理。
  - 统一检查顺序：ACME challenge → 路由 → IP CIDR → 方法白名单 → 请求限速 → Basic Auth → Share 会话/兑换 → 准入/配额；拒绝写 `access.denied` 审计与 `intrax_http_requests_total{tunnel,status_class}`/`intrax_http_rate_limited_total{tunnel}` 指标。
  - 启用 Inspector 或新 HTTP 策略/分享要求时，对上游请求改写 `Connection: close` 确保逐请求鉴权/限速/采集语义准确，并跳过 Linux splice 快路径（走用户态 relay）；未启用时保持旧行为。
- **临时分享链接与访客会话（`[share]`，默认关闭）**：
  - 新增 `ShareService`：`shares.json` 0600 原子写/mtime 热加载（损坏保留旧表并审计/告警）、32 字节 CSPRNG token 仅存 SHA-256、TTL/`max_uses`/撤销、内存有界访客会话、兑换失败按 IP 限速。
  - 访客访问 `/.well-known/intrax/share/<token>`（支持安全相对 `?next=`）兑换 `HttpOnly; SameSite=Lax` 会话 Cookie（`cookie_secure = auto|always|never`）并 302 跳转；过期/撤销/达上限统一 410，跨隧道隔离，撤销/过期即时失效；`max_uses` 只限制兑换次数（已发放会话有效到过期/撤销）。
  - 分享链接支持可选 `path_prefix`（CLI `--path-prefix`、API/面板字段）：限定会话只能访问该路径前缀（`/docs` 边界匹配，不匹配 `/docs2`），未提供 `next` 时默认跳转前缀，`next` 超出前缀返回 400 且不消耗次数，越界请求返回 401 但不销毁会话。
  - CLI：`intrax-server share --config server.toml create --tunnel ... --ttl ... [--max-uses N] [--label TEXT] | list | revoke <id>`；管理 API：`GET|POST /api/v1/shares`、`POST /api/v1/shares/{id}/revoke`（admin 写，viewer 403，未启用 501）；审计 `share.create`/`share.revoke`/`share.redeem`（不含 token）；指标 `intrax_share_enabled`、`intrax_share_redemptions_total{result}`、`intrax_share_sessions_active`。
- **HTTP 请求观测 Inspector（`[inspector]`，默认关闭）**：
  - 有界内存环形缓冲（`max_events` 10..=5000，满淘汰最旧计数）记录 HTTP/HTTPS 终结请求元数据（方法/host/path/状态码/延迟/字节/decision/客户端 IP/request_id/可选脱敏 Header），不落盘、不捕获正文；默认 `strip_query=true`、`capture_headers=false`；Header 捕获受 4 KiB/事件与截断限制，授权/Cookie/API key/token/secret/password 等强制 `[REDACTED]`；分享兑换路径 token 脱敏。
  - 启用时生成 16 hex `X-Request-Id` 覆盖/注入上游并回注响应（拒绝响应也带），`flow.relay` span 附带 `request_id` 属性；observer 包装响应读取解析状态/Header 且强制 HTTP/HTTPS 终结流走用户态观察路径（不改变未启用时的快路径）；HTTPS 透传不采集。
  - API：`GET /api/v1/inspector/events`（过滤/分页，limit 1..=500）与 `DELETE /api/v1/inspector/events`（admin 清空并写 `inspector.clear` 审计）；`/api/v1/system.inspector` 快照与 System 页「请求观测 Inspector」卡片；Prometheus `intrax_inspector_enabled/stored_events/events_evicted_total`、`intrax_http_requests_total/rate_limited_total`；OTLP 同步导出 `intrax.inspector.*`/`intrax.http.*`/`intrax.share.*` 指标。
- **前端面板（v0.9）**：
  - 服务端角色新增 **Shares** 页（官方 shadcn Sheet 创建表单一次性展示链接并复制、列表、TTL/次数/状态、admin 撤销、viewer 只读、未启用/旧后端降级）与 **Inspector** 页（事件表、tunnel/method/status_class/decision/search 过滤、2s 自动刷新可暂停、详情 Sheet 展示脱敏 Header、admin 清空、viewer 只读、禁用/旧后端降级）；System 页新增 Inspector 状态卡片；导航/路由按角色隐藏客户端不需要的页面。
- **配置与兼容性**：
  - 新增 `[share]`/`[inspector]` server 配置表与 `packaging/server.toml.example` 注释；旧配置无需修改；`[share]`/`[inspector]` 变更需重启（reload warnings 明确提示）。
  - 协议仍为 v1.3，无 wire 变更；客户端无需升级即可与 v0.9 服务端互通。
- **验证与已知限制**：本地门禁（fmt/clippy/clippy `-D warnings`/workspace tests/deny/前端 check/test/build）、PVE x86_64 与 ARM64 复验、配置归档确定性与验证记录见 `docs/experiments/2026-12-18-v0.9-access-inspector-validation.md`。Inspector 仅支持 HTTP/1.x 与 HTTP/HTTPS 终结（HTTPS 透传不采集），不捕获正文/不提供重放；启用 HTTP 策略/分享/Inspector 时 HTTP 终结使用 `Connection: close` 单请求语义并绕过 Linux splice 快路径（性能折衷）；分享会话仅存内存（重启后需重新兑换）；`data_mux` 与 `[linux] ktls/zero_copy` 默认仍为 `off`，完整 §7.2 门禁、ACME 外部真实签发等既有未完成项不变。

## v0.8.0（2026-12-18）

生产可用性收口、ACME 自动证书与可观测增强：

- **ACME HTTP-01 自动证书（默认关闭）**：
  - 新增 `[acme]` 配置（`enabled`/`domains`/`email`/`directory_url`/`storage_dir`/`renew_before_days`/`check_interval_secs`/`timeout_secs`）与严格校验；启用要求同时配置 `http_port`（HTTP-01 挑战）与 `https_port`（HTTPS 终结）；单次 ACME 操作受 `timeout_secs` 限制，避免 ACME 服务端停滞阻塞启动/续期。
  - ACME 证书专用于 HTTPS 访客终结，自动解析为 `<storage_dir>/cert.pem`/`key.pem`（0600 原子写），不覆盖控制面 mTLS/QUIC 内部 CA 证书；账号凭据 `account.json`（0600）记录 directory 并拒绝不匹配目录静默复用。
  - 首次无有效证书时启动阶段临时绑定 `http_port` 完成签发（失败则启动失败并报错）；已有证书时后台到期前自动续期，成功后调用 runtime 热替换 HTTPS 终结证书，失败保留旧证书并指数退避重试。
  - HTTP 路由优先响应 `GET /.well-known/acme-challenge/<token>`（不进隧道路由/ACL/流计数）；审计 `acme.issued`/`acme.renewed`/`acme.failed`/`acme.reload_failed`、告警与 Prometheus `intrax_acme_*` 指标；`/api/v1/system.acme` 与 System 页「ACME 自动证书」卡片展示状态，证书列表 kind=`acme`。
  - 面板 admin 可通过 System 页「立即检查/续期」按钮或 `POST /api/v1/acme/renew` 请求后台续期任务立即执行一次强制签发（审计 `acme.renew_requested`，viewer 403）；状态快照补充 `check_interval_secs`/`timeout_secs`/`eab_enabled`，System 卡片展示检查间隔、超时与 EAB 标记。
  - 新增 External Account Binding 支持：`[acme] eab_kid` + `eab_hmac_env`（成对校验，HMAC 密钥从环境变量读取并支持 base64url/标准 base64 解码，新账号创建携带 `externalAccountBinding`，已有账号无需保留密钥），兼容 ZeroSSL/Google Trust Services 等 ACME 服务商。
  - 使用 `instant-acme` 0.8（ring 后端）并增加本地 mock ACME HTTPS 集成测试，覆盖账号/下单/HTTP-01/ready/finalize/下载、EAB 绑定、挑战阶段超时错误与 token 清理、0600 落盘与账号目录校验。
- **可选 OpenTelemetry OTLP/HTTP JSON 导出（默认关闭）**：
  - 新增 server/client `[telemetry]` 配置（`enabled`/`otlp_endpoint`/`service_name`/`headers_env`/`interval_secs`/`timeout_secs`）；默认关闭，保留 Prometheus 为主指标通道；配置变更需重启。可选 `headers_env` 从环境变量读取 OTLP 附加 HTTP 头（`key=value,key2=value2`，值支持 `%XX` 编码），避免把 collector 凭据写入配置文件。
  - 轻量 exporter 向 `<otlp_endpoint>/v1/metrics` 与 `/v1/traces` 周期导出主机/进程、运行态、mux/fastpath、tunnel/client、ACME 指标，以及 session/flow.relay/mux.connection/config.reload/acme.issue/failover spans（带 `request.id` 等脱敏属性）；有界队列丢弃计数，不阻塞热路径。
  - 优雅退出时尽力 flush 队列中待导出的 span（受 `timeout_secs` 单次限制），避免最后一次间隔内的 span 丢失；`/api/v1/system.telemetry` 增加 `headers_env`/`headers_configured`（不暴露 header 值）并在 System 卡片展示自定义头配置状态。
  - `/api/v1/system.telemetry`、`/metrics`（`intrax_telemetry_*`）与 System 页「OpenTelemetry 导出」卡片展示导出状态；补齐客户端 OpenFlow 生命周期流级计数（mux/legacy/UDP），面板 active/total flows 收敛。
- **mux 观测与健壮性**：
  - 服务端 e2e 增加未知/非本会话 pending 流须在 `OpenAck` 前 `RESET` 的用例；io mux 增加小窗口多流并发压力测试；core fuzz 增加 `MuxFrame`/`MuxStreamDecoder` 分片往返、畸形输入不 panic 与超长 payload 拒绝测试。
- **公开仓库发布工程与文档**：
  - 恢复 `dist-workspace.toml` `github-attestations = true` 并重新生成 `.github/workflows/release.yml`（公开仓库平台构建生成 artifact attestation）；新增 `.github/dependabot.yml`（cargo/npm/github-actions 周更分组 PR）。
  - 新增 `SECURITY.md`、`CONTRIBUTING.md`；README/docs/packaging 配置示例同步 `[acme]`/`[telemetry]`、GPG Secrets 配置与 attestation 校验说明；设计文档 `docs/superpowers/specs/2026-12-18-v0.8-production-acme-design.md`。
- **验证与已知限制**：本地/PVE x86_64/ARM64 的门禁与性能测量记录见 `docs/experiments/2026-12-18-v0.8-production-acme-validation.md`。`data_mux` 与 `[linux] ktls/zero_copy` 默认仍为 `off`（完整 §7.2 矩阵/30 分钟 soak 与 ARM online_rekey 对照仍未全部完成）；ACME 首版仅支持 HTTP-01（不支持 TLS-ALPN-01/DNS-01/通配符），要求 `http_port`/`https_port` 且首次签发需能绑定 `http_port`，EAB 仅在新账号创建时使用；Telemetry 为 OTLP HTTP JSON 轻量实现，配置变更需重启、队列满会丢弃 span，退出 flush 为单批 best-effort。

## v0.7.1（2026-12-18）

v0.7.0 的前向补丁版本：

- **修复**：客户端面板 `/tunnels` 页（`ClientTunnels.tsx`）缺少 `useAppStore` 导入，导致页面加载时报 `useAppStore is not defined`；补充 viewer 只读与管理员渲染回归测试。
- **维护**：包含 v0.7.0 后 `main` 上的依赖升级（`argon2 0.6`、`base64 0.23`、`sysinfo 0.38` 与前端依赖更新）、Windows 测试 TOML 路径转义修复与文档维护。
- 默认值与兼容性不变：`data_mux` 与 `[linux] ktls/zero_copy` 默认仍为 `off`；完整 §7.2 性能门禁仍未完成。

## v0.7.0（2026-12-18）

高速多路复用、零信任多租户与完整热轮换：

- **协议 v1.3 与 TCP 数据面多路复用（默认 `data_mux = "off"`）**：
  - `PROTO_MINOR=3`、`Capabilities.extensions` `EXT_DATA_MUX`、`HelloResponse` tag 8 `mux_token`；独立 ALPN=`intrax-mux` mTLS 连接承载逻辑流（帧头 10 字节，Open/Data/WindowUpdate/Fin/Reset/Goaway/Ping）。
  - 多路复用引擎：每流 256 KiB / 连接 4 MiB 窗口流控、半关闭、重置、有界流表与增量解码；服务端按 session/token 校验绑定并路由 pending stream_id，超出连接/流上限拒绝。
  - 客户端持久 mux 连接池（懒创建最多 `data_mux_connections`，轮询/失败替换），会话结束关闭释放；任一方关闭/能力不满足/mux 打开失败自动回退 v1.2 逐流连接；QUIC 不参与 mux。
  - 指标与展示：服务端 `intrax_mux_connections_active/total`、`intrax_mux_streams_total`、`intrax_mux_auth_failures_total`；客户端 `intrax_mux_enabled/connections_active/streams_total/fallbacks_total`；System 页面 mux 配置/计数卡片、ClientOverview 状态行。
- **零信任认证与访问控制**：
  - `[auth] mode = "legacy|registry"` + `registry_file`（`clients.json`，0600 原子写）：每客户端 token 加盐 SHA-256、启用/过期/吊销检查、证书指纹绑定/首次 TOFU、失败统一 AuthFailed(code 1) 并审计细分原因；mtime 热加载，吊销/禁用/过期踢在线会话；legacy identity 规则叠加生效。
  - `allow_tunnels` 隧道注册 ACL（tunnel_type/public_ports/domain_suffix，空不限）；拒绝返回 code 14、审计 `tunnel.reject` reason=acl 与 `intrax_tunnel_rejects_total{reason="acl"}`。
  - 访客 `[access.tunnels."<id>"]`：IPv4/IPv6 CIDR allow/deny（TCP/UDP/HTTP/HTTPS 全入口，deny 优先）、HTTP/HTTPS 终结 Basic Auth（argon2id/bcrypt，401 + `WWW-Authenticate`，透传 HTTPS 限制文档化）；审计 `access.denied` 与 `intrax_access_denied_total{tunnel,reason}`。
  - CLI：`intrax-server client add|list|revoke|rotate-token|bind-cert`（支持 `--config`/`--registry`、`--fingerprint`、`--expires`、`--allow`；token 仅显示一次并写审计）；面板 admin API `GET/POST /api/v1/clients` 与 revoke/rotate-token/bind-cert、Clients 页「客户端凭据」tab（viewer 写操作 403；新建/轮换 token 仅显示一次）。
- **客户端多服务端故障转移与回切**：
  - `[[servers]]` 列表（name/addr/port/priority/可选 transport/token，与 legacy `server_addr`/`server_port` 互斥）；按 priority 顺序尝试，连续失败阈值 `failover_after_failures` 切换下一服务端，退避封顶 `failover_backoff_max_secs`。
  - `failback = "auto|manual"`：auto 在会话稳定后后台轻量探测更高优先级 server，探测成功才回切；manual 仅失败切换；`/api/v1/status` 与 `/api/v1/system` 返回 `servers`/`failover`/`failover_history`，`intrax_client_failover_total{from,to,reason}`；客户端面板服务端表格与 admin 手动切换 `POST /api/v1/switch-server`。
- **完整热轮换**：
  - QUIC 证书通过 `quinn::Endpoint::set_server_config` 热替换（新连接生效、旧连接保持）；服务端 reload/SIGHUP 扩展热更新 `[access]`、注册表内容、`ledger_flush_secs`，并保持 v0.6 证书/HTTPS/CA/TLS/identity/tokens/limits/alerts 热更新与失败保留旧态；绑定/端口/auth 模式/registry_file/data_mux*/审计轮转/linux 等需重启字段显式 warning。
  - 客户端 SIGHUP 热更新证书/token、多服务端列表、failover/failback 与 `data_mux*` 后重连生效。
- **性能门禁与发布签名**：
  - 基准脚本支持 `--mux off|auto`、采集 `/api/v1/system` mux 计数、校验 fastpath/mux 实际生效并在回退时标记 `inconclusive`（避免旧内核静默回退误比较）；矩阵聚合请求速率/CPU/request/fd 等。
  - 新增 `scripts/bench-compare.py` 回归阈值比较（shortconn p50/p99/fd/CPU 与吞吐/CPU/GiB）、`.github/workflows/bench.yml` 手动/nightly 缩减矩阵（含 mux）与基线 artifact 对比、`scripts/bench-full-gate.sh` 完整 §7.2 门禁编排。
  - 新增 `.github/workflows/release-sign.yml`：配置 `GPG_PRIVATE_KEY` 时为 `sha256.sum` 生成 `sha256.sum.asc`（可选公钥附件）；未配置时显式告警跳过、不声称已签名。
- **mux 性能优化、协议校验与取消修复**：服务端 `OPEN_ACK` 延后到 pending/owner 校验通过后发送（非法/伪造 OPEN 直接 `RESET`）；DATA 帧分块零拷贝接收队列、WINDOW_UPDATE 合并、writer `encode_into` 批量写帧与 64 KiB relay 缓冲；缩减基准中 PVE download c32 1051→1986 MiB/s、upload c32 1111→2031 MiB/s（约为 userspace 的 55–79%），shortconn 保持约 5–8x 请求速率提升；修复 MuxRead/MuxWrite 未正常 FIN 丢弃未主动 RESET、relay 单侧出错未取消反向、RESET 丢弃未读数据未归还连接级接收窗口，以及 DATA 接收窗口 load/store 与读任务 fetch_add 竞态丢额度导致的长期压测窗口耗尽（128 并发 60s download 复测 1713.8 MiB/s、0 errors、全程 fd 146/146 稳定；180s 复测 1706.6 MiB/s、全程 fd 146/147 稳定、结束后 18/19、RSS 峰值 52.4 MB）；大流量仍低于 userspace，`data_mux` 默认继续 `off`。
- **第二轮数据面微优化**：mux 读缓冲 64 KiB 帧/解码偏移避免每帧 drain/writer 批量 512 KiB，基准新增 `--mux-connections`/`--mux-streams`（实测 8 连接相对 4 无收益，默认保持 4）；splice 改为双向独立 pump 任务替代外层 select（chunk 仍 128 KiB）；10s c32 download 复测 userspace 3574.6 / ktls_copy 2633.4 / splice 2583.3 / userspace+mux 2106.1 MiB/s，`data_mux` 与 `[linux]` 默认继续 `off`。
- **Linux kTLS/splice 数据面优化**：kTLS 接收热路径 `recvmsg` 直接写入调用方缓冲（避免每 record Vec 分配/二次拷贝）、机密性限额 `rec_seq` 检查聚合为每约 256 KiB、splice pipe 扩容至 256 KiB + 128 KiB chunk；PVE 缩减基准 ktls_copy download c32 `1378→2332 MiB/s`、splice download c32 `2171→2429 MiB/s`，但同机仍慢于 userspace，`[linux]` 默认继续 `off`。
- **测试与验证**：新增 mux/registry/access/failover/hot-reload/QUIC 轮换等集成测试与前端凭据面板测试；本地、Linux x86_64 与 ARM64 验证记录见 `docs/experiments/2026-12-18-v0.7-mux-zerotrust-validation.md`。
- **已知限制**：Linux §7.2 完整性能门禁（60s×5、1/32/128 并发、30 分钟 soak、支持 online_rekey 的 ARM64）尚未完成，`[linux] ktls/zero_copy` 默认仍为 `off`；`data_mux` 默认仍为 `off`，首版 mux 数据连接走用户态 TLS，服务端 `data_mux*` 变更需重启；`data_mux` ACL 校验在流接管处执行（引擎对未知 pending 流会在接管后立即 Reset）；可选 ACME/OpenTelemetry 未纳入本版本。

## v0.6.2（2026-12-18）

v0.6.1 的 CI 修复补丁（发布资产与功能与 v0.6.1 一致）：

- 修复 Windows 测试环境 TOML 路径反斜杠转义转义导致的 `reload_updates_...tls_configs` 失败；
- 修复 CI `compat` job：将上一版本 server/client 二进制合并到同一目录后执行跨版本 smoke。

## v0.6.1（2026-12-18）

v0.6 系列首个正式发布补丁（包含 v0.6.0 全部功能，并修复 v0.6.0 release 执行问题）：

- **发布修复**：私有组织仓库不支持 GitHub artifact attestations，移除 `github-attestations` 配置并重新生成 release workflow；
  CI 跨版本 compat job 改用带 `GITHUB_TOKEN` 的 `gh release download` 下载上一版本私有 Release 资产；
  修复 Windows 构建 `#[cfg(unix)]` 函数 dead_code 警告。
- **客户端身份绑定**：`[identity] bind = "off|warn|enforce"` + `client_id` ↔ 叶子证书 SHA-256 指纹；错误码 11；默认 off 兼容。
- **面板多角色**：`[[dashboard_tokens]]`（viewer/admin），legacy token 为 admin；`/api/v1/auth`；viewer 写操作 403；审计真实 actor；前端角色徽标与禁用。
- **证书/Token 热轮换**：服务端 reload/SIGHUP 热替换 TLS/HTTPS/CA/注册 token/identity/面板 tokens/alerts；客户端 SIGHUP 凭据重载并重连；QUIC 需重启。
- **主动告警**：Webhook JSON（HTTP/HTTPS）+ SMTP（STARTTLS/TLS/none），证书/重载/审计写入事件、冷却去重、重试、有界队列与 Prometheus 指标。
- **备份恢复与数据面**：`backup/restore` 目录包 + manifest/sha256/路径安全；配额下调与取消释放预留测试；benchmark matrix/shortconn 脚本。
- **发布工程与 E2E**：CHANGELOG Release Notes workflow、Playwright 浏览器 E2E、旧后端兼容回归、CI 跨版本矩阵。
- 已知限制：Linux §7.2 完整性能门禁未完成，`[linux] ktls/zero_copy` 默认保持 `off`。

## v0.6.0（2026-12-18）

安全边界、热轮换、主动告警与发布工程：

- **客户端身份绑定**：`[identity] bind = "off|warn|enforce"` + `client_id` ↔ 叶子证书 SHA-256 指纹；`warn` 审计/指标，`enforce` 拒绝（错误码 11）；`SessionInfo` 暴露 `client_cert_fingerprint`；默认 off 兼容。
- **面板多角色**：`[[dashboard_tokens]]`（name/role/token，`viewer|admin`），legacy `dashboard_token` 视为 admin；`/api/v1/auth`；viewer 只读，写操作 403；审计记录真实 actor；前端顶栏角色徽标与 viewer 写操作禁用。
- **证书/Token 热轮换**：服务端 reload/SIGHUP 热替换 TLS/HTTPS/CA 证书、控制面注册 token、identity、面板 tokens、alerts（新连接生效、旧连接保持，失败保留旧态，共享证书列表与 `/readyz` 同步）；客户端 SIGHUP 重载证书/token/面板 tokens 并重连；QUIC 证书热轮换需重启（文档说明）。
- **主动告警**：`[alerts]` 支持 Webhook JSON（HTTP/HTTPS）与 SMTP（STARTTLS/TLS/none、AUTH LOGIN，密码仅 env/file）；证书临期/过期/解析失败、配置重载失败、审计写入错误事件；有界队列、冷却去重、重试与 Prometheus 指标；支持热更新。
- **备份恢复 CLI**：`intrax-server backup/restore` 目录包（manifest + sha256 + ledger/audit，不含秘密），校验/路径安全/原子写入，拒绝非空目标（`--force` 覆盖）；恢复后服务可启动读取。
- **数据面与基准**：配额下调在途 chunk 边界与取消释放预留测试；`scripts/bench-linux-fastpath-matrix.py` 矩阵/重复/soak 编排（默认值仍 `off`，完整 §7.2 门禁未完成）。
- **发布工程与测试**：CHANGELOG Release Notes 自动更新 workflow、Playwright 浏览器 E2E（角色/System/审计导出/旧后端降级）、旧后端 Vitest 回归、CI 跨版本二进制矩阵、GitHub artifact attestations。

## v0.5.0（2026-12-18）

生产可靠性与运维加固：

- **客户端观测**：客户端 fastpath 真实 flows/fallbacks 计数、System API 与 `/metrics`（连接状态/重连/RTT/uptime/fastpath/build_info）补齐。
- **限额热更新**：策略版本 `watch` 唤醒正在等待的 `LimitedRead`/splice pacer，调整/取消限速立即生效。
- **审计治理**：`audit_max_bytes`（默认 64 MiB，0 关闭）与 `audit_max_files`（默认 5，1..=100）按大小轮转；启动回填备份环；新增 `/api/v1/audit/export`（CSV/JSONL）与 Audit 页导出按钮。
- **深度就绪**：server/client `/readyz` 检查 config/ledger/audit/certificates 或 config/endpoint/certificates，返回 200/503 JSON；`/healthz` 保持轻量 200。
- **协议兼容**：新增 v1.1（无 v1.2 元数据）握手与会话注册回归测试；真实 v0.4.0 ↔ v0.5.0 双向二进制混跑 smoke 通过。
- **证书到期**：解析叶子证书有效期并在 System/UI、启动 warning、Prometheus 指标与 `/readyz` 暴露；30 天内临期告警，过期/不可读使 readyz 503。
- **安全韧性**：Web 面板鉴权失败按来源 IP 60 秒内 10 次失败封禁 60 秒（429 + `Retry-After`）；控制端口握手 token 失败按对端 IP 同样限速（HelloResponse 错误码 10，指标 reason=`rate_limit`）。
- **存储与前端**：账本/审计存储占用 System/UI + Prometheus 指标；页面按路由懒加载拆包，主入口 JS 由 ~1,009 kB 降至 ~467 kB。
- **基准工具**：新增 `scripts/bench-linux-fastpath.py` 可复现 Linux 快路径基准脚本（短时 smoke 已验证各模式与指标采集；完整 §7.2 门禁未完成前 `[linux]` 默认仍为 `off`）。

## v0.4.0（2026-12-18）

可观测性与 Web 运维面板丰富化：BuildInfo/协议 v1.2 版本与平台 TLV、`/api/v1/system`、`/api/v1/tunnels`、Linux 探针能力细分、System 页面、版本徽标与增强面板。

## v0.3.1（2026-12-18）

修复 ARM64 旧内核在线换钥 `EBUSY` 导致的 kTLS 探针误判，拆分 `probe_basic`/`probe` 并在不支持内核上安全回退用户态。

## v0.3.0（2026-12-18）

Linux 数据面加速：kTLS TLS1.3 record driver、双向 `splice(2)` 零拷贝 relay、用户态 unbuffered 回退、运行期 splice→copy 降级、双作用域原子配额与热限速；配置默认 `off`。

## v0.2.0（2026-12-18）

可运营基础：稳定 `client_id`、配额/限速双作用域、账本报表、审计日志、Web 面板 `dashboard-01` 迁移与事项运维 API。
