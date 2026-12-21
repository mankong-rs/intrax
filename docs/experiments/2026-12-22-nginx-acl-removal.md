# nginx 入口 IP 规则移除验收

2026-12-22 按用户要求删除 nginx 层的全部 `allow/deny` 规则。共移除 18 行，涉及：

- `zz-intrax-panels.conf` 的 80/443 管理面板入口。
- `zz-rustfs-console.conf` 的 443 管理控制台入口。
- `stream.d/intrax.conf` 的 Kubernetes API 6443 及数据库 5432、3306、6379、
  27017、5672 入口。

备份保留在 `/root/intrax-backup/pre-nginx-acl-removal-20261222/`。`nginx -t` 通过并已
reload。当前 `/etc/nginx/nginx.conf`、`conf.d` 与 `stream.d` 中不再存在 `allow/deny`。

## 移除后的实际访问边界

| 入口 | 行为 |
|---|---|
| `panel.apps.mankong.icu/` | 非管理来源可打开页面，返回 200 |
| `panel.apps.mankong.icu/api/v1/system` 无 token | 返回 401 |
| `rustfs.apps.mankong.icu/rustfs/console/` | 仍由 Intrax 通配服务 ACL 返回 403 |
| Kubernetes API 6443 | 非管理来源经过 nginx 后在 Intrax 的 `tcp:16443` ACL 被拒绝 |
| PostgreSQL 5432 等数据库与 RabbitMQ TCP | 非管理来源在 Intrax 对应服务 ACL 被拒绝并关闭连接 |
| 公网 API、Trove Web/API/Portal、LiveKit | 保持 200 或应用自身 401，访问正常 |

IP 访问策略现在集中在 Intrax 服务目录与 `[access.tunnels]`。nginx 只负责 TLS、协议转发与
PROXY protocol。管理面板直接反代到 dashboard，没有 Intrax 服务层 ACL，因此现在依靠
dashboard token 鉴权。Connector 保持 18 条隧道、13 条托管服务、0 错误。
