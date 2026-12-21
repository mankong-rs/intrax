# 现有 DNS 与外部证书配置核对

用户说明云主机已经配置域名和阿里云 DNS 后，对实际运行配置进行了只读核对。生产域、主机地址和凭据值不写入仓库。

| 项目 | 现场结果 |
|---|---|
| intrax 原生 ACME | 当前未启用，HTTPS 在外层 nginx 终结 |
| 外部证书管理 | root 的 acme.sh 已安装 |
| DNS provider | dns_ali，AliDNS Key/Secret 已保存在受限配置中，仅检查是否存在 |
| 证书域名 | 实际基础域与该域的通配 SAN |
| 基础域与随机一级子域 A 查询 | 均解析到既有云主机入口 |
| nginx 证书 | 安装路径与实际读取路径一致 |
| 当前证书有效期 | 2026-12-19 至 2027-03-19 |
| 自动续期 | root cron 已配置 acme.sh |
| 安装后重载 | 配置了 nginx reload hook，按 acme.sh 的编码格式解码核对后确认 |

检查未执行签发、续期或 DNS 写操作，因此不能将其记为 intrax 原生 AliDNS provider 的写入、清理或真实续期验收。此前 live DNS 测试 ignored 的记录仅描述本轮自动化测试情况。

v0.18 应优先支持复用既有通配解析与外部证书，让受覆盖的服务不必逐个创建 DNS 记录或签发证书。证书通配覆盖范围按一级子域处理。原有 acme.sh 继续负责证书生命周期，intrax 不重复接管；需要新增域或原生 DNS 管理时，再显式选择 provider 与凭据引用。

本次只调整设计与说明，未更改线上解析、凭据、证书、cron、nginx 或 intrax 配置。详细目标见 [v0.18 设计](../superpowers/specs/2026-12-20-v0.18-service-health-design.md)。
