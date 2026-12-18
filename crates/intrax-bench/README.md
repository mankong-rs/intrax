# intrax-bench

性能门禁与短基准工具（`dist = false`，不随发布产物分发）。

## HTTP/3 目标与负载

```bash
# 生成测试 PKI（CA/服务端证书/客户端证书/token）
intrax-bench gencert /tmp/intrax-bench-h3
cd /tmp/intrax-bench-h3

# HTTP/3 目标端（QUIC TLS 1.3 + ALPN h3；GET 返回 --body-size 确定性负载，POST 回显）
intrax-bench target --proto h3 --port 19443 --bind 127.0.0.1 \
  --cert server.crt --key server.key --body-size 65536 --stats-port 19444

# HTTP/3 负载：单连接复用 + 并发流；校验确定性负载，输出 JSON（吞吐/延迟/错误）
intrax-bench load --workload h3 --host 127.0.0.1 --port 19443 \
  --sni localhost --ca ca.crt --connections 1 --streams-per-conn 8 \
  --body-size 65536 --warmup 5 --seconds 15
```

- `load --workload h3` 与现有 `http1`/`h2`/`grpc-*` JSON schema 兼容（增加 `streams_per_conn`/`body_size` 字段）；校验失败计入 `verify_errors`，非 200 计入 `status_errors`。
- 经 intrax 服务端 HTTPS/HTTP3 终结入口测量：`scripts/bench-run.py --workload h3 --seconds 15 --warmup 5 --connections 1 --streams-per-conn 8 --body-size 65536 --bin-dir target/release`（`bench-run.py` 会自动写入 `[http3] enabled=true` 且复用 `https_port`）。
- 注意：`h3` 短基准仅作能力参考，不恢复 v0.12 M1 完整门禁矩阵/30 分钟 soak/默认值决策；`[http3] enabled` 保持默认 `false`。
