# RustFS S3 视频加载慢与 mux 回退诊断

2026-12-22 用户反馈通过 RustFS S3 加载视频缓慢。现场检查发现视频请求使用 HTTP Range/206
分片，同时启用了 `data_mux="auto"` 后，S3 和 Trove API 在视频请求期间出现 502。

## 现象与根因

### mux 大文件流超时

- 服务端日志在视频请求期间反复出现：
  `tunnel http:s3.apps.mankong.icu member ... became unhealthy (data stream timeout)`
  与 `tunnel http:trove-api.apps.mankong.icu member ... became unhealthy (data stream timeout)`。
- 在 mux-on 状态复制同一 1MB S3 Range 请求，连续返回 502，TTFB 稳定在约 `10.08s`，
  与服务器等待数据流 10 秒超时一致。
- 公网访问日志记录视频请求 502 的 TTFB 约 10 秒。mux-off 回退后，同一路径恢复 206，
  云主机本机 1MB Range 耗时约 `0.14-0.19s`，RustFS 和隧道基础路径正常。
- 判断为大文件响应占住 mux 连接并产生背压，影响后续流的 OPEN/调度。mux 状态之后
  已确认无 fallback，但服务端新流仍会等待超时。本次先回退 mux，未把它继续保留在生产。

### 云主机公网出口带宽

排除 mux 后，对相同视频 Range 和云主机静态文件做对照下载：

| 路径 | 文件大小 | 总耗时 | 吞吐 |
|---|---:|---:|---:|
| 云主机本机经隧道读 RustFS | 1MB | `0.14-0.19s` | `5.4-7.4MB/s` |
| 云主机本机经隧道读 RustFS | 4MB | `0.19-0.21s` | `20.4-21.6MB/s` |
| 当前公网测试端 → 云主机静态文件 | 4MB | `5.02s` | `0.84MB/s` |
| 当前公网测试端 → 云主机 RustFS S3 Range | 4MB | `6.20s` | `0.68MB/s` |
| 当前公网测试端 → 公网 CDN（对照） | 4MB | `2.03s` | `2.06MB/s` |
| K8s 内测试 Pod → 云主机静态文件 | 4MB | `5.46s` | `0.77MB/s` |
| K8s 内测试 Pod → 公网 CDN（对照） | 4MB | `3.18s` | `1.32MB/s` |

两个不同客户端从云主机下载不受隧道影响的静态 4MB 文件都只有约 `0.77-0.84MB/s`，
而云主机本机经隧道读 RustFS 可达 `20MB/s`。因此云主机公网出口上限约 `6-8Mbps`，
是所有视频流量的共同瓶颈。RustFS、ingress-nginx 与 Intrax 隧道不是主瓶颈。

## 处理结果

- 服务端移除 `data_mux` 配置、恢复默认 `off`，重启后服务正常；
- Connector `client.toml` 恢复为 mux 前的配置，滚动重启成功；
- 当前 `mux.enabled=false`，18 条隧道在线，无错误；
- S3 视频 Range 请求恢复 206，云主机本机下载稳定；服务端自 mux 回退后重启无新增
  `data stream timeout` 或错误日志；
- 之前为吞吐测试临时创建的云主机静态探测文件已删除。

## 后续建议

1. 视频播放场景优先提升云主机公网出口带宽，或把视频文件迁移到阿里云 OSS/CDN 并让
   客户端直接通过 CDN/预签名地址读取，避免所有视频流量经过云主机出口。
2. 当前保持 `data_mux="off"`。mux 需要先修复大响应背压导致新流打开超时的回归，并补充
   大文件 Range/并发流测试后再重新启用。
3. 观察 S3 请求的 206、TTFB 和客户端下载速度；如公网出口提升后仍慢，再对 CDN/客户端
   链路单独采样。
