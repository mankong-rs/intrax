//! v0.12 M2 端到端测试：h2c/gRPC 主动探测、health_success_threshold、转换事件环形、
//! 告警 webhook（unhealthy → recovered 顺序）与 OTLP `intrax.lb.*` payload。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use intrax_control::alerts::AlertDispatcher;
use intrax_control::client::Client;
use intrax_control::server::{Server, ServerCore};
use intrax_core::config::{
  AccessConfig, AlertsConfig, HealthHttpVersion, Http2Config, LbConfig, LbTunnelHealthConfig,
  TunnelAccessRule,
};
use intrax_core::{
  ClientConfig, ServerConfig, Transport, TunnelKey, TunnelSelector, TunnelSpec, TunnelType,
};
use intrax_io::cert::{
  ALPN_CONTROL, ALPN_DATA, client_tls_config, generate_test_certs, server_tls_config,
};
use intrax_io::tcp::{TcpAcceptor, TcpDialer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn free_port() -> u16 {
  let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let p = l.local_addr().unwrap().port();
  drop(l);
  p
}

/// 可开关的 h2c 后端：`/healthz` 200；gRPC Health/Check 路径返回 `grpc-status`（0 健康 / 1 故障）。
struct H2cBackend {
  port: u16,
  fail: Arc<AtomicBool>,
  task: tokio::task::JoinHandle<()>,
}

async fn spawn_h2c_backend(grpc_status: u8) -> H2cBackend {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let fail = Arc::new(AtomicBool::new(false));
  let fail_flag = fail.clone();
  let task = tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      if fail_flag.load(Ordering::Relaxed) {
        continue; // 模拟后端宕机：直接关闭连接（不回应）
      }
      tokio::spawn(async move {
        let Ok(mut conn) = h2::server::handshake(stream).await else {
          return;
        };
        while let Some(result) = conn.accept().await {
          let Ok((request, mut respond)) = result else {
            break;
          };
          let path = request.uri().path().to_string();
          tokio::spawn(async move {
            let mut recv = request.into_body();
            while let Some(Ok(c)) = recv.data().await {
              let _ = recv.flow_control().release_capacity(c.len());
            }
            if path.contains("/grpc.health.v1.Health/Check") {
              let resp = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
              if let Ok(mut send) = respond.send_response(resp, false) {
                // gRPC 帧（flag=0,len=2）+ HealthCheckResponse{SERVING=1}: 0x08 0x01
                let _ = send.send_data(Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01]), false);
                let mut tr = http::HeaderMap::new();
                tr.insert(
                  "grpc-status",
                  http::HeaderValue::from_str(&grpc_status.to_string()).unwrap(),
                );
                let _ = send.send_trailers(tr);
              }
            } else {
              let resp = http::Response::builder()
                .status(200)
                .header("content-type", "text/plain")
                .body(())
                .unwrap();
              if let Ok(mut send) = respond.send_response(resp, false) {
                let _ = send.send_data(Bytes::from_static(b"ok"), true);
              }
            }
          });
        }
      });
    }
  });
  let _ = grpc_status;
  H2cBackend { port, fail, task }
}

struct Fixture {
  core: ServerCore,
  key: TunnelKey,
  backend: H2cBackend,
  client: tokio::task::AbortHandle,
}

async fn start_fixture(probe_cfg: LbTunnelHealthConfig, lb: LbConfig, alerts: bool) -> Fixture {
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let port = free_port().await;
  let backend = spawn_h2c_backend(0).await;

  let mut tunnels_cfg = BTreeMap::new();
  tunnels_cfg.insert("https:app.example.com".to_string(), probe_cfg);
  let mut access = AccessConfig::default();
  access.tunnels.insert(
    "https:app.example.com".to_string(),
    TunnelAccessRule {
      upstream_http2: true,
      ..Default::default()
    },
  );
  let cfg = ServerConfig {
    token: "m2".into(),
    http_port: Some(port),
    http2: Http2Config {
      enable_h2c: true,
      ..Default::default()
    },
    access,
    lb: LbConfig {
      health_interval_secs: 1,
      health_timeout_secs: 1,
      failure_threshold: 2,
      cooldown_secs: 1,
      tunnels: tunnels_cfg,
      ..lb
    },
    ..ServerConfig::default()
  };
  let mut server = Server::new(cfg);
  let webhook = if alerts {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
      loop {
        let Ok((mut s, _)) = listener.accept().await else {
          break;
        };
        tokio::spawn(async move {
          let mut buf = Vec::new();
          let mut tmp = [0u8; 4096];
          loop {
            match tokio::time::timeout(Duration::from_millis(300), s.read(&mut tmp)).await {
              Ok(Ok(0)) | Err(_) => break,
              Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                  let text = String::from_utf8_lossy(&buf).into_owned();
                  if let Some(pos) = text.find("\r\n\r\n") {
                    let head = &text[..pos];
                    let cl = head
                      .lines()
                      .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                          .then(|| v.trim().parse::<usize>().ok())
                          .flatten()
                      })
                      .unwrap_or(0);
                    if buf.len() >= pos + 4 + cl {
                      ALERTS
                        .lock()
                        .unwrap()
                        .push(text[pos + 4..pos + 4 + cl].to_string());
                      let _ = s
                        .write_all(
                          b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                      break;
                    }
                  }
                }
              }
              Ok(Err(_)) => break,
            }
          }
        });
      }
    });
    let dispatcher = AlertDispatcher::new(AlertsConfig {
      enabled: true,
      webhook_url: Some(format!("http://127.0.0.1:{hook_port}/hook")),
      lb_transitions: true,
      lb_min_interval_secs: 1,
      ..Default::default()
    });
    Some(dispatcher)
  } else {
    None
  };
  server = server.with_alerts_opt(webhook);
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));

  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client_cfg = ClientConfig {
    token: "m2".into(),
    client_cert_path: "c.pem".into(),
    client_key_path: "k.pem".into(),
    ca_cert_path: "ca.pem".into(),
    transport: Transport::Tcp,
    tunnels: vec![TunnelSpec {
      tunnel_type: TunnelType::Https,
      local_host: "127.0.0.1".into(),
      local_port: backend.port,
      public_port: None,
      domain: Some("app.example.com".into()),
      tls_terminate: true,
      group: Some("pool".into()),
      extra: vec![],
    }],
    ..Default::default()
  };
  let client = tokio::spawn(Client::new(client_cfg).run(Box::new(dialer)));
  let key = TunnelKey {
    tunnel_type: TunnelType::Https,
    selector: TunnelSelector::Domain("app.example.com".into()),
  };
  for _ in 0..300 {
    if !core.tunnel_members(&key).await.is_empty() {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  Fixture {
    core,
    key,
    backend,
    client: client.abort_handle(),
  }
}

static ALERTS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

async fn wait_health(core: &ServerCore, key: &TunnelKey, want: &str) -> bool {
  for _ in 0..200 {
    let views = core.lb_health_views(key);
    // 冷却时间较短时视图可能已从 unhealthy 进入 half_open（探测尚未成功），两者都表示已摘除。
    if views
      .iter()
      .any(|(_, v)| v.status == want || (want == "unhealthy" && v.status == "half_open"))
    {
      return true;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2c_and_grpc_health_probes_events_threshold_and_otlp_payload() {
  // 1) h2c 探测（health_http_version = h2）成功，记录延迟并产生转换事件
  let probe = LbTunnelHealthConfig {
    health_path: Some("/healthz".into()),
    health_http_version: HealthHttpVersion::H2,
    ..Default::default()
  };
  let fx = start_fixture(probe, LbConfig::default(), false).await;
  let mut probed = false;
  for _ in 0..100 {
    let views = fx.core.lb_health_views(&fx.key);
    if views
      .iter()
      .all(|(_, v)| v.last_probe_latency_ms.is_some() && v.status == "healthy")
      && !views.is_empty()
    {
      probed = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(probed, "h2c probe should succeed and record latency");
  let prom = fx.core.lb_prometheus();
  assert!(
    prom.contains("intrax_lb_probe_duration_seconds_count{tunnel=\"https:app.example.com\"}")
  );
  assert!(
    prom.contains("intrax_lb_health_checks_total{key=\"https:app.example.com\",result=\"ok\"}")
  );

  // 后端故障 → 主动探测失败 → unhealthy 转换事件
  fx.backend.fail.store(true, Ordering::Relaxed);
  assert!(
    wait_health(&fx.core, &fx.key, "unhealthy").await,
    "stopped backend should become unhealthy"
  );
  let events = fx.core.lb_events(50);
  assert!(
    events
      .iter()
      .any(|e| e.tunnel == "https:app.example.com" && e.to == "unhealthy" && e.source == "probe"),
    "events={events:?}"
  );
  assert!(
    fx.core
      .lb_prometheus()
      .contains("intrax_lb_health_transitions_total{tunnel=\"https:app.example.com\",from=\"healthy\",to=\"unhealthy\"}")
  );

  // OTLP 指标 payload 含 intrax.lb.* 五类
  let pts = fx.core.lb_otlp_metrics(1000);
  let payload = intrax_control::telemetry::build_metrics_payload("intrax-server", &pts, 1);
  let text = payload.to_string();
  for name in [
    "intrax.lb.members",
    "intrax.lb.members_healthy",
    "intrax.lb.health_checks_total",
    "intrax.lb.health_transitions_total",
  ] {
    assert!(
      text.contains(name),
      "missing {name} in OTLP payload: {text}"
    );
  }
  fx.client.abort();
  fx.backend.task.abort();

  // 2) gRPC Health/Check 探测（health_grpc_service 非空，h2 + trailers grpc-status: 0）
  let grpc_probe = LbTunnelHealthConfig {
    health_path: Some("/healthz".into()),
    health_http_version: HealthHttpVersion::Auto,
    health_grpc_service: Some("svc".into()),
    ..Default::default()
  };
  let fx = start_fixture(grpc_probe, LbConfig::default(), false).await;
  let mut ok = false;
  for _ in 0..100 {
    let views = fx.core.lb_health_views(&fx.key);
    if views.iter().all(|(_, v)| v.last_probe_latency_ms.is_some()) && !views.is_empty() {
      ok = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(ok, "gRPC health probe should succeed with grpc-status 0");
  fx.client.abort();
  fx.backend.task.abort();

  // 3) 失败的 gRPC 探测（grpc-status: 1 不健康）
  fx_grpc_fail().await;

  // 4) health_success_threshold = 3：恢复需连续 3 次成功探测
  let probe = LbTunnelHealthConfig {
    health_path: Some("/healthz".into()),
    health_http_version: HealthHttpVersion::H2,
    ..Default::default()
  };
  let fx = start_fixture(
    probe,
    LbConfig {
      health_success_threshold: 3,
      ..Default::default()
    },
    false,
  )
  .await;
  // 先让后端失败一次进入 unhealthy（failure_threshold=2 次失败）
  fx.backend.fail.store(true, Ordering::Relaxed);
  assert!(wait_health(&fx.core, &fx.key, "unhealthy").await);
  let before_ok = ok_checks(&fx.core);
  // 恢复后端：需 ≥3 次连续 ok 才会 healthy
  fx.backend.fail.store(false, Ordering::Relaxed);
  assert!(wait_health(&fx.core, &fx.key, "healthy").await);
  let after_ok = ok_checks(&fx.core);
  assert!(
    after_ok.saturating_sub(before_ok) >= 3,
    "threshold=3 should need >=3 ok probes before recovery (before={before_ok}, after={after_ok})"
  );
  fx.client.abort();
  fx.backend.task.abort();
}

fn ok_checks(core: &ServerCore) -> u64 {
  core
    .lb_prometheus()
    .lines()
    .find_map(|l| {
      l.strip_prefix("intrax_lb_health_checks_total{key=\"https:app.example.com\",result=\"ok\"} ")
        .and_then(|v| v.parse().ok())
    })
    .unwrap_or(0)
}

async fn fx_grpc_fail() {
  // 直接构造失败后端：grpc-status=1
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let task = tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      tokio::spawn(async move {
        let Ok(mut conn) = h2::server::handshake(stream).await else {
          return;
        };
        while let Some(result) = conn.accept().await {
          let Ok((req, mut respond)) = result else {
            break;
          };
          tokio::spawn(async move {
            let mut recv = req.into_body();
            while let Some(Ok(c)) = recv.data().await {
              let _ = recv.flow_control().release_capacity(c.len());
            }
            let resp = http::Response::builder()
              .status(200)
              .header("content-type", "application/grpc")
              .body(())
              .unwrap();
            if let Ok(mut send) = respond.send_response(resp, false) {
              let mut tr = http::HeaderMap::new();
              tr.insert("grpc-status", http::HeaderValue::from_static("1"));
              let _ = send.send_trailers(tr);
            }
          });
        }
      });
    }
  });
  // 用独立 Server+Client 夹具探测失败后端
  let certs = generate_test_certs();
  let server_tls = server_tls_config(&certs).unwrap();
  let (c_acc, d_acc, ctrl_addr) = TcpAcceptor::bind("127.0.0.1:0".parse().unwrap(), server_tls)
    .await
    .unwrap();
  let http_port = free_port().await;
  let mut tunnels_cfg = BTreeMap::new();
  tunnels_cfg.insert(
    "https:grpc-fail.example.com".to_string(),
    LbTunnelHealthConfig {
      health_path: Some("/healthz".into()),
      health_http_version: HealthHttpVersion::Auto,
      health_grpc_service: Some("svc".into()),
      ..Default::default()
    },
  );
  let mut access = AccessConfig::default();
  access.tunnels.insert(
    "https:grpc-fail.example.com".to_string(),
    TunnelAccessRule {
      upstream_http2: true,
      ..Default::default()
    },
  );
  let server = Server::new(ServerConfig {
    token: "m2".into(),
    http_port: Some(http_port),
    http2: Http2Config {
      enable_h2c: true,
      ..Default::default()
    },
    access,
    lb: LbConfig {
      health_interval_secs: 1,
      health_timeout_secs: 1,
      failure_threshold: 2,
      cooldown_secs: 1,
      tunnels: tunnels_cfg,
      ..Default::default()
    },
    ..ServerConfig::default()
  });
  let core = server.core_handle();
  tokio::spawn(server.run(Box::new(c_acc), Box::new(d_acc)));
  let dialer = TcpDialer {
    server_addr: ctrl_addr,
    control_config: client_tls_config(&certs, ALPN_CONTROL).unwrap(),
    data_config: client_tls_config(&certs, ALPN_DATA).unwrap(),
  };
  let client = tokio::spawn(
    Client::new(ClientConfig {
      token: "m2".into(),
      client_cert_path: "c.pem".into(),
      client_key_path: "k.pem".into(),
      ca_cert_path: "ca.pem".into(),
      transport: Transport::Tcp,
      tunnels: vec![TunnelSpec {
        tunnel_type: TunnelType::Https,
        local_host: "127.0.0.1".into(),
        local_port: port,
        public_port: None,
        domain: Some("grpc-fail.example.com".into()),
        tls_terminate: true,
        group: Some("pool".into()),
        extra: vec![],
      }],
      ..Default::default()
    })
    .run(Box::new(dialer)),
  );
  let key = TunnelKey {
    tunnel_type: TunnelType::Https,
    selector: TunnelSelector::Domain("grpc-fail.example.com".into()),
  };
  for _ in 0..300 {
    if !core.tunnel_members(&key).await.is_empty() {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert!(
    wait_health(&core, &key, "unhealthy").await,
    "gRPC probe with grpc-status=1 must mark member unhealthy"
  );
  client.abort();
  task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lb_transition_alerts_post_webhook_in_order() {
  ALERTS.lock().unwrap().clear();
  let probe = LbTunnelHealthConfig {
    health_path: Some("/healthz".into()),
    health_http_version: HealthHttpVersion::H2,
    ..Default::default()
  };
  let fx = start_fixture(probe, LbConfig::default(), true).await;
  // 先等至少一次成功探测（healthy → 无转换事件）
  let mut probed = false;
  for _ in 0..100 {
    if fx
      .core
      .lb_health_views(&fx.key)
      .iter()
      .all(|(_, v)| v.last_check_at.is_some())
    {
      probed = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(probed, "initial probe did not run");

  fx.backend.fail.store(true, Ordering::Relaxed);
  assert!(wait_health(&fx.core, &fx.key, "unhealthy").await);
  let mut got_unhealthy = false;
  for _ in 0..80 {
    if ALERTS
      .lock()
      .unwrap()
      .iter()
      .any(|b| b.contains("lb.member_unhealthy"))
    {
      got_unhealthy = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(got_unhealthy, "webhook did not receive lb.member_unhealthy");

  fx.backend.fail.store(false, Ordering::Relaxed);
  assert!(wait_health(&fx.core, &fx.key, "healthy").await);
  let mut got_recovered = false;
  for _ in 0..80 {
    if ALERTS
      .lock()
      .unwrap()
      .iter()
      .any(|b| b.contains("lb.member_recovered"))
    {
      got_recovered = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  assert!(got_recovered, "webhook did not receive lb.member_recovered");
  // 顺序：unhealthy 先于 recovered，且 details 含约定字段与 dedupe
  let alerts = ALERTS.lock().unwrap().clone();
  let ui = alerts
    .iter()
    .position(|b| b.contains("lb.member_unhealthy"))
    .unwrap();
  let ri = alerts
    .iter()
    .position(|b| b.contains("lb.member_recovered"))
    .unwrap();
  assert!(
    ui < ri,
    "unhealthy alert should precede recovered: {alerts:?}"
  );
  let unhealthy_body = &alerts[ui];
  for needle in [
    "\"tunnel\":\"https:app.example.com\"",
    "\"source\":\"probe\"",
    "\"to\":\"unhealthy\"",
    "\"dedupe\":\"https:app.example.com/",
    "\"members_total\":1",
    "\"members_healthy\":0",
  ] {
    assert!(
      unhealthy_body.contains(needle),
      "missing {needle} in {unhealthy_body}"
    );
  }
  // 事件 API 环形包含两次转换（按时间升序）
  let events = fx.core.lb_events(50);
  assert!(
    events
      .iter()
      .any(|e| e.to == "unhealthy" && e.source == "probe")
  );
  assert!(
    events
      .iter()
      .any(|e| e.to == "healthy" && e.source == "probe")
  );
  fx.client.abort();
  fx.backend.task.abort();
}
