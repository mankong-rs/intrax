//! v0.13 M1：HTTP/2 与 HTTP/3 共享的访客请求/响应流抽象与转发逻辑。
//!
//! `VisitorRequest`/`VisitorResponder` 统一 h2 与 h3 的请求体读取、trailers 与响应写回；
//! 上游仍为 HTTP/1.1（含连接池/上游 TLS）或 h2（含连接池/上游 TLS）。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use h3::server::RequestStream;
use http::{HeaderMap, HeaderName, HeaderValue, Response};
use intrax_core::TunnelKey;
use tokio::io::AsyncWriteExt;

use crate::http::ForwardPlan;
use crate::http_proxy::{
  FlowBuf, MAX_LINE_SIZE, ResponseFraming, ResponseHead, apply_alt_svc_header, parse_response_head,
  transform_response_headers, upstream_response_keep_alive,
};
use crate::http2::{
  RESPONSE_HEAD_TIMEOUT, TRAILERS_MAX, build_h2_response, build_h2_upstream_request,
  finish_h2_event, h2_acquire_error, h2_header_pairs, headers_estimate, is_grpc,
  parse_http1_response, part_request_bytes, send_h2_client_data, send_h2_data,
  set_inspector_response_from_headers, status_reason, strip_trailers_map, valid_header_name,
  valid_header_value,
};
use crate::server::ServerCore;
use crate::upstream::UpstreamIo;

type H3RecvStream = RequestStream<h3_quinn::RecvStream, Bytes>;
type H3SendStream = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

fn buf_to_bytes(mut buf: impl Buf) -> Bytes {
  let len = buf.remaining();
  buf.copy_to_bytes(len)
}

/// 访客请求体读取抽象（h2 `RecvStream` 或 h3 `RequestStream` 接收半部）。
pub(crate) enum VisitorRequest {
  H2(RecvStream),
  H3 {
    recv: Box<H3RecvStream>,
    peeked: Option<Bytes>,
    ended: bool,
    err: Option<String>,
  },
}

impl VisitorRequest {
  pub(crate) fn from_h2(recv: RecvStream) -> Self {
    Self::H2(recv)
  }

  pub(crate) fn from_h3(recv: H3RecvStream) -> Self {
    Self::H3 {
      recv: Box::new(recv),
      peeked: None,
      ended: false,
      err: None,
    }
  }

  /// 是否请求体已结束（h3 通过一次非阻塞 peek 判断并缓存已到达数据）。
  pub(crate) fn is_end_stream(&mut self) -> bool {
    match self {
      Self::H2(recv) => recv.is_end_stream(),
      Self::H3 {
        recv,
        peeked,
        ended,
        err,
      } => {
        if *ended {
          return true;
        }
        if peeked.is_some() || err.is_some() {
          return false;
        }
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
          match recv.poll_recv_data(&mut cx) {
            Poll::Pending => return false,
            Poll::Ready(Ok(Some(buf))) => {
              let bytes = buf_to_bytes(buf);
              if bytes.is_empty() {
                continue;
              }
              *peeked = Some(bytes);
              return false;
            }
            Poll::Ready(Ok(None)) => {
              *ended = true;
              return true;
            }
            Poll::Ready(Err(e)) => {
              *err = Some(e.to_string());
              return false;
            }
          }
        }
      }
    }
  }

  pub(crate) async fn recv_data(&mut self) -> Option<Result<Bytes, String>> {
    match self {
      Self::H2(recv) => match recv.data().await {
        Some(Ok(chunk)) => {
          let len = chunk.len();
          let _ = recv.flow_control().release_capacity(len);
          Some(Ok(chunk))
        }
        Some(Err(e)) => Some(Err(e.to_string())),
        None => None,
      },
      Self::H3 {
        recv,
        peeked,
        ended,
        err,
      } => {
        if let Some(chunk) = peeked.take() {
          return Some(Ok(chunk));
        }
        if let Some(e) = err.take() {
          return Some(Err(e));
        }
        if *ended {
          return None;
        }
        loop {
          match recv.recv_data().await {
            Ok(Some(buf)) => {
              let bytes = buf_to_bytes(buf);
              if bytes.is_empty() {
                continue;
              }
              return Some(Ok(bytes));
            }
            Ok(None) => {
              *ended = true;
              return None;
            }
            Err(e) => return Some(Err(e.to_string())),
          }
        }
      }
    }
  }

  pub(crate) async fn recv_trailers(&mut self) -> Result<Option<HeaderMap>, String> {
    match self {
      Self::H2(recv) => recv.trailers().await.map_err(|e| e.to_string()),
      Self::H3 { recv, .. } => recv.recv_trailers().await.map_err(|e| e.to_string()),
    }
  }
}

/// 访客响应写回抽象（h2 `SendResponse`/`SendStream` 或 h3 `RequestStream` 发送半部）。
pub(crate) enum VisitorResponder {
  H2(SendResponse<Bytes>),
  H2Body(SendStream<Bytes>),
  H3(Box<H3SendStream>),
  Done,
}

impl VisitorResponder {
  pub(crate) fn from_h2(respond: SendResponse<Bytes>) -> Self {
    Self::H2(respond)
  }

  pub(crate) fn from_h3(send: H3SendStream) -> Self {
    Self::H3(Box::new(send))
  }

  pub(crate) async fn send_head(&mut self, resp: Response<()>, end: bool) -> Result<(), String> {
    match std::mem::replace(self, Self::Done) {
      Self::H2(mut respond) => {
        let stream = respond
          .send_response(resp, end)
          .map_err(|e| e.to_string())?;
        if !end {
          *self = Self::H2Body(stream);
        }
        Ok(())
      }
      Self::H3(mut send) => {
        send.send_response(resp).await.map_err(|e| e.to_string())?;
        if end {
          send.finish().await.map_err(|e| e.to_string())?;
        } else {
          *self = Self::H3(send);
        }
        Ok(())
      }
      _ => Err("visitor response already started".into()),
    }
  }

  pub(crate) async fn send_data(&mut self, data: Bytes, end: bool) -> Result<(), String> {
    match std::mem::replace(self, Self::Done) {
      Self::H2Body(mut stream) => {
        let res = send_h2_data(&mut stream, data, end).await;
        if !end && res.is_ok() {
          *self = Self::H2Body(stream);
        }
        res
      }
      Self::H3(mut send) => {
        if !data.is_empty() {
          send.send_data(data).await.map_err(|e| e.to_string())?;
        }
        if end {
          send.finish().await.map_err(|e| e.to_string())?;
        } else {
          *self = Self::H3(send);
        }
        Ok(())
      }
      _ => Err("visitor response not writable".into()),
    }
  }

  pub(crate) async fn send_trailers(&mut self, trailers: HeaderMap) -> Result<(), String> {
    match std::mem::replace(self, Self::Done) {
      Self::H2Body(mut stream) => {
        stream.send_trailers(trailers).map_err(|e| e.to_string())?;
        Ok(())
      }
      Self::H3(mut send) => {
        send
          .send_trailers(trailers)
          .await
          .map_err(|e| e.to_string())?;
        send.finish().await.map_err(|e| e.to_string())?;
        Ok(())
      }
      _ => Err("visitor response not writable".into()),
    }
  }
}

/// 一条访客请求的读写组合。
pub(crate) struct VisitorConn {
  pub(crate) req: VisitorRequest,
  pub(crate) resp: VisitorResponder,
}

impl VisitorConn {
  pub(crate) fn from_h2(recv: RecvStream, respond: SendResponse<Bytes>) -> Self {
    Self {
      req: VisitorRequest::from_h2(recv),
      resp: VisitorResponder::from_h2(respond),
    }
  }

  pub(crate) fn from_h3(recv: H3RecvStream, send: H3SendStream) -> Self {
    Self {
      req: VisitorRequest::from_h3(recv),
      resp: VisitorResponder::from_h3(send),
    }
  }
}

pub(crate) async fn send_visitor_http1_bytes(
  resp: &mut VisitorResponder,
  bytes: &[u8],
) -> Result<(), String> {
  let (status, headers, body) = parse_http1_response(bytes)?;
  let out = build_h2_response(status, &headers)?;
  if body.is_empty() {
    resp.send_head(out, true).await?;
    return Ok(());
  }
  resp.send_head(out, false).await?;
  resp.send_data(body, true).await
}

pub(crate) async fn send_visitor_error(
  resp: &mut VisitorResponder,
  status: u16,
  extra: &[(&str, &str)],
  request_id: Option<&str>,
) {
  let bytes = crate::access::error_response(status, status_reason(status), extra, request_id);
  let _ = send_visitor_http1_bytes(resp, &bytes).await;
}

/// 统一入口：按规则把访客请求转发到上游 h1/h2（含未开启 upstream_http2 的 gRPC 拒绝）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_visitor_request(
  core: &ServerCore,
  key: &TunnelKey,
  plan: ForwardPlan,
  parsed: crate::http_proxy::ParsedRequest,
  visitor: VisitorConn,
  protocol: &'static str,
) {
  let VisitorConn { mut req, mut resp } = visitor;
  if !plan.rule.upstream_http2 && is_grpc(&parsed.headers) {
    let _ = send_visitor_error(&mut resp, 502, &[], plan.request_id.as_deref()).await;
    finish_h2_event(
      &plan,
      Some(502),
      part_request_bytes(&plan, 0),
      0,
      Some("grpc requires upstream_http2=true".into()),
    );
    return;
  }
  if plan.rule.upstream_http2 {
    forward_visitor_to_h2(core, key, plan, parsed, req, resp, protocol).await;
  } else {
    forward_visitor_to_h1(core, key, plan, parsed, &mut req, &mut resp, protocol).await;
  }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_visitor_to_h1(
  core: &ServerCore,
  key: &TunnelKey,
  plan: ForwardPlan,
  parsed: crate::http_proxy::ParsedRequest,
  req: &mut VisitorRequest,
  respond: &mut VisitorResponder,
  _protocol: &'static str,
) {
  let request_prefers_direct = parsed.prefers_direct_flow();
  let content_length: Option<u64> = parsed
    .headers
    .iter()
    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    .and_then(|(_, v)| v.trim().parse::<u64>().ok());
  let request_ended = req.is_end_stream();
  let chunked_translate = content_length.is_none() && !request_ended;

  let mut upstream_head = plan.upstream_head.clone();
  if chunked_translate {
    // 在最终空行前插入 Transfer-Encoding: chunked。
    if let Some(pos) = upstream_head.windows(4).rposition(|w| w == b"\r\n\r\n") {
      let mut next = Vec::with_capacity(upstream_head.len() + 30);
      next.extend_from_slice(&upstream_head[..pos + 2]);
      next.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
      next.extend_from_slice(b"\r\n");
      upstream_head = next;
    }
  }
  let idempotent =
    matches!(parsed.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE") && request_ended;
  let request_host = parsed.host.as_deref();
  let mut lease = match crate::upstream_pool::acquire_h1_upstream(
    core,
    key,
    &plan.rule,
    request_host,
    plan.request_id.as_deref(),
    plan.trace.trace_id.as_deref(),
    true,
    request_prefers_direct,
  )
  .await
  {
    Ok(l) => l,
    Err(e) => {
      if e.is_alpn_mismatch() {
        core.record_upstream_alpn_mismatch(&plan.tunnel);
      }
      let (status, extra, msg) = h2_acquire_error(&e);
      let _ = send_visitor_error(respond, status, &extra, plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(status),
        part_request_bytes(&plan, 0),
        0,
        Some(msg),
      );
      return;
    }
  };
  let mut req_bytes = 0u64;
  let mut retried = false;
  loop {
    match lease.write_all(&upstream_head).await {
      Ok(()) => {
        req_bytes += upstream_head.len() as u64;
        break;
      }
      Err(e) => {
        let reused = lease.reused();
        lease.mark_failed();
        if reused && !retried && idempotent {
          retried = true;
          lease.release(false);
          lease = match crate::upstream_pool::acquire_h1_upstream(
            core,
            key,
            &plan.rule,
            request_host,
            plan.request_id.as_deref(),
            plan.trace.trace_id.as_deref(),
            false,
            request_prefers_direct,
          )
          .await
          {
            Ok(l) => l,
            Err(e2) => {
              if e2.is_alpn_mismatch() {
                core.record_upstream_alpn_mismatch(&plan.tunnel);
              }
              let (status, extra, msg) = h2_acquire_error(&e2);
              let _ = send_visitor_error(respond, status, &extra, plan.request_id.as_deref()).await;
              finish_h2_event(
                &plan,
                Some(status),
                part_request_bytes(&plan, 0),
                0,
                Some(msg),
              );
              return;
            }
          };
          continue;
        }
        lease.release(false);
        let _ = send_visitor_error(respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          req_bytes,
          0,
          Some(format!("upstream write failed: {e}")),
        );
        return;
      }
    }
  }
  if lease.reused()
    && let Some(id) = plan.event_id
  {
    plan.inspector.set_upstream_reused(id, true);
  }
  let flow = &mut lease;

  // 转发请求体到 HTTP/1.1 上游（chunked 或固定 CL）。
  let mut body_total = 0u64;
  let mut body_error: Option<String> = None;
  loop {
    match req.recv_data().await {
      Some(Ok(chunk)) => {
        let len = chunk.len();
        if len == 0 {
          continue;
        }
        if let Some(cl) = content_length
          && body_total + len as u64 > cl
        {
          body_error = Some("request body exceeds content-length".into());
          break;
        }
        if chunked_translate {
          let head = format!("{:x}\r\n", len);
          if let Err(e) = flow.write_all(head.as_bytes()).await {
            flow.mark_failed();
            body_error = Some(format!("upstream write failed: {e}"));
            break;
          }
          if let Err(e) = flow.write_all(&chunk).await {
            flow.mark_failed();
            body_error = Some(format!("upstream write failed: {e}"));
            break;
          }
          if let Err(e) = flow.write_all(b"\r\n").await {
            flow.mark_failed();
            body_error = Some(format!("upstream write failed: {e}"));
            break;
          }
          req_bytes += head.len() as u64 + len as u64 + 2;
        } else if let Err(e) = flow.write_all(&chunk).await {
          flow.mark_failed();
          body_error = Some(format!("upstream write failed: {e}"));
          break;
        } else {
          req_bytes += len as u64;
        }
        body_total += len as u64;
      }
      Some(Err(e)) => {
        body_error = Some(format!("request body error: {e}"));
        break;
      }
      None => break,
    }
  }
  if body_error.is_none() {
    let trailers = match req.recv_trailers().await {
      Ok(t) => t,
      Err(e) => {
        body_error = Some(format!("request trailers error: {e}"));
        None
      }
    };
    if body_error.is_none() && chunked_translate {
      if let Some(trailers) = trailers.filter(|t| !t.is_empty()) {
        let mut chunk_tail = String::from("0\r\n");
        for (name, value) in trailers.iter() {
          let Ok(v) = value.to_str() else {
            body_error = Some("non-UTF8 request trailer".into());
            break;
          };
          chunk_tail.push_str(&format!("{}: {}\r\n", name.as_str(), v));
        }
        chunk_tail.push_str("\r\n");
        if body_error.is_none() {
          if let Err(e) = flow.write_all(chunk_tail.as_bytes()).await {
            flow.mark_failed();
            body_error = Some(format!("upstream write failed: {e}"));
          } else {
            req_bytes += chunk_tail.len() as u64;
          }
        }
      } else if let Err(e) = flow.write_all(b"0\r\n\r\n").await {
        flow.mark_failed();
        body_error = Some(format!("upstream write failed: {e}"));
      } else {
        req_bytes += 5;
      }
    }
  }
  if body_error.is_none()
    && let Some(cl) = content_length
    && body_total != cl
  {
    body_error = Some("request body shorter than content-length".into());
  }
  if let Some(err) = body_error {
    let _ = send_visitor_error(respond, 400, &[], plan.request_id.as_deref()).await;
    finish_h2_event(&plan, Some(400), req_bytes, 0, Some(err));
    return;
  }

  // 读取上游 HTTP/1.1 响应头。
  let mut rbuf = FlowBuf::new();
  let (head, framing, upstream_http10) = loop {
    let raw = match rbuf.read_head(flow).await {
      Ok(Some(raw)) => raw,
      Ok(None) => {
        flow.mark_failed();
        let _ = send_visitor_error(respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          req_bytes,
          0,
          Some("upstream closed without response".into()),
        );
        return;
      }
      Err(e) => {
        flow.mark_failed();
        let _ = send_visitor_error(respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          req_bytes,
          0,
          Some(format!("response head failed: {e}")),
        );
        return;
      }
    };
    plan
      .inspector
      .http
      .record_ttfb(&plan.tunnel, plan.started.elapsed());
    let upstream_http10 = raw.starts_with(b"HTTP/1.0");
    let (head, framing) = match parse_response_head(&raw, parsed.is_head()) {
      Ok(v) => v,
      Err(e) => {
        flow.mark_failed();
        let _ = send_visitor_error(respond, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          req_bytes,
          0,
          Some(format!("invalid response: {e}")),
        );
        return;
      }
    };
    if (100..200).contains(&head.status) && head.status != 101 {
      continue;
    }
    break (head, framing, upstream_http10);
  };
  if head.status == 101 {
    flow.mark_failed();
    let _ = send_visitor_error(respond, 502, &[], plan.request_id.as_deref()).await;
    finish_h2_event(
      &plan,
      Some(502),
      req_bytes,
      0,
      Some("upstream 101 upgrade not supported over HTTP/2".into()),
    );
    return;
  }
  let status = head.status;
  let mut out_headers = transform_response_headers(&head, plan.request_id.as_deref(), &plan.rule);
  apply_alt_svc_header(&mut out_headers, &plan.rule, plan.alt_svc.as_deref());
  set_inspector_response_from_headers(&plan, status, &out_headers);
  let header_bytes = headers_estimate(&out_headers);
  let resp = match build_h2_response(status, &out_headers) {
    Ok(r) => r,
    Err(e) => {
      flow.mark_failed();
      let _ = send_visitor_error(respond, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(status),
        req_bytes,
        header_bytes,
        Some(format!("invalid response headers: {e}")),
      );
      return;
    }
  };

  let response_reusable = !matches!(framing, ResponseFraming::UntilEof);
  let no_body = matches!(framing, ResponseFraming::NoBody | ResponseFraming::Fixed(0));
  if no_body {
    if let Err(e) = respond.send_head(resp, true).await {
      finish_h2_event(
        &plan,
        Some(status),
        req_bytes,
        header_bytes,
        Some(format!("visitor response failed: {e}")),
      );
      lease.release(false);
      return;
    }
    finish_h2_event(&plan, Some(status), req_bytes, header_bytes, None);
    let leftover = rbuf.take_remaining();
    let reusable = lease.is_pooled()
      && !lease.failed_flag()
      && upstream_response_keep_alive(upstream_http10, &head.headers)
      && leftover.is_empty();
    lease.release(reusable);
    return;
  }
  if let Err(e) = respond.send_head(resp, false).await {
    finish_h2_event(
      &plan,
      Some(status),
      req_bytes,
      header_bytes,
      Some(format!("visitor response failed: {e}")),
    );
    lease.release(false);
    return;
  }
  let mut resp_bytes = header_bytes;
  let mut error: Option<String> = None;
  match framing {
    ResponseFraming::Fixed(mut remaining) => {
      while remaining > 0 {
        let want = remaining.min(64 * 1024) as usize;
        match rbuf.read_up_to(flow, want).await {
          Ok(Some(chunk)) => {
            let len = chunk.len() as u64;
            if let Err(e) = respond.send_data(Bytes::from(chunk), false).await {
              error = Some(format!("visitor write failed: {e}"));
              break;
            }
            resp_bytes += len;
            remaining -= len;
          }
          Ok(None) => {
            flow.mark_failed();
            error = Some("unexpected eof in response body".into());
            break;
          }
          Err(e) => {
            error = Some(format!("response body failed: {e}"));
            break;
          }
        }
      }
      if error.is_none()
        && let Err(e) = respond.send_data(Bytes::new(), true).await
      {
        error = Some(format!("visitor end stream failed: {e}"));
      }
    }
    ResponseFraming::Chunked => {
      let mut trailers_count = 0usize;
      loop {
        let line = match rbuf.read_line(flow, MAX_LINE_SIZE).await {
          Ok(l) => l,
          Err(e) => {
            error = Some(format!("chunk line failed: {e}"));
            break;
          }
        };
        let text = String::from_utf8_lossy(&line);
        let size_part = text
          .trim_end_matches("\r\n")
          .split(';')
          .next()
          .unwrap_or("")
          .trim();
        let size = match usize::from_str_radix(size_part, 16) {
          Ok(n) => n,
          Err(_) => {
            flow.mark_failed();
            error = Some("invalid response chunk size".into());
            break;
          }
        };
        if size == 0 {
          let mut trailers_map = HeaderMap::new();
          loop {
            trailers_count += 1;
            if trailers_count > TRAILERS_MAX {
              flow.mark_failed();
              error = Some("too many response trailers".into());
              break;
            }
            let tline = match rbuf.read_line(flow, MAX_LINE_SIZE).await {
              Ok(l) => l,
              Err(e) => {
                error = Some(format!("response trailer failed: {e}"));
                break;
              }
            };
            if tline == b"\r\n" {
              break;
            }
            let ttext = String::from_utf8_lossy(&tline);
            let trimmed = ttext.trim_end_matches("\r\n");
            let Some((name, value)) = trimmed.split_once(':') else {
              flow.mark_failed();
              error = Some("invalid response trailer".into());
              break;
            };
            let lower = name.trim().to_ascii_lowercase();
            if !valid_header_name(&lower) || !valid_header_value(value.trim()) {
              flow.mark_failed();
              error = Some("invalid response trailer header".into());
              break;
            }
            if let (Ok(hn), Ok(hv)) = (
              HeaderName::from_bytes(lower.as_bytes()),
              HeaderValue::from_str(value.trim()),
            ) {
              trailers_map.append(hn, hv);
            }
          }
          if error.is_none() {
            if trailers_map.is_empty() {
              if let Err(e) = respond.send_data(Bytes::new(), true).await {
                error = Some(format!("visitor end stream failed: {e}"));
              }
            } else {
              if let Err(e) = respond.send_trailers(trailers_map).await {
                error = Some(format!("visitor trailers failed: {e}"));
              }
            }
          }
          break;
        }
        let chunk = match rbuf.read_exact_bytes(flow, size).await {
          Ok(c) => c,
          Err(e) => {
            error = Some(format!("response body failed: {e}"));
            break;
          }
        };
        let len = chunk.len() as u64;
        if let Err(e) = respond.send_data(Bytes::from(chunk), false).await {
          error = Some(format!("visitor write failed: {e}"));
          break;
        }
        resp_bytes += len;
        let crlf = match rbuf.read_line(flow, 2).await {
          Ok(l) => l,
          Err(e) => {
            error = Some(format!("response chunk terminator failed: {e}"));
            break;
          }
        };
        if crlf != b"\r\n" {
          flow.mark_failed();
          error = Some("invalid response chunk terminator".into());
          break;
        }
      }
    }
    ResponseFraming::UntilEof => loop {
      match rbuf.read_up_to(flow, 64 * 1024).await {
        Ok(Some(chunk)) => {
          let len = chunk.len() as u64;
          if let Err(e) = respond.send_data(Bytes::from(chunk), false).await {
            error = Some(format!("visitor write failed: {e}"));
            break;
          }
          resp_bytes += len;
        }
        Ok(None) => {
          if let Err(e) = respond.send_data(Bytes::new(), true).await {
            error = Some(format!("visitor end stream failed: {e}"));
          }
          break;
        }
        Err(e) => {
          error = Some(format!("response body failed: {e}"));
          break;
        }
      }
    },
    ResponseFraming::NoBody => {}
  }
  // 上游读取/协议错误在发生处直接标记 flow 失败；访客写失败不标记故障，
  // 但响应未完整转发，因此这里仍禁止复用该上游连接。
  let incomplete = error.is_some();
  finish_h2_event(&plan, Some(status), req_bytes, resp_bytes, error);
  let leftover = rbuf.take_remaining();
  let reusable = lease.is_pooled()
    && !lease.failed_flag()
    && !incomplete
    && response_reusable
    && upstream_response_keep_alive(upstream_http10, &head.headers)
    && leftover.is_empty();
  lease.release(reusable);
  let _ = _protocol;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn forward_visitor_to_h2(
  core: &ServerCore,
  key: &TunnelKey,
  plan: ForwardPlan,
  parsed: crate::http_proxy::ParsedRequest,
  mut visitor_req: VisitorRequest,
  mut visitor_resp: VisitorResponder,
  _protocol: &'static str,
) {
  if let Err(e) = build_h2_upstream_request(&plan, &parsed) {
    let _ = send_visitor_error(&mut visitor_resp, 502, &[], plan.request_id.as_deref()).await;
    finish_h2_event(&plan, Some(502), 0, 0, Some(e));
    return;
  }
  let request_end = visitor_req.is_end_stream();
  let request_host = parsed.host.as_deref();
  let request_prefers_direct = parsed.prefers_direct_flow();
  let idempotent = matches!(parsed.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
  let mut lease = match crate::upstream_pool::acquire_h2_upstream(
    core,
    key,
    &plan.rule,
    request_host,
    plan.request_id.as_deref(),
    plan.trace.trace_id.as_deref(),
    true,
    request_prefers_direct,
  )
  .await
  {
    Ok(l) => l,
    Err(e) => {
      if e.is_alpn_mismatch() {
        core.record_upstream_alpn_mismatch(&plan.tunnel);
      }
      let (status, extra, msg) = h2_acquire_error(&e);
      let _ = send_visitor_error(
        &mut visitor_resp,
        status,
        &extra,
        plan.request_id.as_deref(),
      )
      .await;
      finish_h2_event(&plan, Some(status), 0, 0, Some(msg));
      return;
    }
  };
  let mut retried = false;
  let (response_fut, mut up_send) = loop {
    let send_req = match lease.send_handle() {
      Some(s) => s,
      None => {
        lease.mark_failed();
        if lease.reused() && !retried && idempotent && request_end {
          retried = true;
          lease.discard();
          lease = match crate::upstream_pool::acquire_h2_upstream(
            core,
            key,
            &plan.rule,
            request_host,
            plan.request_id.as_deref(),
            plan.trace.trace_id.as_deref(),
            false,
            request_prefers_direct,
          )
          .await
          {
            Ok(l) => l,
            Err(e) => {
              if e.is_alpn_mismatch() {
                core.record_upstream_alpn_mismatch(&plan.tunnel);
              }
              let (status, extra, msg) = h2_acquire_error(&e);
              let _ = send_visitor_error(
                &mut visitor_resp,
                status,
                &extra,
                plan.request_id.as_deref(),
              )
              .await;
              finish_h2_event(&plan, Some(status), 0, 0, Some(msg));
              return;
            }
          };
          continue;
        }
        lease.discard();
        let _ = send_visitor_error(&mut visitor_resp, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(
          &plan,
          Some(502),
          0,
          0,
          Some("upstream h2 connection unavailable".into()),
        );
        return;
      }
    };
    let upstream_req = match build_h2_upstream_request(&plan, &parsed) {
      Ok(r) => r,
      Err(e) => {
        lease.discard();
        let _ = send_visitor_error(&mut visitor_resp, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(&plan, Some(502), 0, 0, Some(e));
        return;
      }
    };
    let send_res = match send_req.ready().await {
      Ok(mut ready) => match ready.send_request(upstream_req, request_end) {
        Ok(v) => Ok(v),
        Err(e) => Err(format!("upstream h2 request failed: {e}")),
      },
      Err(e) => Err(format!("upstream h2 not ready: {e}")),
    };
    match send_res {
      Ok((response_fut, up_send)) => {
        if lease.reused()
          && let Some(id) = plan.event_id
        {
          plan.inspector.set_upstream_reused(id, true);
        }
        break (response_fut, up_send);
      }
      Err(msg) => {
        let reused = lease.reused();
        lease.mark_failed();
        if reused && !retried && idempotent && request_end {
          retried = true;
          lease.discard();
          lease = match crate::upstream_pool::acquire_h2_upstream(
            core,
            key,
            &plan.rule,
            request_host,
            plan.request_id.as_deref(),
            plan.trace.trace_id.as_deref(),
            false,
            request_prefers_direct,
          )
          .await
          {
            Ok(l) => l,
            Err(e) => {
              if e.is_alpn_mismatch() {
                core.record_upstream_alpn_mismatch(&plan.tunnel);
              }
              let (status, extra, emsg) = h2_acquire_error(&e);
              let _ = send_visitor_error(
                &mut visitor_resp,
                status,
                &extra,
                plan.request_id.as_deref(),
              )
              .await;
              finish_h2_event(&plan, Some(status), 0, 0, Some(emsg));
              return;
            }
          };
          continue;
        }
        lease.discard();
        let _ = send_visitor_error(&mut visitor_resp, 502, &[], plan.request_id.as_deref()).await;
        finish_h2_event(&plan, Some(502), 0, 0, Some(msg));
        return;
      }
    }
  };

  let req_body_bytes = Arc::new(AtomicU64::new(0));
  let req_body_bytes_task = req_body_bytes.clone();
  let cleanup_body = lease.cleanup_arc();
  let body_task = if request_end {
    None
  } else {
    Some(tokio::spawn(async move {
      let mut total = 0u64;
      loop {
        match visitor_req.recv_data().await {
          Some(Ok(chunk)) => {
            let len = chunk.len();

            if len == 0 {
              continue;
            }
            if let Err(e) = send_h2_client_data(&mut up_send, chunk, false).await {
              cleanup_body.mark_failed();
              return Err(e);
            }
            total += len as u64;
            req_body_bytes_task.store(total, Ordering::Relaxed);
          }
          Some(Err(e)) => return Err(format!("request body error: {e}")),
          None => break,
        }
      }
      match visitor_req.recv_trailers().await {
        Ok(Some(trailers)) if !trailers.is_empty() => up_send
          .send_trailers(strip_trailers_map(trailers))
          .map_err(|e| e.to_string()),
        Ok(_) => send_h2_client_data(&mut up_send, Bytes::new(), true).await,
        Err(e) => Err(format!("request trailers error: {e}")),
      }
    }))
  };

  let response = match tokio::time::timeout(RESPONSE_HEAD_TIMEOUT, response_fut).await {
    Ok(Ok(r)) => r,
    Ok(Err(e)) => {
      lease.mark_failed();
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      let _ = send_visitor_error(&mut visitor_resp, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(502),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        0,
        Some(format!("upstream h2 response error: {e}")),
      );
      return;
    }
    Err(_) => {
      lease.mark_failed();
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      let _ = send_visitor_error(&mut visitor_resp, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(504),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        0,
        Some("upstream h2 response timed out".into()),
      );
      return;
    }
  };
  plan
    .inspector
    .http
    .record_ttfb(&plan.tunnel, plan.started.elapsed());
  let status = response.status().as_u16();
  let upstream_headers = match h2_header_pairs(response.headers()) {
    Ok(h) => h,
    Err(e) => {
      lease.mark_failed();
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      let _ = send_visitor_error(&mut visitor_resp, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(502),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        0,
        Some(e),
      );
      return;
    }
  };
  let upstream_head = ResponseHead {
    status,
    reason: String::new(),
    headers: upstream_headers,
  };
  let mut out_headers =
    transform_response_headers(&upstream_head, plan.request_id.as_deref(), &plan.rule);
  apply_alt_svc_header(&mut out_headers, &plan.rule, plan.alt_svc.as_deref());
  set_inspector_response_from_headers(&plan, status, &out_headers);
  let header_bytes = headers_estimate(&out_headers);
  let out_resp = match build_h2_response(status, &out_headers) {
    Ok(r) => r,
    Err(e) => {
      lease.mark_failed();
      if let Some(t) = &body_task {
        t.abort();
      }
      lease.discard();
      let _ = send_visitor_error(&mut visitor_resp, 502, &[], plan.request_id.as_deref()).await;
      finish_h2_event(
        &plan,
        Some(502),
        part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
        0,
        Some(e),
      );
      return;
    }
  };
  if let Err(e) = visitor_resp.send_head(out_resp, false).await {
    if let Some(t) = &body_task {
      t.abort();
    }
    lease.discard();
    finish_h2_event(
      &plan,
      Some(status),
      part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
      header_bytes,
      Some(format!("visitor response failed: {e}")),
    );
    return;
  }
  let mut resp_bytes = header_bytes;
  let mut body_recv = response.into_body();
  let mut error: Option<String> = None;
  loop {
    match body_recv.data().await {
      Some(Ok(chunk)) => {
        let len = chunk.len();
        let _ = body_recv.flow_control().release_capacity(len);
        if len == 0 {
          continue;
        }
        if let Err(e) = visitor_resp.send_data(chunk, false).await {
          error = Some(format!("visitor write failed: {e}"));
          break;
        }
        resp_bytes += len as u64;
      }
      Some(Err(e)) => {
        lease.mark_failed();
        error = Some(format!("upstream h2 response body error: {e}"));
        break;
      }
      None => break,
    }
  }
  if error.is_none() {
    match body_recv.trailers().await {
      Ok(Some(trailers)) if !trailers.is_empty() => {
        if let Err(e) = visitor_resp
          .send_trailers(strip_trailers_map(trailers))
          .await
        {
          error = Some(format!("visitor trailers failed: {e}"));
        }
      }
      Ok(_) => {
        if let Err(e) = visitor_resp.send_data(Bytes::new(), true).await {
          error = Some(format!("visitor end stream failed: {e}"));
        }
      }
      Err(e) => {
        lease.mark_failed();
        error = Some(format!("upstream h2 trailers error: {e}"));
      }
    }
  }
  if let Some(t) = body_task {
    if t.is_finished() {
      match t.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
          if error.is_none() {
            error = Some(format!("request body error: {e}"));
          }
        }
        Err(_) => {}
      }
    } else {
      t.abort();
    }
  }
  let failed = error.is_some();
  finish_h2_event(
    &plan,
    Some(status),
    part_request_bytes(&plan, req_body_bytes.load(Ordering::Relaxed)),
    resp_bytes,
    error,
  );
  if failed {
    lease.discard();
  } else {
    lease.release();
  }
}
