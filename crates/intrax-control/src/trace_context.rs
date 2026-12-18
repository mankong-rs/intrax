//! v0.11：W3C Trace Context（traceparent/tracestate）解析与上游注入策略（自实现，无额外依赖）。

use intrax_core::config::TraceContextMode;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TracePlan {
  /// 是否从上游请求中剥离访客 traceparent/tracestate（propagate/generate 始终剥离原值）。
  pub strip: bool,
  pub traceparent: Option<String>,
  pub tracestate: Option<String>,
  pub trace_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTraceparent {
  pub trace_id: String,
  pub parent_id: String,
  pub flags: String,
}

fn is_lower_hex(s: &str) -> bool {
  !s.is_empty()
    && s
      .bytes()
      .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_zero_hex(s: &str) -> bool {
  s.bytes().all(|b| b == b'0')
}

/// 解析严格合法的 traceparent：`00-<32 hex>-<16 hex>-<2 hex>`（小写，非全零 trace-id/parent-id）。
pub fn parse_traceparent(raw: &str) -> Option<ParsedTraceparent> {
  let v = raw.trim();
  let mut parts = v.split('-');
  let version = parts.next()?;
  let trace_id = parts.next()?;
  let parent_id = parts.next()?;
  let flags = parts.next()?;
  if parts.next().is_some() {
    return None;
  }
  if version != "00"
    || trace_id.len() != 32
    || parent_id.len() != 16
    || flags.len() != 2
    || !is_lower_hex(trace_id)
    || !is_lower_hex(parent_id)
    || !is_lower_hex(flags)
    || is_zero_hex(trace_id)
    || is_zero_hex(parent_id)
  {
    return None;
  }
  Some(ParsedTraceparent {
    trace_id: trace_id.to_string(),
    parent_id: parent_id.to_string(),
    flags: flags.to_string(),
  })
}

fn valid_tracestate(raw: &str) -> Option<String> {
  let v = raw.trim();
  if v.is_empty() || v.len() > 512 {
    return None;
  }
  if !v.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
    return None;
  }
  Some(v.to_string())
}

pub fn valid_traceparent(raw: &str) -> bool {
  parse_traceparent(raw).is_some()
}

fn hex_bytes(bytes: &[u8]) -> String {
  let mut out = String::with_capacity(bytes.len() * 2);
  for b in bytes {
    out.push_str(&format!("{b:02x}"));
  }
  out
}

fn random_nonzero_hex(len_bytes: usize, forbidden_zero: bool) -> Option<String> {
  use ring::rand::{SecureRandom, SystemRandom};
  let rng = SystemRandom::new();
  for _ in 0..8 {
    let mut buf = vec![0u8; len_bytes];
    rng.fill(&mut buf).ok()?;
    if forbidden_zero && buf.iter().all(|&b| b == 0) {
      continue;
    }
    if buf.iter().all(|_| false) {
      continue;
    }
    let s = hex_bytes(&buf);
    if forbidden_zero && is_zero_hex(&s) {
      continue;
    }
    return Some(s);
  }
  None
}

fn new_span_id() -> String {
  random_nonzero_hex(8, true).unwrap_or_else(|| {
    let n = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_nanos() as u64)
      .unwrap_or(0x1234_5678_9abc_def0);
    let v = if n == 0 { 1 } else { n };
    format!("{v:016x}")
  })
}

fn new_trace_id() -> String {
  random_nonzero_hex(16, true).unwrap_or_else(|| {
    let n = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_nanos())
      .unwrap_or(0x1234_5678_9abc_def0);
    let hi = (n as u64) | 1;
    let lo = ((n >> 64) as u64) ^ 0x9e37_79b9_7f4a_7c15 | 1;
    format!("{hi:016x}{lo:016x}")
  })
}

fn visitor_headers(headers: &[(String, String)]) -> (Option<&str>, Option<&str>, bool) {
  let mut traceparents: Vec<&str> = Vec::new();
  let mut tracestate: Option<&str> = None;
  for (name, value) in headers {
    if name.eq_ignore_ascii_case("traceparent") {
      traceparents.push(value.as_str());
    } else if name.eq_ignore_ascii_case("tracestate") && tracestate.is_none() {
      tracestate = Some(value.as_str());
    }
  }
  if traceparents.len() > 1 {
    (None, tracestate, true)
  } else {
    (traceparents.first().copied(), tracestate, false)
  }
}

/// 按配置模式计算上游 trace 头注入/剥离计划与 Inspector trace_id。
pub fn plan_trace_context(mode: TraceContextMode, headers: &[(String, String)]) -> TracePlan {
  if mode == TraceContextMode::Off {
    return TracePlan::default();
  }
  let (raw_tp, raw_ts, multiple_tp) = visitor_headers(headers);
  let parsed = if multiple_tp {
    None
  } else {
    raw_tp.and_then(parse_traceparent)
  };
  match parsed {
    Some(tp) => {
      let span = new_span_id();
      TracePlan {
        strip: true,
        traceparent: Some(format!("00-{}-{}-{}", tp.trace_id, span, tp.flags)),
        tracestate: raw_ts.and_then(valid_tracestate),
        trace_id: Some(tp.trace_id),
      }
    }
    None => match mode {
      TraceContextMode::Propagate => TracePlan {
        strip: true,
        traceparent: None,
        tracestate: None,
        trace_id: None,
      },
      TraceContextMode::Generate => {
        let trace_id = new_trace_id();
        let span = new_span_id();
        TracePlan {
          strip: true,
          traceparent: Some(format!("00-{trace_id}-{span}-01")),
          tracestate: None,
          trace_id: Some(trace_id),
        }
      }
      TraceContextMode::Off => TracePlan::default(),
    },
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
      .iter()
      .map(|(k, v)| (k.to_string(), v.to_string()))
      .collect()
  }

  #[test]
  fn parse_valid_and_reject_malformed() {
    let v = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let p = parse_traceparent(v).unwrap();
    assert_eq!(p.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(p.parent_id, "00f067aa0ba902b7");
    assert_eq!(p.flags, "01");
    for bad in [
      "",
      "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
      "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
      "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
      "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
      "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
      "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",
      "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
      "00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01",
    ] {
      assert!(parse_traceparent(bad).is_none(), "should reject {bad}");
    }
  }

  #[test]
  fn off_does_not_touch_headers_or_trace_id() {
    let plan = plan_trace_context(
      TraceContextMode::Off,
      &headers(&[("traceparent", "garbage")]),
    );
    assert_eq!(plan, TracePlan::default());
  }

  #[test]
  fn propagate_valid_strips_and_injects_child_span() {
    let plan = plan_trace_context(
      TraceContextMode::Propagate,
      &headers(&[
        (
          "traceparent",
          "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
        ("tracestate", "vendor=abc"),
      ]),
    );
    assert!(plan.strip);
    assert_eq!(
      plan.trace_id.as_deref(),
      Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    let tp = plan.traceparent.unwrap();
    assert!(tp.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
    assert!(tp.ends_with("-01"));
    assert_ne!(tp.split('-').nth(2).unwrap(), "00f067aa0ba902b7");
    assert_eq!(plan.tracestate.as_deref(), Some("vendor=abc"));
  }

  #[test]
  fn propagate_invalid_or_missing_strips_without_inject() {
    for hs in [
      headers(&[]),
      headers(&[("traceparent", "bad")]),
      headers(&[(
        "traceparent",
        "00-00000000000000000000000000000000-1111111111111111-01",
      )]),
      headers(&[
        (
          "traceparent",
          "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
        (
          "traceparent",
          "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ),
      ]),
    ] {
      let plan = plan_trace_context(TraceContextMode::Propagate, &hs);
      assert!(plan.strip);
      assert!(plan.traceparent.is_none());
      assert!(plan.trace_id.is_none());
    }
  }

  #[test]
  fn generate_uses_valid_parent_or_creates_new() {
    let valid = plan_trace_context(
      TraceContextMode::Generate,
      &headers(&[(
        "traceparent",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
      )]),
    );
    assert_eq!(
      valid.trace_id.as_deref(),
      Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert!(valid.traceparent.unwrap().ends_with("-00"));

    let generated = plan_trace_context(
      TraceContextMode::Generate,
      &headers(&[("traceparent", "BAD"), ("tracestate", "x")]),
    );
    assert!(generated.strip);
    let tp = generated.traceparent.unwrap();
    let p = parse_traceparent(&tp).unwrap();
    assert_ne!(p.trace_id, "00000000000000000000000000000000");
    assert_eq!(p.flags, "01");
    assert_eq!(generated.trace_id.as_deref(), Some(p.trace_id.as_str()));
    assert!(generated.tracestate.is_none());
  }

  #[test]
  fn tracestate_validation_limits() {
    assert!(valid_tracestate("a=b,c=d").is_some());
    assert!(valid_tracestate("").is_none());
    assert!(valid_tracestate("bad\nvalue").is_none());
    assert!(valid_tracestate(&"a".repeat(513)).is_none());
  }
}
