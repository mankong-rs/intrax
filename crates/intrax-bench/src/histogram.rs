//! 对数等比延迟直方图：相邻桶上界之比为 1.02，可在多连接间合并后计算分位数。

const RATIO: f64 = 1.02;
const MIN_MS: f64 = 0.001;
const MAX_MS: f64 = 30_000.0;

#[derive(Debug, Clone)]
pub struct Histogram {
  /// 各桶上界（毫秒，升序）；`counts` 比它多一个溢出桶。
  bounds: Vec<f64>,
  counts: Vec<u64>,
  count: u64,
  sum: f64,
  max: f64,
}

impl Default for Histogram {
  fn default() -> Self {
    Self::new()
  }
}

impl Histogram {
  pub fn new() -> Self {
    let mut bounds = Vec::new();
    let mut b = MIN_MS;
    while b < MAX_MS {
      bounds.push(b);
      b *= RATIO;
    }
    bounds.push(MAX_MS);
    let counts = vec![0u64; bounds.len() + 1];
    Self {
      bounds,
      counts,
      count: 0,
      sum: 0.0,
      max: 0.0,
    }
  }

  pub fn record(&mut self, ms: f64) {
    if ms.is_nan() || ms < 0.0 {
      return;
    }
    let idx = self.bounds.partition_point(|&b| b < ms);
    self.counts[idx] += 1;
    self.count += 1;
    self.sum += ms;
    if ms > self.max {
      self.max = ms;
    }
  }

  pub fn merge(&mut self, other: &Histogram) {
    for (c, o) in self.counts.iter_mut().zip(&other.counts) {
      *c += o;
    }
    self.count += other.count;
    self.sum += other.sum;
    self.max = self.max.max(other.max);
  }

  pub fn count(&self) -> u64 {
    self.count
  }

  /// 桶内线性插值的分位数；无样本时返回 `None`。
  pub fn percentile(&self, p: f64) -> Option<f64> {
    if self.count == 0 {
      return None;
    }
    let target = ((self.count as f64) * p / 100.0).ceil().max(1.0) as u64;
    let mut seen = 0u64;
    for (i, &c) in self.counts.iter().enumerate() {
      if seen + c >= target {
        let lower = if i == 0 { 0.0 } else { self.bounds[i - 1] };
        let upper = self.bounds.get(i).copied();
        let Some(upper) = upper else {
          return Some(self.max.max(lower));
        };
        if c == 0 {
          return Some(upper);
        }
        let frac = (target - seen) as f64 / c as f64;
        return Some(lower + (upper - lower) * frac);
      }
      seen += c;
    }
    Some(self.max)
  }

  pub fn summary(&self) -> serde_json::Value {
    serde_json::json!({
      "count": self.count(),
      "sum_ms": round4(self.sum),
      "max_ms": round4(self.max),
      "p50": self.percentile(50.0).map(round4),
      "p90": self.percentile(90.0).map(round4),
      "p99": self.percentile(99.0).map(round4),
      "p999": self.percentile(99.9).map(round4),
    })
  }
}

fn round4(v: f64) -> f64 {
  (v * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn percentiles_within_bucket_resolution() {
    let mut h = Histogram::new();
    for i in 1..=1000u32 {
      h.record(f64::from(i) * 0.01);
    }
    let p50 = h.percentile(50.0).unwrap();
    let p99 = h.percentile(99.0).unwrap();
    assert!((4.9..=5.3).contains(&p50), "p50={p50}");
    assert!((9.8..=10.3).contains(&p99), "p99={p99}");
    assert_eq!(h.count(), 1000);
    assert_eq!(h.percentile(50.0), Some(p50));
  }

  #[test]
  fn merge_and_empty() {
    let mut a = Histogram::new();
    let mut b = Histogram::new();
    assert_eq!(a.percentile(99.0), None);
    b.record(1.0);
    b.record(2.0);
    a.merge(&b);
    a.merge(&b);
    assert_eq!(a.count(), 4);
    assert_eq!(a.max, 2.0);
    assert!((1.9..2.1).contains(&a.percentile(75.0).unwrap()));
  }

  #[test]
  fn overflow_and_invalid_samples() {
    let mut h = Histogram::new();
    h.record(f64::NAN);
    h.record(-1.0);
    assert_eq!(h.count(), 0);
    h.record(1.0e9);
    assert_eq!(h.count(), 1);
    assert_eq!(h.percentile(50.0), Some(1.0e9));
  }
}
