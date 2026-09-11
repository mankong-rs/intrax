//! 持久化流量账本：累计快照 + append-only JSONL 增量 + 区间聚合。

use serde::{Deserialize, Serialize};

/// 一个计量单元（隧道或客户端）的累计值。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acc {
  pub egress: u64,
  pub ingress: u64,
  pub flows: u64,
  pub errors: u64,
}

impl Acc {
  pub fn is_zero(&self) -> bool {
    self.egress == 0 && self.ingress == 0 && self.flows == 0 && self.errors == 0
  }
}

fn acc_delta(cur: &Acc, prev: &Acc) -> Acc {
  Acc {
    egress: cur.egress.saturating_sub(prev.egress),
    ingress: cur.ingress.saturating_sub(prev.ingress),
    flows: cur.flows.saturating_sub(prev.flows),
    errors: cur.errors.saturating_sub(prev.errors),
  }
}

/// 从天数（自 1970-01-01 UTC）换算公历日期（Howard Hinnant 算法）。
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
  let z = z + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = (z - era * 146_097) as u64;
  let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
  let y = yoe as i64 + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
  let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
  (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 公历日期换算为自 1970-01-01 UTC 的天数。
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
  let y = if m <= 2 { y - 1 } else { y };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = (y - era * 400) as u64;
  let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
  let doy = (153 * mp + 2) / 5 + d as i64 - 1;
  let doe = yoe as i64 * 365 + yoe as i64 / 4 - yoe as i64 / 100 + doy;
  era * 146_097 + doe - 719_468
}

/// UTC 日文件名，如 `1970-01-02`。
pub fn day_str(ts: u64) -> String {
  let (y, m, d) = civil_from_days((ts / 86_400) as i64);
  format!("{y:04}-{m:02}-{d:02}")
}

/// 某时间戳所在 UTC 日的起点（秒）。
pub fn day_start_utc(ts: u64) -> u64 {
  ts - ts % 86_400
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn date_conversion_known_values() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(2000, 1, 1), 10957);
    assert_eq!(days_from_civil(2024, 1, 1), 19723);
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(10957), (2000, 1, 1));
    assert_eq!(civil_from_days(19723), (2024, 1, 1));
  }

  #[test]
  fn day_helpers() {
    assert_eq!(day_str(0), "1970-01-01");
    assert_eq!(day_str(86_400), "1970-01-02");
    assert_eq!(day_start_utc(86_401), 86_400);
  }

  #[test]
  fn acc_delta_saturates_on_reset() {
    let prev = Acc {
      egress: 100,
      ingress: 50,
      flows: 3,
      errors: 0,
    };
    let cur = Acc {
      egress: 10,
      ingress: 50,
      flows: 1,
      errors: 0,
    };
    let d = acc_delta(&cur, &prev);
    assert_eq!(d.egress, 0); // 重置按 0
    assert_eq!(d.ingress, 0);
    assert_eq!(d.flows, 0);
  }
}
