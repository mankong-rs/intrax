//! 确定性负载字节与抽样校验。负载模式按 8 KiB 为一段取常量字节，
//! 读写两端只需按固定步长比对，开销可忽略。

/// 绝对偏移 `offset` 处的期望字节。
#[inline]
pub fn expected_byte(offset: u64) -> u8 {
  ((offset >> 13) as u8).wrapping_mul(31).wrapping_add(0x5A)
}

/// 校验抽样步长（字节）。
pub const SAMPLE_STRIDE: usize = 4096;

/// 用从绝对偏移 `offset` 开始的负载模式填充 `buf`。
pub fn fill_block(buf: &mut [u8], offset: u64) {
  let mut pos = 0usize;
  while pos < buf.len() {
    let abs = offset + pos as u64;
    let run_end_abs = (abs | 0x1FFF) + 1;
    let run_len = ((run_end_abs - abs) as usize).min(buf.len() - pos);
    buf[pos..pos + run_len].fill(expected_byte(abs));
    pos += run_len;
  }
}

/// 抽样校验 `buf`（其首字节对应绝对偏移 `offset`），返回不匹配的样本数。
pub fn verify(buf: &[u8], offset: u64) -> u64 {
  let mut bad = 0u64;
  let mut i = 0usize;
  while i < buf.len() {
    if buf[i] != expected_byte(offset + i as u64) {
      bad += 1;
    }
    i += SAMPLE_STRIDE;
  }
  bad
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn fill_then_verify_round_trip_at_unaligned_offsets() {
    let mut buf = vec![0u8; 70_000];
    for start in [0u64, 1, 8191, 8192, 13_107, 65_536] {
      fill_block(&mut buf, start);
      assert_eq!(verify(&buf, start), 0, "start={start}");
      assert_eq!(buf[0], expected_byte(start));
      assert_eq!(
        buf[buf.len() - 1],
        expected_byte(start + buf.len() as u64 - 1)
      );
    }
  }

  #[test]
  fn corrupted_byte_is_detected() {
    let mut buf = vec![0u8; 16_384];
    fill_block(&mut buf, 0);
    buf[8192] = buf[8192].wrapping_add(1);
    assert!(verify(&buf, 0) >= 1);
  }
}
