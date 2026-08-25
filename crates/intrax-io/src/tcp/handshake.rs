use intrax_core::msg::DataOpen;
use intrax_core::{Message, StreamDecoder};
use tokio::io::AsyncReadExt;

use crate::error::IoError;

/// 从数据连接读取首帧 DataOpen，返回其字段与 over-read 的多余字节。
pub async fn read_data_open<R: tokio::io::AsyncRead + Unpin>(
  r: &mut R,
) -> Result<(DataOpen, Vec<u8>), IoError> {
  let mut dec = StreamDecoder::new();
  let mut buf = [0u8; 4096];
  loop {
    if let Some(env) = dec.try_next()? {
      let msg = Message::from_envelope(env)?;
      let open = match msg {
        Message::DataOpen(o) => o,
        other => {
          return Err(IoError::Protocol(intrax_core::IntraxError::InvalidData(
            format!("expected DataOpen, got mtype {}", other.mtype()),
          )));
        }
      };
      return Ok((open, dec.drain_buffered()));
    }
    let n = r.read(&mut buf).await?;
    if n == 0 {
      return Err(IoError::Closed);
    }
    dec.push(&buf[..n]);
  }
}
