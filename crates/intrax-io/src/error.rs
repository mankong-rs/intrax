use std::fmt;

use intrax_core::IntraxError;

#[derive(Debug)]
pub enum IoError {
  Io(std::io::Error),
  Tls(String),
  Quic(String),
  Protocol(IntraxError),
  Closed,
  Unsupported,
}

impl From<std::io::Error> for IoError {
  fn from(e: std::io::Error) -> Self {
    IoError::Io(e)
  }
}

impl From<IntraxError> for IoError {
  fn from(e: IntraxError) -> Self {
    IoError::Protocol(e)
  }
}

impl From<rustls::Error> for IoError {
  fn from(e: rustls::Error) -> Self {
    IoError::Tls(e.to_string())
  }
}

impl fmt::Display for IoError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      IoError::Io(e) => write!(f, "io: {e}"),
      IoError::Tls(e) => write!(f, "tls: {e}"),
      IoError::Quic(e) => write!(f, "quic: {e}"),
      IoError::Protocol(e) => write!(f, "protocol: {e}"),
      IoError::Closed => write!(f, "connection closed"),
      IoError::Unsupported => write!(f, "unsupported on this side"),
    }
  }
}

impl std::error::Error for IoError {
  fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
    match self {
      IoError::Io(e) => Some(e),
      _ => None,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn converts_and_displays() {
    let e: IoError = IntraxError::AuthFailed.into();
    assert!(matches!(e, IoError::Protocol(_)));
    assert!(!e.to_string().is_empty());
    let _: &dyn std::error::Error = &e;
  }

  #[test]
  fn unsupported_and_closed() {
    assert!(matches!(IoError::Unsupported, IoError::Unsupported));
    assert!(matches!(IoError::Closed, IoError::Closed));
  }
}
