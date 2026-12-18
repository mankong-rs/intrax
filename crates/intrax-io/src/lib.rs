//! intrax-io：intrax 传输层（TCP/TLS 与 QUIC），数据面与控制通道。

pub const IO_URING_COMPILED: bool = cfg!(feature = "io-uring");

pub mod cert;
pub mod error;
pub mod forward;
pub mod framed;
pub mod ktls;
pub mod limiter;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod mux;
pub mod quic;
pub mod splice;
pub mod tcp;
pub mod transport;

pub use cert::{ALPN_CONTROL, ALPN_DATA, ALPN_MUX};
pub use error::IoError;
pub use forward::{relay, relay_halves, relay_with_prefix};
pub use quic::{QuicAcceptor, QuicControlAcceptor, QuicDataAcceptor, QuicDialer};
pub use tcp::{TcpAcceptor, TcpControlAcceptor, TcpDataAcceptor, TcpDialer};
pub use transport::{
  ControlAcceptor, ControlChannel, DataAcceptor, DataRead, DataStream, DataWrite, Dialer,
  TransportName,
};
