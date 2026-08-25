//! intrax-io：intrax 传输层（TCP/TLS 与 QUIC），数据面与控制通道。

pub mod cert;
pub mod error;
pub mod framed;
pub mod tcp;
pub mod transport;

pub use cert::{ALPN_CONTROL, ALPN_DATA};
pub use error::IoError;
pub use tcp::{TcpAcceptor, TcpDialer};
pub use transport::{Acceptor, ControlChannel, DataStream, Dialer, TransportName};