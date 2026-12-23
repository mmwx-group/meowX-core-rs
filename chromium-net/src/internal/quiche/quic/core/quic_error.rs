// Rust 侧新增（Go 没有对应文件）：Go 的 error 接口在 QUIC 内部装的几种具体值。
// Go 用类型断言区分 *ConnectionError 与 *StreamError，这里用枚举。

use std::fmt;
use std::rc::Rc;

use super::*;
use crate::internal::boringssl::ssl;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicError {
    Connection(Rc<ConnectionError>),
    Stream(StreamError),
    /// A Chromium net error (base.ERR_* in Go).
    Net(i32),
    /// Any other error of the TLS stack.
    Tls(Rc<ssl::Error>),
    /// io.EOF
    Eof,
    /// io.ErrUnexpectedEOF
    UnexpectedEof,
    /// io.ErrShortWrite
    ShortWrite,
    /// net.ErrClosed
    Closed,
    /// context.Canceled
    Canceled,
    /// errStopPacketProcessing: the visitor stops the current packet without
    /// closing the connection.
    StopPacketProcessing,
    /// errors.New / fmt.Errorf
    Message(Rc<str>),
}

impl QuicError {
    pub fn new(message: impl AsRef<str>) -> QuicError {
        QuicError::Message(Rc::from(message.as_ref()))
    }
    pub fn connection(&self) -> Option<&ConnectionError> {
        match self {
            QuicError::Connection(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ConnectionError> for QuicError {
    fn from(e: ConnectionError) -> QuicError {
        QuicError::Connection(Rc::new(e))
    }
}

impl From<StreamError> for QuicError {
    fn from(e: StreamError) -> QuicError {
        QuicError::Stream(e)
    }
}

impl fmt::Display for QuicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuicError::Connection(e) => e.fmt(f),
            QuicError::Stream(e) => e.fmt(f),
            QuicError::Net(code) => write!(f, "net error {code}"),
            QuicError::Tls(e) => e.fmt(f),
            QuicError::Eof => f.write_str("EOF"),
            QuicError::UnexpectedEof => f.write_str("unexpected EOF"),
            QuicError::ShortWrite => f.write_str("short write"),
            QuicError::Closed => f.write_str("use of closed network connection"),
            QuicError::Canceled => f.write_str("context canceled"),
            QuicError::StopPacketProcessing => f.write_str("quic: visitor stopped processing packet"),
            QuicError::Message(m) => f.write_str(m),
        }
    }
}
