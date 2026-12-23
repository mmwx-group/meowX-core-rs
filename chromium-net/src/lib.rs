//! Chromium 客户端网络栈（NaiveProxy v154.0.8037.49-5）的 Rust 移植。
//! 翻译基线、约定与文件对应表见 crate 根目录的 PORTING.md。

pub mod internal;
#[cfg(feature = "p_naive")]
mod client;
#[cfg(all(test, feature = "p_naive"))]
mod client_quic_test;
#[cfg(feature = "p_naive")]
mod transport;

#[cfg(feature = "p_naive")]
pub use client::{Client, Config, ConnectFailure, DialError, Protocol, Trust, TunnelStream};
#[cfg(feature = "p_naive")]
pub use transport::*;
