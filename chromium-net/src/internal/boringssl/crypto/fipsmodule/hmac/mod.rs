// internal/boringssl/crypto/fipsmodule/hmac：Rust 侧从 BoringSSL C 源码补翻的 HMAC
// （Go 基线在这些地方用的是 Go 标准库 crypto/hmac）。

mod hmac;
pub use hmac::*;

#[cfg(test)]
mod hmac_test;
