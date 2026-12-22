// internal/boringssl/crypto/buf：TLS 用到的 BUF_MEM 操作（见 PORTING-boringssl.md）。

mod buf;
#[cfg(test)]
mod buf_test;

pub use buf::*;
