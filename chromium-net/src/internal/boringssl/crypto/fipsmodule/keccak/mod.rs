// 本目录对应 naiveproxy-go 的 internal/boringssl/crypto/fipsmodule/keccak（见 PORTING-boringssl.md）。

mod keccak;
#[cfg(test)]
mod keccak_test;

pub use keccak::*;
