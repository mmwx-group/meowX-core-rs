// internal/boringssl/crypto/curve25519：X25519。`curve25519.rs` 对应 Go 基线的同名文件，其余是 Rust 侧
// 从 BoringSSL C 补翻的（Go 基线把标量乘法交给了标准库 crypto/ecdh），见 PORTING-boringssl.md。

mod curve25519;
pub use curve25519::*;

mod curve25519_fe;
mod curve25519_ge;
mod curve25519_tables;

// C 用 `#if defined(OPENSSL_64_BIT)` 选域运算的肢宽；上面几个文件只通过 `super::fiat` 引用选中的那份。
// 测试构建在 64 位主机上也编 32 位那份，由 `curve25519_32_test.rs` 跑整条路径。
#[cfg(any(target_pointer_width = "32", test))]
mod curve25519_32;
#[cfg(target_pointer_width = "64")]
mod curve25519_64;
#[cfg(target_pointer_width = "32")]
use curve25519_32 as fiat;
#[cfg(target_pointer_width = "64")]
use curve25519_64 as fiat;

#[cfg(test)]
mod curve25519_32_test;
#[cfg(test)]
mod curve25519_test;
#[cfg(test)]
mod x25519_test;
