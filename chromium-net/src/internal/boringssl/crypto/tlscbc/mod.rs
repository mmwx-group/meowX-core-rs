// internal/boringssl/crypto/tlscbc：TLS 1.2 AES-CBC-SHA1 记录的加解密与 MAC
// （Lucky13 的常数时间防护在 `tls_cbc.rs`）。
//
// Go 包里的 `sha1.go`、`md32_common.go` 没有对应文件：Go 标准库不给出 SHA-1 的链接变量，
// 那边只好自带一份；这里同 C 一样直接用 `fipsmodule::sha` 的 `ShaCtx` 与 `sha1_transform`。

mod aead;
mod e_tls;
pub use e_tls::*;
mod tls_cbc;
use tls_cbc::*;

#[cfg(test)]
mod e_tls_test;
#[cfg(test)]
mod reference_test;
#[cfg(test)]
mod sha1_test;
