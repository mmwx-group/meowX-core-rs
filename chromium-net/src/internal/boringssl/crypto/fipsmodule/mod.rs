// internal/boringssl/crypto/fipsmodule：`keccak`、`mldsa`、`mlkem` 对应 Go 基线的同名包；
// `sha`、`hmac`、`aes` 是 Rust 侧从 BoringSSL C 源码补翻的（Go 基线用 Go 标准库）。

#[cfg(feature = "p_bssl_aes")]
pub mod aes;
#[cfg(feature = "p_bssl_digest")]
pub mod hmac;
#[cfg(feature = "p_bssl_keccak")]
pub mod keccak;
#[cfg(feature = "p_bssl_mldsa")]
pub mod mldsa;
#[cfg(feature = "p_bssl_mlkem")]
pub mod mlkem;
#[cfg(feature = "p_bssl_sha")]
pub mod sha;
