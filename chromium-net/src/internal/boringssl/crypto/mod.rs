// internal/boringssl/crypto：一个 Go 包一个目录模块；`internal.rs` 与 `fipsmodule/{sha,hmac,aes}`
// 是 Rust 侧从 BoringSSL C 源码补翻的（Go 基线在这些地方用的是 Go 标准库），见 PORTING-boringssl.md。

pub mod internal;
#[cfg(test)]
mod internal_test;

#[cfg(feature = "p_bssl_aead")]
pub mod aead;
#[cfg(feature = "p_bssl_bytes")]
pub mod asn1;
#[cfg(feature = "p_bssl_base64")]
pub mod base64;
#[cfg(feature = "p_bssl_bn")]
pub mod bn;
#[cfg(feature = "p_bssl_bytes")]
pub mod buf;
#[cfg(feature = "p_bssl_bytes")]
pub mod bytestring;
#[cfg(feature = "p_bssl_chacha")]
pub mod chacha;
#[cfg(feature = "p_bssl_curve25519")]
pub mod curve25519;
#[cfg(feature = "p_bssl_digest")]
pub mod digest;
#[cfg(feature = "p_bssl_ec")]
pub mod ec;
#[cfg(feature = "p_bssl_ecdsa")]
pub mod ecdsa;
#[cfg(feature = "p_bssl_evp")]
pub mod evp;
pub mod fipsmodule;
#[cfg(feature = "p_bssl_digest")]
pub mod hkdf;
#[cfg(feature = "p_bssl_hpke")]
pub mod hpke;
#[cfg(feature = "p_bssl_bytes")]
pub mod mem;
#[cfg(feature = "p_bssl_bytes")]
pub mod pkcs7;
#[cfg(feature = "p_bssl_rsa")]
pub mod rsa;
#[cfg(feature = "p_bssl_tlscbc")]
pub mod tlscbc;
