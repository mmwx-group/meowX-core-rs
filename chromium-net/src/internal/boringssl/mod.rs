// internal/boringssl：BoringSSL 的 Rust 移植。crypto、ssl 归会话 1（约定见 PORTING-boringssl.md），pki 归会话 2（PORTING_CERT.md）。

#[cfg(feature = "p_bssl_internal")]
pub mod crypto;
#[cfg(feature = "p_pki_der")]
pub mod pki;
#[cfg(feature = "p_bssl_ssl")]
pub mod ssl;
