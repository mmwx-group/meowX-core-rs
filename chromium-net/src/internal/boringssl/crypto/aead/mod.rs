// internal/boringssl/crypto/aead：TLS 记录层与 HPKE 用的 AEAD 统一接口（EVP_AEAD）。

mod aead;
pub use aead::*;
mod e_aes;
pub use e_aes::*;
mod e_tls;
pub use e_tls::*;

#[cfg(test)]
mod aead_ring_test;
#[cfg(test)]
mod aead_test;
