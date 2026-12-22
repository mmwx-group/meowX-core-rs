// internal/boringssl/crypto/fipsmodule/aes：Rust 侧从 BoringSSL C 源码补翻的 AES（Go 基线用
// 标准库的 crypto/aes 与 crypto/cipher），只有不依赖硬件指令的常数时间实现，见 PORTING-boringssl.md。

use crate::internal::boringssl::crypto::internal::{crypto_memcmp, CryptoWord};

mod aes;
pub use aes::*;
mod aes_nohw;
use aes_nohw::*;
mod cbc;
mod ctr;
use ctr::*;
mod gcm;
pub use gcm::*;
mod gcm_nohw;
use gcm_nohw::*;
mod gcm_oneshot;
pub use gcm_oneshot::*;
mod internal;
pub use internal::*;
mod mode_wrappers;
pub use mode_wrappers::*;

#[cfg(test)]
mod aes_test;
#[cfg(test)]
mod gcm_test;
