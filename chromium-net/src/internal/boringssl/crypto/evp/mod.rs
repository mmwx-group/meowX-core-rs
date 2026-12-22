// internal/boringssl/crypto/evp：按算法分派的公钥解析与验签（见 PORTING-boringssl.md）。
//
// C / Go 的方法表（`EVP_PKEY_ASN1_METHOD`、`EVP_PKEY_CTX_METHOD`）仍是表：`static` 结构体加
// `Option<fn(..)>` 字段。`PKey` 里随类型变的那个指针是枚举 `PKeyData`。

mod digestsign;
mod evp;
mod evp_asn1;
mod evp_ctx;
mod p_ec;
mod p_ed25519;
mod p_mldsa;
mod p_rsa;

#[cfg(test)]
mod digestsign_test;
#[cfg(test)]
mod evp_ring_test;
#[cfg(test)]
mod evp_test;

pub use digestsign::*;
pub use evp_asn1::*;
pub use evp_ctx::*;
pub use p_ec::*;
pub use p_ed25519::*;
pub use p_mldsa::*;
pub use p_rsa::*;
