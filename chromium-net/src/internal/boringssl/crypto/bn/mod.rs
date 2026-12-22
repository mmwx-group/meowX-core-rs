// internal/boringssl/crypto/bn：Go 包只有 `bn_asn1.go` 与 `convert.go`（建立在 `math/big` 上）；Rust 没有
// `math/big`，其余文件从 BoringSSL 的 crypto/fipsmodule/bn 补翻，见 PORTING-boringssl.md。
//
// 名字与签名（调用方照这个看）：
// - `BN_foo` 与 `bn_foo` 都转成 `bn_foo`；翻到的函数里没有因此撞名的。
// - C 里一对 (指针, 长度) 转成一个切片；几个数组共用一个 `num` 的保留 `num`，数组可以比 `num` 长，只碰前 `num` 个字。
// - C 的成功标志 → `bool`（为 false 时出参内容不定）。「0 或 1、可能是秘密」的谓词（`bn_less_than_words`、
//   `bn_in_range_words`、`bn_is_bit_set_words`）返回一个字，由调用方转成掩码。
// - C 允许出参与入参是同一个数组，Rust 的借用规则不允许：调用方先复制一份，或用 `_in_place` 结尾的 Rust 侧变体。

mod add;
mod bn;
#[cfg(feature = "p_bssl_bytes")]
mod bn_asn1;
mod bytes;
mod cmp;
mod convert;
mod div;
mod exponentiation;
mod generic;
mod internal;
mod montgomery;
mod montgomery_inv;
mod mul;
mod random;
mod shift;

#[cfg(test)]
mod bn_test;
#[cfg(all(test, feature = "p_bssl_bytes"))]
mod convert_test;

pub use add::*;
pub use bn::*;
#[cfg(feature = "p_bssl_bytes")]
pub use bn_asn1::*;
pub use bytes::*;
pub use cmp::*;
pub use convert::*;
pub use div::*;
pub use exponentiation::*;
pub use generic::*;
pub use internal::*;
pub use montgomery::*;
pub use montgomery_inv::*;
pub use mul::*;
pub use random::*;
pub use shift::*;
