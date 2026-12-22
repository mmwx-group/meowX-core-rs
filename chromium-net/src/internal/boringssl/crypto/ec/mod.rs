// internal/boringssl/crypto/ec：NIST P-256 / P-384 / P-521。约定见 crate 根目录的 PORTING-boringssl.md。
//
// 两层：
// - Go 包的五个文件 `ec`、`ec_asn1`、`felem`、`oct`、`scalar`：对外形状照 Go（`Group`、`PublicKey`、`oct_to_key`、
//   `point_mul_scalar_public`…），只碰公开数据，坐标与标量是普通剩余的 `BigNum`。
// - 从 BoringSSL 的 crypto/fipsmodule/ec 补翻的部分（Go 基线在这些地方用标准库 crypto/elliptic、crypto/ecdh）：
//   域元素、标量、雅可比坐标的点运算，名字带 `ec_` 前缀。C 文件与 Go 文件同名的加 `_impl` 后缀。
//   `ecdh.rs` 在它上面提供 TLS 密钥交换用的 `EcdhPrivateKey`。
//
// 补翻部分的签名：C 的出参与入参可以是同一个对象，Rust 的借用规则不允许，所以域元素与点的函数都改成返回值
// （`EcFelem` 等是 `Copy`），`ec_felem_sub(group, &x, &x, &j)` 写成 `x = ec_felem_sub(group, &x, &j)`；
// 会失败的返回 `Option`。

mod builtin_curves;
mod ec;
mod ec_asn1;
mod ec_impl;
mod ec_montgomery;
mod ecdh;
mod felem;
mod felem_impl;
mod internal;
mod oct;
mod oct_impl;
mod scalar;
mod scalar_impl;
mod simple;
mod simple_mul;
mod wnaf;

#[cfg(test)]
mod ec_test;
#[cfg(test)]
mod ecdh_test;
#[cfg(all(test, feature = "p_bssl_bytes"))]
mod oct_test;

pub use ec::*;
pub use ec_asn1::*;
pub use ec_impl::*;
use ec_montgomery::*;
pub use ecdh::*;
use felem::*;
pub use felem_impl::*;
pub use internal::*;
pub use oct::*;
pub use oct_impl::*;
pub use scalar::*;
pub use scalar_impl::*;
use simple::*;
use simple_mul::*;
use wnaf::*;
