// internal/boringssl/crypto/asn1：证书日期与 POSIX 时间互转（见 PORTING-boringssl.md）。

mod posix_time;
#[cfg(test)]
mod posix_time_test;

pub use posix_time::*;
