// internal/boringssl/crypto/pkcs7：从 PKCS #7 消息里取证书（见 PORTING-boringssl.md）。

mod pkcs7;
#[cfg(test)]
mod pkcs7_test;

pub use pkcs7::*;
