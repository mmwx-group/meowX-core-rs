// internal/boringssl/crypto/chacha：ChaCha20、Poly1305 与两者组成的 AEAD。

mod chacha;
mod e_chacha20poly1305;
mod iovec;
mod poly1305;

pub use chacha::*;
pub use e_chacha20poly1305::*;
use iovec::*;
use poly1305::*;

#[cfg(test)]
mod iovec_test;
#[cfg(test)]
mod reference_test;
#[cfg(test)]
mod chacha_ring_test;
