// Rust translation of internal/boringssl/crypto/chacha/reference_test.go (naiveproxy-go e610e492).
//
// The branch that pipes the inputs to an external BoringSSL executable
// (BORINGSSL_TLS_REFERENCE) is not translated; the digest below is of the same
// output.

use super::*;
use go_math_rand::Rand;
use sha2::{Digest, Sha256};

// Go's math/rand, shared with the HTTP/2 reference tests. Included by path
// because that module is behind another feature.
#[path = "../../../quiche/http2/decoder/go_math_rand.rs"]
mod go_math_rand;

#[test]
fn test_chacha20_poly1305_reference() {
    let mut rng = Rand::new(154);
    let mut output: Vec<u8> = Vec::new();

    assert!(AeadChaCha20Poly1305::new(&[]).is_err(), "short key accepted");
    for n in [
        0, 1, 2, 7, 8, 14, 15, 16, 17, 19, 30, 31, 32, 33, 61, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1200,
        16384, 65535,
    ] {
        for ad_len in [0, 1, 5, 12, 13, 15, 16, 17, 63, 64, 65, 129] {
            let mut key = [0u8; 32];
            let mut nonce = [0u8; 12];
            rng.read(&mut key);
            rng.read(&mut nonce);
            let (mut ad, mut msg) = (vec![0u8; ad_len], vec![0u8; n]);
            rng.read(&mut ad);
            rng.read(&mut msg);
            let mut ct = vec![0u8; n];
            chacha20(&mut ct, &msg, &key, &nonce, 0xfefdfcfb);
            output.extend_from_slice(&ct);
            let mut state = Poly1305State::default();
            let mut tag = [0u8; 16];
            state.init(&key);
            state.update(&ad);
            state.update(&msg);
            state.finish(&mut tag);
            output.extend_from_slice(&tag);
            let a = AeadChaCha20Poly1305::new(&key).unwrap();
            // Go: sealed := a.Seal(ct[:0], nonce[:], ct, ad)
            let mut sealed = msg.clone();
            sealed.resize(n + 16, 0);
            assert_eq!(a.seal_into_in_place(&mut sealed, &nonce, n, &ad), Ok(n + 16));
            output.extend_from_slice(&sealed);
            sealed[n] ^= 1;
            assert!(a.open(&mut Vec::new(), &nonce, &sealed, &ad).is_err(), "bad tag accepted");
            sealed[n] ^= 1;
            // Go: opened, err := a.Open(sealed[:0], nonce[:], sealed, ad)
            let opened = a.open_in_place(&mut sealed, &nonce, &ad);
            assert!(opened == Ok(n) && sealed[..n] == msg, "size {n} ad {ad_len}: {opened:?}");
        }
    }

    let digest: String = Sha256::digest(&output).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, "b083539cc3d53cdc1d1d1c1c93947cc7889662fffa32ab12775e8a92bf3e9d3d");
}
