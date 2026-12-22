// Rust translation of internal/boringssl/crypto/fipsmodule/mlkem/reference_test.go (naiveproxy-go e610e492).
//
// The branch that pipes the inputs to an external BoringSSL executable
// (BORINGSSL_TLS_REFERENCE) is not translated; the digest below is of the same
// output.

use super::*;
use go_math_rand::Rand;
use sha2::{Digest, Sha256};

// Go's math/rand, shared with the HTTP/2 reference tests. Included by path
// because that module is behind another feature.
#[path = "../../../../quiche/http2/decoder/go_math_rand.rs"]
mod go_math_rand;

#[test]
fn test_mlkem768_reference() {
    let mut rng = Rand::new(154);
    let mut output: Vec<u8> = Vec::new();

    for i in 0..128 {
        let mut seed = [0u8; SEED_BYTES];
        let mut entropy = [0u8; 32];
        if i != 0 {
            rng.read(&mut seed);
            rng.read(&mut entropy);
        }
        let mut r#priv = PrivateKey768::new();
        let mut r#pub = [0u8; PUBLIC_KEY_BYTES];
        generate_key_external_seed(&mut r#pub, &mut r#priv, &seed);
        output.extend_from_slice(&r#pub);
        let (mut r#in, mut kr) = ([0u8; 64], [0u8; 64]);
        r#in[..32].copy_from_slice(&entropy);
        r#in[32..].copy_from_slice(&r#priv.r#pub.public_key_hash);
        hash_g(&mut kr, &r#in);
        let mut ciphertext = [0u8; CIPHERTEXT_BYTES];
        encrypt_cpa(&mut ciphertext, &r#priv.r#pub, &entropy, &kr[32..]);
        output.extend_from_slice(&ciphertext);
        output.extend_from_slice(&kr[..32]);
        let mut secret = [0u8; SHARED_SECRET_BYTES];
        assert!(decap768(&mut secret, &ciphertext, &r#priv) && secret == kr[..32], "decap failed");
        output.extend_from_slice(&secret);
        ciphertext[u16::from_be_bytes([entropy[0], entropy[1]]) as usize % CIPHERTEXT_BYTES] ^= 1;
        assert!(
            decap768(&mut secret, &ciphertext, &r#priv) && secret != kr[..32],
            "implicit rejection failed"
        );
        output.extend_from_slice(&secret);
        assert!(!decap768(&mut secret, &ciphertext[1..], &r#priv), "invalid length accepted");
    }

    let digest: String = Sha256::digest(&output).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, "b2007902012156ca006b94a7705f31951e1ee60a2b7bc57ca82c7a9fcc0f0fa8");
}
