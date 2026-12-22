// Rust translation of internal/boringssl/crypto/hpke/hpke_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::aead;

fn decode(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn encode(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

// RFC 9180, Appendix A.1.1 and A.2.1. ECH consumes sequence number one
// when an accepted HelloRetryRequest requests a second ClientHello.
#[test]
fn test_base_sender() {
    struct Vector {
        aead: u16,
        sk_em: &'static str,
        pk_rm: &'static str,
        enc: &'static str,
        ciphertexts: [&'static str; 2],
    }
    for v in [
        Vector {
            aead: AES_128_GCM,
            sk_em: "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
            pk_rm: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
            enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
            ciphertexts: [
                "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
                "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
            ],
        },
        Vector {
            aead: CHACHA20_POLY1305,
            sk_em: "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600",
            pk_rm: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
            enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
            ciphertexts: [
                "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
                "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
            ],
        },
    ] {
        let mut ctx = Context::default();
        let seed: [u8; 32] = decode(v.sk_em).try_into().unwrap();
        let enc = ctx.setup_sender_with_seed(v.aead, &decode(v.pk_rm), b"Ode on a Grecian Urn", &seed);
        assert_eq!(enc.map(|enc| encode(&enc)).as_deref(), Ok(v.enc), "AEAD {}", v.aead);
        assert_eq!(ctx.aead_id(), v.aead);
        let msg = b"Beauty is truth, truth beauty";
        for (i, want) in v.ciphertexts.into_iter().enumerate() {
            let mut out = vec![0u8; msg.len() + ctx.max_overhead()];
            let n = ctx.seal(&mut out, msg, format!("Count-{i}").as_bytes());
            assert!(n == Ok(out.len()) && encode(&out) == want, "AEAD {} seq={i}: {n:?}", v.aead);
        }
    }
}

/// Not in Go: the error paths of `setup_sender` and `seal`.
#[test]
fn test_sender_errors() {
    let peer = decode("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    let mut ctx = Context::default();
    assert_eq!(ctx.setup_sender(AES_256_GCM, &peer[1..], b""), Err(Error::InvalidPeerKey));
    // A point of small order.
    assert_eq!(ctx.setup_sender(AES_256_GCM, &[0u8; 32], b""), Err(Error::InvalidPeerKey));
    assert_eq!(ctx.setup_sender(0xffff, &peer, b""), Err(Error::UnsupportedAead));

    let enc = ctx.setup_sender(AES_256_GCM, &peer, b"").unwrap();
    assert_ne!(enc, [0u8; 32]);
    let mut out = [0xaau8; 4 + 16];
    // A failed seal does not use up a sequence number.
    assert_eq!(ctx.seal(&mut out[..19], b"test", b""), Err(Error::Aead(aead::Error::OutputTooSmall)));
    assert_eq!(ctx.seq, 0);
    assert_eq!(ctx.seal(&mut out, b"test", b""), Ok(20));
    assert_eq!(ctx.seq, 1);
    ctx.seq = u64::MAX;
    assert_eq!(ctx.seal(&mut out, b"test", b""), Err(Error::SequenceNumberOverflow));
}
