// Rust translation of internal/net/cert/{certificate_list_test,certificate_list_fuzz_test}.go (naiveproxy-go e610e492).

use super::cert_verify_proc_test::compiled_roots;
use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha;
use crate::internal::boringssl::pki;

fn tagged(tag: u8, data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let header = if n < 128 {
        vec![tag, n as u8]
    } else if n < 256 {
        vec![tag, 129, n as u8]
    } else {
        vec![tag, 130, (n >> 8) as u8, n as u8]
    };
    [&header, data].concat()
}

fn signed_certs(version: u8, certs: &[u8], ber: bool) -> Vec<u8> {
    let mut inner = [&tagged(2, &[version])[..], b"\x31\x00\x30\x00"].concat();
    if !certs.is_empty() {
        inner.extend(tagged(0xa0, certs));
    }
    inner.extend(b"\x31\x00");
    let data = [&b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"[..], &tagged(0xa0, &tagged(0x30, &inner))].concat();
    if ber {
        return [&b"\x30\x80"[..], &data, b"\x00\x00"].concat();
    }
    tagged(0x30, &data)
}

fn cert_bundle_cases() -> Vec<(Vec<u8>, usize)> {
    let roots = compiled_roots();
    let (a, b) = (&roots[0][..], &roots[1][..]);
    let encode = |s: &[u8], header: &str| pki::pem_encode(s, header).into_bytes();
    let pem = |s: &[u8]| encode(s, "CERTIFICATE");
    let pkcs7 = signed_certs(1, &[a, b].concat(), false);
    vec![
        (Vec::new(), 0),
        (a.to_vec(), 1),
        ([a, b].concat(), 0),
        ([pem(a), pem(b)].concat(), 2),
        ([pem(a), pem(b"\x30\x00"), pem(b)].concat(), 1),
        ([pem(b"\x30\x00"), pem(a)].concat(), 0),
        (encode(a, "X509 CERTIFICATE"), 0),
        (pkcs7.clone(), 2),
        (signed_certs(0, &[a, b].concat(), false), 0),
        (signed_certs(2, &[a, b].concat(), true), 2),
        (signed_certs(1, &[a, b"\x05\x00"].concat(), false), 0),
        (signed_certs(1, &[a, b"\x30\x00", b].concat(), false), 2),
        (signed_certs(1, b"", false), 0),
        (encode(&pkcs7, "PKCS7"), 2),
        ([pem(&pkcs7), pem(a)].concat(), 2),
        ([pem(a), encode(&pkcs7, "PKCS7"), pem(b)].concat(), 1),
        ([encode(a, "PKCS7"), pem(b)].concat(), 2),
    ]
}

#[test]
fn test_certificate_list() {
    for (raw, n) in cert_bundle_cases() {
        let certs = create_certificate_list_from_bytes(&raw, FORMAT_AUTO);
        assert_eq!(certs.len(), n, "length {}", raw.len());
        let v = Verifier::new(Some(&raw));
        assert_eq!(n > 0, v.is_ok(), "roots {n}");
        // The certificates and the verifier own their bytes.
        drop(raw);
        if let Ok(v) = v {
            for c in certs {
                let parsed = parse_certificate_from_buffer(&c.cert_buffers[0], None).unwrap();
                assert!(v.verify_proc.store.get_trust_store().get_trust(&parsed).is_trust_anchor());
            }
        }
    }
}

struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Go compares these lists with a C++ process and draws the mutations from
/// math/rand. Here the digest is the one that the Go implementation produces
/// for the same inputs.
#[test]
fn test_certificate_list_reference() {
    let mut want = Vec::new();
    let mut add = |s: &[u8]| {
        for c in create_certificate_list_from_bytes(s, FORMAT_AUTO) {
            want.extend(sha::sha256(&c.cert_buffers[0]));
        }
        want.push(b'\n');
    };
    let mut rng = Xorshift(154);
    for (s, _) in cert_bundle_cases() {
        add(&s);
        if s.is_empty() {
            continue;
        }
        for i in 0..36 {
            let mut b = s.clone();
            for _ in 0..=i % 4 {
                let at = rng.next(b.len());
                b[at] ^= 1 << rng.next(8);
            }
            add(&b);
            add(&s[..rng.next(s.len())]);
        }
    }
    let digest: String = sha::sha256(&want).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(digest, LIST_DIGEST);
}

const LIST_DIGEST: &str = "6886c1210926cc300daeb2acc7452b2210a72ab0f6453ec4fb30d2154b0cffcd";

/// FuzzCertificateList with a fixed set of mutations of its seeds.
#[test]
fn test_fuzz_certificate_list() {
    let root = compiled_roots().swap_remove(0);
    let seeds = [
        root.to_vec(),
        pki::pem_encode(&root, "CERTIFICATE").into_bytes(),
        signed_certs(1, &root, true),
        signed_certs(1, b"\x30\x00", false),
    ];
    let mut rng = Xorshift(39);
    for seed in seeds {
        for i in 0..2000 {
            let mut data = seed.clone();
            for _ in 0..i % 6 {
                let at = rng.next(data.len());
                match rng.next(4) {
                    0 => data[at] = rng.next(256) as u8,
                    1 => data[at] ^= 1 << rng.next(8),
                    2 => data.truncate(at + 1),
                    _ => data.insert(at, rng.next(256) as u8),
                }
            }
            for cert in create_certificate_list_from_bytes(&data, FORMAT_AUTO) {
                assert!(cert.cert_buffers.len() == 1 && create_from_der_cert_chain(&cert.cert_buffers).is_some(), "invalid output");
            }
        }
    }
}
