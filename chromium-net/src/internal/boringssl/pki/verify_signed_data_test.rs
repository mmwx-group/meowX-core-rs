// Rust translation of internal/boringssl/pki/verify_signed_data_test.go (naiveproxy-go e610e492).

use std::cell::RefCell;

use super::reference_test::*;
use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::pki::der::{BitString, Input};

const SIGNATURE_ALGORITHMS: [SignatureAlgorithm; 15] = [
    SignatureAlgorithm::RsaPkcs1Sha1,
    SignatureAlgorithm::RsaPkcs1Sha256,
    SignatureAlgorithm::RsaPkcs1Sha384,
    SignatureAlgorithm::RsaPkcs1Sha512,
    SignatureAlgorithm::EcdsaSha1,
    SignatureAlgorithm::EcdsaSha256,
    SignatureAlgorithm::EcdsaSha384,
    SignatureAlgorithm::EcdsaSha512,
    SignatureAlgorithm::RsaPssSha256,
    SignatureAlgorithm::RsaPssSha384,
    SignatureAlgorithm::RsaPssSha512,
    SignatureAlgorithm::MtcProofDraftPlants04,
    SignatureAlgorithm::Mldsa44,
    SignatureAlgorithm::Mldsa65,
    SignatureAlgorithm::Mldsa87,
];

/// Records the calls in its own trace, which `Trace::verify` takes over.
struct TraceCache {
    t: RefCell<Trace>,
    saved: RefCell<Option<(Vec<u8>, CacheValue)>>,
}

impl SignatureVerifyCache for TraceCache {
    fn store(&self, key: &[u8], value: CacheValue) {
        let mut t = self.t.borrow_mut();
        t.num(1);
        t.dump(key);
        t.num(value as i64);
        *self.saved.borrow_mut() = Some((key.to_vec(), value));
    }

    fn check(&self, key: &[u8]) -> CacheValue {
        let mut t = self.t.borrow_mut();
        t.num(2);
        t.dump(key);
        match &*self.saved.borrow() {
            Some((saved, value)) if saved == key => *value,
            _ => CacheValue::CacheUnknown,
        }
    }
}

impl Trace {
    pub(super) fn verify(&mut self, data: &[u8]) -> bool {
        let mut c = bs::CBS::new(data);
        let (mut spki, mut sig) = (bs::CBS::default(), bs::CBS::default());
        let (mut alg, mut unused) = (0, 0);
        assert!(
            c.get_u8(&mut alg)
                && c.get_u8(&mut unused)
                && c.get_u16_length_prefixed(&mut spki)
                && c.get_u16_length_prefixed(&mut sig),
            "bad signature fixture"
        );
        let bits = BitString::new(&Input::copy_from_slice(sig.data()), unused);
        let spki = Input::copy_from_slice(spki.data());
        let cache = TraceCache { t: RefCell::new(std::mem::take(self)), saved: RefCell::new(None) };
        let mut ok = false;
        for _ in 0..2 {
            ok = verify_signed_data_with_spki(SIGNATURE_ALGORITHMS[usize::from(alg)], c.data(), &bits, &spki, Some(&cache));
            cache.t.borrow_mut().flag(ok);
        }
        *self = cache.t.into_inner();
        ok
    }
}

fn signature_case(alg: u8, spki: &[u8], sig: &[u8], msg: &[u8]) -> PkiCase {
    let (mut b, mut key, mut value) = (bs::CBB::default(), bs::CBB::default(), bs::CBB::default());
    assert!(
        b.init(0)
            && b.add_u8(alg)
            && b.add_u8(0)
            && b.add_u16_length_prefixed(&mut key)
            && key.add_bytes(spki)
            && b.add_u16_length_prefixed(&mut value)
            && value.add_bytes(sig)
            && b.add_bytes(msg)
            && b.flush(),
        "signature fixture overflow"
    );
    let data = b.data().to_vec();
    PkiCase { kind: b'V', data }
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

#[test]
fn test_signature_reference() {
    let raw = include_str!("testdata/signatures.txt");
    let mut cases = Vec::new();
    let mut count = 0;
    for (i, line) in raw.trim().split('\n').enumerate() {
        let data = hex_decode(line[1..].trim().trim_end_matches(';'));
        let valid = line.starts_with('+');
        assert_eq!(Trace::default().verify(&data), valid, "fixture {i} alg={}", data[0]);
        let mut add = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut b = data.clone();
            edit(&mut b);
            cases.push(PkiCase { kind: b'V', data: b });
        };
        add(&|_| {});
        if !valid {
            continue;
        }
        count += 1;
        let u16_at = |at: usize| usize::from(u16::from_be_bytes([data[at], data[at + 1]]));
        let key_len = u16_at(2);
        let sig_start = 6 + key_len;
        let sig_end = sig_start + u16_at(sig_start - 2);
        for pos in [
            4,
            4 + key_len - 1,
            sig_start,
            sig_start + 1,
            (sig_start + sig_end) / 2,
            sig_end - 1,
            sig_end,
            data.len() - 1,
        ] {
            add(&|b| b[pos] ^= 1);
        }
        add(&|b| {
            b[1] = 1;
            b[sig_end - 1] &= 0xfe;
        });
        for alg in 0..SIGNATURE_ALGORITHMS.len() as u8 {
            add(&|b| b[0] = alg);
        }
        for n in [0, 1, sig_end - sig_start - 1] {
            cases.push(signature_case(data[0], &data[4..4 + key_len], &data[sig_start..sig_start + n], &data[sig_end..]));
        }
    }
    assert_eq!((count, cases.len()), (22, 619), "incomplete fixtures");
    // C++ hashes the native representation of length and version. The second
    // baseline uses byte-swapped integer inputs in both test processes.
    let want = if cfg!(target_endian = "big") {
        "0aeed96754f774ee12736d25e6c3525a85e31199356e96faa7fe9e416ee67112"
    } else {
        "f28e173aea2f92355e165c486b0d8bda018b0db4733ec15eac3c5cc2512b546f"
    };
    compare_pki(&cases, want);
}
