// Rust translation of internal/net/cert/x509_cert_types_test.go (naiveproxy-go e610e492).

use std::fmt::Write;
use std::sync::Arc;

use super::cert_verify_proc_test::{compiled_roots, test_certificate};
use super::*;
use crate::internal::boringssl::crypto::fipsmodule::sha::sha256;
use crate::internal::boringssl::pki::{self, der::Input, PrintableStringHandling};

pub(super) fn principal_attribute(oid: u8, tag: u8, value: &[u8]) -> Vec<u8> {
    let n = value.len() as u8;
    [&[0x31, 9 + n, 0x30, 7 + n, 6, 3, 0x55, 4, oid, tag, n], value].concat()
}

pub(super) fn principal_name(rdns: &[Vec<u8>]) -> Input {
    let s = rdns.concat();
    let n = s.len() as u8;
    let header = if s.len() > 127 { vec![0x30, 0x81, n] } else { vec![0x30, n] };
    Input::from([header, s].concat())
}

#[test]
fn test_cert_principal() {
    let attr = |oid, tag, value: &str| principal_attribute(oid, tag, value.as_bytes());
    let default = PrintableStringHandling::DefaultPrintableString;
    let mut p = CertPrincipal::default();
    assert!(p.parse_distinguished_name(
        &principal_name(&[
            attr(3, 12, ""),
            attr(3, 12, "A"),
            attr(3, 4, "B"),
            attr(7, 19, "L"),
            attr(8, 12, "S"),
            attr(6, 12, "ZZ"),
            attr(10, 12, "First"),
            attr(10, 12, "Second"),
            attr(11, 12, "Unit"),
            attr(4, 4, "ignored"),
        ]),
        default
    ));
    let want = CertPrincipal {
        common_name: b"A".to_vec(),
        locality_name: b"L".to_vec(),
        state_or_province_name: b"S".to_vec(),
        country_name: b"ZZ".to_vec(),
        organization_names: vec![b"First".to_vec(), b"Second".to_vec()],
        organization_unit_names: vec![b"Unit".to_vec()],
    };
    assert_eq!(p, want);
    assert_eq!(p.get_display_name(), b"A");
    p.common_name.clear();
    assert_eq!(p.get_display_name(), b"First", "missing O");
    p.organization_names.clear();
    assert_eq!(p.get_display_name(), b"Unit", "missing OU");
    p.organization_unit_names.clear();
    assert_eq!(p.get_display_name(), b"", "empty principal");
    let parses = |name: &Input, handling| CertPrincipal::default().parse_distinguished_name(name, handling);
    for id in [3, 6, 7, 8, 10, 11] {
        assert!(!parses(&principal_name(&[attr(id, 4, "bad")]), default), "accepted octet string for .{id}");
        let got = parses(&principal_name(&[attr(id, 12, "ok"), attr(id, 4, "bad")]), default);
        assert_eq!(got, id != 10 && id != 11, "duplicate .{id}");
    }
    let bad = principal_name(&[principal_attribute(3, 19, b"\xff")]);
    assert!(!parses(&bad, default) && parses(&bad, PrintableStringHandling::AsUTF8Hack), "PrintableString handling");
}

/// Offsets of the first and the last commonName OID.
fn common_name_oids(raw: &[u8]) -> [usize; 2] {
    let matches = |i: &usize| raw[*i..].starts_with(&[6, 3, 0x55, 4, 3]);
    [(0..raw.len()).find(matches).unwrap(), (0..raw.len()).rfind(matches).unwrap()]
}

#[test]
fn test_certificate_entry() {
    let (_, raw) = test_certificate("proxy");
    let peer = create_from_der_cert_chain(&[&raw[..], &[1]]).unwrap();
    let parsed = &peer.parsed;
    assert!(
        peer.cert_buffers.len() == 2
            && parsed.subject.common_name == b"proxy.example"
            && parsed.issuer.common_name == b"proxy.example"
            && parsed.signature_algorithm == Some(pki::SignatureAlgorithm::EcdsaSha256)
            && parsed.serial_number.len() == 20
            && parsed.valid_start == 1797566003
            && parsed.valid_expiry - parsed.valid_start == 7 * 86400,
        "leaf or intermediates {peer:?}"
    );
    assert!(
        create_from_der_cert_chain::<&[u8]>(&[]).is_none() && create_from_der_cert_chain(&[&raw[..raw.len() - 1]]).is_none(),
        "invalid DER"
    );
    for i in common_name_oids(&raw) {
        let mut bad = raw.to_vec();
        bad[i + 5] = 4;
        assert!(
            parse_certificate_from_buffer(&Input::copy_from_slice(&bad), None).is_some(),
            "test must reach the additional leaf field check"
        );
        assert!(create_from_der_cert_chain(&[bad]).is_none(), "accepted unsupported CN encoding");
    }
    let mut bad_sig = raw.to_vec();
    *bad_sig.last_mut().unwrap() ^= 1;
    assert!(create_from_der_cert_chain(&[bad_sig]).is_some(), "signature checking belongs to path verification");
}

fn hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn principal_fields(p: &CertPrincipal) -> String {
    let mut b = String::new();
    for s in [&p.common_name, &p.locality_name, &p.state_or_province_name, &p.country_name] {
        b += &(hex(s) + "|");
    }
    for s in &p.organization_names {
        b += &(hex(s) + "|");
    }
    b.push('/');
    for s in &p.organization_unit_names {
        b += &(hex(s) + "|");
    }
    b.push('/');
    b += &(hex(p.get_display_name()) + "|");
    b
}

/// Go compares these lines with a C++ process (NAIVE_TLS_X509_REFERENCE).
/// Here their digest is the one that the Go implementation produces.
#[test]
fn test_certificate_entry_reference() {
    let mut lines = String::new();
    let (mut certs, mut names) = (0, 0);
    let mut check = |kind: u8, data: &[u8]| {
        let mut text = "-".to_owned();
        if kind == b'C' {
            certs += 1;
            if let Some(c) = create_from_der_cert_chain(&[data]) {
                let c = &c.parsed;
                let alg = c.signature_algorithm.map_or(-1, |alg| alg as i32);
                text = principal_fields(&c.subject)
                    + &principal_fields(&c.issuer)
                    + &format!("{}|{}|{}|{alg}", c.valid_start, c.valid_expiry, hex(&c.serial_number));
            }
        } else {
            names += 1;
            let mut p = CertPrincipal::default();
            let mode = if kind == b'U' {
                PrintableStringHandling::AsUTF8Hack
            } else {
                PrintableStringHandling::DefaultPrintableString
            };
            if p.parse_distinguished_name(&Input::copy_from_slice(data), mode) {
                text = principal_fields(&p);
            }
        }
        lines += &(text + "\n");
    };
    let (_, raw) = test_certificate("proxy");
    check(b'C', &raw);
    for i in 0..raw.len() {
        check(b'C', &raw[..i]);
        let mut m = raw.to_vec();
        m[i] ^= 0x80;
        check(b'C', &m);
    }
    for i in common_name_oids(&raw) {
        for tag in 0..=255 {
            let mut m = raw.to_vec();
            m[i + 5] = tag;
            check(b'C', &m);
        }
    }
    for raw in compiled_roots() {
        check(b'C', &raw);
    }
    let attr = principal_attribute;
    for mode in [b'N', b'U'] {
        for id in [3, 4, 6, 7, 8, 10, 11, 12] {
            for tag in 0..32 {
                for s in [&b""[..], b"a", b"test", b"A\x00B", b"\xff", b"\x00x", b"\x00\x00\x00x", b"\xff\xff\xff\xff"] {
                    check(mode, &principal_name(&[attr(id, tag, s)]));
                    check(mode, &principal_name(&[attr(id, 12, b"1"), attr(id, tag, s)]));
                }
            }
        }
    }
    let digest = hex(&sha256(lines.as_bytes()));
    assert_eq!((certs, names, digest.as_str()), (CERTS, NAMES, ENTRY_DIGEST));
}

const CERTS: usize = 1492;
const NAMES: usize = 8192;
const ENTRY_DIGEST: &str = "3831df6ba9f0cac5f1d18301ec0cc8f0e63b0a7613e553772b4446fb09160901";

#[test]
fn test_certificate_buffer_ownership() {
    let (_, raw) = test_certificate("proxy");
    let chain = [raw.clone(), Input::copy_from_slice(&[1, 2])];
    let quic = create_from_der_cert_chain(&chain).unwrap();
    let tcp = create_x509_certificate_from_buffers(&chain).unwrap();
    assert!(create_x509_certificate_from_buffers(&[]).is_none());
    for i in 0..2 {
        assert_eq!(tcp.cert_buffers[i].as_ptr(), chain[i].as_ptr(), "TCP did not reuse immutable certificate buffers");
        assert!(
            quic.cert_buffers[i] == chain[i] && quic.cert_buffers[i].as_ptr() != chain[i].as_ptr(),
            "QUIC retained a borrowed DER view"
        );
    }
}

#[test]
fn test_encode_trust_anchor_ids_by_value() {
    let ids = [vec![2], vec![1, 3], vec![1]];
    assert_eq!(encode_tls_requested_trust_anchor_id_list(&ids), [1, 1, 2, 1, 3, 1, 2]);
}

#[test]
fn test_parsed_certificate_buffer_ownership() {
    let (_, leaf) = test_certificate("proxy");
    let (_, intermediate) = test_certificate("second");
    let peer = create_from_der_cert_chain(&[&leaf[..], &intermediate]).expect("failed to construct peer chain");
    let mut path = pki::CertPathBuilderResultPath::default();
    for (i, buf) in peer.cert_buffers.iter().enumerate() {
        let parsed = parse_certificate_from_buffer(buf, None).unwrap();
        assert!(
            parsed.cert.as_ptr() == buf.as_ptr() && parsed.cert.len() == buf.len(),
            "certificate {i} did not retain exactly its immutable DER span"
        );
        path.certs.push(parsed);
    }
    assert!(Arc::ptr_eq(&create_verified_cert_chain(&peer, &path), &peer), "replaced a chain with identical buffers");

    // Raw DER can belong to the caller or be a view into a larger response.
    // A separate buffer with the same bytes has a different identity.
    let other = pki::create_parsed_certificate_from_der(&intermediate, default_parse_certificate_options(), None).unwrap();
    assert!(other.cert == intermediate && other.cert.as_ptr() != intermediate.as_ptr(), "raw DER was not copied");
    path.certs[1] = other.clone();
    let updated = create_verified_cert_chain(&peer, &path);
    assert!(
        !Arc::ptr_eq(&updated, &peer)
            && updated.cert_buffers[0].as_ptr() == peer.cert_buffers[0].as_ptr()
            && updated.cert_buffers[1].as_ptr() == other.cert.as_ptr(),
        "expected the original leaf and the new intermediate buffer"
    );
}
