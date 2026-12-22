// Rust translation of internal/boringssl/pki/reference_test.go (naiveproxy-go e610e492).
//
// Go can also run the C++ program testdata/reference.cc and compare line by
// line; here only the pinned SHA-256 of the trace is checked.

use std::fmt::Write;

use sha2::{Digest, Sha256};

use super::*;
use crate::internal::boringssl::crypto::base64;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::digest;
use crate::internal::boringssl::pki::der::Input;

/// Match testdata/reference.cc field by field, including failed parses.
#[derive(Default)]
pub(super) struct Trace(pub(super) String);

impl Trace {
    pub(super) fn num<T: TryInto<i64>>(&mut self, n: T) {
        let Ok(n) = n.try_into() else { panic!("number out of range") };
        write!(self.0, "{n};").unwrap();
    }

    pub(super) fn flag(&mut self, ok: bool) {
        self.num(i64::from(ok));
    }

    pub(super) fn dump(&mut self, v: impl AsRef<[u8]>) {
        for b in v.as_ref() {
            write!(self.0, "{b:02x}").unwrap();
        }
        self.0.push(';');
    }

    fn input(&mut self, v: Option<&Input>) {
        self.flag(v.is_some());
        if let Some(v) = v {
            self.dump(v);
        }
    }

    pub(super) fn opt<T: TryInto<i64>>(&mut self, v: Option<T>) {
        match v {
            Some(v) => self.num(v),
            None => self.num(-1),
        }
    }

    pub(super) fn list<T: AsRef<[u8]>>(&mut self, vs: impl IntoIterator<Item = T, IntoIter: ExactSizeIterator>) {
        let vs = vs.into_iter();
        self.num(vs.len());
        for v in vs {
            self.dump(v);
        }
    }

    fn names(&mut self, g: &GeneralNames) {
        self.num(g.present_name_types);
        self.list(&g.other_names);
        self.list(&g.rfc822_names);
        self.list(&g.dns_names);
        self.list(&g.x400_addresses);
        self.list(&g.directory_names);
        self.list(&g.edi_party_names);
        self.list(&g.uniform_resource_identifiers);
        self.list(&g.ip_addresses);
        self.list(&g.registered_ids);
        self.num(g.ip_address_ranges.len());
        for ip in &g.ip_address_ranges {
            self.dump(&ip.address);
            self.dump(&ip.mask);
        }
    }

    fn constraints(&mut self, nc: &NameConstraints) {
        self.num(nc.constrained_name_types);
        self.names(&nc.permitted_subtrees);
        self.names(&nc.excluded_subtrees);
        for s in [
            "",
            ".",
            "example.com",
            ".example.com",
            "A.Example.com.",
            "badexample.com",
            "*.example.com",
            "a.b.example.com",
            "bad.example.com",
        ] {
            self.flag(nc.is_permitted_dns_name(s));
        }
        for s in [
            "a@b",
            "x@@y",
            "@b",
            "Bad@example.com",
            "bad@example.com",
            "me@foo.example.com",
            "a.b+tag@EXAMPLE.com",
            "x y@a",
        ] {
            self.flag(nc.is_permitted_rfc822_name(s.as_bytes(), false));
            self.flag(nc.is_permitted_rfc822_name(s.as_bytes(), true));
        }
        for ip in [[10, 0, 0, 1], [10, 3, 1, 0], [192, 168, 1, 1]] {
            self.flag(nc.is_permitted_ip(&Input::copy_from_slice(&ip)));
        }
        let mut errors = CertErrors::new();
        nc.is_permitted_cert(&Input::default(), None, &mut errors);
        self.dump(errors.to_debug_string());
    }

    fn cert(&mut self, data: &[u8], allow: bool) {
        let mut errors = CertPathErrors::new();
        let mut chain = ParsedCertificateList::new();
        let options = ParseCertificateOptions { allow_invalid_serial_numbers: allow };
        let ok = create_and_add_to_vector(data, options, &mut chain, Some(errors.get_errors_for_cert(0)));
        self.flag(ok);
        self.dump(errors.to_debug_string(&chain));
        if !ok {
            return;
        }
        let c = &chain[0];
        self.num(c.tbs.version as i64);
        self.dump(&c.tbs.serial_number);
        self.dump(&c.tbs.spki_tlv);
        self.dump(&c.signature_algorithm_tlv);
        self.num(c.signature_value.unused_bits());
        self.dump(c.signature_value.bytes());
        self.opt(c.signature_algorithm.map(|a| a as i64));
        self.dump(&c.normalized_subject);
        self.dump(&c.normalized_issuer);
        let mut subject = RDNSequence::new();
        let mut text = String::new();
        self.flag(parse_name(&c.tbs.subject_tlv, &mut subject) && convert_to_rfc2253(&subject, &mut text));
        self.dump(text);
        self.num(c.extensions.len());
        for (key, extension) in &c.extensions {
            self.dump(key);
            self.flag(extension.critical);
            self.dump(&extension.value);
        }
        self.flag(c.has_basic_constraints);
        if c.has_basic_constraints {
            let bc = &c.basic_constraints;
            self.flag(bc.is_ca);
            self.flag(bc.has_path_len);
            if bc.has_path_len {
                self.num(bc.path_len);
            }
        }
        self.flag(c.has_key_usage);
        if c.has_key_usage {
            self.num(c.key_usage.unused_bits());
            self.dump(c.key_usage.bytes());
        }
        self.list(&c.extended_key_usage);
        if let Some(names) = &c.subject_alt_names {
            self.names(names);
        }
        if let Some(nc) = &c.name_constraints {
            self.constraints(nc);
            let mut check = CertErrors::new();
            nc.is_permitted_cert(&c.normalized_subject, c.subject_alt_names.as_deref(), &mut check);
            self.dump(check.to_debug_string());
        }
        self.list(&c.ca_issuers_uris);
        self.list(&c.ocsp_uris);
        self.list(&c.policy_oids);
        if c.has_policy_constraints {
            self.opt(c.policy_constraints.require_explicit_policy);
            self.opt(c.policy_constraints.inhibit_policy_mapping);
        }
        for m in &c.policy_mappings {
            self.dump(&m.issuer_domain_policy);
            self.dump(&m.subject_domain_policy);
        }
        self.opt(c.inhibit_any_policy);
        self.input(c.subject_key_identifier.as_ref());
        if let Some(a) = &c.authority_key_identifier {
            self.input(a.key_identifier.as_ref());
            self.input(a.authority_cert_issuer.as_ref());
            self.input(a.authority_cert_serial_number.as_ref());
        }
    }

    fn algorithm(&mut self, data: &Input) {
        let mut c = bs::CBS::new(data);
        let nid = digest::parse_digest_algorithm_nid(&mut c);
        self.num(nid.0);
        self.num(c.len());
        if nid != digest::NID::UNDEF {
            for f in [digest::marshal_digest_algorithm, digest::marshal_digest_algorithm_no_params] {
                let mut b = bs::CBB::default();
                assert!(b.init(0) && f(&mut b, digest::get_digest_by_nid(nid)), "digest marshal failed");
                self.dump(&*b.data());
            }
        }
        let mut hash = DigestAlgorithm::default();
        self.opt(parse_hash_algorithm(data, &mut hash).then_some(hash as i64));
        if let Some(sig) = parse_signature_algorithm(data) {
            self.num(sig as i64);
            self.opt(get_tls_server_endpoint_digest_algorithm(sig).map(|h| h as i64));
        } else {
            self.num(-1);
        }
    }

    fn base64(&mut self, data: &[u8]) {
        let mut text = Vec::new();
        self.flag(base64_encode(data, &mut text));
        self.dump(&text);
        text.clear();
        self.flag(base64_decode(data, &mut text));
        self.dump(&text);
        let mut tmp = vec![0; 2 * data.len() + 128];
        let n = base64::decode_block(&mut tmp, data);
        self.num(n);
        if n >= 0 {
            self.dump(&tmp[..n as usize]);
        }
        let mut n = 0;
        let mut ctx = base64::EncodeCtx::new();
        for encode in [false, true] {
            if encode {
                ctx.encode_init();
            } else {
                ctx.decode_init();
            }
            for chunk in data.chunks(17) {
                if encode {
                    ctx.encode_update(&mut tmp, &mut n, chunk);
                } else {
                    let ret = ctx.decode_update(&mut tmp, &mut n, chunk);
                    self.num(ret);
                }
                self.dump(&tmp[..n]);
            }
            if encode {
                ctx.encode_final(&mut tmp, &mut n);
            } else {
                let ret = ctx.decode_final(&mut n);
                self.num(ret);
            }
            self.dump(&tmp[..n]);
        }
        self.dump(pem_encode(data, "CERTIFICATE"));
        let one = pem_decode_single(data, "CERTIFICATE");
        self.flag(one.is_some());
        if let Some(one) = one {
            self.dump(one);
        }
        for token in pem_decode(data, &["CERTIFICATE", "TEST"]) {
            self.dump(token.r#type);
            self.dump(token.data);
        }
    }
}

pub(super) struct PkiCase {
    pub(super) kind: u8,
    pub(super) data: Vec<u8>,
}

impl PkiCase {
    pub(super) fn run(&self) -> String {
        let mut t = Trace::default();
        let mut errors = CertErrors::new();
        let data = Input::copy_from_slice(&self.data);
        match self.kind {
            b'H' => {
                t.digests(&data);
                return t.0;
            }
            b'J' => {
                t.mtc_entry(&data);
                return t.0;
            }
            b'O' => {
                t.ocsp(&data);
                return t.0;
            }
            b'X' | b'I' | b'T' => {
                t.chain(self.kind, &data);
                return t.0;
            }
            b'K' => {
                t.public_key(&data);
                return t.0;
            }
            b'S' => {
                t.sponge(&data);
                return t.0;
            }
            b'L' => {
                t.tree(&data);
                return t.0;
            }
            b'C' | b'c' => {
                t.cert(&data, self.kind == b'c');
                return t.0;
            }
            b'D' => {
                t.policy(&data);
                return t.0;
            }
            b'V' => {
                t.verify(&data);
                return t.0;
            }
            b'A' => {
                t.algorithm(&data);
                return t.0;
            }
            b'B' => {
                t.base64(&data);
                return t.0;
            }
            b'N' | b'n' => {
                let nc = create_name_constraints(&data, self.kind == b'N', &mut errors);
                t.flag(nc.is_some());
                if let Some(nc) = nc {
                    t.constraints(&nc);
                }
            }
            b'P' => {
                let mut policies = Vec::new();
                t.flag(parse_certificate_policies_extension(&data, &mut policies, &mut errors));
                for p in &policies {
                    t.dump(&p.policy_oid);
                    for q in &p.policy_qualifiers {
                        t.dump(&q.qualifier_oid);
                        t.dump(&q.qualifier_tlv);
                    }
                }
                let mut oids = Vec::new();
                t.flag(parse_certificate_policies_extension_oids(&data, true, &mut oids, &mut errors));
                t.list(&oids);
            }
            b'R' => {
                let mut points = Vec::new();
                t.flag(parse_crl_distribution_points(&data, &mut points));
                t.num(points.len());
                for dp in &points {
                    if let Some(names) = &dp.distribution_point_fullname {
                        t.names(names);
                    }
                    t.input(dp.distribution_point_name_relative_to_crl_issuer.as_ref());
                    t.input(dp.reasons.as_ref());
                    t.input(dp.crl_issuer.as_ref());
                }
            }
            b'M' => {
                let (mut text, mut norm) = (String::new(), Vec::new());
                let mut seq = RDNSequence::new();
                t.flag(parse_name_value(&data, &mut seq) && convert_to_rfc2253(&seq, &mut text));
                t.dump(text);
                t.flag(normalize_name(&data, &mut norm, &mut errors));
                t.dump(&norm);
                let norm = Input::from(norm);
                t.flag(verify_name_match(&data, &norm));
                t.flag(verify_name_in_subtree(&data, &norm));
                let mut emails = Vec::new();
                t.flag(find_email_addresses_in_name(&data, &mut emails));
                t.list(&emails);
            }
            b'G' => {
                let g = create_general_names(&data, &mut errors);
                t.flag(g.is_some());
                if let Some(g) = g {
                    t.names(&g);
                }
            }
            _ => panic!("unknown case"),
        }
        t.dump(errors.to_debug_string());
        t.0
    }
}

pub(super) fn compare_pki(cases: &[PkiCase], want: &str) {
    let mut sum = Sha256::new();
    for c in cases {
        sum.update(c.run());
        sum.update("\n");
    }
    let mut got = Trace::default();
    got.dump(sum.finalize());
    assert_eq!(got.0.trim_end_matches(';'), want, "different from pinned BoringSSL PKI trace, {} inputs", cases.len());
}
