// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/x509_certificate.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::base::lower_ascii;
use crate::internal::boringssl::crypto::evp;
use crate::internal::boringssl::pki::{self, der, der::Input};
use crate::internal::net::base;

/// X509Certificate retains the read-only DER buffers received from the TLS
/// stack. Like X509Certificate::CreateFromBuffer, construction checks the
/// leaf's fields only. Path building and signature verification are separate.
#[derive(Clone, Debug, Default)]
pub struct X509Certificate {
    pub cert_buffers: Vec<Input>,
    pub parsed: ParsedFields,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedFields {
    pub subject: CertPrincipal,
    pub issuer: CertPrincipal,
    /// Seconds since the Unix epoch, like valid_expiry.
    pub valid_start: i64,
    pub valid_expiry: i64,
    pub serial_number: Input,
    pub signature_algorithm: Option<pki::SignatureAlgorithm>,
}

pub(super) type CertificateFormat = u8;

const FORMAT_SINGLE_CERTIFICATE: CertificateFormat = 1 << 0;
const FORMAT_PEM_CERT_SEQUENCE: CertificateFormat = 1 << 1;
const FORMAT_PKCS7: CertificateFormat = 1 << 2;
pub(super) const FORMAT_AUTO: CertificateFormat = FORMAT_SINGLE_CERTIFICATE | FORMAT_PEM_CERT_SEQUENCE | FORMAT_PKCS7;

const FORMAT_DECODE_PRIORITY: [CertificateFormat; 2] = [FORMAT_SINGLE_CERTIFICATE, FORMAT_PKCS7];

const CERTIFICATE_HEADER: &str = "CERTIFICATE";
const PKCS7_HEADER: &str = "PKCS7";

fn split_on_char(name: &[u8], separator: u8) -> (&[u8], &[u8]) {
    match name.iter().position(|&c| c == separator) {
        None => (name, &[]),
        Some(pos) => name.split_at(pos),
    }
}

fn trim_final_dot(name: &[u8]) -> &[u8] {
    name.strip_suffix(b".").unwrap_or(name)
}

fn create_cert_buffer_from_bytes_with_sanity_check(data: &[u8]) -> Option<Input> {
    let data = Input::copy_from_slice(data);
    let (mut tbs, mut algorithm) = (Input::default(), Input::default());
    let mut signature = der::BitString::default();
    if !pki::parse_certificate(&data, &mut tbs, &mut algorithm, &mut signature, None) {
        return None;
    }
    Some(data)
}

fn cert_buffers_from_cert_and_intermediates(cert_buffer: Input, intermediates: Vec<Input>) -> Vec<Input> {
    let mut result = Vec::with_capacity(1 + intermediates.len());
    result.push(cert_buffer);
    result.extend(intermediates);
    result
}

pub(super) fn create_from_buffer(cert_buffer: Input, intermediates: Vec<Input>) -> Option<Arc<X509Certificate>> {
    let mut parsed = ParsedFields::default();
    if !parsed.initialize(&cert_buffer) {
        return None;
    }
    Some(Arc::new(X509Certificate {
        cert_buffers: cert_buffers_from_cert_and_intermediates(cert_buffer, intermediates),
        parsed,
    }))
}

/// CreateFromDERCertChain creates owned buffers from QUIC's DER views.
pub fn create_from_der_cert_chain<T: AsRef<[u8]>>(chain: &[T]) -> Option<Arc<X509Certificate>> {
    let (leaf, rest) = chain.split_first()?;
    let intermediate_ca_certs = rest.iter().map(|cert| Input::copy_from_slice(cert.as_ref())).collect();
    create_from_buffer(Input::copy_from_slice(leaf.as_ref()), intermediate_ca_certs)
}

pub(super) fn create_certificate_list_from_bytes(data: &[u8], mut format: CertificateFormat) -> Vec<Arc<X509Certificate>> {
    let mut certificates = Vec::new();
    let mut pem_headers = vec![CERTIFICATE_HEADER];
    if format & FORMAT_PKCS7 != 0 {
        pem_headers.push(PKCS7_HEADER);
    }

    let mut pem_tokenizer = pki::PEMTokenizer::new(data, &pem_headers);
    while pem_tokenizer.get_next() {
        let decoded = pem_tokenizer.data();
        let mut handle = None;
        if format & FORMAT_PEM_CERT_SEQUENCE != 0 {
            handle = create_cert_buffer_from_bytes_with_sanity_check(decoded);
        }
        if let Some(handle) = handle {
            // After a successful PEM block, only accept a certificate sequence.
            format = FORMAT_PEM_CERT_SEQUENCE;
            certificates.push(handle);
            continue;
        }
        if format & !FORMAT_PEM_CERT_SEQUENCE != 0 {
            for candidate in FORMAT_DECODE_PRIORITY {
                if !certificates.is_empty() {
                    break;
                }
                if format & candidate != 0 {
                    certificates = create_cert_buffers_from_bytes(decoded, candidate);
                }
            }
        }
        break;
    }

    for candidate in FORMAT_DECODE_PRIORITY {
        if !certificates.is_empty() {
            break;
        }
        if format & candidate != 0 {
            certificates = create_cert_buffers_from_bytes(data, candidate);
        }
    }

    certificates.into_iter().filter_map(|raw| create_from_buffer(raw, Vec::new())).collect()
}

impl X509Certificate {
    pub(super) fn clone_with_different_intermediates(self: &Arc<Self>, intermediates: Vec<Input>) -> Arc<X509Certificate> {
        // Chromium compares CRYPTO_BUFFER identities. A parsed certificate
        // has nonempty DER, so its span is identified by its address and length.
        let same = intermediates.len() == self.cert_buffers.len() - 1
            && intermediates
                .iter()
                .zip(&self.cert_buffers[1..])
                .all(|(buf, prev)| !buf.is_empty() && buf.len() == prev.len() && buf.as_ptr() == prev.as_ptr());
        if same {
            return self.clone();
        }
        Arc::new(X509Certificate {
            cert_buffers: cert_buffers_from_cert_and_intermediates(self.cert_buffers[0].clone(), intermediates),
            parsed: self.parsed.clone(),
        })
    }

    /// The DNS names and IP addresses of the leaf's subjectAltName.
    pub fn get_subject_alt_name(&self) -> (Vec<String>, Vec<Input>) {
        let (mut tbs_tlv, mut alg_tlv) = (Input::default(), Input::default());
        let mut signature = der::BitString::default();
        if !pki::parse_certificate(&self.cert_buffers[0], &mut tbs_tlv, &mut alg_tlv, &mut signature, None) {
            return Default::default();
        }
        let mut tbs = pki::ParsedTbsCertificate::default();
        if !pki::parse_tbs_certificate(&tbs_tlv, default_parse_certificate_options(), &mut tbs, None) {
            return Default::default();
        }
        let Some(extensions_tlv) = &tbs.extensions_tlv else {
            return Default::default();
        };
        let mut extensions = pki::Extensions::new();
        if !pki::parse_extensions(extensions_tlv, &mut extensions) {
            return Default::default();
        }
        let mut san = pki::ParsedExtension::default();
        if !pki::consume_extension(&pki::SUBJECT_ALT_NAME_OID, &mut extensions, &mut san) {
            return Default::default();
        }
        let mut errs = pki::CertErrors::new();
        match pki::create_general_names(&san.value, &mut errs) {
            Some(names) => (names.dns_names, names.ip_addresses),
            None => Default::default(),
        }
    }

    pub fn verify_name_match(&self, hostname: &str) -> bool {
        let (cert_san_dns_names, cert_san_ip_addrs) = self.get_subject_alt_name();
        verify_hostname(hostname, &cert_san_dns_names, &cert_san_ip_addrs)
    }
}

pub fn verify_hostname<T: AsRef<[u8]>>(hostname: &str, cert_san_dns_names: &[T], cert_san_ip_addrs: &[Input]) -> bool {
    if cert_san_dns_names.is_empty() && cert_san_ip_addrs.is_empty() {
        return false;
    }
    let (reference_name, host_info) = base::canonicalize_host_supports_bare_ipv6(hostname.as_bytes());
    if reference_name.is_empty() {
        return false;
    }
    if host_info.is_ip_address() {
        let ip = host_info.address_span();
        return cert_san_ip_addrs.iter().any(|addr| addr[..] == *ip);
    }
    if reference_name == "." || !base::is_canonicalized_host_compliant(reference_name.as_bytes()) {
        return false;
    }
    let reference_name = reference_name.strip_suffix('.').unwrap_or(&reference_name);
    let (reference_host, reference_domain) = split_on_char(reference_name.as_bytes(), b'.');
    let mut allow_wildcards = false;
    if !reference_domain.is_empty() {
        // The canonical reference name is nonempty, so the result is present.
        let registry_length = base::get_canonical_host_registry(reference_name, true, false).unwrap_or_default().len();
        let is_registry_controlled = registry_length != 0 && registry_length == reference_domain.len() - 1;
        allow_wildcards = !is_registry_controlled && reference_name.bytes().any(|c| !c.is_ascii_digit() && c != b'.');
    }
    for cert_san_dns_name in cert_san_dns_names {
        let cert_san_dns_name = cert_san_dns_name.as_ref();
        if cert_san_dns_name.is_empty() || cert_san_dns_name.contains(&0) {
            continue;
        }
        let presented_name = lower_ascii(cert_san_dns_name);
        let presented_name = trim_final_dot(&presented_name);
        if presented_name.len() > reference_name.len() {
            continue;
        }
        let (presented_host, presented_domain) = split_on_char(presented_name, b'.');
        if presented_domain != reference_domain {
            continue;
        }
        if presented_host != b"*" {
            if presented_host == reference_host {
                return true;
            }
            continue;
        }
        if !allow_wildcards {
            continue;
        }
        return true;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PublicKeyType {
    Unknown,
    RSA,
    ECDSA,
}

pub(super) fn get_public_key_info(cert: &Input) -> (usize, PublicKeyType) {
    let mut spki = Input::default();
    if !extract_spki_from_der_cert(cert, &mut spki) {
        return (0, PublicKeyType::Unknown);
    }
    let Some(key) = public_key_from_bytes(&spki) else {
        return (0, PublicKeyType::Unknown);
    };
    let key_type = match key.id() {
        evp::KeyID::RSA => PublicKeyType::RSA,
        evp::KeyID::EC => PublicKeyType::ECDSA,
        _ => PublicKeyType::Unknown,
    };
    (key.bits(), key_type)
}

fn create_cert_buffers_from_bytes(data: &[u8], format: CertificateFormat) -> Vec<Input> {
    let mut results = Vec::new();
    match format {
        FORMAT_SINGLE_CERTIFICATE => results.extend(create_cert_buffer_from_bytes_with_sanity_check(data)),
        FORMAT_PKCS7 => {
            create_cert_buffers_from_pkcs7_bytes(data, &mut results);
        }
        _ => panic!("unexpected certificate format"),
    }
    results
}

pub(super) fn is_self_signed(buf: &Input) -> bool {
    let Some(parsed) = parse_certificate_from_buffer(buf, None) else {
        return false;
    };
    pki::verify_certificate_is_self_signed(&parsed, None, None)
}

impl ParsedFields {
    fn initialize(&mut self, buf: &Input) -> bool {
        let (mut tbs_tlv, mut alg_tlv) = (Input::default(), Input::default());
        let mut signature = der::BitString::default();
        if !pki::parse_certificate(buf, &mut tbs_tlv, &mut alg_tlv, &mut signature, None) {
            return false;
        }
        let mut tbs = pki::ParsedTbsCertificate::default();
        if !pki::parse_tbs_certificate(&tbs_tlv, default_parse_certificate_options(), &mut tbs, None) {
            return false;
        }
        let handling = pki::PrintableStringHandling::DefaultPrintableString;
        if !self.subject.parse_distinguished_name(&tbs.subject_tlv, handling) {
            return false;
        }
        if !self.issuer.parse_distinguished_name(&tbs.issuer_tlv, handling) {
            return false;
        }
        if !der::generalized_time_to_posix_time(&tbs.validity_not_before, &mut self.valid_start) {
            return false;
        }
        if !der::generalized_time_to_posix_time(&tbs.validity_not_after, &mut self.valid_expiry) {
            return false;
        }
        self.serial_number = tbs.serial_number;
        self.signature_algorithm = pki::parse_signature_algorithm(&tbs.signature_algorithm_tlv);
        true
    }
}
