// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/x509_util.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::crypto::{bytestring as bs, pkcs7};
use crate::internal::boringssl::pki::{self, der::Input};

/// CreateX509CertificateFromBuffers retains the TLS stack's immutable
/// certificate buffers. Each clone takes the place of UpRef.
pub fn create_x509_certificate_from_buffers(buffers: &[Input]) -> Option<Arc<X509Certificate>> {
    let (cert, intermediate_chain) = buffers.split_first()?;
    create_from_buffer(cert.clone(), intermediate_chain.to_vec())
}

pub(super) fn create_cert_buffers_from_pkcs7_bytes(data: &[u8], handles: &mut Vec<Input>) -> bool {
    let mut der_data = bs::CBS::new(data);
    let mut raw = Vec::new();
    let ok = pkcs7::get_raw_certificates(&mut raw, &mut der_data);
    handles.extend(raw.into_iter().map(Input::from));
    ok
}

pub(super) fn default_parse_certificate_options() -> pki::ParseCertificateOptions {
    pki::ParseCertificateOptions { allow_invalid_serial_numbers: true }
}

pub fn encode_tls_requested_trust_anchor_id_list(trust_anchor_ids: &[Vec<u8>]) -> Vec<u8> {
    let mut trust_anchor_ids: Vec<&Vec<u8>> = trust_anchor_ids.iter().collect();
    trust_anchor_ids.sort_unstable();
    let mut result = Vec::new();
    for tai in trust_anchor_ids {
        if tai.len() > 255 {
            panic!("oversized trust anchor ID");
        }
        result.push(tai.len() as u8);
        result.extend_from_slice(tai);
    }
    result
}
