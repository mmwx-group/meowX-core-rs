// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/verify_certificate_chain.cc at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::crypto::digest;
use crate::internal::boringssl::crypto::fipsmodule::sha::{sha256, SHA256_DIGEST_LENGTH};
use crate::internal::boringssl::crypto::internal::crypto_memcmp;
use crate::internal::boringssl::pki::der::{self, BitString, Input};

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_mtc_proof_signature_plants04(
    cosigner_id: &bs::CBS,
    log_id_text: &str,
    start: u64,
    end: u64,
    expected_subtree_hash: &TreeHash,
    signature: &[u8],
    signature_algorithm: SignatureAlgorithm,
    key_bytes: &Input,
    cache: Option<&dyn SignatureVerifyCache>,
) -> bool {
    let mut cosigned_message = bs::CBB::default();
    if !cosigned_message.init(12 + 48 + 8 + 48 + 8 + 8 + 32) {
        return false;
    }
    // kLabel includes the terminating NUL in its twelve bytes.
    const LABEL: &[u8] = b"subtree/v1\n\x00";
    if !cosigned_message.add_bytes(LABEL) {
        return false;
    }
    const TAI_PREFIX: &[u8] = b"oid/1.3.6.1.4.1.";
    let Some(cosigner_id_text) = cosigner_id.asn1_relative_oid_to_text() else {
        return false;
    };
    let mut cosigner_name = bs::CBB::default();
    if !cosigned_message.add_u8_length_prefixed(&mut cosigner_name)
        || !cosigner_name.add_bytes(TAI_PREFIX)
        || !cosigner_name.add_bytes(cosigner_id_text.as_bytes())
    {
        return false;
    }
    if !cosigned_message.add_u64(0) {
        return false;
    }
    let mut log_origin = bs::CBB::default();
    if !cosigned_message.add_u8_length_prefixed(&mut log_origin)
        || !log_origin.add_bytes(TAI_PREFIX)
        || !log_origin.add_bytes(log_id_text.as_bytes())
    {
        return false;
    }
    if !cosigned_message.add_u64(start) || !cosigned_message.add_u64(end) {
        return false;
    }
    if !cosigned_message.add_bytes(expected_subtree_hash) {
        return false;
    }
    if !cosigned_message.flush() {
        return false;
    }
    let cosigned_message = cosigned_message.data().to_vec();
    verify_signed_data_with_spki(
        signature_algorithm,
        &cosigned_message,
        &BitString::new(&Input::copy_from_slice(signature), 0),
        key_bytes,
        cache,
    )
}

pub(super) fn verify_mtc(cert: &ParsedCertificate, mtc_anchor: Option<&MTCAnchor>, delegate: &dyn VerifyCertificateChainDelegate) -> bool {
    if cert.signature_algorithm != Some(SignatureAlgorithm::MtcProofDraftPlants04) {
        return false;
    }
    let (mut start, mut end) = (0u64, 0u64);
    let (mut extensions, mut inclusion_proof, mut signatures) = (bs::CBS::default(), bs::CBS::default(), bs::CBS::default());
    let mut mtc_proof = bs::CBS::new(cert.signature_value.bytes());
    if cert.signature_value.unused_bits() != 0
        || !mtc_proof.get_u16_length_prefixed(&mut extensions)
        || !mtc_proof.get_u48(&mut start)
        || !mtc_proof.get_u48(&mut end)
        || !mtc_proof.get_u16_length_prefixed(&mut inclusion_proof)
        || !mtc_proof.get_u16_length_prefixed(&mut signatures)
        || mtc_proof.len() != 0
    {
        return false;
    }

    let mut serial = 0;
    if !der::parse_uint64(&cert.tbs.serial_number, &mut serial) {
        return false;
    }
    let index = serial & ((1 << 48) - 1);
    let log_number = (serial >> 48) as u16;
    if log_number == 0 {
        return false;
    }

    let mut entry_hash_ctx = digest::Context::default();
    if !entry_hash_ctx.init(digest::NID::SHA256) {
        return false;
    }
    let domain_separator = [0];
    if !entry_hash_ctx.update(&domain_separator) {
        return false;
    }
    let extensions_length = (extensions.len() as u16).to_be_bytes();
    if !entry_hash_ctx.update(&extensions_length) || !entry_hash_ctx.update(extensions.data()) {
        return false;
    }
    let tbs_cert_entry = [0, 1];
    if !entry_hash_ctx.update(&tbs_cert_entry) {
        return false;
    }
    if cert.tbs.version != CertificateVersion::V1 {
        let (mut version_outer, mut version) = (bs::CBB::default(), bs::CBB::default());
        if !version_outer.init(0)
            || !version_outer.add_asn1(&mut version, bs::Tag::CONTEXT_SPECIFIC | bs::Tag::CONSTRUCTED | 0)
            || !version.add_asn1_uint64(cert.tbs.version as u64)
            || !version_outer.flush()
            || !entry_hash_ctx.update(&version_outer.data())
        {
            return false;
        }
    }
    if !entry_hash_ctx.update(&cert.tbs.issuer_tlv)
        || !entry_hash_ctx.update(&cert.tbs.validity_tlv)
        || !entry_hash_ctx.update(&cert.tbs.subject_tlv)
    {
        return false;
    }

    let mut spki = bs::CBS::new(&cert.tbs.spki_tlv);
    let (mut spki_sequence, mut spki_algorithm_tlv) = (bs::CBS::default(), bs::CBS::default());
    if !spki.get_asn1(&mut spki_sequence, bs::Tag::SEQUENCE)
        || !spki_sequence.get_asn1_element(&mut spki_algorithm_tlv, bs::Tag::SEQUENCE)
        || !entry_hash_ctx.update(spki_algorithm_tlv.data())
    {
        return false;
    }
    let spki_hash_tag_and_length = [bs::Tag::OCTET_STRING.0 as u8, SHA256_DIGEST_LENGTH as u8];
    if !entry_hash_ctx.update(&spki_hash_tag_and_length) {
        return false;
    }
    let spki_hash = sha256(&cert.tbs.spki_tlv);
    if !entry_hash_ctx.update(&spki_hash) {
        return false;
    }
    if !entry_hash_ctx.update(&cert.tbs.bytes_after_spki) {
        return false;
    }
    let mut entry_hash = TreeHash::default();
    if !entry_hash_ctx.final_(&mut entry_hash, None) {
        return false;
    }

    let subtree_range = Subtree { start, end };
    let Some(expected_subtree_hash) =
        evaluate_merkle_subtree_inclusion_proof(inclusion_proof.data(), index, &entry_hash, subtree_range)
    else {
        return false;
    };
    let Some(mtc_anchor) = mtc_anchor else {
        return false;
    };
    let trusted_subtree_hash = mtc_anchor.subtree_hash(log_number, subtree_range);
    let Some(ca_id_text) = bs::CBS::new(&mtc_anchor.ca_id).asn1_relative_oid_to_text() else {
        return false;
    };
    if delegate.is_debug_log_enabled() {
        let trusted_subtree_hash_string = match trusted_subtree_hash {
            Some(hash) => hex_encode(hash),
            None => "not found".to_string(),
        };
        delegate.debug_log(&format!(
            "VerifyMTC:\n ca_id={ca_id_text}\n log_number={log_number}\n index={index}\n start={start}\n end={end}\n \
             expected_subtree_hash={}\n trusted_subtree_hash={trusted_subtree_hash_string}\n known_trusted_subtrees={}\n",
            hex_encode(&expected_subtree_hash),
            mtc_anchor.trusted_subtrees_debug_string()
        ));
    }
    if let Some(trusted_subtree_hash) = trusted_subtree_hash {
        return crypto_memcmp(&expected_subtree_hash, trusted_subtree_hash) == 0;
    }

    let log_id_text = format!("{ca_id_text}.0.{log_number}");
    let mut valid_additional_cosigners = Vec::new();
    let mut found_valid_ca_signature = false;
    let mut prev_cosigner_id: &[u8] = &[];
    while signatures.len() > 0 {
        let (mut cbs_cosigner_id, mut signature) = (bs::CBS::default(), bs::CBS::default());
        if !signatures.get_u8_length_prefixed(&mut cbs_cosigner_id)
            || cbs_cosigner_id.len() == 0
            || !signatures.get_u16_length_prefixed(&mut signature)
        {
            return false;
        }
        let cosigner_id = cbs_cosigner_id.data();
        if !prev_cosigner_id.is_empty() {
            if prev_cosigner_id.len() > cosigner_id.len() {
                return false;
            }
            if prev_cosigner_id.len() == cosigner_id.len() && prev_cosigner_id >= cosigner_id {
                return false;
            }
        }
        if cosigner_id == mtc_anchor.ca_id {
            found_valid_ca_signature = verify_mtc_proof_signature_plants04(
                &cbs_cosigner_id,
                &log_id_text,
                start,
                end,
                &expected_subtree_hash,
                signature.data(),
                mtc_anchor.ca_signature_algorithm,
                &mtc_anchor.ca_key,
                delegate.get_verify_cache(),
            );
            if delegate.is_debug_log_enabled() {
                let status = if found_valid_ca_signature { "valid" } else { "invalid" };
                delegate.debug_log(&format!("VerifyMTC: CA signature {status}"));
            }
        } else {
            let cosigner = delegate.get_mtc_cosigner(cosigner_id);
            let mut this_cosignature_was_valid = false;
            if let Some(cosigner) = &cosigner {
                if verify_mtc_proof_signature_plants04(
                    &cbs_cosigner_id,
                    &log_id_text,
                    start,
                    end,
                    &expected_subtree_hash,
                    signature.data(),
                    cosigner.signature_algorithm,
                    &cosigner.key,
                    delegate.get_verify_cache(),
                ) {
                    valid_additional_cosigners.push(cosigner_id.to_vec());
                    this_cosignature_was_valid = true;
                }
            }
            if delegate.is_debug_log_enabled() {
                let cosigner_id_text = cbs_cosigner_id.asn1_relative_oid_to_text().unwrap_or_else(|| "<invalid ID>".to_string());
                let cosignature_result = match cosigner {
                    None => "unknown cosigner",
                    Some(_) if this_cosignature_was_valid => "valid",
                    Some(_) => "invalid",
                };
                delegate.debug_log(&format!("VerifyMTC: cosignature {cosigner_id_text} {cosignature_result}"));
            }
        }
        prev_cosigner_id = cosigner_id;
    }
    if found_valid_ca_signature {
        return delegate.is_cosignature_verification_result_acceptable(mtc_anchor, &valid_additional_cosigners);
    }
    false
}
