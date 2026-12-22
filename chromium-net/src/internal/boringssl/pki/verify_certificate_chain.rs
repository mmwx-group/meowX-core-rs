// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/verify_certificate_chain.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::pki::der;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyPurpose {
    #[default]
    AnyEKU,
    ServerAuth,
    ClientAuth,
    ServerAuthStrict,
    ServerAuthStrictLeaf,
    ClientAuthStrict,
    ClientAuthStrictLeaf,
    RcsMlsClientAuth,
    C2PATimestamping,
    C2PAManifest,
}

use KeyPurpose::*;

fn is_handled_critical_extension(extension: &ParsedExtension) -> bool {
    if extension.oid == K_BASIC_CONSTRAINTS_OID {
        return true;
    }
    if extension.oid == K_KEY_USAGE_OID {
        return true;
    }
    if extension.oid == K_EXT_KEY_USAGE_OID {
        return true;
    }
    if extension.oid == K_NAME_CONSTRAINTS_OID {
        return true;
    }
    if extension.oid == K_SUBJECT_ALT_NAME_OID {
        return true;
    }
    if extension.oid == K_CERTIFICATE_POLICIES_OID {
        let mut unused_policies = Vec::new();
        let mut unused_errors = CertErrors::new();
        return parse_certificate_policies_extension_oids(&extension.value, true, &mut unused_policies, &mut unused_errors);
    }
    if extension.oid == K_POLICY_MAPPINGS_OID {
        return true;
    }
    if extension.oid == K_POLICY_CONSTRAINTS_OID {
        return true;
    }
    if extension.oid == K_INHIBIT_ANY_POLICY_OID {
        return true;
    }
    false
}

pub(super) fn verify_no_unconsumed_critical_extensions(
    cert: &ParsedCertificate,
    errors: &mut CertErrors,
    allow_precertificate: bool,
    key_purpose: KeyPurpose,
) {
    // `extensions` iterates in the order of the DER-keyed std::map.
    for extension in cert.extensions.values() {
        if extension.critical {
            if key_purpose == RcsMlsClientAuth
                && (extension.oid == K_RCS_MLS_PARTICIPANT_INFORMATION || extension.oid == K_RCS_MLS_ACS_PARTICIPANT_INFORMATION)
            {
                continue;
            }
            if allow_precertificate && extension.oid == K_CT_POISON_OID {
                continue;
            }
            if extension.oid == K_MS_APPLICATION_POLICIES_OID && cert.has_extended_key_usage {
                continue;
            }
            if !is_handled_critical_extension(extension) {
                errors.add_error_with_params(
                    K_UNCONSUMED_CRITICAL_EXTENSION,
                    create_cert_error_params2_der("oid", &extension.oid, "value", &extension.value),
                );
            }
        }
    }
}

pub(super) fn is_self_issued(cert: &ParsedCertificate) -> bool {
    cert.normalized_subject == cert.normalized_issuer
}

pub(super) fn verify_time_validity(cert: &ParsedCertificate, time: &der::GeneralizedTime, errors: &mut CertErrors) {
    if time.less(&cert.tbs.validity_not_before) {
        errors.add_error(K_VALIDITY_FAILED_NOT_BEFORE);
    }
    if cert.tbs.validity_not_after.less(time) {
        errors.add_error(K_VALIDITY_FAILED_NOT_AFTER);
    }
}

pub(super) fn verify_signature_algorithms_match(cert: &ParsedCertificate, errors: &mut CertErrors) -> bool {
    let (a, b) = (&cert.signature_algorithm_tlv, &cert.tbs.signature_algorithm_tlv);
    if a.equal(b) {
        return true;
    }
    let Some(alg1) = parse_signature_algorithm(a) else {
        errors.add_error(K_UNACCEPTABLE_SIGNATURE_ALGORITHM);
        return false;
    };
    let Some(alg2) = parse_signature_algorithm(b) else {
        errors.add_error(K_UNACCEPTABLE_SIGNATURE_ALGORITHM);
        return false;
    };
    let params = create_cert_error_params2_der("Certificate.algorithm", a, "TBSCertificate.signature", b);
    if alg1 == alg2 {
        errors.add_warning_with_params(K_SIGNATURE_ALGORITHMS_DIFFERENT_ENCODING, params);
        return true;
    }
    errors.add_error_with_params(K_SIGNATURE_ALGORITHM_MISMATCH, params);
    false
}

pub(super) fn verify_extended_key_usage(
    cert: &ParsedCertificate,
    mut required_key_purpose: KeyPurpose,
    errors: &mut CertErrors,
    is_target_cert: bool,
    is_target_cert_issuer: bool,
) {
    if required_key_purpose == AnyEKU {
        return;
    }
    let (mut has_any_eku, mut has_server_auth_eku, mut has_client_auth_eku) = (false, false, false);
    let (mut has_code_signing_eku, mut has_time_stamping_eku, mut has_ocsp_signing_eku) = (false, false, false);
    let (mut has_rcs_mls_client_eku, mut has_document_signing_eku, mut has_email_protection_eku) = (false, false, false);
    let mut eku_oid_count = 0;
    if cert.has_extended_key_usage {
        for key_purpose_oid in &cert.extended_key_usage {
            eku_oid_count += 1;
            if *key_purpose_oid == K_ANY_EKU {
                has_any_eku = true;
            }
            if *key_purpose_oid == K_SERVER_AUTH {
                has_server_auth_eku = true;
            }
            if *key_purpose_oid == K_CLIENT_AUTH {
                has_client_auth_eku = true;
            }
            if *key_purpose_oid == K_CODE_SIGNING {
                has_code_signing_eku = true;
            }
            if *key_purpose_oid == K_TIME_STAMPING {
                has_time_stamping_eku = true;
            }
            if *key_purpose_oid == K_OCSP_SIGNING {
                has_ocsp_signing_eku = true;
            }
            if *key_purpose_oid == K_RCS_MLS_CLIENT {
                has_rcs_mls_client_eku = true;
            }
            if *key_purpose_oid == K_EMAIL_PROTECTION {
                has_email_protection_eku = true;
            }
            if *key_purpose_oid == K_DOCUMENT_SIGNING {
                has_document_signing_eku = true;
            }
        }
    }

    const DIGITAL_SIGNATURE: usize = 0;
    if required_key_purpose == RcsMlsClientAuth {
        if is_target_cert
            && (!cert.has_key_usage
                || !cert.key_usage.asserts_bit(DIGITAL_SIGNATURE)
                || cert.key_usage.bytes().len() != 1
                || cert.key_usage.unused_bits() != 7)
        {
            errors.add_error(K_KEY_USAGE_INCORRECT_FOR_RCS_MLS_CLIENT);
        }
        if !cert.has_extended_key_usage {
            errors.add_error(K_EKU_NOT_PRESENT);
        } else if eku_oid_count != 1 || !has_rcs_mls_client_eku {
            errors.add_error(K_EKU_INCORRECT_FOR_RCS_MLS_CLIENT);
        }
        return;
    }
    if required_key_purpose == C2PATimestamping {
        if is_target_cert {
            if !cert.has_extended_key_usage {
                errors.add_error(K_EKU_NOT_PRESENT);
            }
            if has_any_eku || has_ocsp_signing_eku || has_document_signing_eku || has_email_protection_eku || !has_time_stamping_eku {
                errors.add_error(K_EKU_INCORRECT_FOR_C2PA_TIME_STAMPING);
            }
        }
        return;
    }
    if required_key_purpose == C2PAManifest {
        if is_target_cert {
            if !cert.has_extended_key_usage {
                errors.add_error(K_EKU_NOT_PRESENT);
            }
            if !cert.has_key_usage
                || !cert.key_usage.asserts_bit(DIGITAL_SIGNATURE)
                || has_any_eku
                || has_ocsp_signing_eku
                || has_time_stamping_eku
                || (!has_email_protection_eku && !has_document_signing_eku)
            {
                errors.add_error(K_EKU_INCORRECT_FOR_C2PA_MANIFEST);
            }
        }
        return;
    }
    if required_key_purpose == ClientAuthStrictLeaf {
        required_key_purpose = if !is_target_cert { ClientAuth } else { ClientAuthStrict };
    }
    if required_key_purpose == ServerAuthStrictLeaf {
        required_key_purpose = if !is_target_cert { ServerAuth } else { ServerAuthStrict };
    }
    let add_error_if_strict = |errors: &mut CertErrors, id: CertErrorID| {
        if required_key_purpose == ServerAuthStrict || required_key_purpose == ClientAuthStrict {
            errors.add_error(id);
        } else {
            errors.add_warning(id);
        }
    };
    if is_target_cert {
        if !cert.has_extended_key_usage {
            errors.add_warning(K_EKU_NOT_PRESENT);
        } else {
            if has_code_signing_eku {
                add_error_if_strict(errors, K_EKU_HAS_PROHIBITED_CODE_SIGNING);
            }
            if has_ocsp_signing_eku {
                add_error_if_strict(errors, K_EKU_HAS_PROHIBITED_OCSP_SIGNING);
            }
            if has_time_stamping_eku {
                add_error_if_strict(errors, K_EKU_HAS_PROHIBITED_TIME_STAMPING);
            }
        }
    } else if is_target_cert_issuer && cert.has_extended_key_usage {
        if has_code_signing_eku {
            add_error_if_strict(errors, K_EKU_HAS_PROHIBITED_CODE_SIGNING);
        }
        if has_time_stamping_eku {
            add_error_if_strict(errors, K_EKU_HAS_PROHIBITED_TIME_STAMPING);
        }
    }

    match required_key_purpose {
        AnyEKU | ClientAuthStrictLeaf | ServerAuthStrictLeaf | RcsMlsClientAuth | C2PATimestamping | C2PAManifest => {}
        ServerAuth | ServerAuthStrict => {
            if has_any_eku && !has_server_auth_eku {
                if is_target_cert || is_target_cert_issuer {
                    errors.add_warning(K_EKU_LACKS_SERVER_AUTH_BUT_HAS_ANY_EKU);
                } else {
                    has_server_auth_eku = true;
                }
            }
            if is_target_cert_issuer && !cert.has_extended_key_usage {
                has_server_auth_eku = true;
            }
            if required_key_purpose == ServerAuth {
                if cert.has_extended_key_usage && !has_server_auth_eku && !has_any_eku {
                    errors.add_error(K_EKU_LACKS_SERVER_AUTH);
                }
            } else if !has_server_auth_eku {
                errors.add_error(K_EKU_LACKS_SERVER_AUTH);
            }
        }
        ClientAuth | ClientAuthStrict => {
            if has_any_eku && !has_client_auth_eku {
                if is_target_cert || is_target_cert_issuer {
                    errors.add_warning(K_EKU_LACKS_CLIENT_AUTH_BUT_HAS_ANY_EKU);
                } else {
                    has_client_auth_eku = true;
                }
            }
            if required_key_purpose == ClientAuth {
                if cert.has_extended_key_usage && !has_client_auth_eku && !has_any_eku {
                    errors.add_error(K_EKU_LACKS_CLIENT_AUTH);
                }
            } else if !has_client_auth_eku {
                errors.add_error(K_EKU_LACKS_CLIENT_AUTH);
            }
        }
    }
}

/// Checks name equality and the signature only. As in BoringSSL, it does not
/// apply a chain's algorithm policy or imply trust.
pub fn verify_certificate_is_self_signed(
    cert: &ParsedCertificate,
    cache: Option<&dyn SignatureVerifyCache>,
    errors: Option<&mut CertErrors>,
) -> bool {
    let mut unused_errors = CertErrors::new();
    let errors = errors.unwrap_or(&mut unused_errors);
    if cert.normalized_subject != cert.normalized_issuer {
        errors.add_error(K_SUBJECT_DOES_NOT_MATCH_ISSUER);
        return false;
    }
    let Some(signature_algorithm) = cert.signature_algorithm else {
        errors.add_error(K_UNACCEPTABLE_SIGNATURE_ALGORITHM);
        return false;
    };
    if !verify_signed_data_with_spki(signature_algorithm, &cert.tbs_certificate_tlv, &cert.signature_value, &cert.tbs.spki_tlv, cache) {
        errors.add_error(K_VERIFY_SIGNED_DATA_FAILED);
        return false;
    }
    true
}
