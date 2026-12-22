// Rust translation of internal/net/cert/cert_status_flags_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::net::base;

#[test]
fn test_cert_status_error_priority() {
    let priority = [
        (CERT_STATUS_INVALID, base::ERR_CERT_INVALID),
        (CERT_STATUS_PINNED_KEY_MISSING, base::ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN),
        (CERT_STATUS_KNOWN_INTERCEPTION_BLOCKED, base::ERR_CERT_KNOWN_INTERCEPTION_BLOCKED),
        (CERT_STATUS_REVOKED, base::ERR_CERT_REVOKED),
        (CERT_STATUS_AUTHORITY_INVALID, base::ERR_CERT_AUTHORITY_INVALID),
        (CERT_STATUS_COMMON_NAME_INVALID, base::ERR_CERT_COMMON_NAME_INVALID),
        (CERT_STATUS_SELF_SIGNED_LOCAL_NETWORK, base::ERR_CERT_SELF_SIGNED_LOCAL_NETWORK),
        (CERT_STATUS_CERTIFICATE_TRANSPARENCY_REQUIRED, base::ERR_CERTIFICATE_TRANSPARENCY_REQUIRED),
        (CERT_STATUS_NAME_CONSTRAINT_VIOLATION, base::ERR_CERT_NAME_CONSTRAINT_VIOLATION),
        (CERT_STATUS_WEAK_SIGNATURE_ALGORITHM, base::ERR_CERT_WEAK_SIGNATURE_ALGORITHM),
        (CERT_STATUS_WEAK_KEY, base::ERR_CERT_WEAK_KEY),
        (CERT_STATUS_DATE_INVALID, base::ERR_CERT_DATE_INVALID),
        (CERT_STATUS_VALIDITY_TOO_LONG, base::ERR_CERT_VALIDITY_TOO_LONG),
        (CERT_STATUS_NON_UNIQUE_NAME, base::ERR_CERT_NON_UNIQUE_NAME),
        (CERT_STATUS_UNABLE_TO_CHECK_REVOCATION, base::ERR_CERT_UNABLE_TO_CHECK_REVOCATION),
        (CERT_STATUS_NO_REVOCATION_MECHANISM, base::ERR_CERT_NO_REVOCATION_MECHANISM),
    ];
    let errors = priority.iter().fold(0, |errors, (flag, _)| errors | flag);
    let warnings = CERT_STATUS_IS_EV
        | CERT_STATUS_REV_CHECKING_ENABLED
        | CERT_STATUS_SHA1_SIGNATURE_PRESENT
        | CERT_STATUS_KNOWN_INTERCEPTION_DETECTED
        | CERT_STATUS_IS_QWAC;
    assert!(is_cert_status_error(errors) && !is_cert_status_error(warnings), "invalid status mask");
    let mut bits = errors;
    while bits != 0 {
        let mut eligible = bits;
        if bits & CERT_STATUS_SELF_SIGNED_LOCAL_NETWORK != 0 {
            eligible &= !CERT_STATUS_AUTHORITY_INVALID;
        }
        let (_, code) = priority.iter().find(|(flag, _)| eligible & flag != 0).unwrap();
        for status in [bits, bits | warnings, bits | !errors] {
            assert_eq!(map_cert_status_to_net_error(status), *code, "status {status:#x}");
        }
        bits = (bits - 1) & errors;
    }
    // Zero, warnings alone, and historical or unassigned bits alone are
    // invalid calls. They must never be mapped to a successful verification.
    for bits in [0, warnings, !errors] {
        assert!(
            std::panic::catch_unwind(|| map_cert_status_to_net_error(bits)).is_err(),
            "unrecognized status {bits:#x} accepted"
        );
    }
}
