// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/common_cert_errors.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

// Export the IDs referenced by Chromium's certificate verifier.
pub const ERR_CERTIFICATE_REVOKED: CertErrorID = K_CERTIFICATE_REVOKED;
pub const ERR_NO_REVOCATION_MECHANISM: CertErrorID = K_NO_REVOCATION_MECHANISM;
pub const ERR_UNABLE_TO_CHECK_REVOCATION: CertErrorID = K_UNABLE_TO_CHECK_REVOCATION;
pub const ERR_UNACCEPTABLE_PUBLIC_KEY: CertErrorID = K_UNACCEPTABLE_PUBLIC_KEY;
pub const ERR_VALIDITY_FAILED_NOT_AFTER: CertErrorID = K_VALIDITY_FAILED_NOT_AFTER;
pub const ERR_VALIDITY_FAILED_NOT_BEFORE: CertErrorID = K_VALIDITY_FAILED_NOT_BEFORE;
pub const ERR_DISTRUSTED_BY_TRUST_STORE: CertErrorID = K_DISTRUSTED_BY_TRUST_STORE;
pub const ERR_VERIFY_SIGNED_DATA_FAILED: CertErrorID = K_VERIFY_SIGNED_DATA_FAILED;
pub const ERR_NO_ISSUERS_FOUND: CertErrorID = K_NO_ISSUERS_FOUND;
pub const ERR_SUBJECT_DOES_NOT_MATCH_ISSUER: CertErrorID = K_SUBJECT_DOES_NOT_MATCH_ISSUER;
pub const ERR_DEADLINE_EXCEEDED: CertErrorID = K_DEADLINE_EXCEEDED;
pub const ERR_ITERATION_LIMIT_EXCEEDED: CertErrorID = K_ITERATION_LIMIT_EXCEEDED;
