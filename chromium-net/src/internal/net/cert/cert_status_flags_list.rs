// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Generated from net/cert/cert_status_flags_list.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::CertStatus;

pub const CERT_STATUS_COMMON_NAME_INVALID: CertStatus = 1 << 0;
pub const CERT_STATUS_DATE_INVALID: CertStatus = 1 << 1;
pub const CERT_STATUS_AUTHORITY_INVALID: CertStatus = 1 << 2;
pub const CERT_STATUS_NO_REVOCATION_MECHANISM: CertStatus = 1 << 4;
pub const CERT_STATUS_UNABLE_TO_CHECK_REVOCATION: CertStatus = 1 << 5;
pub const CERT_STATUS_REVOKED: CertStatus = 1 << 6;
pub const CERT_STATUS_INVALID: CertStatus = 1 << 7;
pub const CERT_STATUS_WEAK_SIGNATURE_ALGORITHM: CertStatus = 1 << 8;
pub const CERT_STATUS_NON_UNIQUE_NAME: CertStatus = 1 << 10;
pub const CERT_STATUS_WEAK_KEY: CertStatus = 1 << 11;
pub const CERT_STATUS_PINNED_KEY_MISSING: CertStatus = 1 << 13;
pub const CERT_STATUS_NAME_CONSTRAINT_VIOLATION: CertStatus = 1 << 14;
pub const CERT_STATUS_VALIDITY_TOO_LONG: CertStatus = 1 << 15;
pub const CERT_STATUS_IS_EV: CertStatus = 1 << 16;
pub const CERT_STATUS_REV_CHECKING_ENABLED: CertStatus = 1 << 17;
pub const CERT_STATUS_SHA1_SIGNATURE_PRESENT: CertStatus = 1 << 19;
pub const CERT_STATUS_KNOWN_INTERCEPTION_DETECTED: CertStatus = 1 << 21;
pub const CERT_STATUS_IS_QWAC: CertStatus = 1 << 22;
pub const CERT_STATUS_CERTIFICATE_TRANSPARENCY_REQUIRED: CertStatus = 1 << 24;
pub const CERT_STATUS_KNOWN_INTERCEPTION_BLOCKED: CertStatus = 1 << 26;
pub const CERT_STATUS_SELF_SIGNED_LOCAL_NETWORK: CertStatus = 1 << 28;
