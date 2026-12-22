// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/quic/core/quic_versions.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::io::Read;

use super::*;

/// ParsedQuicVersion contains just the transport version in this revision.
/// Keep it distinct from the four-byte version label on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ParsedQuicVersion(pub(super) i32);

pub(super) const VERSION_UNSUPPORTED: ParsedQuicVersion = ParsedQuicVersion(0);
pub(super) const VERSION_Q046: ParsedQuicVersion = ParsedQuicVersion(46);
pub(super) const VERSION_DRAFT29: ParsedQuicVersion = ParsedQuicVersion(73);
pub(super) const VERSION_RFC_V1: ParsedQuicVersion = ParsedQuicVersion(80);
pub(super) const VERSION_RFC_V2: ParsedQuicVersion = ParsedQuicVersion(82);
pub(super) const VERSION_RESERVED_FOR_NEGOTIATION: ParsedQuicVersion = ParsedQuicVersion(999);

pub(super) fn supported_versions() -> [ParsedQuicVersion; 4] {
    [VERSION_RFC_V2, VERSION_RFC_V1, VERSION_DRAFT29, VERSION_Q046]
}

pub(super) fn create_random_version_label_for_negotiation(random: &mut dyn Read) -> Result<u32, QuicError> {
    // quic_disable_version_negotiation_grease_randomness defaults to false.
    let mut raw = [0u8; 4];
    random.read_exact(&mut raw).map_err(|_| QuicError::UnexpectedEof)?;
    let mut result = u32::from_le_bytes(raw);
    result &= 0xf0f0f0f0;
    result |= 0x0a0a0a0a;
    Ok(result)
}

impl ParsedQuicVersion {
    pub(super) fn is_known(self) -> bool {
        self != VERSION_UNSUPPORTED
    }
    pub(super) fn is_ietf_quic(self) -> bool {
        self > VERSION_Q046
    }
    pub(super) fn uses_v2_packet_types(self) -> bool {
        self == VERSION_RFC_V2
    }
}

pub(super) const fn make_version_label(a: u8, b: u8, c: u8, d: u8) -> u32 {
    make_quic_tag(d, c, b, a)
}

/// The reserved label uses create_random_version_label_for_negotiation directly
/// so failures from the host random reader can propagate to the handshake.
pub(super) fn create_quic_version_label(parsed_version: ParsedQuicVersion) -> u32 {
    if parsed_version == VERSION_RFC_V2 {
        return make_version_label(0x6b, 0x33, 0x43, 0xcf);
    } else if parsed_version == VERSION_RFC_V1 {
        return make_version_label(0x00, 0x00, 0x00, 0x01);
    } else if parsed_version == VERSION_DRAFT29 {
        return make_version_label(0xff, 0x00, 0x00, 29);
    } else if parsed_version == VERSION_Q046 {
        return make_version_label(b'Q', b'0', b'4', b'6');
    }
    0
}

pub(super) fn parse_quic_version_label(version_label: u32) -> ParsedQuicVersion {
    for version in supported_versions() {
        if version_label == create_quic_version_label(version) {
            return version;
        }
    }
    VERSION_UNSUPPORTED
}

pub(super) fn parse_quic_version_label_vector(version_labels: &[u32]) -> Vec<ParsedQuicVersion> {
    let mut parsed_versions = Vec::new();
    for &version_label in version_labels {
        let parsed_version = parse_quic_version_label(version_label);
        if parsed_version.is_known() {
            parsed_versions.push(parsed_version);
        }
    }
    parsed_versions
}

pub(super) fn quic_version_label_to_string(version_label: u32) -> String {
    quic_tag_to_string(version_label.swap_bytes())
}

pub(super) fn quic_version_label_vector_to_string(
    version_labels: &[u32],
    separator: &str,
    skip_after_nth_version: usize,
) -> String {
    let mut result = String::new();
    for (i, &version_label) in version_labels.iter().enumerate() {
        if i != 0 {
            result.push_str(separator);
        }
        if i > skip_after_nth_version {
            result.push_str("...");
            break;
        }
        result.push_str(&quic_version_label_to_string(version_label));
    }
    result
}

pub(super) fn parsed_quic_version_to_string(version: ParsedQuicVersion) -> String {
    if version == VERSION_UNSUPPORTED {
        return "0".to_string();
    } else if version == VERSION_RFC_V2 {
        return "RFCv2".to_string();
    } else if version == VERSION_RFC_V1 {
        return "RFCv1".to_string();
    } else if version == VERSION_DRAFT29 {
        return "draft29".to_string();
    }
    quic_version_label_to_string(create_quic_version_label(version))
}

pub(super) fn parsed_quic_version_vector_to_string(
    versions: &[ParsedQuicVersion],
    separator: &str,
    skip_after_nth_version: usize,
) -> String {
    let mut result = String::new();
    for (i, &version) in versions.iter().enumerate() {
        if i != 0 {
            result.push_str(separator);
        }
        if i > skip_after_nth_version {
            result.push_str("...");
            break;
        }
        result.push_str(&parsed_quic_version_to_string(version));
    }
    result
}

pub(super) fn quic_version_label_uses4_bit_connection_id_length(version_label: u32) -> bool {
    for c in b'3'..=b'8' {
        if version_label == make_version_label(b'Q', b'0', b'4', c) {
            return true;
        }
    }
    if version_label == make_version_label(b'T', b'0', b'4', b'8') {
        return true;
    }
    for draft_number in 11u8..=21 {
        if version_label == make_version_label(0xff, 0x00, 0x00, draft_number) {
            return true;
        }
    }
    false
}

pub(super) fn alpn_for_version(parsed_version: ParsedQuicVersion) -> String {
    if parsed_version == VERSION_RFC_V2 {
        return "h3".to_string();
    } else if parsed_version == VERSION_RFC_V1 {
        return "h3".to_string();
    } else if parsed_version == VERSION_DRAFT29 {
        return "h3-29".to_string();
    }
    format!("h3-{}", parsed_quic_version_to_string(parsed_version))
}
