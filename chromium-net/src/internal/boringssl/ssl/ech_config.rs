// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/encrypted_client_hello.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBS;
use crate::internal::boringssl::crypto::mem;

pub(super) fn is_hex_component(in_: &[u8]) -> bool {
    if in_.len() < 2 || in_[0] != b'0' || (in_[1] != b'x' && in_[1] != b'X') {
        return false;
    }
    in_[2..].iter().all(|&b| mem::is_xdigit(b))
}

pub(super) fn is_decimal_component(in_: &[u8]) -> bool {
    !in_.is_empty() && in_.iter().all(u8::is_ascii_digit)
}

pub(super) fn is_valid_ech_public_name(name: &[u8]) -> bool {
    let mut name = name;
    if name.is_empty() {
        return false;
    }
    let mut last: &[u8] = &[];
    while !name.is_empty() {
        let component;
        match name.iter().position(|&b| b == b'.') {
            None => {
                component = name;
                last = component;
                name = &[];
            }
            Some(dot) => {
                component = &name[..dot];
                name = &name[dot + 1..];
                if name.is_empty() {
                    return false;
                }
            }
        }
        if component.is_empty()
            || component.len() > 63
            || component[0] == b'-'
            || component[component.len() - 1] == b'-'
        {
            return false;
        }
        for &b in component {
            if !mem::is_alnum(b) && b != b'-' {
                return false;
            }
        }
    }
    !is_hex_component(last) && !is_decimal_component(last)
}

/// In Go `publicKey`, `publicName` and `cipherSuites` point into `raw`.
#[derive(Clone, Debug, Default)]
pub(super) struct EchConfig {
    pub(super) raw: Vec<u8>,
    pub(super) public_key: Vec<u8>,
    /// Only set once `is_valid_ech_public_name` holds, so it is ASCII.
    pub(super) public_name: String,
    pub(super) cipher_suites: Vec<u8>,
    pub(super) kem_id: u16,
    pub(super) maximum_name_length: u8,
    pub(super) config_id: u8,
}

/// Consumes one ECHConfig from `in_`. `out` is only complete if `supported` is set.
pub(super) fn parse_ech_config(
    in_: &mut CBS<'_>,
    out: &mut EchConfig,
    supported: &mut bool,
    all_extensions_mandatory: bool,
) -> Result<(), Error> {
    let mut version = 0;
    let orig = *in_;
    let mut contents = CBS::default();
    if !in_.get_u16(&mut version) || !in_.get_u16_length_prefixed(&mut contents) {
        return Err(SSL_R_DECODE_ERROR.into());
    }
    if version != EXT_ECH {
        *supported = false;
        return Ok(());
    }
    let raw = &orig.data()[..orig.len() - in_.len()];
    out.raw = raw.to_vec();
    let mut config = CBS::new(raw);
    let (mut name, mut key, mut suites, mut exts) =
        (CBS::default(), CBS::default(), CBS::default(), CBS::default());
    if !config.skip(2)
        || !config.get_u16_length_prefixed(&mut contents)
        || !contents.get_u8(&mut out.config_id)
        || !contents.get_u16(&mut out.kem_id)
        || !contents.get_u16_length_prefixed(&mut key)
        || key.len() == 0
        || !contents.get_u16_length_prefixed(&mut suites)
        || suites.len() == 0
        || suites.len() % 4 != 0
        || !contents.get_u8(&mut out.maximum_name_length)
        || !contents.get_u8_length_prefixed(&mut name)
        || name.len() == 0
        || !contents.get_u16_length_prefixed(&mut exts)
        || contents.len() != 0
    {
        return Err(SSL_R_DECODE_ERROR.into());
    }
    if !is_valid_ech_public_name(name.data()) {
        *supported = false;
        return Ok(());
    }
    out.public_key = key.data().to_vec();
    out.public_name = name.data().iter().map(|&b| char::from(b)).collect();
    out.cipher_suites = suites.data().to_vec();
    let mut has_unknown_mandatory_extension = false;
    while exts.len() > 0 {
        let mut typ = 0;
        let mut data = CBS::default();
        if !exts.get_u16(&mut typ) || !exts.get_u16_length_prefixed(&mut data) {
            return Err(SSL_R_DECODE_ERROR.into());
        }
        if typ & 0x8000 != 0 || all_extensions_mandatory {
            has_unknown_mandatory_extension = true;
        }
    }
    *supported = !has_unknown_mandatory_extension;
    Ok(())
}

pub(super) fn is_valid_ech_config_list(in_: CBS<'_>) -> Result<bool, Error> {
    let (mut in_, mut list) = (in_, CBS::default());
    if !in_.get_u16_length_prefixed(&mut list) || list.len() == 0 || in_.len() != 0 {
        return Ok(false);
    }
    while list.len() > 0 {
        parse_ech_config(&mut list, &mut EchConfig::default(), &mut false, false)?;
    }
    Ok(true)
}
