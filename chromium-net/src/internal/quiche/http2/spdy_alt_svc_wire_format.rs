// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/spdy_alt_svc_wire_format.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

// ParsePositiveIntegerImpl<T> for the two widths the parser uses. On failure
// the partially accumulated value is returned alongside `false`.
macro_rules! parse_positive_integer_impl {
    ($name:ident, $t:ty) => {
        pub(super) fn $name(data: &[u8]) -> ($t, bool) {
            let mut value: $t = 0;
            let mut c = 0;
            while c != data.len() && data[c] >= b'0' && data[c] <= b'9' {
                if value > <$t>::MAX / 10 {
                    return (value, false);
                }
                value *= 10;
                if value > <$t>::MAX - (data[c] - b'0') as $t {
                    return (value, false);
                }
                value += (data[c] - b'0') as $t;
                c += 1;
            }
            (value, c == data.len() && value > 0)
        }
    };
}

parse_positive_integer_impl!(parse_positive_integer_impl_u16, u16);
parse_positive_integer_impl!(parse_positive_integer_impl_u32, u32);

/// The protocol identifier and host are percent- and backslash-decoded
/// bytes from the peer and need not be UTF-8.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlternativeService {
    pub protocol_id: Vec<u8>,
    pub host: Vec<u8>,
    pub port: u16,
    pub max_age_seconds: u32,
    pub version: Vec<u32>,
}

/// parse_alt_svc_header_field_value preserves preceding complete entries on
/// a subsequent parse error, as in the C++ output vector. OnAltSvcEnd
/// only passes that vector to the visitor if the whole field is valid.
pub fn parse_alt_svc_header_field_value(value: &[u8]) -> (Vec<AlternativeService>, bool) {
    if value.is_empty() {
        return (Vec::new(), false);
    }
    let mut alt_svc_vector: Vec<AlternativeService> = Vec::new();
    if value == b"clear" {
        return (alt_svc_vector, true);
    }

    let mut c = 0;
    while c != value.len() {
        let percent_encoded_protocol_id_end = find_byte(value, c, b'=');
        if percent_encoded_protocol_id_end == c {
            return (alt_svc_vector, false);
        }
        let (protocol_id, ok) = percent_decode(&value[c..percent_encoded_protocol_id_end]);
        if !ok {
            return (alt_svc_vector, false);
        }
        let is_ietf_format_quic = protocol_id == b"hq";
        c = percent_encoded_protocol_id_end;
        if c == value.len() {
            return (alt_svc_vector, false);
        }
        c += 1;
        if c == value.len() || value[c] != b'"' {
            return (alt_svc_vector, false);
        }
        c += 1;
        let alt_authority_begin = c;
        while c != value.len() && value[c] != b'"' {
            if value[c] != b'\\' {
                c += 1;
                continue;
            }
            c += 1;
            if c == value.len() {
                return (alt_svc_vector, false);
            }
            c += 1;
        }
        if c == alt_authority_begin || c == value.len() {
            return (alt_svc_vector, false);
        }
        let (host, port, ok) = parse_alt_authority(&value[alt_authority_begin..c]);
        if !ok {
            return (alt_svc_vector, false);
        }
        c += 1;

        let mut max_age_seconds: u32 = 86400;
        let mut version: Vec<u32> = Vec::new();
        let mut parameters_end = find_byte(value, c, b',');
        while c != parameters_end {
            skip_white_space(value, &mut c, parameters_end);
            if c == parameters_end {
                break;
            }
            if value[c] != b';' {
                return (alt_svc_vector, false);
            }
            c += 1;
            skip_white_space(value, &mut c, parameters_end);
            if c == parameters_end {
                break;
            }

            let mut parameter_name: Vec<u8> = Vec::new();
            while c != parameters_end && value[c] != b'=' && value[c] != b' ' && value[c] != b'\t' {
                let mut ch = value[c];
                if ch.is_ascii_uppercase() {
                    ch += b'a' - b'A';
                }
                parameter_name.push(ch);
                c += 1;
            }
            skip_white_space(value, &mut c, parameters_end);
            if c == parameters_end || value[c] != b'=' {
                return (alt_svc_vector, false);
            }
            c += 1;
            skip_white_space(value, &mut c, parameters_end);
            let parameter_value_begin = c;
            while c != parameters_end && value[c] != b';' && value[c] != b' ' && value[c] != b'\t' {
                c += 1;
            }
            if c == parameter_value_begin {
                return (alt_svc_vector, false);
            }

            if parameter_name == b"ma" {
                let ok;
                (max_age_seconds, ok) = parse_positive_integer32(&value[parameter_value_begin..c]);
                if !ok {
                    return (alt_svc_vector, false);
                }
            } else if !is_ietf_format_quic && parameter_name == b"v" {
                // Version is a comma separated list of positive integers enclosed in
                // quotation marks. Since it can contain commas, which are not
                // delineating alternative service entries, parameters_end and c can
                // be invalid.
                if value[parameter_value_begin] != b'"' {
                    return (alt_svc_vector, false);
                }
                c = find_byte(value, parameter_value_begin + 1, b'"');
                if c == value.len() {
                    return (alt_svc_vector, false);
                }
                c += 1;
                parameters_end = find_byte(value, c, b',');
                let mut v_begin = parameter_value_begin + 1;
                while v_begin < c {
                    let mut v_end = v_begin;
                    while v_end < c - 1 && value[v_end] != b',' {
                        v_end += 1;
                    }
                    let (v, ok) = parse_positive_integer16(&value[v_begin..v_end]);
                    if !ok {
                        return (alt_svc_vector, false);
                    }
                    version.push(v as u32);
                    v_begin = v_end + 1;
                    if v_begin == c - 1 {
                        // List ends in comma.
                        return (alt_svc_vector, false);
                    }
                }
            } else if is_ietf_format_quic && parameter_name == b"quic" {
                // IETF format for advertising QUIC. Version is hex encoding of QUIC
                // version tag. Hex-encoded string should not include leading "0x" or
                // leading zeros.
                if value[parameter_value_begin] == b'0' {
                    return (alt_svc_vector, false);
                }
                let (quic_version, ok) = hex_decode_to_uint32(&value[parameter_value_begin..c]);
                if !ok || quic_version == 0 {
                    return (alt_svc_vector, false);
                }
                version.push(quic_version);
            }
        }

        alt_svc_vector.push(AlternativeService {
            protocol_id,
            host,
            port,
            max_age_seconds,
            version,
        });
        while c != value.len() && (value[c] == b' ' || value[c] == b'\t' || value[c] == b',') {
            c += 1;
        }
    }
    (alt_svc_vector, true)
}

pub fn serialize_alt_svc_header_field_value(alt_svc_vector: &[AlternativeService]) -> Vec<u8> {
    if alt_svc_vector.is_empty() {
        return b"clear".to_vec();
    }
    const NIBBLE_TO_HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut value: Vec<u8> = Vec::new();
    for alt_svc in alt_svc_vector {
        if !value.is_empty() {
            value.push(b',');
        }
        let is_ietf_format_quic = alt_svc.protocol_id == b"hq";
        for i in 0..alt_svc.protocol_id.len() {
            let c = alt_svc.protocol_id[i];
            if c.is_ascii_digit() || c.is_ascii_lowercase() || c.is_ascii_uppercase() {
                value.push(c);
                continue;
            }
            match c {
                b'!' | b'#' | b'$' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'\x60' | b'|' | b'~' => value.push(c),
                _ => {
                    value.push(b'%');
                    value.push(NIBBLE_TO_HEX[(c >> 4) as usize]);
                    value.push(NIBBLE_TO_HEX[(c & 0x0f) as usize]);
                }
            }
        }
        value.extend_from_slice(b"=\"");
        for i in 0..alt_svc.host.len() {
            if alt_svc.host[i] == b'"' || alt_svc.host[i] == b'\\' {
                value.push(b'\\');
            }
            value.push(alt_svc.host[i]);
        }
        value.push(b':');
        value.extend_from_slice(alt_svc.port.to_string().as_bytes());
        value.push(b'"');
        if alt_svc.max_age_seconds != 86400 {
            value.extend_from_slice(b"; ma=");
            value.extend_from_slice(alt_svc.max_age_seconds.to_string().as_bytes());
        }
        if !alt_svc.version.is_empty() {
            if is_ietf_format_quic {
                for version in &alt_svc.version {
                    value.extend_from_slice(b"; quic=");
                    value.extend_from_slice(format!("{:x}", version).as_bytes());
                }
            } else {
                value.extend_from_slice(b"; v=\"");
                for (i, version) in alt_svc.version.iter().enumerate() {
                    if i != 0 {
                        value.push(b',');
                    }
                    value.extend_from_slice(version.to_string().as_bytes());
                }
                value.push(b'"');
            }
        }
    }
    value
}

pub(super) fn find_byte(data: &[u8], c: usize, target: u8) -> usize {
    match data[c..].iter().position(|&b| b == target) {
        None => data.len(),
        Some(offset) => c + offset,
    }
}

pub(super) fn skip_white_space(data: &[u8], c: &mut usize, end: usize) {
    while *c != end && (data[*c] == b' ' || data[*c] == b'\t') {
        *c += 1;
    }
}

pub(super) fn percent_decode(data: &[u8]) -> (Vec<u8>, bool) {
    let mut output: Vec<u8> = Vec::new();
    let mut c = 0;
    while c != data.len() {
        if data[c] != b'%' {
            output.push(data[c]);
            c += 1;
            continue;
        }
        c += 1;
        if c == data.len() || !is_hex_digit(data[c]) {
            return (output, false);
        }
        let mut decoded = hex_digit_to_int(data[c]) << 4;
        c += 1;
        if c == data.len() || !is_hex_digit(data[c]) {
            return (output, false);
        }
        decoded += hex_digit_to_int(data[c]);
        output.push(decoded);
        c += 1;
    }
    (output, true)
}

pub(super) fn parse_alt_authority(data: &[u8]) -> (Vec<u8>, u16, bool) {
    if data.is_empty() {
        return (Vec::new(), 0, false);
    }
    let mut c = 0;
    let mut host: Vec<u8> = Vec::new();
    if data[0] == b'[' {
        while c < data.len() && data[c] != b']' {
            if data[c] == b'"' {
                // Port is mandatory.
                return (host, 0, false);
            }
            host.push(data[c]);
            c += 1;
        }
        if c == data.len() {
            return (host, 0, false);
        }
        host.push(data[c]);
        c += 1;
    } else {
        while c < data.len() && data[c] != b':' {
            if data[c] == b'"' {
                // Port is mandatory.
                return (host, 0, false);
            }
            if data[c] == b'\\' {
                c += 1;
                if c == data.len() {
                    return (host, 0, false);
                }
            }
            host.push(data[c]);
            c += 1;
        }
    }
    if c == data.len() || data[c] != b':' {
        return (host, 0, false);
    }
    c += 1;
    let (port, ok) = parse_positive_integer16(&data[c..]);
    (host, port, ok)
}

pub(super) fn parse_positive_integer16(data: &[u8]) -> (u16, bool) {
    parse_positive_integer_impl_u16(data)
}

pub(super) fn parse_positive_integer32(data: &[u8]) -> (u32, bool) {
    parse_positive_integer_impl_u32(data)
}

pub(super) fn is_hex_digit(c: u8) -> bool {
    c.is_ascii_digit() || (b'A'..=b'F').contains(&c) || (b'a'..=b'f').contains(&c)
}

pub(super) fn hex_digit_to_int(c: u8) -> u8 {
    if c.is_ascii_digit() {
        return c - b'0';
    }
    if (b'A'..=b'F').contains(&c) {
        return c - b'A' + 10;
    }
    if (b'a'..=b'f').contains(&c) {
        return c - b'a' + 10;
    }
    0
}

pub(super) fn hex_decode_to_uint32(data: &[u8]) -> (u32, bool) {
    if data.is_empty() || data.len() > 8 {
        return (0, false);
    }
    let mut value: u32 = 0;
    for i in 0..data.len() {
        let c = data[i];
        if !is_hex_digit(c) {
            return (value, false);
        }
        value <<= 4;
        value += hex_digit_to_int(c) as u32;
    }
    (value, true)
}
