// Copyright 2010 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/pem.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;

const PEM_HEADER_BEGIN_BLOCK: &str = "-----BEGIN ";
const PEM_HEADER_END_BLOCK: &str = "-----END ";
const PEM_HEADER_TAIL: &str = "-----";

struct PemType {
    r#type: String,
    header: String,
    footer: String,
}

pub struct PEMTokenizer<'a> {
    str: &'a [u8],
    /// None once the input is exhausted (npos).
    pos: Option<usize>,
    block_type: String,
    block_types: Vec<PemType>,
    data: Vec<u8>,
}

impl<'a> PEMTokenizer<'a> {
    pub fn new(str: &'a [u8], allowed_types: &[&str]) -> PEMTokenizer<'a> {
        let block_types = allowed_types
            .iter()
            .map(|t| PemType {
                r#type: t.to_string(),
                header: format!("{PEM_HEADER_BEGIN_BLOCK}{t}{PEM_HEADER_TAIL}"),
                footer: format!("{PEM_HEADER_END_BLOCK}{t}{PEM_HEADER_TAIL}"),
            })
            .collect();
        PEMTokenizer { str, pos: Some(0), block_type: String::new(), block_types, data: Vec::new() }
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn block_type(&self) -> &str {
        &self.block_type
    }

    pub fn get_next(&mut self) -> bool {
        while let Some(mut pos) = self.pos {
            let Some(offset) = index(&self.str[pos..], PEM_HEADER_BEGIN_BLOCK.as_bytes()) else {
                self.pos = None;
                return false;
            };
            pos += offset;
            self.pos = Some(pos);
            let mut matched = false;
            for it in &self.block_types {
                if !starts_with(&self.str[pos..], it.header.as_bytes()) {
                    continue;
                }
                matched = true;
                let Some(footer_pos) = index(&self.str[pos..], it.footer.as_bytes()) else {
                    self.pos = None;
                    return false;
                };
                let footer_pos = footer_pos + pos;
                let begin = pos + it.header.len();
                self.pos = Some(footer_pos + it.footer.len());
                self.block_type = it.r#type.clone();
                if footer_pos < begin || footer_pos - begin > (i32::MAX / 2) as usize {
                    return false;
                }
                let encoded = &self.str[begin..footer_pos];
                let trimmed: Vec<u8> = encoded.iter().copied().filter(|c| !matches!(c, b'\n' | b'\r' | b' ' | b'\t')).collect();
                if !base64_decode(&trimmed, &mut self.data) {
                    break;
                }
                return true;
            }
            if !matched {
                self.pos = Some(pos + PEM_HEADER_BEGIN_BLOCK.len());
            }
        }
        false
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PEMToken {
    pub r#type: String,
    pub data: Vec<u8>,
}

pub fn pem_decode(data: &[u8], allowed: &[&str]) -> Vec<PEMToken> {
    let mut results = Vec::new();
    let mut t = PEMTokenizer::new(data, allowed);
    while t.get_next() {
        results.push(PEMToken { r#type: t.block_type().to_string(), data: t.data().to_vec() });
    }
    results
}

pub fn pem_decode_single(data: &[u8], allowed: &str) -> Option<Vec<u8>> {
    let mut t = PEMTokenizer::new(data, &[allowed]);
    if !t.get_next() {
        return None;
    }
    let result = t.data().to_vec();
    if t.get_next() {
        return None;
    }
    Some(result)
}

pub fn pem_encode(data: &[u8], r#type: &str) -> String {
    let mut encoded = Vec::new();
    base64_encode(data, &mut encoded);
    let encoded = String::from_utf8(encoded).expect("base64 output is ASCII");
    const CHUNK_SIZE: usize = 64;
    let mut out = format!("{PEM_HEADER_BEGIN_BLOCK}{type}{PEM_HEADER_TAIL}\n");
    let mut off = 0;
    while off < encoded.len() {
        let end = encoded.len().min(off + CHUNK_SIZE);
        out.push_str(&encoded[off..end]);
        out.push('\n');
        off = end;
    }
    out.push_str(&format!("{PEM_HEADER_END_BLOCK}{type}{PEM_HEADER_TAIL}\n"));
    out
}
