// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL crypto/base64/base64.cc and include/openssl/base64.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Encodes and decodes the Base64 values used in PEM data.

use crate::internal::boringssl::crypto::internal::{
    constant_time_eq_8, constant_time_msb_w, constant_time_select_8, CryptoWord,
};

/// constant_time_lt_args_8 behaves like `constant_time_lt_8` but takes `u8`
/// arguments for a slightly simpler implementation.
#[inline(always)]
pub(super) fn constant_time_lt_args_8(a: u8, b: u8) -> u8 {
    let aw = a as CryptoWord;
    let bw = b as CryptoWord;
    // `CryptoWord` is larger than `u8`, so `aw` and `bw` have the same
    // MSB. `aw` < `bw` iff MSB(`aw` - `bw`) is 1.
    constant_time_msb_w(aw.wrapping_sub(bw)) as u8
}

/// constant_time_in_range_8 returns `CONSTTIME_TRUE_8` if `min` <= `a` <= `max`
/// and `CONSTTIME_FALSE_8` otherwise.
#[inline(always)]
fn constant_time_in_range_8(a: u8, min: u8, max: u8) -> u8 {
    let a = a.wrapping_sub(min);
    constant_time_lt_args_8(a, max.wrapping_sub(min).wrapping_add(1))
}

// Encoding.

fn conv_bin2ascii(a: u8) -> u8 {
    // Since PEM is sometimes used to carry private keys, we encode base64 data
    // itself in constant-time.
    let a = a & 0x3f;
    let mut ret = constant_time_select_8(constant_time_eq_8(a as CryptoWord, 62) as CryptoWord, b'+', b'/');
    ret = constant_time_select_8(
        constant_time_lt_args_8(a, 62) as CryptoWord,
        a.wrapping_sub(52).wrapping_add(b'0'),
        ret,
    );
    ret = constant_time_select_8(
        constant_time_lt_args_8(a, 52) as CryptoWord,
        a.wrapping_sub(26).wrapping_add(b'a'),
        ret,
    );
    ret = constant_time_select_8(constant_time_lt_args_8(a, 26) as CryptoWord, a.wrapping_add(b'A'), ret);
    ret
}

/// encoded_length sets `*out` to the number of bytes that will be needed to
/// call `encode_block` on an input of length `n`. This includes the trailing
/// NUL written by `encode_block`. It returns false on overflow.
pub fn encoded_length(out: &mut usize, n: usize) -> bool {
    let mut n = n;
    if n.wrapping_add(2) < n {
        return false;
    }
    n += 2;
    n /= 3;
    if ((n << 2) >> 2) != n {
        return false;
    }
    n <<= 2;
    if n.wrapping_add(1) < n {
        return false;
    }
    n += 1;
    *out = n;
    true
}

/// EncodeCtx is the state of the streaming encoder and decoder (EVP_ENCODE_CTX).
pub struct EncodeCtx {
    data_used: usize,
    data: [u8; 48],
    eof_seen: bool,
    error_encountered: bool,
}

const _: () = assert!(48 % 3 == 0, "data length must be a multiple of base64 chunk size");

impl EncodeCtx {
    /// Returns a zeroed context, like Go's `var ctx EncodeCtx`.
    pub fn new() -> EncodeCtx {
        EncodeCtx { data_used: 0, data: [0; 48], eof_seen: false, error_encountered: false }
    }

    pub fn encode_init(&mut self) {
        *self = EncodeCtx::new();
    }

    pub fn encode_update(&mut self, out: &mut [u8], out_len: &mut usize, r#in: &[u8]) {
        let mut out = out;
        let mut r#in = r#in;
        let mut total: usize = 0;
        *out_len = 0;
        if r#in.is_empty() {
            return;
        }
        if self.data.len() - self.data_used > r#in.len() {
            self.data[self.data_used..self.data_used + r#in.len()].copy_from_slice(r#in);
            self.data_used += r#in.len();
            return;
        }
        if self.data_used != 0 {
            let todo = self.data.len() - self.data_used;
            self.data[self.data_used..].copy_from_slice(&r#in[..todo]);
            r#in = &r#in[todo..];
            let encoded = encode_block(out, &self.data);
            self.data_used = 0;
            out = &mut out[encoded..];
            out[0] = b'\n';
            out = &mut out[1..];
            out[0] = 0;
            total = encoded + 1;
        }
        while r#in.len() >= self.data.len() {
            let encoded = encode_block(out, &r#in[..self.data.len()]);
            r#in = &r#in[self.data.len()..];
            out = &mut out[encoded..];
            out[0] = b'\n';
            out = &mut out[1..];
            out[0] = 0;
            if total.wrapping_add(encoded).wrapping_add(1) < total {
                *out_len = 0;
                return;
            }
            total += encoded + 1;
        }
        if !r#in.is_empty() {
            self.data[..r#in.len()].copy_from_slice(r#in);
        }
        self.data_used = r#in.len();
        if total > i32::MAX as usize {
            // We cannot signal an error. The C code avoids making the `int`
            // `*out_len` negative here.
            total = 0;
        }
        *out_len = total;
    }

    pub fn encode_final(&mut self, out: &mut [u8], out_len: &mut usize) {
        if self.data_used == 0 {
            *out_len = 0;
            return;
        }
        let mut n = encode_block(out, &self.data[..self.data_used]);
        out[n] = b'\n';
        n += 1;
        out[n] = 0;
        self.data_used = 0;
        *out_len = n;
    }
}

/// encode_block encodes `src` and writes the result to `dst` with a trailing
/// NUL. It returns the number of bytes written, not including this trailing
/// NUL.
pub fn encode_block(dst: &mut [u8], src: &[u8]) -> usize {
    let mut dst = dst;
    let mut src = src;
    let mut ret = 0;
    while !src.is_empty() {
        if src.len() >= 3 {
            let v = (src[0] as u32) << 16 | (src[1] as u32) << 8 | src[2] as u32;
            dst[0] = conv_bin2ascii((v >> 18) as u8);
            dst[1] = conv_bin2ascii((v >> 12) as u8);
            dst[2] = conv_bin2ascii((v >> 6) as u8);
            dst[3] = conv_bin2ascii(v as u8);
            src = &src[3..];
        } else {
            let mut v = (src[0] as u32) << 16;
            if src.len() == 2 {
                v |= (src[1] as u32) << 8;
            }
            dst[0] = conv_bin2ascii((v >> 18) as u8);
            dst[1] = conv_bin2ascii((v >> 12) as u8);
            if src.len() == 1 {
                dst[2] = b'=';
            } else {
                dst[2] = conv_bin2ascii((v >> 6) as u8);
            }
            dst[3] = b'=';
            src = &[];
        }
        dst = &mut dst[4..];
        ret += 4;
    }
    dst[0] = 0;
    ret
}

// Decoding.

/// decoded_length sets `*out` to the maximum number of bytes that will be
/// needed to call `decode_base64` on an input of length `n`. It returns false
/// if `n` is not a valid length for a base64-encoded string.
pub fn decoded_length(out: &mut usize, n: usize) -> bool {
    if n % 4 != 0 {
        return false;
    }
    *out = n / 4 * 3;
    true
}

fn ascii_to_bin(a: u8) -> u8 {
    // Since PEM is sometimes used to carry private keys, we decode base64 data
    // itself in constant-time.
    let is_upper = constant_time_in_range_8(a, b'A', b'Z');
    let is_lower = constant_time_in_range_8(a, b'a', b'z');
    let is_digit = constant_time_in_range_8(a, b'0', b'9');
    let is_plus = constant_time_eq_8(a as CryptoWord, b'+' as CryptoWord);
    let is_slash = constant_time_eq_8(a as CryptoWord, b'/' as CryptoWord);
    let is_equals = constant_time_eq_8(a as CryptoWord, b'=' as CryptoWord);

    let mut ret: u8 = 0;
    ret |= is_upper & a.wrapping_sub(b'A'); // [0,26)
    ret |= is_lower & a.wrapping_sub(b'a').wrapping_add(26); // [26,52)
    ret |= is_digit & a.wrapping_sub(b'0').wrapping_add(52); // [52,62)
    ret |= is_plus & 62;
    ret |= is_slash & 63;
    // Invalid inputs, 'A', and '=' have all been mapped to zero. Map invalid
    // inputs to 0xff. Note '=' is padding and handled separately by the caller.
    let is_valid = is_upper | is_lower | is_digit | is_plus | is_slash | is_equals;
    ret |= !is_valid;
    ret
}

/// decode_quad decodes a single "quad" (i.e. four characters) of base64 data
/// and writes up to three bytes to `out`. It sets `*n` to the number of bytes
/// written, which will be less than three if the quad ended with padding. It
/// returns true on success or false on error.
fn decode_quad(out: &mut [u8], n: &mut usize, r#in: &[u8]) -> bool {
    let a = ascii_to_bin(r#in[0]);
    let b = ascii_to_bin(r#in[1]);
    let c = ascii_to_bin(r#in[2]);
    let d = ascii_to_bin(r#in[3]);
    if a == 0xff || b == 0xff || c == 0xff || d == 0xff {
        return false;
    }

    let v = (a as u32) << 18 | (b as u32) << 12 | (c as u32) << 6 | d as u32;

    let padding_pattern = (constant_time_eq_8(r#in[0] as CryptoWord, b'=' as CryptoWord) & 8)
        | (constant_time_eq_8(r#in[1] as CryptoWord, b'=' as CryptoWord) & 4)
        | (constant_time_eq_8(r#in[2] as CryptoWord, b'=' as CryptoWord) & 2)
        | (constant_time_eq_8(r#in[3] as CryptoWord, b'=' as CryptoWord) & 1);

    // In presence of padding, the lowest bits of v are unused. Canonical encoding
    // (RFC 4648, section 3.5) requires that these bits all be set to zero. Common
    // PEM parsers accept noncanonical base64, adding to the malleability of the
    // format. This decoder follows OpenSSL's and Go's PEM parsers and accepts it.
    match padding_pattern {
        0 => {
            // The common case of no padding.
            *n = 3;
            out[0] = (v >> 16) as u8;
            out[1] = (v >> 8) as u8;
            out[2] = v as u8;
        }
        1 => {
            // xxx=
            *n = 2;
            out[0] = (v >> 16) as u8;
            out[1] = (v >> 8) as u8;
        }
        3 => {
            // xx==
            *n = 1;
            out[0] = (v >> 16) as u8;
        }
        _ => return false,
    }
    true
}

impl EncodeCtx {
    pub fn decode_init(&mut self) {
        *self = EncodeCtx::new();
    }

    /// Returns -1 on error, 0 if the end of the data (padding) has been seen, and
    /// 1 if more input may follow.
    pub fn decode_update(&mut self, out: &mut [u8], out_len: &mut usize, r#in: &[u8]) -> i32 {
        let mut out = out;
        *out_len = 0;
        if self.error_encountered {
            return -1;
        }
        let mut bytes_out: usize = 0;
        for &b in r#in {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => continue,
                _ => {}
            }
            if self.eof_seen {
                self.error_encountered = true;
                return -1;
            }
            self.data[self.data_used] = b;
            self.data_used += 1;
            if self.data_used == 4 {
                let mut n = 0;
                if !decode_quad(out, &mut n, &self.data) {
                    self.error_encountered = true;
                    return -1;
                }
                self.data_used = 0;
                bytes_out += n;
                out = &mut out[n..];
                if n < 3 {
                    self.eof_seen = true;
                }
            }
        }
        if bytes_out > i32::MAX as usize {
            self.error_encountered = true;
            *out_len = 0;
            return -1;
        }
        *out_len = bytes_out;
        if self.eof_seen {
            return 0;
        }
        1
    }

    /// Returns -1 on error (including a truncated quad) and 1 on success.
    pub fn decode_final(&mut self, out_len: &mut usize) -> i32 {
        *out_len = 0;
        if self.error_encountered || self.data_used != 0 {
            return -1;
        }
        1
    }
}

/// decode_base64 decodes `in` from base64 and writes `*out_len` bytes to `out`.
/// If `out` is not large enough for the maximum output size, the operation
/// fails. It returns true on success or false on error.
pub fn decode_base64(out: &mut [u8], out_len: &mut usize, r#in: &[u8]) -> bool {
    let mut out = out;
    *out_len = 0;
    if r#in.len() % 4 != 0 {
        return false;
    }
    let mut max_len = 0;
    if !decoded_length(&mut max_len, r#in.len()) || out.len() < max_len {
        return false;
    }
    let mut bytes_out = 0;
    let mut i = 0;
    while i < r#in.len() {
        let mut n = 0;
        if !decode_quad(out, &mut n, &r#in[i..]) {
            return false;
        }
        bytes_out += n;
        out = &mut out[n..];
        if n != 3 && i != r#in.len() - 4 {
            return false;
        }
        i += 4;
    }
    *out_len = bytes_out;
    true
}

/// decode_block decodes `src`, ignoring leading and trailing whitespace, and
/// returns the number of bytes written to `dst` or -1 on error. Padding is not
/// taken into account: the result is zero-filled to a multiple of three bytes.
pub fn decode_block(dst: &mut [u8], src: &[u8]) -> i32 {
    let mut src = src;
    // Trim spaces and tabs from the beginning of the input.
    while !src.is_empty() {
        if src[0] != b' ' && src[0] != b'\t' {
            break;
        }
        src = &src[1..];
    }
    // Trim newlines, spaces and tabs from the end of the line.
    while !src.is_empty() {
        match src[src.len() - 1] {
            b' ' | b'\t' | b'\r' | b'\n' => {
                src = &src[..src.len() - 1];
                continue;
            }
            _ => {}
        }
        break;
    }
    let mut n = 0;
    if !decoded_length(&mut n, src.len())
        || n > i32::MAX as usize
        || dst.len() < n
        || !decode_base64(&mut dst[..n], &mut n, src)
    {
        return -1;
    }
    // decode_block does not take padding into account, so put the NULs back
    // in... so the caller can strip them back out.
    while n % 3 != 0 {
        dst[n] = 0;
        n += 1;
    }
    n as i32
}
