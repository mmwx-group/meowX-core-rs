// Rust translation of internal/boringssl/crypto/base64/base64_test.go (naiveproxy-go e610e492).

use super::base64::constant_time_lt_args_8;
use super::*;
use crate::internal::boringssl::crypto::internal::{
    constant_time_eq_8, constant_time_eq_w, constant_time_is_zero_w, constant_time_select_8, rand_bytes,
    CryptoWord,
};

#[test]
fn test_block_encoding() {
    let tests: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
        (b"\xfb\xff\x00", "+/8A"),
    ];
    for &(plain, encoded) in tests {
        let mut n = 0;
        assert!(
            encoded_length(&mut n, plain.len()) && n == encoded.len() + 1,
            "invalid encoded length {plain:?}"
        );
        let mut out = vec![0xaa; n];
        let size = encode_block(&mut out, plain);
        assert!(
            size == encoded.len() && out == format!("{encoded}\0").as_bytes(),
            "{plain:?} encoded as {out:?}"
        );
        assert!(decoded_length(&mut n, encoded.len()), "{encoded:?}");
        let mut decoded = vec![0; n];
        assert!(
            decode_base64(&mut decoded, &mut n, encoded.as_bytes()) && &decoded[..n] == plain,
            "{encoded:?} decoded as {decoded:x?}"
        );
        if !decoded.is_empty() {
            let short = decoded.len() - 1;
            assert!(
                !decode_base64(&mut decoded[..short], &mut n, encoded.as_bytes()),
                "accepted short destination {encoded:?}"
            );
        }
        decoded.fill(0xaa);
        let block = decode_block(&mut decoded, format!(" \t{encoded}\r\n").as_bytes());
        assert!(
            block == decoded.len() as i32
                && &decoded[..plain.len()] == plain
                && decoded[plain.len()..].iter().all(|&b| b == 0),
            "incorrectly zero-padded block {encoded:?}"
        );
    }
    let mut n = 0;
    let malformed: &[&[u8]] = &[
        b"x",
        b"xxxxxx",
        b"!!!!",
        b"=AAA",
        b"A=AA",
        b"AA=A",
        b"====",
        b"AA==AA==",
        b" A==",
        b"\x80A==",
    ];
    for &input in malformed {
        assert!(
            !decode_base64(&mut [0; 32], &mut n, input) && n == 0,
            "accepted malformed input {input:?}"
        );
    }
    // Lengths are `usize` as in C, so the Go cases with negative or `math.MaxInt` lengths
    // become the lengths that overflow a `usize`.
    assert!(!encoded_length(&mut n, usize::MAX), "accepted invalid length");
    assert!(!encoded_length(&mut n, usize::MAX - 1), "accepted invalid length");
    assert!(!encoded_length(&mut n, usize::MAX - 2), "accepted invalid length");
    assert!(!decoded_length(&mut n, usize::MAX), "accepted invalid length");
}

#[test]
fn test_streaming() {
    let raw = format!("{}fo", "foo".repeat(32)).into_bytes();
    let line = format!("{}\n", "Zm9v".repeat(16));
    let expected = format!("{line}{line}Zm8=\n");
    for split in 0..=raw.len() {
        let mut ctx = EncodeCtx::new();
        ctx.encode_init();
        let mut out = [0u8; 200];
        let (mut i, mut n) = (0, 0);
        for part in [&raw[..split], &[], &raw[split..]] {
            ctx.encode_update(&mut out[i..], &mut n, part);
            i += n;
        }
        ctx.encode_final(&mut out[i..], &mut n);
        assert!(&out[..i + n] == expected.as_bytes() && out[i + n] == 0, "encode split={split}");
    }
    let encoded = format!(" \t{expected}\r\n").into_bytes();
    for split in 0..=encoded.len() {
        let mut ctx = EncodeCtx::new();
        ctx.decode_init();
        let mut out = [0u8; 200];
        let (mut i, mut n) = (0, 0);
        for part in [&encoded[..split], &[], &encoded[split..]] {
            assert!(ctx.decode_update(&mut out[i..], &mut n, part) >= 0, "decode split={split}");
            i += n;
        }
        assert!(ctx.decode_final(&mut n) == 1 && n == 0 && out[..i] == raw[..], "final split={split}");
        assert!(
            ctx.decode_update(&mut out, &mut n, b"Z") == -1
                && ctx.decode_update(&mut out, &mut n, &[]) == -1
                && ctx.decode_final(&mut n) == -1,
            "data after end of stream accepted"
        );
    }
}

#[test]
fn test_constant_time_masks() {
    for x in 0..256 {
        for y in 0..256 {
            let (mut lt, mut eq) = (0u8, 0u8);
            if x < y {
                lt = 0xff;
            }
            if x == y {
                eq = 0xff;
            }
            let (a, b) = (x as u8, y as u8);
            assert!(
                constant_time_lt_args_8(a, b) == lt
                    && constant_time_eq_8(a as CryptoWord, b as CryptoWord) == eq
                    && constant_time_select_8(eq as CryptoWord, 0xff, 0) == eq,
                "bad mask for {a:x} and {b:x}"
            );
        }
    }
    for word in [1, 256, !(0 as CryptoWord), (!(0 as CryptoWord) >> 1) + 1] {
        assert!(
            constant_time_eq_w(word, word) == !(0 as CryptoWord) && constant_time_is_zero_w(word) == 0,
            "bad word mask for {word:x}"
        );
    }
}

// The tests below are Rust-only (Rust 侧新增).

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Every 6-bit value against the RFC 4648 table, through the public API.
#[test]
fn test_alphabet() {
    for (v, &c) in ALPHABET.iter().enumerate() {
        let mut out = [0u8; 5];
        assert_eq!(encode_block(&mut out, &[(v << 2) as u8, 0, 0]), 4);
        assert_eq!(out, [c, b'A', b'A', b'A', 0]);
        let (mut decoded, mut n) = ([0u8; 3], 0);
        assert!(decode_base64(&mut decoded, &mut n, &[c, b'A', b'A', b'A']));
        assert_eq!((decoded, n), ([(v << 2) as u8, 0, 0], 3));
    }
}

// Arbitrary bytes survive encoding followed by decoding, in one shot and
// streamed in randomly sized pieces.
#[test]
fn test_random_round_trip() {
    let random_part = |max: usize| {
        let mut r = [0u8; 1];
        rand_bytes(&mut r);
        (r[0] as usize % 70).min(max)
    };
    for len in 0..400 {
        let mut raw = vec![0u8; len];
        rand_bytes(&mut raw);

        let mut n = 0;
        assert!(encoded_length(&mut n, len));
        let mut encoded = vec![0xaa; n];
        let size = encode_block(&mut encoded, &raw);
        assert_eq!((size, encoded[size]), (n - 1, 0));
        encoded.truncate(size);
        assert!(decoded_length(&mut n, size));
        let mut decoded = vec![0xaa; n];
        assert!(decode_base64(&mut decoded, &mut n, &encoded));
        assert_eq!(decoded[..n], raw[..]);

        // One line of 64 characters and a newline per 48 bytes, plus the NUL.
        let mut ctx = EncodeCtx::new();
        let mut stream = vec![0xaa; (len / 48 + 1) * 65 + 1];
        let mut i = 0;
        let mut rest = &raw[..];
        while !rest.is_empty() {
            let part = random_part(rest.len());
            ctx.encode_update(&mut stream[i..], &mut n, &rest[..part]);
            i += n;
            rest = &rest[part..];
        }
        ctx.encode_final(&mut stream[i..], &mut n);
        stream.truncate(i + n);
        let unwrapped: Vec<u8> = stream.iter().copied().filter(|&b| b != b'\n').collect();
        assert_eq!(unwrapped, encoded);

        ctx.decode_init();
        let mut decoded = vec![0xaa; len + 3];
        let mut i = 0;
        let mut rest = &stream[..];
        while !rest.is_empty() {
            let part = random_part(rest.len());
            assert!(ctx.decode_update(&mut decoded[i..], &mut n, &rest[..part]) >= 0);
            i += n;
            rest = &rest[part..];
        }
        assert_eq!(ctx.decode_final(&mut n), 1);
        assert_eq!(decoded[..i], raw[..]);
    }
}

// Every byte outside the alphabet is rejected at every position of a quad, by
// each of the decoders.
#[test]
fn test_invalid_input_rejected() {
    for b in 0..=255u8 {
        if ALPHABET.contains(&b) {
            continue;
        }
        for position in 0..4 {
            // The quad under test comes second, so whitespace is never trimmed from the front.
            let mut input = *b"Zm9vZm9vZm9v";
            input[4 + position] = b;
            let mut out = [0u8; 9];
            let mut n = 1;
            // This includes '=': padding is only accepted at the end of the input.
            assert!(!decode_base64(&mut out, &mut n, &input) && n == 0, "accepted {input:?}");
            assert_eq!(decode_block(&mut out, &input), -1, "accepted {input:?}");
            let mut ctx = EncodeCtx::new();
            let ret = ctx.decode_update(&mut out, &mut n, &input);
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                // The streaming decoder skips whitespace, which leaves a truncated quad here.
                assert_eq!((ret, n), (1, 6));
            } else {
                assert_eq!((ret, n), (-1, 0), "accepted {input:?}");
            }
            assert_eq!(ctx.decode_final(&mut n), -1, "accepted {input:?}");
        }
    }
    // Truncated inputs.
    for input in ["Z", "Zm", "Zm9", "Zm9vZ", "Zg=", "Zm9vZg="] {
        let (mut out, mut n) = ([0u8; 9], 1);
        assert!(!decode_base64(&mut out, &mut n, input.as_bytes()) && n == 0, "accepted {input:?}");
        assert_eq!(decode_block(&mut out, input.as_bytes()), -1, "accepted {input:?}");
        let mut ctx = EncodeCtx::new();
        assert_eq!(ctx.decode_update(&mut out, &mut n, input.as_bytes()), 1);
        assert_eq!(ctx.decode_final(&mut n), -1, "accepted {input:?}");
    }
    // The low bits of a padded quad are ignored, as in C.
    let (mut out, mut n) = ([0u8; 3], 0);
    assert!(decode_base64(&mut out, &mut n, b"Zh==") && &out[..n] == b"f");
    assert!(decode_base64(&mut out, &mut n, b"Zm9=") && &out[..n] == b"fo");
}
