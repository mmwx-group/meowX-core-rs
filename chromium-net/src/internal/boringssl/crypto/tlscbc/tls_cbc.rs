// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/cipher/tls_cbc.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

// Package tlscbc handles TLS 1.2 AES-CBC records and their MACs.
//
// Go writes these functions with crypto/subtle; the masks and value barriers below are the ones of
// tls_cbc.cc. As in Go, only the SHA-1 instantiation exists.

use crate::internal::boringssl::crypto::fipsmodule::sha::*;
use crate::internal::boringssl::crypto::internal::*;

/// remove_padding determines the padding from the decrypted, TLS, CBC record in
/// `in_`. This decrypted record should not include any "decrypted" explicit IV.
/// If the record is publicly invalid, it returns `None`. Otherwise, it returns
/// all ones if the padding is valid or zero otherwise, and the length with the
/// padding removed, or `in_.len()` if invalid.
///
/// If the function returns `Some`, it runs in time independent of the contents
/// of `in_`. It is also guaranteed that the returned length is at least the MAC
/// size, satisfying `copy_mac`'s precondition.
pub(super) fn remove_padding(in_: &[u8]) -> Option<(CryptoWord, usize)> {
    const OVERHEAD: usize = 1 /* padding length byte */ + SHA_DIGEST_LENGTH;

    // These lengths are all public so we can test them in non-constant time.
    if OVERHEAD > in_.len() {
        return None;
    }

    let mut padding_length = in_[in_.len() - 1] as CryptoWord;

    let mut good = constant_time_ge_w(in_.len() as CryptoWord, OVERHEAD as CryptoWord + padding_length);
    // The padding consists of a length byte at the end of the record and
    // then that many bytes of padding, all with the same value as the
    // length byte. Thus, with the length byte included, there are i+1
    // bytes of padding.
    //
    // We can't check just `padding_length+1` bytes because that leaks
    // decrypted information. Therefore we always have to check the maximum
    // amount of padding possible. (Again, the length of the record is
    // public information so we can use it.)
    let mut to_check = 256; // maximum amount of padding, inc length byte.
    if to_check > in_.len() {
        to_check = in_.len();
    }

    for i in 0..to_check {
        let mask = constant_time_ge_8(padding_length, i as CryptoWord);
        // The value barrier on `(in_len - 1 - i)` isn't needed to enforce
        // constant-time. It is just there to prevent a false positive in
        // constant-time checks by valgrind.
        let b = in_[value_barrier_w((in_.len() - 1 - i) as CryptoWord) as usize];
        // The final `padding_length+1` bytes should all have the value
        // `padding_length`. Therefore the XOR should be zero.
        good &= !(mask as CryptoWord & (padding_length ^ b as CryptoWord));
    }

    // If any of the final `padding_length+1` bytes had the wrong value,
    // one or more of the lower eight bits of `good` will be cleared.
    good = constant_time_eq_w(0xff, good & 0xff);

    // Always treat `padding_length` as zero on error. If, assuming block size of
    // 16, a padding of [<15 arbitrary bytes> 15] treated `padding_length` as 16
    // and returned -1, distinguishing good MAC and bad padding from bad MAC and
    // bad padding would give POODLE's padding oracle.
    padding_length = good & (padding_length + 1);
    Some((good, in_.len() - padding_length as usize))
}

/// copy_mac returns the MAC from the end of the first `len_without_padding`
/// bytes of `in_`, in constant time (independent of the concrete value of
/// `len_without_padding`, which may vary within a 256-byte window).
///
/// On entry: `in_.len()` >= `len_without_padding` >= the MAC size.
pub(super) fn copy_mac(in_: &[u8], len_without_padding: usize) -> [u8; SHA_DIGEST_LENGTH] {
    const MD_SIZE: usize = SHA_DIGEST_LENGTH;
    let mut rotated_mac1 = [0u8; MD_SIZE];
    let mut rotated_mac2 = [0u8; MD_SIZE];
    let mut rotated_mac = &mut rotated_mac1;
    let mut rotated_mac_tmp = &mut rotated_mac2;

    // mac_end is the index of `in_` just after the end of the MAC.
    let mac_end = len_without_padding;
    let mac_start = mac_end.wrapping_sub(MD_SIZE);

    debug_assert!(in_.len() >= len_without_padding);
    debug_assert!(len_without_padding >= MD_SIZE);

    // scan_start contains the number of bytes that we can ignore because
    // the MAC's position can only vary by 255 bytes.
    let mut scan_start = 0;
    // This information is public so it's safe to branch based on it.
    if in_.len() > MD_SIZE + 255 + 1 {
        scan_start = in_.len() - (MD_SIZE + 255 + 1);
    }

    let mut rotate_offset: CryptoWord = 0;
    let mut mac_started: u8 = 0;
    let mut j = 0;
    for i in scan_start..in_.len() {
        if j >= MD_SIZE {
            j -= MD_SIZE;
        }
        let is_mac_start = constant_time_eq_w(i as CryptoWord, mac_start as CryptoWord);
        mac_started |= is_mac_start as u8;
        let mac_ended = constant_time_ge_8(i as CryptoWord, mac_end as CryptoWord);
        rotated_mac[j] |= in_[i] & mac_started & !mac_ended;
        // Save the offset that `mac_start` is mapped to.
        rotate_offset |= j as CryptoWord & is_mac_start;
        j += 1;
    }

    // Now rotate the MAC. We rotate in log(md_size) steps, one for each bit
    // position.
    let mut offset = 1;
    while offset < MD_SIZE {
        // Rotate by `offset` iff the corresponding bit is set in
        // `rotate_offset`, placing the result in `rotated_mac_tmp`.
        let skip_rotate = ((rotate_offset & 1) as u8).wrapping_sub(1);
        let mut j = offset;
        for i in 0..MD_SIZE {
            if j >= MD_SIZE {
                j -= MD_SIZE;
            }
            rotated_mac_tmp[i] =
                constant_time_select_8(skip_rotate as CryptoWord, rotated_mac[i], rotated_mac[j]);
            j += 1;
        }

        // Swap pointers so `rotated_mac` contains the (possibly) rotated value.
        // Note the number of iterations and thus the identity of these pointers is
        // public information.
        core::mem::swap(&mut rotated_mac, &mut rotated_mac_tmp);

        offset <<= 1;
        rotate_offset >>= 1;
    }

    *rotated_mac
}

/// sha1_final_with_secret_suffix acts like `sha1_final`, but appends `in_[..len]`
/// to `ctx` before computing the final hash. This function runs in time
/// independent of `len`, which must be at most `in_.len()` (`max_len` in C) and
/// is treated as secret. It returns true on success and false if the inputs are
/// too long, which depends on public lengths only.
#[must_use]
pub(super) fn sha1_final_with_secret_suffix(
    ctx: &mut ShaCtx,
    out: &mut [u8; SHA_DIGEST_LENGTH],
    in_: &[u8],
    len: usize,
) -> bool {
    // Bound the input length so `total_bits` below fits in four bytes. This is
    // redundant with TLS record size limits. This also ensures `input_idx` below
    // does not overflow.
    let max_len = in_.len();
    let max_len_bits = max_len << 3;
    if ctx.nh != 0
        || (max_len_bits >> 3) != max_len // Overflow
        || (ctx.nl as usize).wrapping_add(max_len_bits) < max_len_bits
        || (ctx.nl as usize).wrapping_add(max_len_bits) > u32::MAX as usize
    {
        return false;
    }

    // We need to hash the following into `ctx`:
    //
    // - ctx.data[..ctx.num]
    // - in_[..len]
    // - A 0x80 byte
    // - However many zero bytes are needed to pad up to a block.
    // - Eight bytes of length.
    let num_blocks = (ctx.num as usize + len + 1 + 8 + SHA_CBLOCK - 1) >> 6;
    let last_block = num_blocks - 1;
    let max_blocks = (ctx.num as usize + max_len + 1 + 8 + SHA_CBLOCK - 1) >> 6;

    // The bounds above imply `total_bits` fits in four bytes.
    let total_bits = ctx.nl as usize + (len << 3);
    let length_bytes = (total_bits as u32).to_be_bytes();

    // We now construct and process each expected block in constant-time.
    let mut block = [0u8; SHA_CBLOCK];
    let mut result = [0u32; 5];
    // input_idx is the index into `in_` corresponding to the current block.
    // However, we allow this index to overflow beyond `max_len`, to simplify the
    // 0x80 byte.
    let mut input_idx = 0;
    for i in 0..max_blocks {
        // Fill `block` with data from the partial block in `ctx` and `in_`. We copy
        // as if we were hashing up to `max_len` and then zero the excess later.
        let mut block_start = 0;
        if i == 0 {
            block_start = ctx.num as usize;
            block[..block_start].copy_from_slice(&ctx.data[..block_start]);
        }
        if input_idx < max_len {
            let mut to_copy = SHA_CBLOCK - block_start;
            if to_copy > max_len - input_idx {
                to_copy = max_len - input_idx;
            }
            block[block_start..block_start + to_copy].copy_from_slice(&in_[input_idx..input_idx + to_copy]);
        }

        // Zero any bytes beyond `len` and add the 0x80 byte.
        for j in block_start..SHA_CBLOCK {
            // in_[idx] corresponds to block[j].
            let idx = input_idx + j - block_start;
            // The barriers on `len` are not strictly necessary. However, without
            // them, GCC compiles this code by incorporating `len` into the loop
            // counter and subtracting it out later. This is still constant-time, but
            // it frustrates attempts to validate this.
            let is_in_bounds = constant_time_lt_8(idx as CryptoWord, value_barrier_w(len as CryptoWord));
            let is_padding_byte = constant_time_eq_8(idx as CryptoWord, value_barrier_w(len as CryptoWord));
            block[j] &= is_in_bounds;
            block[j] |= 0x80 & is_padding_byte;
        }

        input_idx += SHA_CBLOCK - block_start;

        // Fill in the length if this is the last block. Use a value barrier to
        // prevent Clang from compiling the conditional select as a jump.
        let is_last_block = value_barrier_w(constant_time_eq_w(i as CryptoWord, last_block as CryptoWord));
        for j in 0..4 {
            block[SHA_CBLOCK - 4 + j] |= is_last_block as u8 & length_bytes[j];
        }

        // Process the block and save the hash state if it is the final value.
        sha1_transform(ctx, &block);
        for j in 0..5 {
            result[j] |= is_last_block as u32 & ctx.h[j];
        }
    }

    // Write the output.
    for i in 0..5 {
        out[4 * i..4 * i + 4].copy_from_slice(&result[i].to_be_bytes());
    }
    true
}

/// digest_record_sha1 returns the HMAC-SHA1 of a decrypted TLS CBC record:
/// `ad`, `length`, `body` and then the first `trailer_length` bytes of
/// `trailer`. It runs in time independent of `trailer_length` and `length`. It
/// returns `None` if the public lengths are too long.
pub(super) fn digest_record_sha1(
    length: &[u8; 2],
    ad: &[u8],
    body: &[u8],
    trailer: &[u8],
    trailer_length: usize,
    mac_secret: &[u8; SHA_DIGEST_LENGTH],
) -> Option<[u8; SHA_DIGEST_LENGTH]> {
    // Compute the initial HMAC block.
    let mut hmac_pad = [0u8; SHA_CBLOCK];
    hmac_pad[..SHA_DIGEST_LENGTH].copy_from_slice(mac_secret);
    for i in 0..SHA_CBLOCK {
        hmac_pad[i] ^= 0x36;
    }

    let mut ctx = ShaCtx::default();
    sha1_init(&mut ctx);
    sha1_update(&mut ctx, &hmac_pad);
    sha1_update(&mut ctx, ad);
    sha1_update(&mut ctx, length);

    // Hash the public minimum length directly. This reduces the number of blocks
    // that must be computed in constant-time.
    sha1_update(&mut ctx, body);

    // Hash the remaining data without leaking `trailer_length`.
    let mut mac_out = [0u8; SHA_DIGEST_LENGTH];
    if !sha1_final_with_secret_suffix(&mut ctx, &mut mac_out, trailer, trailer_length) {
        return None;
    }

    // Complete the HMAC in the standard manner.
    sha1_init(&mut ctx);
    for i in 0..SHA_CBLOCK {
        hmac_pad[i] ^= 0x6a;
    }

    sha1_update(&mut ctx, &hmac_pad);
    sha1_update(&mut ctx, &mac_out);
    let mut md_out = [0u8; SHA_DIGEST_LENGTH];
    sha1_final(&mut md_out, &mut ctx);
    Some(md_out)
}
