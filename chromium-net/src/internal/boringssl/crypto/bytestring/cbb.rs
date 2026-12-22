// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/bytestring/cbb.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).
//
// C and Go chain a parent to its child through a `child` pointer, and every child points at
// the root's buffer. Here a `CBB` is a handle: all CBBs of one tree share one `CbbBuffer`,
// which also holds the stack of unflushed children. A CBB at depth `d` (root = 0) has a
// pending child iff the stack is longer than `d`, and a child handle is live iff the stack
// entry at `d - 1` still carries its id. (Go sets `child.base = nil` where the entry is
// popped here.)

use std::cell::{OnceCell, Ref, RefCell, RefMut};
use std::cmp::Ordering;
use std::rc::Rc;

use super::*;
use crate::internal::boringssl::crypto::internal::openssl_cleanse;

#[derive(Default)]
struct CbbBuffer {
    // `buf.len()` is the capacity; the first `length` bytes are in use.
    buf: Vec<u8>,
    length: usize,
    can_resize: bool,
    failed: bool,
    // Unflushed children, outermost first.
    children: Vec<CbbChild>,
    last_id: u64,
}

#[derive(Clone, Copy)]
struct CbbChild {
    id: u64,
    offset: usize,
    pending_len_len: usize,
    pending_is_asn1: bool,
}

// OPENSSL_free clears what it frees.
impl Drop for CbbBuffer {
    fn drop(&mut self) {
        openssl_cleanse(&mut self.buf);
    }
}

impl CbbBuffer {
    // The reserved space is `buf[length..length + n]`.
    fn reserve(&mut self, n: usize) -> bool {
        let newlen = self.length.wrapping_add(n);
        if newlen < self.length {
            self.failed = true;
            return false;
        }
        if newlen > self.buf.len() {
            if !self.can_resize {
                self.failed = true;
                return false;
            }
            let mut newcap = self.buf.len().wrapping_mul(2);
            if newcap < self.buf.len() || newcap < newlen {
                newcap = newlen;
            }
            let mut newbuf = Vec::new();
            if newbuf.try_reserve_exact(newcap).is_err() {
                self.failed = true;
                return false;
            }
            newbuf.extend_from_slice(&self.buf);
            newbuf.resize(newcap, 0);
            // OPENSSL_realloc frees the old block through OPENSSL_free, which clears it.
            openssl_cleanse(&mut self.buf);
            self.buf = newbuf;
        }
        true
    }

    // The added space is the last `n` bytes of `buf[..length]`.
    fn add(&mut self, n: usize) -> bool {
        if !self.reserve(n) {
            return false;
        }
        self.length += n;
        true
    }

    fn on_error(&mut self, depth: usize) {
        self.failed = true;
        self.children.truncate(depth);
    }

    // CBB_flush for the CBB at `depth`: recurses and then writes out any pending length
    // prefix. The current length of the underlying base is taken to be the length of the
    // length-prefixed data.
    fn flush(&mut self, depth: usize) -> bool {
        if self.failed {
            return false;
        }
        let Some(&child) = self.children.get(depth) else {
            // Nothing to flush.
            return true;
        };
        if !self.flush_child(depth, child) {
            self.on_error(depth);
            return false;
        }
        self.children.truncate(depth);
        true
    }

    // The part of CBB_flush that ends in `goto err` on failure.
    fn flush_child(&mut self, depth: usize, mut child: CbbChild) -> bool {
        let child_start = child.offset.wrapping_add(child.pending_len_len);
        if !self.flush(depth + 1) {
            return false;
        }
        if child_start < child.offset || self.length < child_start {
            return false;
        }
        let mut length = self.length - child_start;

        if child.pending_is_asn1 {
            // For ASN.1 we assume that we'll only need a single byte for the length.
            // If that turned out to be incorrect, we have to move the contents along
            // in order to make space.
            let len_len: usize;
            let initial_length_byte: u8;
            if length as u64 > 0xfffffffe {
                // Too large.
                return false;
            } else if length > 0xffffff {
                len_len = 5;
                initial_length_byte = 0x80 | 4;
            } else if length > 0xffff {
                len_len = 4;
                initial_length_byte = 0x80 | 3;
            } else if length > 0xff {
                len_len = 3;
                initial_length_byte = 0x80 | 2;
            } else if length > 0x7f {
                len_len = 2;
                initial_length_byte = 0x80 | 1;
            } else {
                len_len = 1;
                initial_length_byte = length as u8;
                length = 0;
            }
            if len_len != 1 {
                // We need to move the contents along in order to make space.
                let extra_bytes = len_len - 1;
                if !self.add(extra_bytes) {
                    return false;
                }
                self.buf.copy_within(child_start..child_start + length, child_start + extra_bytes);
            }
            self.buf[child.offset] = initial_length_byte;
            child.offset += 1;
            child.pending_len_len = len_len - 1;
        }
        for i in (0..child.pending_len_len).rev() {
            self.buf[child.offset + i] = length as u8;
            length >>= 8;
        }
        if length != 0 {
            return false;
        }
        true
    }
}

/// CBB shares a single buffer across a stack of length-prefixed children:
///
/// ```ignore
/// let mut child = CBB::default();
/// cbb.add_u16_length_prefixed(&mut child) && child.add_bytes(data) && cbb.flush()
/// ```
///
/// The next operation on the parent (or `flush`) fills in the child's length, after which
/// every operation on the child fails. `CBB::default()` is the zero value: a fixed buffer of
/// size zero.
///
/// `data`, `add_space` and `reserve` lend out the shared buffer. While such a guard is
/// alive, using another CBB of the same tree panics (using the same CBB does not compile);
/// `drop` the guard first.
#[derive(Default)]
pub struct CBB {
    // Created on first use, so that a child handle about to be filled in costs nothing.
    base: OnceCell<Rc<RefCell<CbbBuffer>>>,
    // Zero for the root.
    depth: usize,
    id: u64,
}

impl CBB {
    pub fn zero(&mut self) {
        *self = CBB::default();
    }

    // C: cbb_init (Go: the unexported init).
    fn cbb_init(&mut self, buf: Vec<u8>, can_resize: bool) {
        let base = CbbBuffer { buf, length: 0, can_resize, failed: false, children: Vec::new(), last_id: 0 };
        *self = CBB { base: OnceCell::from(Rc::new(RefCell::new(base))), depth: 0, id: 0 };
    }

    fn is_child(&self) -> bool {
        self.depth != 0
    }

    // The shared buffer, whether or not this handle is still live.
    fn cell(&self) -> &RefCell<CbbBuffer> {
        self.base.get_or_init(Default::default)
    }

    // Returns whether the handle is live: the root, or a child that was not yet flushed or
    // discarded. (In Go, whether `getBase()` is non-nil.)
    fn is_live(&self, base: &CbbBuffer) -> bool {
        !self.is_child() || base.children.get(self.depth - 1).is_some_and(|child| child.id == self.id)
    }

    fn get_base(&self) -> Option<RefMut<'_, CbbBuffer>> {
        let base = self.cell().borrow_mut();
        if !self.is_live(&base) {
            return None;
        }
        Some(base)
    }

    // Where the contents of this CBB start in `base.buf`. Panics if a child is pending.
    fn content_start(&self, base: &CbbBuffer) -> usize {
        assert!(self.is_live(base), "CBB was already flushed or discarded");
        assert!(base.children.len() == self.depth, "unflushed child");
        if self.is_child() {
            let link = &base.children[self.depth - 1];
            return link.offset + link.pending_len_len;
        }
        0
    }

    pub fn init(&mut self, capacity: usize) -> bool {
        self.zero();
        self.cbb_init(vec![0; capacity], true);
        true
    }

    /// InitFixed writes to `buf`, which never grows. The CBB owns the buffer until `finish`
    /// hands it back, cut to the length written.
    pub fn init_fixed(&mut self, buf: Vec<u8>) -> bool {
        self.zero();
        self.cbb_init(buf, false);
        true
    }

    /// Cleanup drops the contents. A CBB that is simply dropped does not need it.
    pub fn cleanup(&mut self) {
        if self.is_child() {
            return;
        }
        let mut base = self.cell().borrow_mut();
        if base.can_resize {
            openssl_cleanse(&mut base.buf);
            base.buf = Vec::new();
        }
    }

    pub fn finish(&mut self, out: &mut Vec<u8>) -> bool {
        if self.is_child() {
            return false;
        }
        if !self.flush() {
            return false;
        }
        let mut base = self.cell().borrow_mut();
        let n = base.length;
        let mut buf = std::mem::take(&mut base.buf);
        buf.truncate(n);
        *out = buf;
        true
    }

    pub(super) fn on_error(&mut self) {
        if let Some(mut base) = self.get_base() {
            base.on_error(self.depth);
        }
    }

    pub fn flush(&mut self) -> bool {
        // If `base` has hit an error, the buffer is in an undefined state, so
        // fail all following calls.
        let Some(mut base) = self.get_base() else {
            return false;
        };
        base.flush(self.depth)
    }

    /// Data returns the contents written so far. Panics if a child is pending.
    pub fn data(&self) -> Ref<'_, [u8]> {
        let base = self.cell().borrow();
        let start = self.content_start(&base);
        Ref::map(base, |base| &base.buf[start..base.length])
    }

    /// Len is the length of the contents. Panics if a child is pending.
    pub fn len(&self) -> usize {
        let base = self.cell().borrow();
        base.length - self.content_start(&base)
    }

    fn add_child(&mut self, out_child: &mut CBB, len_len: usize, is_asn1: bool) -> bool {
        let Some(mut base) = self.get_base() else {
            return false;
        };
        let offset = base.length;
        // Reserve space for the length prefix.
        if !base.add(len_len) {
            return false;
        }
        base.buf[offset..offset + len_len].fill(0);
        base.last_id += 1;
        let id = base.last_id;
        base.children.push(CbbChild { id, offset, pending_len_len: len_len, pending_is_asn1: is_asn1 });
        drop(base);
        *out_child = CBB { base: self.base.clone(), depth: self.depth + 1, id };
        true
    }

    fn add_length_prefixed(&mut self, out_contents: &mut CBB, len_len: usize) -> bool {
        if !self.flush() {
            return false;
        }
        self.add_child(out_contents, len_len, false)
    }

    pub fn add_u8_length_prefixed(&mut self, out: &mut CBB) -> bool {
        self.add_length_prefixed(out, 1)
    }

    pub fn add_u16_length_prefixed(&mut self, out: &mut CBB) -> bool {
        self.add_length_prefixed(out, 2)
    }

    pub fn add_u24_length_prefixed(&mut self, out: &mut CBB) -> bool {
        self.add_length_prefixed(out, 3)
    }

    fn add_base128_integer(&mut self, v: u64) -> bool {
        let mut len_len = 0;
        let mut tmp = v;
        while tmp > 0 {
            len_len += 1;
            tmp >>= 7;
        }
        if len_len == 0 {
            len_len = 1;
        }
        for i in (0..len_len).rev() {
            let mut x = ((v >> (7 * i)) & 0x7f) as u8;
            if i != 0 {
                x |= 0x80;
            }
            if !self.add_u8(x) {
                return false;
            }
        }
        true
    }

    pub(super) fn add_decimal_ascii(&mut self, v: u64) -> bool {
        self.add_bytes(v.to_string().as_bytes())
    }

    pub fn add_asn1(&mut self, out_contents: &mut CBB, tag: Tag) -> bool {
        if !self.flush() {
            return false;
        }
        let tag_bits = (tag.0 >> TAG_SHIFT) as u8 & 0xe0;
        let tag_number = tag.0 & Tag::TAG_NUMBER_MASK.0;
        if tag_number >= 0x1f {
            if !self.add_u8(tag_bits | 0x1f) || !self.add_base128_integer(u64::from(tag_number)) {
                return false;
            }
        } else if !self.add_u8(tag_bits | tag_number as u8) {
            return false;
        }
        self.add_child(out_contents, 1, true)
    }

    pub fn add_bytes(&mut self, data: &[u8]) -> bool {
        let Some(mut out) = self.add_space(data.len()) else {
            return false;
        };
        out.copy_from_slice(data);
        true
    }

    pub fn add_zeros(&mut self, n: usize) -> bool {
        let Some(mut out) = self.add_space(n) else {
            return false;
        };
        out.fill(0);
        true
    }

    /// AddSpace appends `n` bytes and lends them out to be written. Go's
    /// `cbb.AddSpace(&ptr, n) && f(ptr)` becomes
    ///
    /// ```ignore
    /// let Some(mut ptr) = cbb.add_space(n) else { return false };
    /// f(&mut ptr)
    /// ```
    pub fn add_space(&mut self, n: usize) -> Option<RefMut<'_, [u8]>> {
        if !self.flush() {
            return None;
        }
        let mut base = self.get_base()?;
        let start = base.length;
        if !base.add(n) {
            return None;
        }
        Some(RefMut::map(base, |base| &mut base.buf[start..start + n]))
    }

    /// Reserve lends out room for `n` bytes without appending them. `drop` the guard, then
    /// pass the number of bytes written to `did_write`.
    pub fn reserve(&mut self, n: usize) -> Option<RefMut<'_, [u8]>> {
        if !self.flush() {
            return None;
        }
        let mut base = self.get_base()?;
        let start = base.length;
        if !base.reserve(n) {
            return None;
        }
        Some(RefMut::map(base, |base| &mut base.buf[start..start + n]))
    }

    pub fn did_write(&mut self, n: usize) -> bool {
        let Some(mut base) = self.get_base() else {
            return false;
        };
        let new_len = base.length.wrapping_add(n);
        if base.children.len() > self.depth || new_len < base.length || new_len > base.buf.len() {
            return false;
        }
        base.length = new_len;
        true
    }

    fn add_u(&mut self, mut v: u64, width: usize) -> bool {
        let Some(mut buf) = self.add_space(width) else {
            return false;
        };
        for i in (0..width).rev() {
            buf[i] = v as u8;
            v >>= 8;
        }
        drop(buf);
        if v != 0 {
            self.on_error();
            return false;
        }
        true
    }

    pub fn add_u8(&mut self, v: u8) -> bool {
        self.add_u(u64::from(v), 1)
    }

    pub fn add_u16(&mut self, v: u16) -> bool {
        self.add_u(u64::from(v), 2)
    }

    pub fn add_u16_le(&mut self, v: u16) -> bool {
        self.add_u16(v.swap_bytes())
    }

    pub fn add_u24(&mut self, v: u32) -> bool {
        self.add_u(u64::from(v), 3)
    }

    pub fn add_u32(&mut self, v: u32) -> bool {
        self.add_u(u64::from(v), 4)
    }

    pub fn add_u32_le(&mut self, v: u32) -> bool {
        self.add_u32(v.swap_bytes())
    }

    pub fn add_u48(&mut self, v: u64) -> bool {
        self.add_u(v, 6)
    }

    pub fn add_u64(&mut self, v: u64) -> bool {
        self.add_u(v, 8)
    }

    pub fn add_u64_le(&mut self, v: u64) -> bool {
        self.add_u64(v.swap_bytes())
    }

    /// Discard removes the last `n` bytes. Panics if a child is pending or `n` is too large.
    pub fn discard(&mut self, n: usize) {
        let len = self.len();
        assert!(n <= len, "invalid CBB discard length");
        if let Some(mut base) = self.get_base() {
            base.length -= n;
        }
    }

    pub fn discard_child(&mut self) {
        let Some(mut base) = self.get_base() else {
            return;
        };
        let Some(&child) = base.children.get(self.depth) else {
            return;
        };
        base.length = child.offset;
        base.children.truncate(self.depth);
    }

    pub fn add_asn1_element(&mut self, tag: Tag, data: &[u8]) -> bool {
        let mut child = CBB::default();
        if !self.add_asn1(&mut child, tag) || !child.add_bytes(data) || !self.flush() {
            self.on_error();
            return false;
        }
        true
    }

    pub fn add_asn1_uint64(&mut self, value: u64) -> bool {
        self.add_asn1_uint64_with_tag(value, Tag::INTEGER)
    }

    pub fn add_asn1_uint64_with_tag(&mut self, value: u64, tag: Tag) -> bool {
        if !self.cbb_add_asn1_uint64_contents(value, tag) {
            self.on_error();
            return false;
        }
        self.flush()
    }

    // The part of CBB_add_asn1_uint64_with_tag that ends in `goto err` on failure.
    fn cbb_add_asn1_uint64_contents(&mut self, value: u64, tag: Tag) -> bool {
        let mut child = CBB::default();
        let mut started = false;
        if !self.add_asn1(&mut child, tag) {
            return false;
        }
        for i in 0..8 {
            let x = (value >> (8 * (7 - i))) as u8;
            if !started {
                if x == 0 {
                    // Don't encode leading zeros.
                    continue;
                }
                // If the high bit is set, add a padding byte to make it
                // unsigned.
                if x & 0x80 != 0 && !child.add_u8(0) {
                    return false;
                }
                started = true;
            }
            if !child.add_u8(x) {
                return false;
            }
        }
        // 0 is encoded as a single 0, not the empty string.
        if !started && !child.add_u8(0) {
            return false;
        }
        true
    }

    pub fn add_asn1_int64(&mut self, value: i64) -> bool {
        self.add_asn1_int64_with_tag(value, Tag::INTEGER)
    }

    pub fn add_asn1_int64_with_tag(&mut self, value: i64, tag: Tag) -> bool {
        if value >= 0 {
            return self.add_asn1_uint64_with_tag(value as u64, tag);
        }
        let buf = (value as u64).to_le_bytes();
        let mut start = 7;
        // Skip leading sign-extension bytes unless they are necessary.
        while start > 0 && buf[start] == 0xff && buf[start - 1] & 0x80 != 0 {
            start -= 1;
        }
        let mut child = CBB::default();
        if !self.add_asn1(&mut child, tag) {
            self.on_error();
            return false;
        }
        for i in (0..=start).rev() {
            if !child.add_u8(buf[i]) {
                self.on_error();
                return false;
            }
        }
        self.flush()
    }

    pub fn add_asn1_octet_string(&mut self, data: &[u8]) -> bool {
        self.add_asn1_element(Tag::OCTET_STRING, data)
    }

    pub fn add_asn1_bool(&mut self, value: bool) -> bool {
        let mut child = CBB::default();
        let mut x = 0u8;
        if value {
            x = 0xff;
        }
        if !self.add_asn1(&mut child, Tag::BOOLEAN) || !child.add_u8(x) || !self.flush() {
            self.on_error();
            return false;
        }
        true
    }

    /// `text` is the dotted-decimal form; anything else, UTF-8 or not, is rejected.
    pub fn add_asn1_oid_from_text(&mut self, text: &[u8]) -> bool {
        if !self.flush() {
            return false;
        }
        let mut c = CBS::new(text);
        let mut a = 0u64;
        let mut v = 0u64;
        if !parse_dotted_decimal(&mut c, &mut a) || !parse_dotted_decimal(&mut c, &mut v) {
            return false;
        }
        if a > 2 || (a < 2 && v > 39) || v > u64::MAX - 80 || !self.add_base128_integer(40 * a + v) {
            return false;
        }
        while c.len() > 0 {
            if !parse_dotted_decimal(&mut c, &mut a) || !self.add_base128_integer(a) {
                return false;
            }
        }
        true
    }

    pub fn add_asn1_relative_oid_from_text(&mut self, text: &[u8]) -> bool {
        if !self.flush() {
            return false;
        }
        if text.is_empty() {
            return false;
        }
        let mut c = CBS::new(text);
        while c.len() > 0 {
            let mut a = 0u64;
            if !parse_dotted_decimal(&mut c, &mut a) || !self.add_base128_integer(a) {
                return false;
            }
        }
        true
    }

    pub fn add_asn1_relative_oid_from_der_to_text(&mut self, data: &[u8]) -> bool {
        let mut der = CBS::new(data);
        let mut v = 0u64;
        if !der.get_asn1_oid_component(&mut v) || !self.add_decimal_ascii(v) {
            return false;
        }
        while der.len() != 0 {
            if !der.get_asn1_oid_component(&mut v) || !self.add_u8(b'.') || !self.add_decimal_ascii(v) {
                return false;
            }
        }
        true
    }

    pub fn add_asn1_oid_component(&mut self, value: u64) -> bool {
        if !self.flush() {
            return false;
        }
        self.add_base128_integer(value)
    }

    pub fn flush_asn1_set_of(&mut self) -> bool {
        if !self.flush() {
            return false;
        }
        let mut num_children = 0;
        {
            let span = self.as_span();
            let mut cbs = CBS::new(&span);
            while cbs.len() != 0 {
                if !cbs.get_any_asn1_element(None, None, None) {
                    return false;
                }
                num_children += 1;
            }
        }
        if num_children < 2 {
            return true; // Nothing to do. This is the common case for X.509.
        }
        // Parse out the children and sort. The CBB buffer is overwritten below, so the
        // children point into a copy.
        let data = self.as_span().to_vec();
        let mut children = vec![CBS::default(); num_children];
        let mut cbs = CBS::new(&data);
        for child in children.iter_mut() {
            if !cbs.get_any_asn1_element(Some(child), None, None) {
                return false;
            }
        }
        children.sort_by(|a, b| {
            let (a, b) = (a.data(), b.data());
            let common = a.len().min(b.len());
            let cmp = a[..common].cmp(&b[..common]);
            if cmp != Ordering::Equal {
                return cmp;
            }
            a.len().cmp(&b.len())
        });
        // Write the contents back in the new order.
        let Some(mut base) = self.get_base() else {
            return false;
        };
        let mut offset = self.content_start(&base);
        for child in &children {
            base.buf[offset..offset + child.len()].copy_from_slice(child.data());
            offset += child.len();
        }
        true
    }

    /// FinishArray is `finish`; C has a separate overload for `bssl::Array`.
    pub fn finish_array(&mut self, out: &mut Vec<u8>) -> bool {
        let mut ptr = Vec::new();
        if !self.finish(&mut ptr) {
            return false;
        }
        *out = ptr;
        true
    }
}

fn parse_dotted_decimal(c: &mut CBS<'_>, out: &mut u64) -> bool {
    if !c.get_u64_decimal(out) {
        return false;
    }
    let mut dot = 0u8;
    !c.get_u8(&mut dot) || (dot == b'.' && c.len() > 0)
}
