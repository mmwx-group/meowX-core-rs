// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of crypto/fipsmodule/cipher/internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// IoVec is a CRYPTO_IOVEC. Both slices have the same length.
///
/// Go and C allow `in` and `out` to be the same memory. A shared and an
/// exclusive borrow cannot overlap in Rust, so `in_` is `None` in that case.
pub(super) struct IoVec<'a> {
    pub(super) out: &'a mut [u8],
    pub(super) in_: Option<&'a [u8]>,
}

impl IoVec<'_> {
    pub(super) fn input(&self) -> &[u8] {
        match self.in_ {
            Some(v) => v,
            None => self.out,
        }
    }

    /// The part `from..to` of both slices, in the argument order of `run`.
    fn range(&mut self, from: usize, to: usize) -> (Option<&[u8]>, &mut [u8]) {
        (self.in_.map(|v| &v[from..to]), &mut self.out[from..to])
    }
}

pub(super) fn is_valid(vecs: &[IoVec<'_>]) -> bool {
    let mut allowed = isize::MAX as usize;
    for v in vecs {
        if v.input().len() != v.out.len() || v.input().len() > allowed {
            return false;
        }
        allowed -= v.input().len();
    }
    true
}

pub(super) fn total_length(vecs: &[IoVec<'_>]) -> usize {
    let mut total = 0;
    for v in vecs {
        total += v.input().len();
    }
    total
}

/// Go's `head ioVec, rest []ioVec` pair. Go copies `head` by value and cuts
/// prefixes off the copy while the vectors are still reachable through other
/// copies; exclusive slices cannot be copied, so the position is kept instead:
/// `head` is `vecs[index]` without its first `offset` bytes, and `rest` is
/// `vecs[index + 1..]`.
#[derive(Clone, Copy)]
struct Head {
    index: usize,
    offset: usize,
}

impl Head {
    /// `head.in`
    fn input<'a>(&self, vecs: &'a [IoVec<'_>]) -> &'a [u8] {
        &vecs[self.index].input()[self.offset..]
    }

    /// `len(rest) == 0`
    fn rest_is_empty(&self, vecs: &[IoVec<'_>]) -> bool {
        self.index + 1 == vecs.len()
    }

    /// `head, rest = rest[0], rest[1:]`
    fn advance(&mut self) {
        self.index += 1;
        self.offset = 0;
    }

    fn remove_prefix(&mut self, n: usize) {
        self.offset += n;
    }
}

fn copy_span_to_iovec(mut out: &[u8], vecs: &mut [IoVec<'_>], mut head: Head) {
    loop {
        let head_out = &mut vecs[head.index].out[head.offset..];
        let n = head_out.len().min(out.len());
        head_out[..n].copy_from_slice(&out[..n]);
        out = &out[n..];
        if out.is_empty() {
            break;
        }
        head.advance();
    }
}

impl BlockRange<'_> {
    // ForEachBlockRange<64, WriteOut=true> with the ChaCha20-Poly1305
    // callbacks. Both callbacks always succeed. Calling them directly keeps
    // the two temporary blocks on the stack.
    pub(super) fn for_each_block_range(&mut self, mut vecs: &mut [IoVec<'_>]) {
        const BLOCK_SIZE: usize = 64;
        while !vecs.is_empty() && vecs[vecs.len() - 1].input().is_empty() {
            let n = vecs.len() - 1;
            vecs = &mut vecs[..n];
        }
        if vecs.is_empty() {
            self.run(None, &mut [], true);
            return;
        }
        let mut head = Head { index: 0, offset: 0 };
        while !head.rest_is_empty(vecs) {
            let n = head.input(vecs).len() / BLOCK_SIZE * BLOCK_SIZE;
            if n != 0 {
                let (in_, out) = vecs[head.index].range(head.offset, head.offset + n);
                self.run(in_, out, false);
                head.remove_prefix(n);
            }
            if head.input(vecs).is_empty() {
                head.advance();
                continue;
            }

            let mut in_ = [0u8; BLOCK_SIZE];
            let mut out = [0u8; BLOCK_SIZE];
            let mut from = head;
            let mut used = 0;
            loop {
                let remaining = BLOCK_SIZE - used;
                let from_in = from.input(vecs);
                if remaining < from_in.len() {
                    in_[used..].copy_from_slice(&from_in[..remaining]);
                    from.remove_prefix(remaining);
                    break;
                }
                in_[used..used + from_in.len()].copy_from_slice(from_in);
                used += from_in.len();
                if from.rest_is_empty(vecs) {
                    self.run(Some(&in_[..used]), &mut out[..used], true);
                    copy_span_to_iovec(&out[..used], vecs, head);
                    return;
                }
                from.advance();
            }
            self.run(Some(&in_[..]), &mut out[..], false);
            copy_span_to_iovec(&out[..], vecs, head);
            head = from;
        }
        let end = vecs[head.index].out.len();
        let (in_, out) = vecs[head.index].range(head.offset, end);
        self.run(in_, out, true);
    }
}
