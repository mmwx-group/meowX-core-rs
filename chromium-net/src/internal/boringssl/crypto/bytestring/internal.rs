// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/bytestring/internal.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::Ref;
use std::rc::Rc;

use super::*;

impl CBB {
    pub fn as_span(&self) -> Ref<'_, [u8]> {
        self.data()
    }
}

/// D2IFromCBS preserves the input pointer and previous output on failure. The object is
/// shared between the return value and `out`, as in C, hence the `Rc`.
pub fn d2i_from_cbs<'a, T>(
    out: Option<&mut Option<Rc<T>>>,
    inp: &mut &'a [u8],
    n: isize,
    parse: impl FnOnce(&mut CBS<'a>) -> Option<Rc<T>>,
) -> Option<Rc<T>> {
    if n < 0 || n as usize > inp.len() {
        return None;
    }
    let n = n as usize;
    let mut c = CBS::new(&inp[..n]);
    let ret = parse(&mut c)?;
    if let Some(out) = out {
        *out = Some(Rc::clone(&ret));
    }
    *inp = &inp[n - c.len()..];
    Some(ret)
}

pub fn i2d_from_cbb(
    capacity: usize,
    outp: Option<&mut I2DOutput<'_>>,
    encode: impl FnOnce(&mut CBB) -> bool,
) -> i32 {
    let mut b = CBB::default();
    if !b.init(capacity) || !encode(&mut b) {
        return -1;
    }
    b.finish_i2d(outp)
}
