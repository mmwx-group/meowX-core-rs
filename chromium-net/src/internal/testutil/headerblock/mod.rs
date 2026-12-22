// Rust translation of internal/testutil/headerblock/headers.go (naiveproxy-go e610e492).

use crate::internal::quiche::common::{to_lower, Header, Headers, HttpHeaderBlock};

pub fn get(h: &Headers, name: &[u8]) -> Vec<u8> {
    let lower = to_lower(name);
    for e in h {
        if to_lower(&e.name) == lower {
            return e.value.clone();
        }
    }
    Vec::new()
}

pub fn new(headers: &[Header]) -> HttpHeaderBlock {
    let mut b = HttpHeaderBlock::new();
    for h in headers {
        b.append_value_or_add_header(&h.name, &h.value);
    }
    b
}

/// consolidated corresponds to iterating the block as name/value pairs.
pub fn consolidated(b: &HttpHeaderBlock) -> Headers {
    let mut out = Headers::with_capacity(b.len());
    let mut it = b.begin();
    while it != b.end() {
        out.push(it.header());
        it.next();
    }
    out
}

/// Shorthand for test tables: `headers(&[("name", "value"), ...])`.
pub fn headers(pairs: &[(&str, &str)]) -> Headers {
    pairs.iter().map(|(n, v)| Header::new(n.as_bytes(), v.as_bytes())).collect()
}
