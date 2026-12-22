// Rust translation of internal/quiche/quic/core/qpack/value_splitting_header_list_test.go (naiveproxy-go e610e492).

use super::*;
use crate::internal::quiche::common::{Header, HttpHeaderBlock};

#[test]
fn test_value_splitting_header_list() {
    let mut headers = HttpHeaderBlock::new();
    let empty = ValueSplittingHeaderList::new(&headers, CookieCrumbling::Enabled);
    let first = empty.begin();
    assert!(first.equal(&empty.end()), "empty range has a first field");

    headers.append_value_or_add_header(b"a", b"\x00one");
    headers.append_value_or_add_header(b"a", b"");
    headers.append_value_or_add_header(b"cookie", b"x=1;;  z=2;");
    headers.append_value_or_add_header(b"b", b"");
    for (mode, cookies) in [
        (CookieCrumbling::Enabled, &["x=1", "", " z=2", ""][..]),
        (CookieCrumbling::Disabled, &["x=1;;  z=2;"][..]),
    ] {
        let list = ValueSplittingHeaderList::new(&headers, mode);
        let mut want = vec![Header::new("a", ""), Header::new("a", "one"), Header::new("a", "")];
        want.extend(cookies.iter().map(|value| Header::new("cookie", value)));
        want.push(Header::new("b", ""));
        let mut got = Vec::new();
        let (mut it, end) = (list.begin(), list.end());
        while !it.equal(&end) {
            assert!(got.len() < want.len(), "iterator advanced past the last field");
            got.push(it.header_field.clone());
            it.next();
        }
        assert_eq!(got, want, "cookie mode {mode:?}");
    }
}
