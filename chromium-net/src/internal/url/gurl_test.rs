use super::*;

#[test]
fn test_gurl() {
    let page = GURL::new(b"https://proxy.test:8443/");
    let cases: [(&[u8], &str); 14] = [
        (b"", "https://proxy.test:8443/"),
        (b"a/b/../c?d#z", "https://proxy.test:8443/a/c?d#z"),
        (
            b"../%2E/../ab/c/%2e./x%2Ejs;v=4",
            "https://proxy.test:8443/ab/x%2Ejs;v=4",
        ),
        (
            " HTTPs:js/a b.js?c=中文+'#end".as_bytes(),
            "https://proxy.test:8443/js/a%20b.js?c=%E4%B8%AD%E6%96%87+%27#end",
        ),
        (
            b"\\\\EXAMPLE.TEST\\q\\img.png",
            "https://example.test/q/img.png",
        ),
        (
            b"http://a:b@%50rOxy.Test:08443/",
            "http://a:b@proxy.test:8443/",
        ),
        (b"//[::1]:444/test?", "https://[::1]:444/test?"),
        (b"//x..3/a", ""),
        ("//坏.example/a".as_bytes(), ""),
        (b"//name:65536/", ""),
        (b"?a\nb\rc\td", "https://proxy.test:8443/?abcd"),
        (b"http:127.1", "http://127.0.0.1/"),
        (
            b"//a:b@bad.test@EXAMPLE:443/%a%z",
            "https://a:b%40bad.test@example/%a%z",
        ),
        // A relative URL is a byte string. It need not be UTF-8.
        (
            b"a\xff?\xc3#\xe4\xb8",
            "https://proxy.test:8443/a%FF?%EF%BF%BD#%EF%BF%BD",
        ),
    ];
    for (s, want) in cases {
        let u = page.resolve(s);
        let ok = u.is_valid();
        assert!(
            ok == !want.is_empty() && (!ok || u.spec() == want),
            "{:?}: {:?} {}, want {:?}",
            String::from_utf8_lossy(s),
            u,
            ok,
            want
        );
    }
    let u = page.resolve(b"a;b/dir/a.js;v.2.0?c#d");
    if !u.is_valid() || u.extract_file_name() != "a.js" {
        panic!("{:?}", u);
    }
}

#[test]
fn test_resolve_components() {
    let base_url = GURL::new(b"https://[::1]:443/a/b/index.html?old#ref");
    assert!(base_url.is_valid(), "invalid base");
    let cases: [(&[u8], &str); 6] = [
        (b"#?x", "/a/b/index.html?old#?x"),
        (b"?", "/a/b/index.html?"),
        (b"?x?#f", "/a/b/index.html?x?#f"),
        (b"HTTPS:../asset", "/a/asset"),
        (b"//[::1]:/", "/"),
        (b"\t\n", "/a/b/index.html?old"),
    ];
    for (input, want) in cases {
        let got = base_url.resolve(input);
        let ok = got.is_valid();
        assert!(
            ok && got.spec() == format!("https://[::1]{}", want),
            "resolve {:?}: {:?}, {}",
            String::from_utf8_lossy(input),
            got.spec(),
            ok
        );
    }
    assert!(
        !GURL::default().resolve(b"https://valid.test/").is_valid(),
        "Resolve accepted an invalid base"
    );
}

#[test]
fn test_path_for_request_piece() {
    // A default GURL has neither a query nor a fragment.
    for u in [
        GURL::default(),
        GURL::new(b""),
        GURL::new(b"https://proxy.test/").resolve(b"//bad:65536"),
    ] {
        assert!(
            !(u.is_valid() || u.has_query() || u.has_ref() || !u.path_for_request_piece().is_empty()),
            "expected an empty URL, got {:?}",
            u
        );
    }
    let cases: [(&[u8], &str); 4] = [
        (b"https://proxy.test/a?", "/a?"),
        (b"https://proxy.test/a#", "/a"),
        (b"https://proxy.test/a?#", "/a?"),
        (b"https://proxy.test/a?x#y", "/a?x"),
    ];
    for (input, want) in cases {
        let url = GURL::new(input);
        let got = url.path_for_request_piece();
        assert!(
            got == want,
            "{:?} returned {:?}, want {:?}",
            String::from_utf8_lossy(input),
            got,
            want
        );
    }
}

#[test]
fn test_component_views() {
    let cases: [(Component, &[u8]); 4] = [
        (Component::new(1, 1), b"b"),
        (Component::new(1, 0), b""),
        (Component::new(1, 4), b"bc"),
        (Component::new(3, 2), b""),
    ];
    for (comp, want) in cases {
        let got = comp.as_view_on(b"abc");
        assert!(got == want, "AsViewOn({:?}) = {:?}, want {:?}", comp, got, want);
        let got = comp.maybe_as_view_on(b"abc");
        assert!(
            got == Some(want),
            "maybeAsViewOn({:?}) = {:?}, want {:?}",
            comp,
            got,
            want
        );
    }
    let got = Component::new(0, -1).maybe_as_view_on(b"abc");
    assert!(got.is_none(), "missing component has a view of {:?}", got);
}

#[test]
fn test_referrer_components() {
    let cases: [(&[u8], &str); 5] = [
        (b"https://user:p@EXAMPLE.test/?#frag", "https://example.test/?"),
        (b"http://example.test/#", "http://example.test/"),
        (b"https://example.test/?q", "https://example.test/?q"),
        (b"quic://user@example.test/", ""),
        (b"noscheme", ""),
    ];
    for (raw, want) in cases {
        let referrer = GURL::new(raw).get_as_referrer();
        let got = referrer.spec();
        assert!(
            got == want,
            "GetAsReferrer({:?}) = {:?}, want {:?}",
            String::from_utf8_lossy(raw),
            got,
            want
        );
    }
}
