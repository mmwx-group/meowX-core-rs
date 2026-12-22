// Rust translation of naiveproxy-go e610e492 internal/net/tools/naive/naive_fuzz_test.go.
//
// Only the seeds of the Go fuzz targets run here. FuzzPaddingFrames over
// generated input is test_padding_frames_fragmentation in
// naive_padding_test.rs, and reference_test.rs covers generated documents.

use super::naive_proxy_test::{new_test_getter, with_origin};
use super::*;
use crate::internal::net::http::{self, httputil};
use crate::internal::url;

#[tokio::test(start_paused = true)]
async fn test_preamble_links_seeds() {
    with_origin(|o| async move {
        let p = new_test_getter(&o.proxy(1));
        let root = url::GURL::new(b"https://proxy.test:8443/");
        for (html, want) in [
            (
                "<link href='main.css'><img src=/a.png>",
                &["/main.css", "/a.png"][..],
            ),
            ("<script src='a+b.js?q=?'>", &["/a+b.js?q=?"]),
            ("<img src='//other.test:8443/a.jpg'>", &[]),
            ("<link href=\"/a%0d.css#f\">", &["/a%0d.css"]),
            ("<script src=/>", &["/"]),
        ] {
            let mut paths = Vec::new();
            for link in extract_link_and_script_urls(html.as_bytes()) {
                let gurl = root.resolve(link);
                if !gurl.is_valid()
                    || gurl.host() != root.host()
                    || gurl.effective_int_port() != root.effective_int_port()
                {
                    continue;
                }
                let path = gurl.path_for_request_piece();
                for ext in ["css", "js", "png"] {
                    let mut headers = http::RequestHeaders::new();
                    p.add_headers(path, ext, &mut headers);
                    let got = headers.get_header("_path").expect("no path field");
                    assert!(
                        httputil::is_valid_header_value(&got) && got == path.as_bytes(),
                        "invalid path field"
                    );
                }
                paths.push(path.to_string());
            }
            assert_eq!(paths, want, "{html}");
        }
    })
    .await;
}

#[test]
fn test_padding_frames_seeds() {
    for (data, stride, payload) in [
        (vec![0, 0, 0, 0, 1, 1, b'a', 0], 3, b"a".to_vec()),
        // The last two of ten frames arrive after the padding has ended.
        (
            [0, 2, 1, b'a', b'b', 0].repeat(10),
            5,
            [&b"ab".repeat(8)[..], &[0, 2, 1, b'a', b'b', 0].repeat(2)].concat(),
        ),
    ] {
        let (mut a, mut b) = (
            PaddingFramer::new(FIRST_PADDINGS),
            PaddingFramer::new(FIRST_PADDINGS),
        );
        let mut want = data.clone();
        let n = a.read(&mut want);
        want.truncate(n);
        assert_eq!(want, payload);
        let mut got = Vec::new();
        for block in data.chunks(stride) {
            let mut block = block.to_vec();
            let n = b.read(&mut block);
            got.extend_from_slice(&block[..n]);
        }
        assert_eq!(
            (b, got),
            (a, want),
            "fragmentation changed padding decoding"
        );
    }
}
