// Rust translation of naiveproxy-go e610e492 internal/net/tools/naive/reference_test.go.
//
// Go feeds the inputs to a C++ reference program named by
// NAIVE_CLIENT_REFERENCE and skips the test without it. The external program
// is not run here. Instead the inputs and their projection are compared with
// the SHA-256 of what the Go baseline produces for them, so the test always
// runs. The user agent in the H cases depends on the kernel, so they are
// compared as text in test_preamble_request_headers.

use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::naive_padding_test::{CaptureSocket, SequenceReader};
use super::naive_proxy_test::{
    must_parse_options, network_context, new_test_getter, settle_until, test_proxy_chain,
    with_origin, TestDial, TestOrigin,
};
use super::*;
use crate::internal::components::embedder_support;
use crate::internal::net::base::{self, HostPortPair, IOBuffer};
use crate::internal::net::http;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;

/// The number of strings and the SHA-256 of a list of strings, each with the
/// length prefix with which Go exchanges them with the reference program.
#[derive(Default)]
struct FieldHash(usize, Sha256);

impl FieldHash {
    fn write(&mut self, field: &[u8]) {
        self.0 += 1;
        self.1.update((field.len() as u32).to_le_bytes());
        self.1.update(field);
    }

    fn check(self, want: (usize, &str), what: &str) {
        let sum: String = self
            .1
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            (self.0, sum.as_str()),
            want,
            "the {what} differ from the Go baseline"
        );
    }
}

/// Go: peer.Compare. The wanted values are those of the Go baseline.
#[derive(Default)]
pub(super) struct Comparison {
    inputs: FieldHash,
    outputs: FieldHash,
}

impl Comparison {
    pub(super) fn add(&mut self, input: &[u8], projection: &[Vec<u8>]) {
        self.inputs.write(input);
        for field in projection {
            self.outputs.write(field);
        }
    }

    pub(super) fn check(self, want_inputs: (usize, &str), want_outputs: (usize, &str)) {
        self.inputs.check(want_inputs, "inputs");
        self.outputs.check(want_outputs, "results");
    }
}

pub(super) fn join_writes(sizes: &[usize]) -> Vec<u8> {
    sizes
        .iter()
        .map(|n| format!("{n},"))
        .collect::<String>()
        .into_bytes()
}

pub(super) fn le_u64(s: &[u8]) -> u64 {
    u64::from_le_bytes(s[..8].try_into().unwrap())
}

/// Use the normal single-hop configuration, pool and proxy auth cache. Only
/// the proxy transport is replaced with a scripted byte stream. Returns the
/// request on the wire.
async fn reference_connect(
    o: &Rc<TestOrigin>,
    d: &Rc<NaiveProxyDelegate>,
    reply: &[u8],
    dst: (&str, u16),
    login: (&[u8], &[u8]),
) -> (Vec<u8>, Result<(), i32>) {
    let proxy = HostPortPair {
        host: "proxy.test".to_string(),
        port: 8443,
    };
    let config = must_parse_options(&Options {
        proxy: base::proxy_uri("http", &proxy, login.0, login.1),
        ..Default::default()
    });
    o.tcp_reply
        .replace([b"HTTP/1.1 200 OK\r\n", reply, b"\r\n"].concat());
    let context = network_context(&o.runner, o.clone());
    let mut context = build_url_request_context(&config, normal_socket_pool_limits(), context);
    Rc::get_mut(&mut context.session)
        .unwrap()
        .context
        .proxy_delegate = Some(d.clone());
    context.delegate = d.clone();
    let p = o.start(&config, context);
    let endpoint = request_endpoint(&HostPortPair {
        host: dst.0.to_string(),
        port: dst.1,
    })
    .unwrap();
    let dial = TestDial::start_to(&p, endpoint);
    settle_until(|| !dial.is_pending()).await;
    let result = dial.take().map(drop);
    let wire = o.tcp.borrow()[0].0.lock().unwrap().output.clone();
    settle_until(|| p.connection_by_id.borrow().is_empty()).await;
    o.discard(p);
    (wire, result)
}

fn padding_state(d: &NaiveProxyDelegate) -> Vec<u8> {
    let chain = test_proxy_chain(base::ProxyScheme::SchemeHTTP, 8443);
    d.get_proxy_chain_padding_type(&chain)
        .map_or("-", PaddingType::as_str)
        .into()
}

async fn project_naive(o: &Rc<TestOrigin>, input: &[u8]) -> Vec<Vec<u8>> {
    let (op, s) = input.split_first().unwrap();
    let supported = [PaddingType::Variant1, PaddingType::None];
    match op {
        b'F' => {
            let mut data = vec![0; usize::from(s[8])];
            fill_nonindex_header_value(le_u64(s), &mut data);
            vec![data]
        }
        b'P' => {
            let raw = Rc::new(CaptureSocket {
                limit: 137,
                ..Default::default()
            });
            let conn = PaddingSocket::new(raw.clone(), PaddingType::Variant1, SERVER_SIDE);
            conn.entropy
                .replace(Some(Box::new(SequenceReader(le_u64(s)))));
            let n = conn.write(
                IOBuffer::from_slice(&s[8..]),
                Box::new(|_| panic!("late completion")),
            );
            assert!(n >= 0);
            let writes = join_writes(&raw.writes.borrow());
            vec![n.to_string().into_bytes(), writes, raw.data.take()]
        }
        b'R' => {
            let mut data = s[1..].to_vec();
            let (mut result, mut trace) = (Vec::new(), String::new());
            let mut f = PaddingFramer::new(FIRST_PADDINGS);
            for part in data.chunks_mut(usize::from(s[0]) + 1) {
                let n = f.read(part);
                result.extend_from_slice(&part[..n]);
                trace += &format!("{n}/{},", f.num_read_frames);
            }
            vec![result, trace.into_bytes()]
        }
        b'L' => {
            let links = extract_link_and_script_urls(s);
            vec![links
                .iter()
                .flat_map(|v| [format!("{}:", v.len()).as_bytes(), v].concat())
                .collect()]
        }
        b'D' => {
            let separator = s[8..].iter().position(|&b| b == 0).unwrap() + 8;
            let mut headers = http::RequestHeaders::new();
            headers.add_headers_from_string(&s[8..separator]);
            let d = NaiveProxyDelegate::new(&headers, &supported);
            d.entropy.replace(Some(Box::new(SequenceReader(le_u64(s)))));
            let mut reply = s[separator + 1..].to_vec();
            if !reply.is_empty() {
                reply.extend_from_slice(b"\r\n");
            }
            let first = reference_connect(o, &d, &reply, ("2001:db8::1", 443), (b"demo", b"pass"))
                .await
                .0;
            let state = padding_state(&d);
            let second = reference_connect(o, &d, &reply, ("2001:db8::1", 443), (b"demo", b"pass"))
                .await
                .0;
            vec![first, state, second]
        }
        b'S' => {
            let d = NaiveProxyDelegate::new(&http::RequestHeaders::new(), &supported);
            let mut reply = s.to_vec();
            if !reply.is_empty() {
                reply.extend_from_slice(b"\r\n");
            }
            let (_, result) = reference_connect(o, &d, &reply, ("dst", 80), (b"", b"")).await;
            vec![if result.is_err() {
                b"-".to_vec()
            } else {
                padding_state(&d)
            }]
        }
        _ => panic!("unknown reference command"),
    }
}

fn naive_cases() -> Vec<Vec<u8>> {
    let mut cases: Vec<Vec<u8>> = [
        "S",
        "Spadding:",
        "Spadding: foo\r\npadding-type-reply: 0",
        "Spadding-type-reply: 1",
        "SPadding-Type-Reply: 2",
        "Spadding-type-reply: 1\r\npadding-type-reply: 0",
    ]
    .map(Vec::from)
    .to_vec();
    let mut r = Rand::new(154);
    fn pick<'a>(r: &mut Rand, v: &[&'a str]) -> &'a [u8] {
        v[r.intn(v.len())].as_bytes()
    }
    for i in 0..5000 {
        let mut seed = [0; 9];
        r.read(&mut seed);
        cases.push([b"F", &seed[..]].concat());
        let mut size = r.intn(1500);
        if i < 10 {
            size = [0, 1, 99, 100, 200, 201, 1023, 1024, 65535, 65536][i];
        }
        let mut data = vec![0; size];
        r.read(&mut data);
        cases.push([b"P", &seed[..8], &data].concat());
        if i % 2 == 0 {
            let mut wire = vec![b'R', seed[8]];
            for j in (1..=r.intn(13)).rev() {
                let n = r.intn(200);
                let pad = r.intn(64);
                wire.extend_from_slice(&[0, n as u8, pad as u8]);
                wire.resize(wire.len() + n + pad, j as u8);
            }
            wire.extend_from_slice(&data);
            cases.push(wire);
        }
        let mut html = b"L".to_vec();
        for _ in 0..r.intn(4) + 1 {
            html.extend_from_slice(pick(&mut r, &["<", " < ", "<<", "<\t"]));
            html.extend_from_slice(pick(
                &mut r,
                &[
                    "link", "Link", "SCRIPT", "img", "Imgsrc", "style", "script", "imgab", "link",
                ],
            ));
            for _ in 0..r.intn(5) + 1 {
                html.extend_from_slice(pick(&mut r, &[" ", " \n", "\r\t", "  ", "="]));
                html.extend_from_slice(pick(
                    &mut r,
                    &[
                        "href", "src", "Src", "href", "HREF", "foo", "rel", "type", "src", "",
                    ],
                ));
                html.extend_from_slice(pick(&mut r, &[" =", "=  ", "=", "  ", "", "=="]));
                let values = [
                    "foo",
                    "a.js",
                    "'site.css'",
                    "\" /a.css\"",
                    "x>",
                    "<img",
                    "http://p/i.png",
                    "\"'q",
                ];
                match r.intn(values.len() + 1) {
                    n if n < values.len() => html.extend_from_slice(values[n].as_bytes()),
                    _ => html.extend_from_slice(&seed),
                }
            }
            html.extend_from_slice(pick(&mut r, &[">", "/>", ">", " >", ""]));
        }
        cases.push(html);
        if i % 3 == 0 {
            let before = pick(&mut r, &["padding: 1\r\n", "", "PADDING:\r\n"]);
            let value = pick(
                &mut r,
                &[
                    "",
                    "0",
                    "\t1 ",
                    "1",
                    "2",
                    "0, 1",
                    "1\r\nPadding: x",
                    "0\r\nPadding-Type-Reply: 0",
                    "no",
                ],
            );
            cases.push([b"S", before, b"Padding-Type-Reply:", value].concat());
        }
    }
    for _ in 0..4000 {
        let mut word = [0; 8];
        r.read(&mut word);
        let extra = pick(
            &mut r,
            &[
                "",
                "Test: x",
                "Padding: fixed",
                "fastopen: custom\r\nPadding-type-request: 4",
                "Host: override",
                "Proxy-Authorization: custom",
                "X-Foo: 1\r\nX-foo: 2\r\nInvalid",
            ],
        );
        let reply = pick(
            &mut r,
            &[
                "",
                "padding: legacy",
                "padding-type-reply: 0",
                "padding-type-reply: 1",
                "padding-type-reply: 9",
                "padding: value\r\npadding-type-reply: 0",
            ],
        );
        cases.push([b"D", &word[..], extra, b"\0", reply].concat());
    }
    cases
}

#[tokio::test(start_paused = true)]
async fn test_naive_reference() {
    with_origin(|o| async move {
        let mut comparison = Comparison::default();
        for input in naive_cases() {
            comparison.add(&input, &project_naive(&o, &input).await);
        }
        comparison.check(
            (
                23173,
                "de8048271f7fef5288aa588e268825d1c49e79ee0d6f7d2887c729be9d09e917",
            ),
            (
                43673,
                "20b9b9462df387034037dc376799072a5e174119dc2d7e1bb2ef5927d52d888d",
            ),
        );
    })
    .await;
}

// The H cases of Go. The text is the output of the Go baseline.
#[tokio::test(start_paused = true)]
async fn test_preamble_request_headers() {
    with_origin(|o| async move {
        let getter = new_test_getter(&o.proxy(1));
        let user_agent = embedder_support::get_user_agent();
        let brands = "\"Chromium\";v=\"154\", \"Google Chrome\";v=\"154\", \"Not A(Brand\";v=\"99\"";
        let common = "accept-encoding: gzip, deflate, br, zstd\r\naccept-language: en-US,en;q=0.9\r\n";
        let mut headers = http::RequestHeaders::new();
        getter.add_root_headers(&mut headers);
        let want = format!(
            "_method: GET\r\n_path: /\r\nsec-ch-ua: {brands}\r\nsec-ch-ua-mobile: ?0\r\n\
             sec-ch-ua-platform: \"Linux\"\r\nupgrade-insecure-requests: 1\r\nuser-agent: {user_agent}\r\n\
             accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,\
             application/signed-exchange;v=b3;q=0.7\r\n\
             sec-fetch-site: none\r\nsec-fetch-mode: navigate\r\nsec-fetch-user: ?1\r\nsec-fetch-dest: document\r\n\
             {common}priority: u=0, i\r\n\r\n"
        );
        assert_eq!(String::from_utf8(headers.to_string()).unwrap(), want);

        let image = ("HEAD", "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8", "image", "i");
        for (ext, (method, accept, dest, priority)) in [
            ("css", ("GET", "text/css,*/*;q=0.1", "style", "u=0")),
            ("js", ("GET", "*/*", "script", "u=2")),
            ("png", image),
            ("avif", image),
            ("jpeg", image),
        ] {
            let mut headers = http::RequestHeaders::new();
            getter.add_headers(&format!("/dir/file.{ext}?v=42"), ext, &mut headers);
            let want = format!(
                "_method: {method}\r\n_path: /dir/file.{ext}?v=42\r\nsec-ch-ua-platform: \"Linux\"\r\n\
                 user-agent: {user_agent}\r\nsec-ch-ua: {brands}\r\nsec-ch-ua-mobile: ?0\r\naccept: {accept}\r\n\
                 sec-fetch-site: same-origin\r\nsec-fetch-mode: no-cors\r\nsec-fetch-dest: {dest}\r\n\
                 referer: https://proxy.test:8443/\r\n{common}priority: {priority}\r\n\r\n"
            );
            assert_eq!(String::from_utf8(headers.to_string()).unwrap(), want);
        }
    })
    .await;
}
