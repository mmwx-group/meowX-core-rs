// Rust translation of naiveproxy-go internal/net/ssl/client_hello_test.go (e610e492).
//
// Go compares TestBoringSSLClientHello and TestBoringSSLECHClientHello with a
// C++ program built from the pinned BoringSSL. That program is not available
// here. The digests below are over the same canonical bytes from the Go
// baseline, which matches it.
//
// The QUIC halves are in quic_client_hello_test.rs.

use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::ssl_client_socket_impl_native_test::*;
use super::*;
use crate::internal::base::SingleThreadTaskRunner;
use crate::internal::boringssl::crypto::bytestring as bs;
use crate::internal::boringssl::ssl::{self as bssl, Error};
use crate::internal::net::base::*;
use crate::internal::testutil::{on_sequence, result_cell};

/// Records the first flight and then reports EOF.
#[derive(Default)]
pub(super) struct HelloSocket {
    pub(super) output: Rc<std::cell::RefCell<Vec<u8>>>,
}

impl bssl::Transport for HelloSocket {
    fn read(&mut self, _: &mut [u8]) -> Result<usize, Error> {
        Err(Error::Eof)
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize, Error> {
        self.output.borrow_mut().extend(buf);
        Ok(buf.len())
    }
}

pub(super) struct HelloOptions<'a> {
    pub(super) name: &'a str,
    pub(super) http11: bool,
    pub(super) no_aes: bool,
    pub(super) permute: bool,
    pub(super) min_version: u16,
    pub(super) max_version: u16,
    pub(super) ech_list: &'a [u8],
}

fn first_tcp_flight(client: &Rc<NativeClientContext>, options: HelloOptions<'_>) -> Vec<u8> {
    let mut defaults = client_ssl_context().unwrap();
    if defaults.no_aes_hardware != options.no_aes {
        defaults = new_ssl_context(options.no_aes).unwrap();
    }
    let mut cfg = test_socket_config(client, options.http11);
    cfg.ech_config_list = options.ech_list.to_vec();
    let s = SslClientSocketImpl::new(client, None, server_name(options.name), cfg);
    s.init(defaults).unwrap();
    let socket = HelloSocket::default();
    let output = socket.output.clone();
    s.with_tls(|tls| {
        let opts = tls.config_mut().unwrap();
        assert!(opts.permute_extensions);
        opts.set_min_proto_version(options.min_version).unwrap();
        opts.set_max_proto_version(options.max_version).unwrap();
        opts.permute_extensions = options.permute;
        tls.set_bio(Box::new(socket));
        tls.set_connect_state();
        assert_eq!(tls.handshake(), Err(Error::UnexpectedEof));
    });
    output.take()
}

fn is_grease(id: u16) -> bool {
    id as u8 == (id >> 8) as u8 && id & 15 == 10
}

/// Go: `normalizedHello`. Drops what is random in a ClientHello and checks
/// that it is well-formed.
pub(super) fn normalized_hello(data: &[u8], quic: bool, permute: bool, ech: bool) -> Vec<u8> {
    let u16_at = |d: &[u8], i: usize| u16::from_be_bytes([d[i], d[i + 1]]);
    let mut cbs = bs::CBS::new(data);
    let (mut typ, mut version) = (0, 0);
    if !quic {
        let mut record = bs::CBS::new(&[]);
        assert!(cbs.get_u8(&mut typ) && typ == 22 && cbs.get_u16(&mut version) && version == 0x301);
        assert!(cbs.get_u16_length_prefixed(&mut record) && cbs.len() == 0);
        cbs = record;
    }
    let [mut body, mut sid, mut ciphers, mut compression, mut exts] = [bs::CBS::new(&[]); 5];
    assert!(cbs.get_u8(&mut typ) && typ == 1 && cbs.get_u24_length_prefixed(&mut body) && cbs.len() == 0);
    assert!(body.get_u16(&mut version) && version == 0x303 && body.skip(32) && body.get_u8_length_prefixed(&mut sid));
    assert!(body.get_u16_length_prefixed(&mut ciphers) && body.get_u8_length_prefixed(&mut compression));
    assert!(compression.mem_equal(&[0]) && body.get_u16_length_prefixed(&mut exts) && body.len() == 0);
    let mut canonical = vec![sid.len() as u8];
    while ciphers.len() != 0 {
        let mut id = 0;
        assert!(ciphers.get_u16(&mut id));
        canonical.extend(if is_grease(id) { 0x0a0au16 } else { id }.to_be_bytes());
    }
    canonical.extend([0, 0]);
    let mut list: Vec<Vec<u8>> = Vec::new();
    let (mut grease_group, mut grease_ext, mut grease_key_share) = (0, 0, 0);
    while exts.len() != 0 {
        let (mut id, mut payload) = (0, bs::CBS::new(&[]));
        assert!(exts.get_u16(&mut id) && exts.get_u16_length_prefixed(&mut payload));
        let mut d = payload.data().to_vec();
        match id {
            _ if is_grease(id) => {
                if grease_ext == 0 {
                    assert!(list.is_empty());
                    grease_ext = id;
                    id = 0x0a0a;
                } else {
                    assert!(exts.len() == 0 && id != grease_ext);
                    id = 0x1a1a;
                }
            }
            10 | 13 | 43 => {
                let offset = if id == 43 { 1 } else { 2 };
                let first = u16_at(&d, offset);
                if is_grease(first) {
                    if id == 10 {
                        grease_group = first;
                    }
                    d[offset..offset + 2].copy_from_slice(&[0x0a, 0x0a]);
                }
            }
            51 => {
                let mut shares = bs::CBS::new(&[]);
                assert!(payload.get_u16_length_prefixed(&mut shares) && payload.len() == 0);
                d.clear();
                while shares.len() != 0 {
                    let (mut gid, mut key) = (0, bs::CBS::new(&[]));
                    assert!(shares.get_u16(&mut gid) && shares.get_u16_length_prefixed(&mut key));
                    if is_grease(gid) {
                        grease_key_share = gid;
                        gid = 0x0a0a;
                        assert!(key.mem_equal(&[0]));
                    } else {
                        assert!(key.len() >= 32 && key.data().iter().any(|&b| b != 0));
                    }
                    d.extend(gid.to_be_bytes());
                    d.extend((key.len() as u16).to_be_bytes());
                }
            }
            0xfe0d => {
                let (mut form, mut config_id, mut kdf, mut aead) = (0, 0, 0, 0);
                let [mut enc, mut ciphertext] = [bs::CBS::new(&[]); 2];
                assert!(payload.get_u8(&mut form) && form == 0 && payload.get_u16(&mut kdf) && kdf == 1);
                assert!(payload.get_u16(&mut aead) && payload.get_u8(&mut config_id));
                assert!(payload.get_u16_length_prefixed(&mut enc) && enc.len() == 32);
                assert!(payload.get_u16_length_prefixed(&mut ciphertext) && payload.len() == 0);
                assert_eq!(ciphertext.len() % 32, 16);
                if ech {
                    // Only GREASE randomizes the config ID and payload length.
                    d.truncate(6);
                    d.extend((ciphertext.len() as u16).to_be_bytes());
                } else {
                    assert!((144..=240).contains(&ciphertext.len()));
                    d.truncate(5);
                }
            }
            57 => {
                // QUIC transport parameters are supplied by QUICHE and checked separately.
                assert!(quic && !d.is_empty());
                d.clear();
            }
            _ => {}
        }
        let mut serialized = id.to_be_bytes().to_vec();
        serialized.extend((d.len() as u16).to_be_bytes());
        serialized.extend(d);
        list.push(serialized);
    }
    if grease_key_share != 0 {
        assert_eq!(grease_key_share, grease_group);
    }
    if permute {
        list.sort();
    }
    canonical.extend(list.concat());
    canonical
}

pub(super) fn digest(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// A whole Connect to a server which closes before ServerHello.
fn connect_hello(runner: &Rc<SingleThreadTaskRunner>, client: &Rc<NativeClientContext>, http11: bool) -> Vec<u8> {
    let raw = ReadyTransport::scripted();
    raw.finish(&[]);
    let config = test_socket_config(client, http11);
    let conn = SslClientSocketImpl::new(client, Some(raw.clone()), server_name("proxy.example"), config);
    assert!(Rc::ptr_eq(&client.runner, runner));
    assert_eq!(conn.connect(result_cell().1), ERR_CONNECTION_CLOSED);
    conn.close();
    let hello = raw.writes.borrow_mut().pop_front().unwrap().data.to_vec();
    assert!(raw.writes.borrow().is_empty());
    hello
}

#[tokio::test]
async fn test_naive_client_hello() {
    // Hash of the normalized ClientHello captured from v154.0.8037.49-5
    // connecting to proxy.example. No public or private random values are fixed.
    const DIGEST: &str = "5f655454ce2596622853c01cc5367914f461123f8b2cac7ce5fc5d397fd4e6f7";
    on_sequence(|runner| async move {
        let captured = std::env::var_os("NAIVE_TLS_CAPTURE_DIR").map(|dir| {
            let raw = std::fs::read(std::path::Path::new(&dir).join("ref.hello")).unwrap();
            normalized_hello(&raw, false, true, false)
        });
        let client = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let mut orders = std::collections::HashSet::new();
        for _ in 0..16 {
            let flight = if default_aes_hardware() {
                connect_hello(&runner, &client, false)
            } else {
                // The reference capture comes from an AES-capable target.
                first_tcp_flight(&client, HelloOptions {
                    name: "proxy.example",
                    http11: false,
                    no_aes: false,
                    permute: true,
                    min_version: bssl::TLS12,
                    max_version: bssl::TLS13,
                    ech_list: &[],
                })
            };
            orders.insert(normalized_hello(&flight, false, false, false));
            let got = normalized_hello(&flight, false, true, false);
            if let Some(captured) = &captured {
                assert_eq!(*captured, got);
            }
            assert_eq!(digest(&got), DIGEST);
        }
        assert!(orders.len() > 8, "extensions are not permuted: {}", orders.len());
    })
    .await;
}

/// Every option of the C++ harness, in the order of Go's loops.
#[tokio::test]
async fn test_boring_ssl_client_hello() {
    on_sequence(|runner| async move {
        let client = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        for (http11, no_aes, want) in [
            (true, true, "4ce7bf21e657d5afa11367417d358b6dafd89295733799f8169368be635d611a"),
            (true, false, "fda10bf77638ae5849cd770f216bee88e1f48defad4be2686ef3081a4aa34162"),
            (false, true, "d80ef1710f24e33b4075eeebc447c7577d010959e30b62f791fc237a0fac9ff2"),
            (false, false, "8afa6f2120cf8a063bef752c487d105723d42059fe98e5bdc6ea9469b0657c50"),
        ] {
            let mut all = Vec::new();
            for permute in [false, true] {
                for (min_version, max_version) in
                    [(bssl::TLS12, bssl::TLS12), (bssl::TLS12, bssl::TLS13), (bssl::TLS13, bssl::TLS13)]
                {
                    for name in ["proxy.example", "127.0.0.1"] {
                        let options =
                            HelloOptions { name, http11, no_aes, permute, min_version, max_version, ech_list: &[] };
                        let hello = normalized_hello(&first_tcp_flight(&client, options), false, permute, false);
                        if http11 && permute && max_version != min_version && name == "proxy.example" {
                            assert_eq!(digest(&hello), required_http11_digest(!no_aes));
                        }
                        all.extend(hello);
                    }
                }
            }
            assert_eq!(digest(&all), want, "http11={http11} no_aes={no_aes}");
        }
    })
    .await;
}

// X25519 public key from RFC 9180 A.1.1, AES-256-GCM then ChaCha20,
// maximum_name_length 64 and public_name "cover.example".
pub(super) const ECH_CONFIG_LIST: &str = "0044fe0d00400700200020\
    3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d\
    00080001000200010003400d636f7665722e6578616d706c650000";

#[tokio::test]
async fn test_boring_ssl_ech_client_hello() {
    let list = super::reference_test::from_hex(ECH_CONFIG_LIST);
    on_sequence(|runner| async move {
        let service = new_naive_config_service_with_ech_mode(EchMode::EchStrict);
        let client = NativeClientContext::new(&runner, Some(service), None);
        const NAME: &str = "private.example";
        for (no_aes, want) in [
            (true, "1da5fd6c0c691e23a818788feb24b33cdc55b0cb46440f69b32ddb586b5335c1"),
            (false, "7f39bfccfd6d2d90051f4ee39106c2f506157f40c53ea8c186627ac44dbc7f21"),
        ] {
            let flight = first_tcp_flight(&client, HelloOptions {
                name: NAME,
                http11: false,
                no_aes,
                permute: false,
                min_version: bssl::TLS12,
                max_version: bssl::TLS13,
                ech_list: &list,
            });
            let contains = |name: &str| flight.windows(name.len()).any(|w| w == name.as_bytes());
            assert!(!contains(NAME) && contains("cover.example"), "incorrect ClientHelloOuter server name");
            assert_eq!(digest(&normalized_hello(&flight, false, false, true)), want, "no_aes={no_aes}");
        }
    })
    .await;
}

// Normalized BoringSSL ClientHellos from the pinned handshake.cc harness
// for http/1.1, with and without AES acceleration. Neither advertises ALPS.
fn required_http11_digest(has_aes: bool) -> &'static str {
    if has_aes {
        "6242c03e4f734f6ad33682dc2459669f3864a419ff8627921cc8cee15830a2d8"
    } else {
        "762d95031b1ff746bae9a64979602624c9c04896e8386c03ac0fce1b8769753c"
    }
}

#[tokio::test]
async fn test_http11_required_client_hello() {
    on_sequence(|runner| async move {
        let client = NativeClientContext::new(&runner, Some(new_naive_config_service()), None);
        let hello = normalized_hello(&connect_hello(&runner, &client, true), false, true, false);
        assert_eq!(digest(&hello), required_http11_digest(default_aes_hardware()));
    })
    .await;
}

/// Rust only: every 64-bit ARM Mac has the instructions.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn test_detects_aes_hardware() {
    assert!(default_aes_hardware());
}
