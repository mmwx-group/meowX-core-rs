// Rust translation of naiveproxy-go e610e492 internal/net/http/http_auth_reference_test.go.
//
// Go feeds the sequences to a C++ reference program (testdata/auth.cc) named by
// CHROMIUM_HTTP_AUTH_REFERENCE and skips the test without it. The external
// program is not run here. Instead the sequences and their projection are
// compared with the SHA-256 of what the Go baseline produces for them, so the
// test always runs.

use std::cell::Cell;
use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::http_auth_cache_test::{
    connect_request, handle_proxy_auth_challenge, test_auth_credentials, test_auth_origin,
};
use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;
use crate::internal::quiche::http2::decoder::go_math_rand::Rand;
use crate::internal::url;

const AUTH_SCHEMES: [AuthScheme; 3] = [
    AuthScheme::AuthSchemeBasic,
    AuthScheme::AuthSchemeDigest,
    AuthScheme::AuthSchemeNTLM,
];

fn bit(v: bool) -> Vec<u8> {
    if v {
        b"1".to_vec()
    } else {
        b"0".to_vec()
    }
}

fn itoa(v: impl ToString) -> Vec<u8> {
    v.to_string().into_bytes()
}

fn auth_origin_for_reference(id: u8) -> url::SchemeHostPort {
    let mut origin = test_auth_origin();
    if id & 1 != 0 {
        origin.host = "other.test".to_string();
    }
    if id & 2 != 0 {
        origin.scheme = "http".to_string();
    }
    if id & 4 != 0 {
        origin.port = 8443;
    }
    origin
}

// Match base::Clock in testdata/auth_adapters.h. Wall time follows
// the last tick. Only a call to NowTicks advances the reference clock.
fn new_reference_auth_cache(partitioned: bool) -> Rc<AuthCache> {
    let mut cache = AuthCache::new(partitioned);
    let ticks = Rc::new(Cell::new(0i64));
    cache.tick_clock = Box::new({
        let ticks = ticks.clone();
        move || {
            ticks.set(ticks.get() + 1);
            base::TimeTicks::from_microseconds(ticks.get())
        }
    });
    cache.clock = Box::new(move || base::Time::from_unix_microseconds(ticks.get()));
    Rc::new(cache)
}

fn project_proxy_challenge(data: &[u8]) -> Vec<Vec<u8>> {
    let (flags, disabled) = (data[0], data[1]);
    let proxy = auth_origin_for_reference(0);
    let cache = new_reference_auth_cache(flags & 64 != 0);
    let add = |user: &str, password: &str| {
        cache.add(
            &proxy,
            AuthTarget::AuthProxy,
            "",
            AuthScheme::AuthSchemeBasic,
            &netbase::NetworkAnonymizationKey::default(),
            b"Basic",
            &test_auth_credentials(user, password),
            "/",
        );
    };
    if flags & 8 != 0 {
        add("user%20", "p:ass");
    }
    let target = auth_origin_for_reference(flags);
    let mut request_url = target.serialize();
    if flags & 16 != 0 {
        request_url = format!(
            "{}://login@{}",
            target.scheme,
            netbase::host_port_pair_from_scheme_host_port(&target).to_string()
        );
    }
    let auth = AuthController::new(
        AuthTarget::AuthProxy,
        url::GURL::new(request_url.as_bytes()),
        netbase::create_transient(),
        cache.clone(),
        Rc::new(create_default_auth_handler_factory()),
    );
    for (i, scheme) in AUTH_SCHEMES.into_iter().enumerate() {
        if disabled & (1 << i) != 0 {
            auth.disable_auth_scheme(scheme);
        }
    }
    let result = auth.maybe_generate_auth_token(&connect_request());
    let mut headers = RequestHeaders::default();
    if auth.have_auth() {
        auth.add_authorization_header(&mut headers);
    }
    if flags & 32 != 0 {
        add("new", "value");
    }
    let mut response = ResponseInfo {
        headers: Some(Rc::new(parse_raw_headers(assemble_raw_headers(&data[2..])))),
        ..Default::default()
    };
    let rv = handle_proxy_auth_challenge(&auth, &mut response);
    let mut out = vec![
        itoa(result),
        headers.to_string(),
        itoa(rv),
        bit(auth.have_auth()),
    ];
    let entry = cache.lookup(
        &proxy,
        AuthTarget::AuthProxy,
        "",
        AuthScheme::AuthSchemeBasic,
        &netbase::NetworkAnonymizationKey::default(),
    );
    if let Some(entry) = entry {
        out.push(base::utf16_to_utf8(entry.credentials.borrow().username()));
        out.push(itoa(entry.increment_nonce_count()));
    } else {
        out.extend([vec![], vec![]]);
    }
    if let Some(info) = &response.auth_challenge {
        out.extend([
            bit(info.is_proxy),
            info.challenger.scheme.clone().into_bytes(),
            info.challenger.host.clone().into_bytes(),
            itoa(info.challenger.port),
            info.scheme.clone().into_bytes(),
            info.realm.clone().into_bytes(),
            info.path.clone().into_bytes(),
            info.challenge.clone(),
        ]);
        return out;
    }
    out.push(b"0".to_vec());
    out.extend(vec![vec![]; 7]);
    out
}

fn project_cache_operations(data: &[u8]) -> Vec<Vec<u8>> {
    let cache = new_reference_auth_cache(data[0] != 0);
    let keys = [
        netbase::NetworkAnonymizationKey::default(),
        netbase::create_transient(),
        netbase::create_transient(),
        netbase::create_transient(),
    ];
    let mut out = Vec::with_capacity(data.len() / 7 * 6);
    for data in data[1..].chunks_exact(7) {
        let origin = auth_origin_for_reference(data[1]);
        let target = [AuthTarget::AuthProxy, AuthTarget::AuthServer][(data[2] & 1) as usize];
        let key = &keys[(data[2] >> 1) as usize];
        let realm = std::str::from_utf8(&data[3..4]).unwrap();
        let scheme = AUTH_SCHEMES[data[4] as usize];
        let text = &data[5..6];
        let credentials = test_auth_credentials(std::str::from_utf8(text).unwrap(), "pass");
        let dir = data[6] >> 2;
        let path = &[
            String::new(),
            "/".to_string(),
            format!("/{dir}/file"),
            format!("/{dir}/sub/file"),
        ][(data[6] & 3) as usize];
        let mut entry = None;
        let mut ok = false;
        match data[0] {
            0 => {
                entry = Some(cache.add(
                    &origin,
                    target,
                    realm,
                    scheme,
                    key,
                    text,
                    &credentials,
                    path,
                ))
            }
            1 => entry = cache.lookup(&origin, target, realm, scheme, key),
            2 => entry = cache.lookup_by_path(&origin, target, key, path),
            3 => ok = cache.remove(&origin, target, realm, scheme, key, &credentials),
            4 => ok = cache.update_stale_challenge(&origin, target, realm, scheme, key, text),
            _ => panic!("invalid cache operation"),
        }
        out.push(itoa(cache.entries.borrow().0.len()));
        out.push(bit(ok));
        if let Some(entry) = entry {
            out.extend([
                entry.auth_challenge.borrow().clone(),
                base::utf16_to_utf8(entry.credentials.borrow().username()),
                entry.realm.clone().into_bytes(),
                itoa(entry.increment_nonce_count()),
            ]);
        } else {
            out.extend(vec![vec![]; 4]);
        }
    }
    out
}

/// Go: peer.Compare. Hashes every string with its length prefix, the format in
/// which Go exchanges them with the reference program.
struct FieldHash(Sha256);

impl FieldHash {
    fn new() -> FieldHash {
        FieldHash(Sha256::new())
    }

    fn write(&mut self, field: &[u8]) {
        self.0.update((field.len() as u32).to_le_bytes());
        self.0.update(field);
    }

    fn sum(self) -> String {
        self.0
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

#[test]
fn test_http_auth_reference() {
    let mut cases: Vec<Vec<u8>> = Vec::new();
    let mut r = Rand::new(154);
    let challenges: [&str; 20] = [
        "Basic",
        "Basic realm=demo",
        "Basic x=\"one,two\"",
        "bAsIc x=y",
        "Basic ,",
        "Basic realm=\"\"",
        "NTLM",
        "NTLM =",
        "ntlm ====",
        "NTLM YQ==",
        "Digest nonce=a",
        "Digest nonce=x, realm=unsupported",
        "Digest nonce=y,algorithm=MD5-sess,opaque=Z,qop=\"auth,auth-int\"",
        "Digest qop=auth",
        "Digest nonce=q,algorithm=sha-256-sess,stale=TRUE,userhash=true",
        "Digest nonce=z,algorithm=unknown",
        "Negotiate",
        "Test",
        "",
        " ",
    ];
    let challenge_case = |flags: u8, disabled: u8, values: &[Vec<u8>]| {
        let mut data = vec![0, flags, disabled];
        data.extend_from_slice(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nWWW-Authenticate: Basic\r\n",
        );
        for value in values {
            data.extend_from_slice(b"Proxy-Authenticate: ");
            data.extend_from_slice(value);
            data.extend_from_slice(b"\r\n");
        }
        data.extend_from_slice(b"\r\n");
        data
    };
    for flags in [0, 8, 9, 10, 12, 24, 40, 72] {
        for first in challenges {
            for second in challenges {
                cases.push(challenge_case(flags, 0, &[first.into(), second.into()]));
            }
        }
    }
    for _ in 0..4096 {
        let mut values: Vec<Vec<u8>> = vec![Vec::new(); r.intn(6)];
        for value in &mut values {
            *value = challenges[r.intn(challenges.len())].into();
            if r.intn(4) == 0 {
                let mut suffix = vec![0; r.intn(9)];
                r.read(&mut suffix);
                value.extend_from_slice(&suffix);
            }
        }
        let flags = r.intn(128) as u8;
        let disabled = r.intn(8) as u8;
        cases.push(challenge_case(flags, disabled, &values));
    }
    // 64 operations per sequence. The first half stresses path promotion
    // within a small number of realms, the rest crosses the entry bound.
    for i in 0..512 {
        let mut data = vec![1, (i & 1) as u8];
        for j in 0..64 {
            let mut origin = r.intn(8) as u8;
            let mut partition = r.intn(8) as u8;
            let mut realm = b'a' + r.intn(4) as u8;
            let mut scheme = r.intn(3) as u8;
            let mut path = r.intn(64) as u8;
            if i < 256 {
                origin = 0;
                partition &= 6;
                scheme = 0;
                if i < 128 {
                    realm = b'a';
                    path |= 2;
                }
            }
            let mut op = r.intn(7) as u8;
            if op > 4 || j == 0 {
                op = 0;
            }
            let text = b'A' + r.intn(3) as u8;
            data.extend_from_slice(&[op, origin, partition, realm, scheme, text, path]);
        }
        cases.push(data);
    }

    let mut inputs = FieldHash::new();
    let mut outputs = FieldHash::new();
    let mut fields = 0;
    for input in &cases {
        inputs.write(input);
        let projection = if input[0] != 0 {
            project_cache_operations(&input[1..])
        } else {
            project_proxy_challenge(&input[1..])
        };
        fields += projection.len();
        for field in &projection {
            outputs.write(field);
        }
    }
    // The numbers and digests of the Go test with peer.Compare replaced by the
    // same hash.
    assert_eq!((cases.len(), fields), (7808, 298752));
    assert_eq!(
        inputs.sum(),
        "952089378a3301c24507a5b9cbb4a4da18afa4e35a311649a80b300bb508d5e8",
        "the sequences differ from the Go test"
    );
    assert_eq!(
        outputs.sum(),
        "809c81015a921dc2946242780028dd670eb6b39005521ddf2a294922de636575",
        "the results differ from the Go baseline"
    );
}
