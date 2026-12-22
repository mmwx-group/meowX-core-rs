// Rust translation of naiveproxy-go e610e492 internal/net/http/http_auth_cache_test.go.
//
// The first functions are the helpers which Go shares with the other tests of
// the package.

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;
use crate::internal::url;

pub(super) fn test_auth_origin() -> url::SchemeHostPort {
    url::SchemeHostPort {
        scheme: "https".to_string(),
        host: "proxy.test".to_string(),
        port: 443,
    }
}

pub(super) fn test_auth_credentials(user: &str, password: &str) -> netbase::AuthCredentials {
    netbase::AuthCredentials::new(
        &base::utf8_to_utf16(user.as_bytes()),
        &base::utf8_to_utf16(password.as_bytes()),
    )
}

pub(super) fn test_auth_cache(
    origin: &url::SchemeHostPort,
    user: &str,
    password: &str,
) -> Rc<AuthCache> {
    let c = AuthCache::new(false);
    let v = test_auth_credentials(user, password);
    if !v.empty() {
        c.add(
            origin,
            AuthTarget::AuthProxy,
            "",
            AuthScheme::AuthSchemeBasic,
            &netbase::NetworkAnonymizationKey::default(),
            b"Basic",
            &v,
            "/",
        );
    }
    Rc::new(c)
}

pub(super) fn test_auth_controller(cache: &Rc<AuthCache>) -> Rc<AuthController> {
    AuthController::new(
        AuthTarget::AuthProxy,
        make_proxy_url(&proxy_server(
            netbase::ProxyScheme::SchemeHTTPS,
            "proxy.test",
            443,
        )),
        netbase::NetworkAnonymizationKey::default(),
        cache.clone(),
        Rc::new(create_default_auth_handler_factory()),
    )
}

fn proxy_server(scheme: netbase::ProxyScheme, host: &str, port: u16) -> netbase::ProxyServer {
    netbase::ProxyServer::new(
        scheme,
        netbase::HostPortPair {
            host: host.to_string(),
            port,
        },
    )
}

pub(super) fn connect_request() -> RequestInfo {
    RequestInfo {
        method: "CONNECT".into(),
        ..Default::default()
    }
}

/// Go: `responseInfo{headers: tryToCreate(raw)}`.
pub(super) fn response_info(raw: &[u8]) -> ResponseInfo {
    ResponseInfo {
        headers: try_to_create(raw).map(Rc::new),
        ..Default::default()
    }
}

// Copies of two small functions of the package. Theirs are in
// http_proxy_connect_job.rs and proxy_client_socket.rs, which need the feature
// p_net, while these tests also run with p_net_http_core alone.
pub(super) fn make_proxy_url(server: &netbase::ProxyServer) -> url::GURL {
    let is_https = server.is_https() || server.is_quic();
    let mut scheme = "http://";
    if is_https {
        scheme = "https://";
    }
    url::GURL::new(format!("{scheme}{}", server.host_port_pair().to_string()).as_bytes())
}

pub(super) fn handle_proxy_auth_challenge(
    auth: &AuthController,
    response: &mut ResponseInfo,
) -> i32 {
    let headers = response.headers.clone().unwrap();
    let rv = auth.handle_auth_challenge(&headers, false, true);
    auth.take_auth_info(&mut response.auth_challenge);
    if rv == netbase::OK {
        return netbase::ERR_PROXY_AUTH_REQUESTED;
    }
    rv
}

fn is_entry(got: Option<Rc<AuthEntry>>, want: &Rc<AuthEntry>) -> bool {
    got.is_some_and(|got| Rc::ptr_eq(&got, want))
}

#[test]
fn test_proxy_auth_cache_takes_decoded_credentials() {
    for (user, password) in [
        ("user%3Aname", "p%61ss%25"),
        ("", "p%40"),
        ("u%2C", ""),
        ("用户", "密🔑码"),
        ("", ""),
    ] {
        let a = test_auth_controller(&test_auth_cache(&test_auth_origin(), user, password));
        a.maybe_generate_auth_token(&connect_request());
        let mut headers = RequestHeaders::default();
        a.add_authorization_header(&mut headers);
        let got = headers.get_header("Proxy-Authorization");
        if user.is_empty() && password.is_empty() {
            assert!(got.is_none(), "empty credentials sent {got:?}");
            continue;
        }
        let want = format!(
            "Basic {}",
            base::base64_encode(format!("{user}:{password}").as_bytes())
        );
        assert!(
            got.as_deref() == Some(want.as_bytes()),
            "credentials {user:?} {password:?}: got {got:?}, want {want:?}"
        );
    }
}

#[test]
fn test_proxy_auth_origin_and_partition() {
    let cache = Rc::new(AuthCache::new(true));
    let transient = netbase::create_transient();
    let credentials = test_auth_credentials("u", "p");
    let origin = test_auth_origin();
    let entry = cache.add(
        &origin,
        AuthTarget::AuthProxy,
        "",
        AuthScheme::AuthSchemeBasic,
        &netbase::NetworkAnonymizationKey::default(),
        b"Basic",
        &credentials,
        "/",
    );
    for (scheme, host, port, match_) in [
        (netbase::ProxyScheme::SchemeHTTPS, "proxy.test", 443, true),
        (netbase::ProxyScheme::SchemeQUIC, "proxy.test", 443, true),
        (netbase::ProxyScheme::SchemeHTTP, "proxy.test", 443, false),
        (netbase::ProxyScheme::SchemeHTTPS, "other.test", 443, false),
        (netbase::ProxyScheme::SchemeHTTPS, "proxy.test", 8443, false),
    ] {
        let server = proxy_server(scheme, host, port);
        let a = AuthController::new(
            AuthTarget::AuthProxy,
            make_proxy_url(&server),
            transient.clone(),
            cache.clone(),
            Rc::new(create_default_auth_handler_factory()),
        );
        let err = a.maybe_generate_auth_token(&connect_request());
        assert!(
            err == netbase::OK && a.have_auth() == match_,
            "{server:?} match {} error {err}",
            a.have_auth()
        );
        if match_ {
            assert!(
                *a.auth_token.borrow() == "Basic dTpw"
                    && a.identity.borrow().source == IdentitySource::IdentSrcPathLookup,
                "{server:?} wrong identity"
            );
        }
    }
    assert_eq!(entry.nonce_count.get(), 3);
    let lookup_server = |key: &netbase::NetworkAnonymizationKey| {
        cache.lookup(
            &origin,
            AuthTarget::AuthServer,
            "",
            AuthScheme::AuthSchemeBasic,
            key,
        )
    };
    assert!(
        lookup_server(&transient).is_none(),
        "proxy entry used by server"
    );
    cache.add(
        &origin,
        AuthTarget::AuthServer,
        "",
        AuthScheme::AuthSchemeBasic,
        &transient,
        b"Basic",
        &credentials,
        "/",
    );
    assert!(
        lookup_server(&netbase::create_transient()).is_none()
            && lookup_server(&transient).is_some(),
        "server cache key ignored network partition"
    );
}

#[test]
fn test_proxy_auth_replacement_during_challenge() {
    let cache = test_auth_cache(&test_auth_origin(), "old", "old");
    let a = test_auth_controller(&cache);
    assert!(a.select_preemptive_auth(), "initial lookup failed");
    let updated = test_auth_credentials("new", "new");
    cache.add(
        &test_auth_origin(),
        AuthTarget::AuthProxy,
        "",
        AuthScheme::AuthSchemeBasic,
        &netbase::NetworkAnonymizationKey::default(),
        b"Basic",
        &updated,
        "/",
    );
    let mut response = response_info(b"HTTP/1.1 407 Auth\nProxy-Authenticate: Basic\n\n");
    let err = handle_proxy_auth_challenge(&a, &mut response);
    assert!(
        err == netbase::ERR_PROXY_AUTH_REQUESTED
            && response.auth_challenge.is_none()
            && a.identity.borrow().source == IdentitySource::IdentSrcRealmLookup
            && a.identity.borrow().credentials.equals(&updated),
        "new credentials removed by old request {err} {:?}",
        response.auth_challenge
    );
}

#[test]
fn test_proxy_auth_entry_protection_space() {
    let entry = AuthEntry::default();
    for i in 0..MAX_NUM_PATHS_PER_REALM_ENTRY {
        entry.add_path(&format!("/x/{i}/file"));
    }
    let mut length = 0;
    let previous = MAX_NUM_PATHS_PER_REALM_ENTRY - 2;
    assert!(
        entry.has_enclosing_path("/x/0/b/", Some(&mut length))
            && length == 5
            && entry.paths.borrow()[previous] == "/x/0/",
        "expected one-position path promotion by value"
    );
    entry.add_path("/z/");
    assert!(
        entry.paths.borrow().len() == MAX_NUM_PATHS_PER_REALM_ENTRY
            && !entry.has_enclosing_path("/x/1/", None),
        "wrong path eviction"
    );
    assert_eq!(entry.paths.borrow()[0], "/z/");
    entry.add_path("/x/file");
    // Go also checks that the removed list elements are unlinked. The paths
    // are owned by the deque here, so its contents say it all.
    assert!(
        *entry.paths.borrow() == ["/x/", "/z/"],
        "parent did not replace only its children"
    );
    assert!(
        !entry.has_enclosing_path("/xx/", None) && !entry.has_enclosing_path("", None),
        "matched unrelated paths"
    );
    entry.add_path("");
    assert!(
        entry.has_enclosing_path("", Some(&mut length)) && length == 0,
        "missing empty path"
    );
}

#[test]
fn test_proxy_auth_longest_path_and_eviction() {
    let cache = AuthCache::new(false);
    let key = netbase::NetworkAnonymizationKey::default();
    let origin = test_auth_origin();
    let add = |realm: &str, path: &str| {
        cache.add(
            &origin,
            AuthTarget::AuthProxy,
            realm,
            AuthScheme::AuthSchemeBasic,
            &key,
            b"Basic",
            &test_auth_credentials(realm, ""),
            path,
        )
    };
    let lookup_by_path =
        |path: &str| cache.lookup_by_path(&origin, AuthTarget::AuthProxy, &key, path);
    let root = add("root", "/");
    let first = add("a", "/a/b");
    let second = add("b", "/a/");
    assert!(
        is_entry(lookup_by_path("/a/file"), &first),
        "wrong best path tie break"
    );
    assert!(
        Rc::ptr_eq(&add("b", "/b/file"), &second) && is_entry(lookup_by_path("/b/link"), &second),
        "expected in-place update"
    );
    for i in 3..MAX_NUM_REALM_ENTRIES {
        add(&i.to_string(), "/f/");
    }
    // Set explicit tick order, avoiding platform clock resolution assumptions.
    first
        .last_use_time_ticks
        .set(first.last_use_time_ticks.get() - base::TimeDelta::from_seconds(1));
    add("next", "/n/");
    assert!(
        cache.entries.borrow().0.len() == MAX_NUM_REALM_ENTRIES
            && cache
                .lookup(
                    &origin,
                    AuthTarget::AuthProxy,
                    "a",
                    AuthScheme::AuthSchemeBasic,
                    &key
                )
                .is_none()
            && is_entry(lookup_by_path("/"), &root),
        "expected least-recently-used entry removal"
    );
}

#[test]
fn test_preemptive_auth_skips_username_component() {
    let cache = test_auth_cache(&test_auth_origin(), "user", "pass");
    for raw in ["https://login@proxy.test", "https://:pass@proxy.test"] {
        let request_url = url::GURL::new(raw.as_bytes());
        let has_username = request_url.has_username();
        let a = AuthController::new(
            AuthTarget::AuthProxy,
            request_url,
            netbase::NetworkAnonymizationKey::default(),
            cache.clone(),
            Rc::new(create_default_auth_handler_factory()),
        );
        assert!(
            has_username && !a.select_preemptive_auth(),
            "{raw:?} used cached credentials, has_username={has_username}"
        );
    }
}

#[test]
fn test_auth_entry_map_order() {
    // Equal last-use times evict the first key in the ordered multimap.
    let (mut a, mut b) = (netbase::create_transient(), netbase::create_transient());
    let ta = a.token().unwrap();
    let tb = b.token().unwrap();
    if ta.less(tb) {
        (a, b) = (b, a);
    }
    let cache = AuthCache::new(true);
    let origin = test_auth_origin();
    let add = |key: &netbase::NetworkAnonymizationKey, realm: &str| {
        cache.add(
            &origin,
            AuthTarget::AuthServer,
            realm,
            AuthScheme::AuthSchemeBasic,
            key,
            b"Basic",
            &test_auth_credentials("u", "p"),
            "/",
        )
    };
    let higher = add(&a, "first");
    let lower = add(&b, "first");
    let next = add(&b, "second");
    for (i, want) in [&lower, &next, &higher].into_iter().enumerate() {
        assert!(
            Rc::ptr_eq(&cache.entries.borrow().0[i].entry, want),
            "same-origin server entries not ordered by network key and insertion order"
        );
    }
    higher.last_use_time_ticks.set(base::TimeTicks::default());
    lower.last_use_time_ticks.set(base::TimeTicks::default());
    for i in 3..=MAX_NUM_REALM_ENTRIES {
        add(&a, &i.to_string());
    }
    let lookup_first = |key: &netbase::NetworkAnonymizationKey| {
        cache.lookup(
            &origin,
            AuthTarget::AuthServer,
            "first",
            AuthScheme::AuthSchemeBasic,
            key,
        )
    };
    assert!(
        lookup_first(&b).is_none() && is_entry(lookup_first(&a), &higher),
        "wrong entry evicted when both network keys were equally old"
    );
    // The proxy target never keys its entries by the network partition.
    assert!(
        EntryMapKey::new(&origin, AuthTarget::AuthProxy, &a, true)
            == EntryMapKey::new(&origin, AuthTarget::AuthProxy, &b, true),
        "proxy entries must use the same key across partitions"
    );
}

#[test]
fn test_auth_cache_tick_and_wall_clocks() {
    let mut cache = AuthCache::new(false);
    let seconds = |s: i64| s * 1_000_000;
    let start = base::Time::from_unix_microseconds(seconds(1000));
    let tick = Rc::new(Cell::new(base::TimeTicks::from_microseconds(seconds(3))));
    let wall = Rc::new(Cell::new(start));
    cache.tick_clock = Box::new({
        let tick = tick.clone();
        move || tick.get()
    });
    cache.clock = Box::new({
        let wall = wall.clone();
        move || wall.get()
    });
    let advance = || tick.set(tick.get() + base::TimeDelta::from_microseconds(1));
    let key = netbase::NetworkAnonymizationKey::default();
    let origin = test_auth_origin();
    let add = |realm: &str| {
        cache.add(
            &origin,
            AuthTarget::AuthProxy,
            realm,
            AuthScheme::AuthSchemeBasic,
            &key,
            b"Basic",
            &test_auth_credentials(realm, ""),
            "/",
        )
    };
    let lookup = |realm: &str| {
        cache.lookup(
            &origin,
            AuthTarget::AuthProxy,
            realm,
            AuthScheme::AuthSchemeBasic,
            &key,
        )
    };
    let entry = add("old");
    assert!(
        entry.creation_time == wall.get()
            && entry.creation_time_ticks == tick.get()
            && entry.last_use_time_ticks.get() == tick.get(),
        "unexpected entry times: {entry:?}"
    );
    advance();
    add("evict");
    advance();
    wall.set(base::Time::from_unix_microseconds(
        wall.get().unix_microseconds() - seconds(3600),
    ));
    assert!(
        is_entry(lookup("old"), &entry)
            && entry.last_use_time_ticks.get() == tick.get()
            && entry.creation_time == start,
        "a lookup must only update the monotonic last-use time"
    );
    for i in 2..=MAX_NUM_REALM_ENTRIES {
        advance();
        add(&i.to_string());
    }
    assert!(
        is_entry(lookup("old"), &entry) && lookup("evict").is_none(),
        "wall-clock adjustment affected eviction order"
    );
}
