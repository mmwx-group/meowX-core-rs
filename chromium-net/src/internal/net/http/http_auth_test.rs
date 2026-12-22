// Rust translation of naiveproxy-go e610e492 internal/net/http/http_auth_test.go.

use std::any::Any;
use std::collections::BTreeSet;
use std::rc::Rc;

use super::http_auth_cache_test::{
    connect_request, handle_proxy_auth_challenge, response_info, test_auth_cache,
    test_auth_controller, test_auth_credentials, test_auth_origin,
};
use super::*;
use crate::internal::net::base;
use crate::internal::testutil;

/// Go: `handler.(*T)`.
fn as_handler<T: AuthHandler>(handler: &Rc<dyn AuthHandler>) -> Option<&T> {
    let handler: &dyn Any = &**handler;
    handler.downcast_ref::<T>()
}

fn choose(headers: &ResponseHeaders) -> Option<Rc<dyn AuthHandler>> {
    choose_best_challenge(
        &create_default_auth_handler_factory(),
        headers,
        &base::NetworkAnonymizationKey::default(),
        AuthTarget::AuthProxy,
        &test_auth_origin(),
        &BTreeSet::new(),
    )
}

fn create(
    factory: &dyn AuthHandlerFactory,
    challenge: &[u8],
) -> Result<Rc<dyn AuthHandler>, base::NetError> {
    create_auth_handler_from_string(
        factory,
        challenge,
        AuthTarget::AuthProxy,
        &base::NetworkAnonymizationKey::default(),
        &test_auth_origin(),
    )
}

fn create_preemptive(
    factory: &dyn AuthHandlerFactory,
    challenge: &[u8],
    digest_nonce_count: i32,
) -> Result<Rc<dyn AuthHandler>, base::NetError> {
    create_preemptive_auth_handler_from_string(
        factory,
        challenge,
        AuthTarget::AuthProxy,
        &base::NetworkAnonymizationKey::default(),
        &test_auth_origin(),
        digest_nonce_count,
    )
}

#[test]
fn test_choose_best_proxy_challenge() {
    let h = try_to_create(
        b"HTTP/1.1 407 Proxy Authentication Required\r\n\
        Proxy-Authenticate: Basic\r\n\
        Proxy-Authenticate: Digest nonce=skip, realm=invalid\r\n\
        Proxy-Authenticate: Digest nonce=first,domain=\"/x /y\",opaque=a,stale=TRUE,algorithm=SHA-256-sess,userhash=True,qop=\"auth-int, AUTH\"\r\n\
        Proxy-Authenticate: Digest nonce=second,algorithm=md5\r\n\
        Proxy-Authenticate: NTLM YQ==\r\n\r\n",
    )
    .unwrap();
    let handler = choose(&h).unwrap();
    let d = as_handler::<AuthHandlerDigest>(&handler).expect("wrong challenge");
    assert!(
        d.nonce == b"first"
            && d.domain == b"/x /y"
            && d.opaque == b"a"
            && d.stale
            && d.algorithm == DigestAlgorithm::AlgorithmSHA256Sess
            && d.userhash
            && d.qop == QualityOfProtection::QopAuth,
        "wrong challenge or properties: {d:?}"
    );
    let h = try_to_create(
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Digest nonce=x\r\nProxy-Authenticate: NTLM\r\n\r\n",
    )
    .unwrap();
    assert!(
        as_handler::<AuthHandlerNTLM>(&choose(&h).unwrap()).is_some(),
        "NTLM should outrank Digest"
    );
    let factory = create_default_auth_handler_factory();
    assert_eq!(
        create_preemptive(&factory, b"NTLM", 2).err(),
        Some(base::ERR_UNSUPPORTED_AUTH_SCHEME),
        "preemptive NTLM"
    );
    assert_eq!(
        create(&factory, b" \t").err(),
        Some(base::ERR_INVALID_RESPONSE),
        "empty challenge"
    );
}

#[test]
fn test_proxy_auth_cache_key_and_credentials() {
    let origin = test_auth_origin();
    let c = test_auth_cache(&origin, "user", "pass");
    let creds = test_auth_credentials("user", "pass");
    let key = base::NetworkAnonymizationKey::default();
    let proxy = AuthTarget::AuthProxy;
    let basic = AuthScheme::AuthSchemeBasic;
    assert!(
        c.lookup_by_path(&origin, proxy, &key, "/path/sub")
            .is_some()
            && c.lookup_by_path(&origin, proxy, &key, "").is_none()
            && c.lookup(&origin, proxy, "", basic, &key).is_some(),
        "wrong enclosing path"
    );
    assert!(
        !c.remove(
            &origin,
            proxy,
            "",
            AuthScheme::AuthSchemeDigest,
            &key,
            &creds
        ) && !c.remove(&origin, proxy, "other", basic, &key, &creds)
            && !c.remove(
                &origin,
                proxy,
                "",
                basic,
                &key,
                &test_auth_credentials("user", "wrong")
            ),
        "removed mismatched cache entry"
    );
    assert!(
        c.remove(&origin, proxy, "", basic, &key, &creds)
            && !c.remove(&origin, proxy, "", basic, &key, &creds)
            && c.lookup_by_path(&origin, proxy, &key, "/").is_none(),
        "expected a single successful removal"
    );
}

#[tokio::test]
async fn test_concurrent_proxy_auth_rejection() {
    // Concurrent transports deliver their 407 responses to one client queue.
    // In Go they are goroutines. Here each transport is a local task.
    testutil::on_sequence(|runner| async move {
        let c = test_auth_cache(&test_auth_origin(), "user", "pass");
        let mut controllers = Vec::new();
        for _ in 0..16 {
            let a = test_auth_controller(&c);
            let err = a.maybe_generate_auth_token(&connect_request());
            assert!(err == base::OK && a.have_auth(), "preemptive Basic: {err}");
            controllers.push(a);
        }
        let mut transports = Vec::new();
        for a in controllers {
            let runner = runner.clone();
            transports.push(tokio::task::spawn_local(async move {
                let mut response = response_info(b"HTTP/1.1 407 Auth\nProxy-Authenticate: Basic realm=\"unsupported\"\nProxy-Authenticate: Basic\n\n");
                let (tx, rx) = tokio::sync::oneshot::channel();
                runner.post_task(Box::new(move || {
                    let err = handle_proxy_auth_challenge(&a, &mut response);
                    let _ = tx.send((err, a.have_auth()));
                }));
                assert_eq!(
                    rx.await.unwrap(),
                    (base::ERR_PROXY_AUTH_REQUESTED, false),
                    "unexpected challenge result"
                );
            }));
        }
        for transport in transports {
            transport.await.unwrap();
        }
        assert!(
            c.lookup_by_path(
                &test_auth_origin(),
                AuthTarget::AuthProxy,
                &base::NetworkAnonymizationKey::default(),
                "/"
            )
            .is_none(),
            "rejected credentials still cached"
        );
    })
    .await;
}

#[test]
fn test_proxy_auth_realm_conversion() {
    let mut output = "unchanged".to_string();
    assert!(
        !base::convert_to_utf8_and_normalize(b"realm", base::CHARSET_LATIN1, &mut output)
            && output == "unchanged",
        "unexpected charset conversion result {output:?}"
    );
    let cases: [(&[u8], bool); 7] = [
        (b"Basic", true),
        (b"Basic x=1", true),
        (b"Basic realm=\"\"", false),
        (b"Basic Realm=demo", false),
        (b"Basic realm=\"\xe9\"", false),
        (b"Digest nonce=x", true),
        (b"Digest nonce=x,realm=demo", false),
    ];
    for (challenge, valid) in cases {
        let name = String::from_utf8_lossy(challenge);
        let tokenizer = tokenize_challenge(challenge);
        let mut realm = "old".to_string();
        let ok = parse_realm(&tokenizer, &mut realm);
        assert!(
            ok == valid && realm.is_empty(),
            "ParseRealm({name:?}) = {ok}, {realm:?}"
        );
        let h = create(&create_default_auth_handler_factory(), challenge);
        if valid {
            assert_eq!(h.ok().unwrap().realm(), "", "handler for {name:?}");
        } else {
            assert_eq!(
                h.err(),
                Some(base::ERR_INVALID_RESPONSE),
                "handler for {name:?}"
            );
        }
    }
    // Exercise the comparison separately from the fixed charset converter.
    let h = AuthHandlerBasic {
        auth_handler_base: AuthHandlerBase {
            scheme: AuthScheme::AuthSchemeBasic,
            realm_value: "previous".to_string(),
            ..Default::default()
        },
    };
    assert_eq!(
        h.handle_another_challenge_impl(&tokenize_challenge(b"Basic")),
        AuthorizationResult::AuthorizationResultDifferentRealm
    );
}

#[test]
fn test_proxy_auth_challenge_info() {
    let cases: [(AuthScheme, &str, &[u8]); 2] = [
        (AuthScheme::AuthSchemeMax, "ntlm", b"nTlM"),
        (AuthScheme::AuthSchemeNTLM, "digest", b"Digest nonce=abc"),
    ];
    for (disabled, scheme, challenge) in cases {
        let a = test_auth_controller(&Rc::new(AuthCache::new(false)));
        if disabled != AuthScheme::AuthSchemeMax {
            a.disable_auth_scheme(disabled);
        }
        let mut response = response_info(b"HTTP/1.1 407 Auth\nProxy-Authenticate: Basic\nProxy-Authenticate: Digest nonce=abc\nProxy-Authenticate: nTlM\n\n");
        assert_eq!(
            handle_proxy_auth_challenge(&a, &mut response),
            base::ERR_PROXY_AUTH_REQUESTED
        );
        let want = base::AuthChallengeInfo {
            is_proxy: true,
            challenger: test_auth_origin(),
            scheme: scheme.to_string(),
            path: "/".to_string(),
            challenge: challenge.to_vec(),
            ..Default::default()
        };
        assert_eq!(response.auth_challenge, Some(want), "moved challenge");
        assert!(a.auth_info.borrow().is_none());
    }
}

#[test]
fn test_proxy_auth_token_results() {
    for (result, disabled) in [
        (base::ERR_INVALID_AUTH_CREDENTIALS, false),
        (base::ERR_INVALID_HANDLE, false),
        (base::ERR_MISSING_AUTH_CREDENTIALS, false),
        (base::ERR_UNSUPPORTED_AUTH_SCHEME, true),
        (base::ERR_UNEXPECTED_SECURITY_LIBRARY_STATUS, true),
        (base::ERR_UNDOCUMENTED_SECURITY_LIBRARY_STATUS, true),
        (base::ERR_MISCONFIGURED_AUTH_ENVIRONMENT, true),
    ] {
        let c = test_auth_cache(&test_auth_origin(), "u", "p");
        let a = test_auth_controller(&c);
        let err = a.maybe_generate_auth_token(&connect_request());
        assert!(
            err == base::OK && !a.auth_token.borrow().is_empty(),
            "{err}"
        );
        let err = a.handle_generate_token_result(result);
        assert!(
            err == base::OK
                && a.auth_token.borrow().is_empty()
                && a.handler.borrow().is_none()
                && a.identity.borrow().invalid
                && a.disabled_schemes
                    .borrow()
                    .contains(&AuthScheme::AuthSchemeBasic)
                    == disabled,
            "bad handler state for {result}"
        );
        let still_cached = !c.entries.borrow().0.is_empty();
        assert_eq!(still_cached, disabled, "{result} cache present");
    }
}

#[test]
fn test_proxy_auth_handler_registry() {
    let mut r = create_default_auth_handler_factory();
    let other = create_default_auth_handler_factory();
    let cases: [(&[u8], AuthScheme); 3] = [
        (b"bAsIc", AuthScheme::AuthSchemeBasic),
        (b"DIGEST nonce=ok", AuthScheme::AuthSchemeDigest),
        (b"nTLm", AuthScheme::AuthSchemeNTLM),
    ];
    for (challenge, scheme) in cases {
        let h = create(&r, challenge).ok().unwrap();
        assert_eq!(h.auth_scheme(), scheme);
    }
    // IsSchemeAllowed compares the already lowercased token. The
    // registry itself normalizes keys independently.
    assert!(
        !r.is_scheme_allowed(b"Basic")
            && r.is_scheme_allowed(b"basic")
            && r.get_scheme_factory(b"BASIC").is_some(),
        "incorrect case handling in the registry"
    );
    r.register_scheme_factory("BASIC", None);
    assert_eq!(
        create(&r, b"Basic").err(),
        Some(base::ERR_UNSUPPORTED_AUTH_SCHEME),
        "unregistered basic handler"
    );
    assert!(
        create(&other, b"Basic").is_ok(),
        "registry of a separate request context changed"
    );
    r.register_scheme_factory("Basic", Some(Rc::new(AuthHandlerBasicFactory)));
    assert!(create(&r, b"bASIC").is_ok(), "re-registered basic handler");
    r.register_scheme_factory("mock", Some(Rc::new(AuthHandlerBasicFactory)));
    assert_eq!(
        create(&r, b"Mock").err(),
        Some(base::ERR_UNSUPPORTED_AUTH_SCHEME),
        "unlisted scheme dispatched"
    );
    let preemptive = create_preemptive(&r, b"Digest nonce=test", 23)
        .ok()
        .unwrap();
    assert_eq!(
        as_handler::<AuthHandlerDigest>(&preemptive)
            .unwrap()
            .nonce_count,
        23,
        "Digest nonce count lost"
    );
}
