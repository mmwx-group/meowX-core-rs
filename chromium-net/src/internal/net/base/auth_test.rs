// Rust translation of naiveproxy-go e610e492 internal/net/base/auth_test.go.

use super::*;
use crate::internal::base;
use crate::internal::url;

fn test_auth_credentials_from(user: &str, password: &str) -> AuthCredentials {
    AuthCredentials::new(
        &base::utf8_to_utf16(user.as_bytes()),
        &base::utf8_to_utf16(password.as_bytes()),
    )
}

#[test]
fn test_auth_credentials() {
    let mut c = AuthCredentials::default();
    assert!(
        c.empty() && c.equals(&test_auth_credentials_from("", "")),
        "expected empty credentials"
    );
    for tc in [["名", ""], ["", "%40"], ["a%20", "🔑"]] {
        c.set(
            &base::utf8_to_utf16(tc[0].as_bytes()),
            &base::utf8_to_utf16(tc[1].as_bytes()),
        );
        assert!(
            !c.empty()
                && c.equals(&test_auth_credentials_from(tc[0], tc[1]))
                && base::utf16_to_utf8(c.username()) == tc[0].as_bytes()
                && base::utf16_to_utf8(c.password()) == tc[1].as_bytes(),
            "changed credentials for {tc:?}"
        );
        let user1 = format!("{}1", tc[0]);
        let password1 = format!("{}1", tc[1]);
        assert!(
            !c.equals(&test_auth_credentials_from(&user1, tc[1]))
                && !c.equals(&test_auth_credentials_from(tc[0], &password1)),
            "compared only one field"
        );
    }
}

#[test]
fn test_auth_challenge_info_matches_except_path() {
    let a = AuthChallengeInfo {
        is_proxy: true,
        challenger: url::SchemeHostPort {
            scheme: "https".into(),
            host: "proxy.test".into(),
            port: 443,
        },
        scheme: "basic".to_string(),
        realm: String::new(),
        challenge: b"Basic".to_vec(),
        path: "/one".to_string(),
    };
    let mut b = a.clone();
    b.path = "/two".to_string();
    assert!(a.matches_except_path(&b), "path changed match");
    let changes: [fn(&mut AuthChallengeInfo); 5] = [
        |c| c.is_proxy = false,
        |c| c.challenger.port += 1,
        |c| c.scheme = "digest".to_string(),
        |c| c.realm = "example".to_string(),
        |c| c.challenge = b"basic".to_vec(),
    ];
    for change in changes {
        b = a.clone();
        change(&mut b);
        assert!(!a.matches_except_path(&b), "unexpected match {b:?}");
    }
}
