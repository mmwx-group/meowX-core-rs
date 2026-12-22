// Rust translation of internal/boringssl/ssl/ssl_cipher_test.go (naiveproxy-go e610e492).

use super::*;

impl CipherPreferenceList {
    pub(super) fn ids(&self) -> Vec<u16> {
        self.ciphers.iter().map(|cipher| cipher.id).collect()
    }
}

pub(super) fn client_cipher_ids(has_aes: bool, require_ecdhe: bool) -> Vec<u16> {
    let mut rule = "ALL:!aPSK:!ECDSA+SHA1:!3DES".to_string();
    if require_ecdhe {
        rule += ":!kRSA";
    }
    let (mut legacy, mut tls13) = (CipherPreferenceList::default(), CipherPreferenceList::default());
    create_cipher_list(&mut legacy, &rule, has_aes, true).expect("invalid cipher list");
    assert!(create_default_tls13_cipher_list(&mut tls13, has_aes), "invalid cipher list");
    [tls13.ids(), legacy.ids()].concat()
}

#[test]
fn test_cipher_rule_string() {
    #[rustfmt::skip]
    let cases: [(&str, Option<&[u16]>); 13] = [
        ("ALL:!aPSK:!ECDSA+SHA1:!3DES", Some(&[
            0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035])),
        ("DEFAULT:!aPSK:!ECDSA+SHA1:!3DES:!kRSA", Some(&[
            0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014])),
        ("ECDHE+AESGCM:+AES128", Some(&[0xc02c, 0xc030, 0xc02b, 0xc02f])),
        ("ECDHE+AESGCM:-AES256:AES256+ECDSA", Some(&[0xc02b, 0xc02f, 0xc02c, 0xc00a])),
        ("ECDHE+AESGCM:!AES256:AES256+ECDSA", Some(&[0xc02b, 0xc02f])),
        ("AES128-SHA:3DES:TLS_RSA_WITH_AES_256_CBC_SHA:@STRENGTH", Some(&[0x0035, 0x002f, 0x000a])),
        ("AES128-SHA:AES128-SHA", Some(&[0x002f])),
        ("ALL:UNKNOWN", None),
        ("ALL:AES128+", None),
        ("ALL,!aPSK", None),
        ("ALL:!ALL", None),
        ("[AES128-SHA|AES256-SHA", None),
        ("[AES128-SHA|AES256-SHA]:!kRSA", None),
    ];
    for (rules, want) in cases {
        let mut got = CipherPreferenceList::default();
        let ok = create_cipher_list(&mut got, rules, true, true).is_ok();
        assert_eq!(ok, want.is_some(), "{rules:?}: {:04x?}", got.ids());
        if let Some(want) = want {
            assert_eq!(got.ids(), want, "{rules:?}");
        }
    }
    let mut grouped = CipherPreferenceList::default();
    let rules = "[AES128-SHA|AES256-SHA]:ECDHE-RSA-AES128-GCM-SHA256";
    assert_eq!(create_cipher_list(&mut grouped, rules, true, true), Ok(()));
    assert_eq!(grouped.in_group_flags, [true, false, false]);
    let mut permissive = CipherPreferenceList::default();
    let rules = "UNKNOWN, AES128-SHA;AES256-SHA";
    assert_eq!(create_cipher_list(&mut permissive, rules, true, false), Ok(()));
    assert_eq!(permissive.ids(), [0x002f, 0x0035]);
}

#[test]
fn test_cipher_catalog_and_client_order() {
    assert_eq!(CIPHERS.len(), 25, "incomplete cipher catalog");
    for (i, c) in CIPHERS.iter().enumerate() {
        assert!(i == 0 || c.id > CIPHERS[i - 1].id, "invalid catalog at index {i}");
        assert!(get_cipher_by_value(c.id).is_some_and(|got| std::ptr::eq(got, c)), "invalid catalog at index {i}");
    }
    for aes in [false, true] {
        for ecdhe in [false, true] {
            let ids = client_cipher_ids(aes, ecdhe);
            assert_eq!(ids.len(), if ecdhe { 11 } else { 15 }, "unexpected client ciphers {ids:04x?}");
            assert_eq!(ids[0], if aes { 0x1301 } else { 0x1303 }, "AES hardware priority");
            for id in ids {
                let c = get_cipher_by_value(id).unwrap();
                assert!(
                    c.auth != A_PSK
                        && !c.is_deprecated()
                        && !(c.auth == A_ECDSA && c.mac == MAC_SHA1)
                        && !(ecdhe && c.mkey == K_RSA),
                    "disallowed cipher {id:04x}"
                );
            }
        }
    }
}

// Go also checks createCipherList with a nil output, which cannot be expressed here.
#[test]
fn test_cipher_preference_ids_copy_flags() {
    let mut list = CipherPreferenceList::default();
    let mut flags = [true, false];
    assert!(list.init_ids(&[0x1301, 0x1302], &flags), "cannot initialize list");
    flags[0] = false;
    assert!(list.in_group_flags[0] && !flags[0], "preference flags alias input");
}

#[test]
fn test_cipher_rule_reasons() {
    for (rules, want) in [
        ("[+AES128-SHA]", SSL_R_UNEXPECTED_OPERATOR_IN_GROUP),
        ("[AES128-SHA]:!kRSA", SSL_R_MIXED_SPECIAL_OPERATOR_WITH_GROUPS),
        ("ALL:UNKNOWN", SSL_R_INVALID_COMMAND),
        ("[AES128-SHA", SSL_R_INVALID_COMMAND),
        ("@INVALID", SSL_R_INVALID_COMMAND),
        ("ALL:!ALL", SSL_R_NO_CIPHER_MATCH),
    ] {
        let mut list = CipherPreferenceList::default();
        assert_eq!(create_cipher_list(&mut list, "AES128-SHA", true, true), Ok(()));
        assert_eq!(create_cipher_list(&mut list, rules, true, true), Err(want.into()), "rules {rules:?}");
        // Only a well-formed but empty list replaces the previous selection.
        let replaced = list.ciphers.is_empty();
        assert_eq!(replaced, want == SSL_R_NO_CIPHER_MATCH, "rules {rules:?}: retained {:x?}", list.ids());
    }
}
