// Rust translation of naiveproxy-go e610e492 internal/components/embedder_support/user_agent_utils_test.go.

use sha2::{Digest, Sha256};

use super::*;

#[test]
fn test_user_agent() {
    assert_eq!(
        get_user_agent(),
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
    );
    let m = get_user_agent_metadata(false);
    assert_eq!(
        m.serialize_brand_major_version_list(),
        r#""Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99""#
    );
    assert!(!m.mobile);
    assert_eq!(m.platform, "Linux");
}

#[test]
fn test_serialize_brand_version_list() {
    const BRAND: &str = "A\\B\"C";
    assert_eq!(
        serialize_brand_version_list(&[
            UserAgentBrandVersion::new(BRAND, ""),
            UserAgentBrandVersion::new("Chromium", "154"),
        ]),
        r#""A\\B\"C", "Chromium";v="154""#
    );
    assert_eq!(
        serialize_brand_version_list(&[UserAgentBrandVersion::new("bad\nname", "1")]),
        ""
    );
    for seed in 0..2 {
        let l = generate_brand_version_list(
            seed,
            None,
            "154",
            UserAgentBrandVersionType::MajorVersion,
            None,
        );
        assert_eq!(l.len(), 2);
        assert_eq!(l[(seed as usize + 1) % 2].brand, "Chromium", "{l:?}");
    }
}

// Go compares these lists with a C++ program named by NAIVE_CLIENT_REFERENCE
// and skips the test without it. The digest here is that of the Go baseline's
// lists, each with the length prefix of testutil/peer.
#[test]
fn test_reference_brand_lists() {
    let mut hash = Sha256::new();
    for seed in 1..=512 {
        let m = UserAgentMetadata {
            brand_version_list: generate_brand_version_list(
                seed,
                Some("Google Chrome"),
                &seed.to_string(),
                UserAgentBrandVersionType::MajorVersion,
                None,
            ),
            ..Default::default()
        };
        let list = m.serialize_brand_major_version_list();
        hash.update((list.len() as u32).to_le_bytes());
        hash.update(list);
    }
    let sum: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        sum,
        "d995fcd4b0937b607edf8e5a097748d4b927d8d260b259a3ba05566ed0d75abf"
    );
}

#[test]
fn test_metadata_entropy() {
    let (low, all) = (
        get_user_agent_metadata(true),
        get_user_agent_metadata(false),
    );
    assert_eq!(
        low.serialize_brand_major_version_list(),
        all.serialize_brand_major_version_list()
    );
    assert_eq!(low.platform, all.platform);
    assert_eq!(low.mobile, all.mobile);

    assert_eq!(low.serialize_brand_full_version_list(), "");
    assert_eq!(low.full_version, "");
    assert_eq!(low.architecture, "");
    assert_eq!(low.bitness, "");
    assert!(low.form_factors.is_empty());

    assert_eq!(all.full_version, "154.0.8037.49");
    assert_eq!(all.platform_version, "");
    assert_eq!(all.model, "");
    assert!(!all.wow64);
    assert_eq!(all.form_factors, ["Desktop"]);
    assert_eq!(
        all.serialize_brand_full_version_list(),
        r#""Chromium";v="154.0.8037.49", "Google Chrome";v="154.0.8037.49", "Not A(Brand";v="99.0.0.0""#
    );
}

#[test]
fn test_additional_brand_and_greased_version() {
    let extra = UserAgentBrandVersion::new("Test Browser", "80");
    let l = generate_brand_version_list(
        23,
        Some(""),
        "154.0.8037.49",
        UserAgentBrandVersionType::FullVersion,
        Some(&extra),
    );
    assert_eq!(l.len(), 4);
    assert_eq!(l[0], extra);
    assert_eq!(l[1].brand, "");
    assert_eq!(l[2].brand, "Chromium");
    assert_eq!(l[3].version, "24.0.0.0");
    for (kind, want) in [
        (UserAgentBrandVersionType::MajorVersion, "8"),
        (UserAgentBrandVersionType::FullVersion, "8.1.2.3"),
    ] {
        assert_eq!(
            get_processed_greased_brand_version("test", "8.1.2.3", kind).version,
            want
        );
    }
}
