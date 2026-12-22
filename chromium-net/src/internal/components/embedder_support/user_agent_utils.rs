// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of components/embedder_support/user_agent_utils.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

//! Builds user agent and client hint values for preamble requests.

use super::*;
use crate::internal::base;
use crate::internal::base::version_info;
use crate::internal::net::http;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserAgentBrandVersionType {
    MajorVersion,
    FullVersion,
}

pub(super) const DESKTOP_FORM_FACTOR: &str = "Desktop";
pub(super) const MOBILE_FORM_FACTOR: &str = "Mobile";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct UserAgentBrandVersion {
    pub(super) brand: String,
    pub(super) version: String,
}

impl UserAgentBrandVersion {
    pub(super) fn new(
        brand: impl Into<String>,
        version: impl Into<String>,
    ) -> UserAgentBrandVersion {
        UserAgentBrandVersion {
            brand: brand.into(),
            version: version.into(),
        }
    }
}

pub(super) type UserAgentBrandList = Vec<UserAgentBrandVersion>;

#[derive(Clone, Debug, Default)]
pub struct UserAgentMetadata {
    pub(super) brand_version_list: UserAgentBrandList,
    pub(super) brand_full_version_list: UserAgentBrandList,
    pub(super) full_version: String,
    pub platform: String,
    pub(super) platform_version: String,
    pub(super) architecture: String,
    pub(super) model: String,
    pub mobile: bool,
    pub(super) bitness: String,
    pub(super) wow64: bool,
    pub(super) form_factors: Vec<String>,
}

/// Returns "" when a brand or version cannot be a structured header string.
pub(super) fn serialize_brand_version_list(
    ua_brand_version_list: &[UserAgentBrandVersion],
) -> String {
    let mut brand_version_header = http::List::new();
    for brand_version in ua_brand_version_list {
        if brand_version.version.is_empty() {
            brand_version_header.push(http::new_item_member(
                brand_version.brand.as_str(),
                http::Parameters::new(),
            ));
        } else {
            brand_version_header.push(http::new_item_member(
                brand_version.brand.as_str(),
                vec![http::Parameter::new("v", brand_version.version.as_str())],
            ));
        }
    }
    let value = http::serialize_list(&brand_version_header).unwrap_or_default();
    String::from_utf8(value).expect("a serialized list is ASCII")
}

impl UserAgentMetadata {
    pub fn serialize_brand_full_version_list(&self) -> String {
        serialize_brand_version_list(&self.brand_full_version_list)
    }

    pub fn serialize_brand_major_version_list(&self) -> String {
        serialize_brand_version_list(&self.brand_version_list)
    }
}

fn get_user_agent_brand_list(
    major: &str,
    full: &str,
    output_version_type: UserAgentBrandVersionType,
    additional_brand_version: Option<&UserAgentBrandVersion>,
) -> UserAgentBrandList {
    let (major_version_number, ok) = base::string_to_int(major.as_bytes());
    if !ok {
        panic!("invalid major version");
    }
    let brand = version_info::get_product_name();
    let mut brand_version = major;
    if output_version_type == UserAgentBrandVersionType::FullVersion {
        brand_version = full;
    }
    generate_brand_version_list(
        major_version_number,
        Some(brand),
        brand_version,
        output_version_type,
        additional_brand_version,
    )
}

fn get_user_agent_brand_major_version_list_internal(
    additional_brand_version: Option<&UserAgentBrandVersion>,
) -> UserAgentBrandList {
    get_user_agent_brand_list(
        &version_info::get_major_version_number(),
        version_info::get_version_number(),
        UserAgentBrandVersionType::MajorVersion,
        additional_brand_version,
    )
}

fn get_user_agent_brand_full_version_list_internal(
    additional_brand_version: Option<&UserAgentBrandVersion>,
) -> UserAgentBrandList {
    get_user_agent_brand_list(
        &version_info::get_major_version_number(),
        version_info::get_version_number(),
        UserAgentBrandVersionType::FullVersion,
        additional_brand_version,
    )
}

// No headless, mobile or User-Agent command line switches in this client.
fn get_user_agent_internal() -> String {
    let product = get_product_and_version();
    build_unified_platform_user_agent_from_product(&product)
}

/// The position of each brand in the shuffled list.
pub(super) fn get_random_order(seed: i32, size: usize) -> Vec<usize> {
    if !(2..=4).contains(&size) {
        panic!("invalid brand list size");
    }
    let seed = usize::try_from(seed).expect("invalid brand seed");
    if size == 2 {
        return vec![seed % size, (seed + 1) % size];
    }
    if size == 3 {
        const ORDERS: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        return ORDERS[seed % ORDERS.len()].to_vec();
    }
    #[rustfmt::skip]
    const ORDERS: [[usize; 4]; 24] = [
        [0, 1, 2, 3], [0, 1, 3, 2], [0, 2, 1, 3], [0, 2, 3, 1], [0, 3, 1, 2], [0, 3, 2, 1],
        [1, 0, 2, 3], [1, 0, 3, 2], [1, 2, 0, 3], [1, 2, 3, 0], [1, 3, 0, 2], [1, 3, 2, 0],
        [2, 0, 1, 3], [2, 0, 3, 1], [2, 1, 0, 3], [2, 1, 3, 0], [2, 3, 0, 1], [2, 3, 1, 0],
        [3, 0, 1, 2], [3, 0, 2, 1], [3, 1, 0, 2], [3, 1, 2, 0], [3, 2, 0, 1], [3, 2, 1, 0],
    ];
    ORDERS[seed % ORDERS.len()].to_vec()
}

pub(super) fn shuffle_brand_list(
    brand_version_list: UserAgentBrandList,
    seed: i32,
) -> UserAgentBrandList {
    let order = get_random_order(seed, brand_version_list.len());
    if brand_version_list.len() != order.len() {
        panic!("invalid brand order");
    }
    let mut shuffled_brand_version_list =
        vec![UserAgentBrandVersion::default(); brand_version_list.len()];
    for (i, brand_version) in brand_version_list.into_iter().enumerate() {
        shuffled_brand_version_list[order[i]] = brand_version;
    }
    shuffled_brand_version_list
}

// BUILDFLAG(IS_LINUX) in the official reference build, on every host.
fn get_unified_platform() -> &'static str {
    "X11; Linux x86_64"
}

fn build_cpu_info() -> String {
    let machine = uname_machine();
    if machine == "x86_64" && cfg!(target_pointer_width = "32") {
        return "i686 (x86_64)".to_string();
    }
    machine
}

// The empty string if the machine name is of no known family.
fn get_posix_cpu_architecture() -> &'static str {
    let cpu_info = build_cpu_info();
    if cpu_info.starts_with("arm") || cpu_info.starts_with("aarch") {
        return "arm";
    }
    if (cpu_info.starts_with('i') && cpu_info.len() >= 4 && &cpu_info.as_bytes()[2..4] == b"86")
        || cpu_info.starts_with("x86")
    {
        return "x86";
    }
    ""
}

fn get_product_and_version() -> String {
    version_info::get_product_name_and_version_for_reduced_user_agent()
}

/// Returns the user agent string of the client.
pub fn get_user_agent() -> String {
    get_user_agent_internal()
}

/// The GREASE brand, Chromium, the browser brand and the additional brand (the
/// last two if present), in an order derived from the seed.
pub(super) fn generate_brand_version_list(
    seed: i32,
    brand: Option<&str>,
    version: &str,
    output_version_type: UserAgentBrandVersionType,
    additional_brand_version: Option<&UserAgentBrandVersion>,
) -> UserAgentBrandList {
    if seed < 0 {
        panic!("invalid brand seed");
    }
    let greasey_bv = get_greased_user_agent_brand_version(seed, output_version_type);
    let chromium_bv = UserAgentBrandVersion::new("Chromium", version);
    let mut brand_version_list = vec![greasey_bv, chromium_bv];
    if let Some(brand) = brand {
        brand_version_list.push(UserAgentBrandVersion::new(brand, version));
    }
    if let Some(additional_brand_version) = additional_brand_version {
        brand_version_list.push(additional_brand_version.clone());
    }
    shuffle_brand_list(brand_version_list, seed)
}

/// Converts a GREASE version, which is either a major version or a full
/// version, to the requested type.
pub(super) fn get_processed_greased_brand_version(
    greasey_brand: &str,
    greasey_version: &str,
    output_version_type: UserAgentBrandVersionType,
) -> UserAgentBrandVersion {
    let version = base::Version::new(greasey_version.as_bytes());
    if !version.is_valid() {
        panic!("invalid greased version");
    }
    let (greasey_major_version, greasey_full_version) = if version.components().len() > 1 {
        (
            base::number_to_string(version.components()[0]),
            greasey_version.to_string(),
        )
    } else {
        (
            greasey_version.to_string(),
            format!("{greasey_version}.0.0.0"),
        )
    };
    let mut output_greasey_bv = UserAgentBrandVersion::new(greasey_brand, greasey_major_version);
    if output_version_type == UserAgentBrandVersionType::FullVersion {
        output_greasey_bv.version = greasey_full_version;
    }
    output_greasey_bv
}

pub(super) fn get_greased_user_agent_brand_version(
    seed: i32,
    output_version_type: UserAgentBrandVersionType,
) -> UserAgentBrandVersion {
    const GREASEY_CHARS: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
    const GREASED_VERSIONS: [&str; 3] = ["8", "99", "24"];
    let seed = usize::try_from(seed).expect("invalid brand seed");
    let greasey_brand = [
        "Not",
        GREASEY_CHARS[seed % GREASEY_CHARS.len()],
        "A",
        GREASEY_CHARS[(seed + 1) % GREASEY_CHARS.len()],
        "Brand",
    ]
    .concat();
    let greasey_version = GREASED_VERSIONS[seed % GREASED_VERSIONS.len()];
    get_processed_greased_brand_version(&greasey_brand, greasey_version, output_version_type)
}

fn get_mobile_bit_for_ua_metadata() -> bool {
    false
}

fn get_platform_version() -> String {
    String::new()
}

fn get_platform_for_ua_metadata() -> &'static str {
    version_info::get_os_type()
}

/// If `only_low_entropy_ch` is true, only the low entropy fields are set.
pub fn get_user_agent_metadata(only_low_entropy_ch: bool) -> UserAgentMetadata {
    let mut metadata = UserAgentMetadata {
        brand_version_list: get_user_agent_brand_major_version_list_internal(None),
        mobile: get_mobile_bit_for_ua_metadata(),
        platform: get_platform_for_ua_metadata().to_string(),
        ..Default::default()
    };

    if only_low_entropy_ch {
        return metadata;
    }

    metadata.brand_full_version_list = get_user_agent_brand_full_version_list_internal(None);
    metadata.full_version = version_info::get_version_number().to_string();
    metadata.architecture = get_cpu_architecture().to_string();
    metadata.model = build_model_info();
    metadata.form_factors = get_form_factors_client_hint(&metadata, metadata.mobile);
    metadata.bitness = get_cpu_bitness().to_string();
    metadata.wow64 = is_wow64();
    metadata.platform_version = get_platform_version();
    metadata
}

fn get_form_factors_client_hint(_: &UserAgentMetadata, is_mobile: bool) -> Vec<String> {
    if is_mobile {
        return vec![MOBILE_FORM_FACTOR.to_string()];
    }
    vec![DESKTOP_FORM_FACTOR.to_string()]
}

fn get_cpu_architecture() -> &'static str {
    get_posix_cpu_architecture()
}

fn get_cpu_bitness() -> &'static str {
    if build_cpu_info().contains("64") {
        return "64";
    }
    "32"
}

fn build_unified_platform_user_agent_from_product(product: &str) -> String {
    build_user_agent_from_os_and_product(get_unified_platform(), product)
}

fn build_model_info() -> String {
    String::new()
}

pub(super) fn build_user_agent_from_os_and_product(os_info: &str, product: &str) -> String {
    format!(
        "Mozilla/5.0 ({os_info}) AppleWebKit/537.36 (KHTML, like Gecko) {product} Safari/537.36"
    )
}

fn is_wow64() -> bool {
    false
}
