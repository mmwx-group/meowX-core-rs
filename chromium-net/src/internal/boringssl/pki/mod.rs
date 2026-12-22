// 本目录对应 naiveproxy-go 的 internal/boringssl/pki（见 PORTING_CERT.md）。
// p_pki_parse：不验签的部分；p_pki：再加上验签、路径校验与构建、OCSP 校验、MTC。

pub mod der;

macro_rules! modules {
    ($feature:literal: $($name:ident)*) => {
        $(
            #[cfg(feature = $feature)]
            mod $name;
            #[cfg(feature = $feature)]
            #[allow(unused_imports)]
            pub use $name::*;
        )*
    };
}

modules!("p_pki_parse":
    cert_error_params
    cert_errors
    cert_issuer_source
    cert_issuer_source_static
    certificate_policies
    common_cert_errors
    constants
    extended_key_usage
    general_names
    ip_util
    merkle_tree
    name_constraints
    ocsp
    parse_certificate
    parse_name
    parsed_certificate
    pem
    revocation_util
    signature_algorithm
    string_util
    trust_store
    trust_store_collection
    trust_store_in_memory
    verify_name_match
);

modules!("p_pki":
    ocsp_verify
    path_builder
    path_iter
    path_verifier
    simple_path_builder_delegate
    valid_policy_graph
    verify_certificate_chain
    verify_mtc
    verify_signed_data
);

#[cfg(all(test, feature = "p_pki"))]
mod chain_test;
#[cfg(all(test, feature = "p_pki"))]
mod digest_reference_test;
#[cfg(all(test, feature = "p_pki"))]
mod fixtures_test;
#[cfg(all(test, feature = "p_pki"))]
mod ocsp_test;
#[cfg(all(test, feature = "p_pki"))]
mod public_key_test;
#[cfg(all(test, feature = "p_pki"))]
mod reference_test;
#[cfg(all(test, feature = "p_pki"))]
mod verify_certificate_chain_test;
#[cfg(all(test, feature = "p_pki"))]
mod verify_signed_data_test;
