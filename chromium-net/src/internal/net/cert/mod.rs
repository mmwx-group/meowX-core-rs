// 本目录对应 naiveproxy-go 的 internal/net/cert（见 PORTING_CERT.md）。

//! Applies Chromium certificate and trust policies to the proxy endpoint.

macro_rules! modules {
    ($($name:ident)*) => {
        $(
            mod $name;
            #[allow(unused_imports)]
            pub use $name::*;
        )*
    };
}

modules!(
    asn1_util
    caching_cert_verifier
    cert_status_flags
    cert_status_flags_list
    cert_verifier
    cert_verify_proc
    cert_verify_proc_builtin
    cert_verify_proc_trust_store
    cert_verify_result
    chrome_root_store_data
    coalescing_cert_verifier
    crl_set
    ct_policy_enforcer
    ev_root_ca_metadata
    evp
    expiring_cache
    multi_threaded_cert_verifier
    revocation_checker
    system_trust_store
    trust_store_chrome
    x509_cert_types
    x509_certificate
    x509_util
);

#[cfg(test)]
mod caching_cert_verifier_test;
#[cfg(test)]
mod cert_status_flags_test;
#[cfg(test)]
mod cert_verify_proc_test;
#[cfg(test)]
mod certificate_list_test;
#[cfg(test)]
mod coalescing_cert_verifier_test;
#[cfg(test)]
mod evp_test;
#[cfg(test)]
mod revocation_checker_test;
#[cfg(test)]
mod rustls_comparison_test;
#[cfg(test)]
mod trust_store_chrome_test;
#[cfg(test)]
mod x509_cert_types_test;
