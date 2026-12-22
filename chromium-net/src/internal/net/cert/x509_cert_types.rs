// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/cert/x509_cert_types.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::boringssl::pki::{self, der::Input};

/// CertPrincipal is the subset of a distinguished name that Chromium exposes
/// on an X509Certificate. PKI name normalization uses separate rules. The
/// strings are UTF-8, unless the name was parsed with AsUTF8Hack.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertPrincipal {
    pub common_name: Vec<u8>,
    pub locality_name: Vec<u8>,
    pub state_or_province_name: Vec<u8>,
    pub country_name: Vec<u8>,
    pub organization_names: Vec<Vec<u8>>,
    pub organization_unit_names: Vec<Vec<u8>>,
}

impl CertPrincipal {
    pub fn parse_distinguished_name(&mut self, name: &Input, handling: pki::PrintableStringHandling) -> bool {
        let mut rdns = pki::RDNSequence::new();
        if !pki::parse_name(name, &mut rdns) {
            return false;
        }
        for rdn in &rdns {
            for a in rdn {
                let single = match a.r#type.as_bytes() {
                    b"\x55\x04\x03" => &mut self.common_name,
                    b"\x55\x04\x07" => &mut self.locality_name,
                    b"\x55\x04\x08" => &mut self.state_or_province_name,
                    b"\x55\x04\x06" => &mut self.country_name,
                    b"\x55\x04\x0a" => {
                        let mut s = Vec::new();
                        if !a.value_as_string_with_unsafe_options(handling, &mut s) {
                            return false;
                        }
                        self.organization_names.push(s);
                        continue;
                    }
                    b"\x55\x04\x0b" => {
                        let mut s = Vec::new();
                        if !a.value_as_string_with_unsafe_options(handling, &mut s) {
                            return false;
                        }
                        self.organization_unit_names.push(s);
                        continue;
                    }
                    _ => continue,
                };
                if single.is_empty() && !a.value_as_string_with_unsafe_options(handling, single) {
                    return false;
                }
            }
        }
        true
    }

    pub fn get_display_name(&self) -> &[u8] {
        if !self.common_name.is_empty() {
            return &self.common_name;
        }
        if let Some(name) = self.organization_names.first() {
            return name;
        }
        if let Some(name) = self.organization_unit_names.first() {
            return name;
        }
        &[]
    }
}
