// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/cert_error_params.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;
use crate::internal::boringssl::pki::der::Input;

pub trait CertErrorParams: Send + Sync {
    fn to_debug_string(&self) -> String;
}

struct CertErrorParams2Der {
    name1: &'static str,
    der1: Vec<u8>,
    name2: Option<&'static str>,
    der2: Vec<u8>,
}

fn append_der(name: &str, data: &[u8]) -> String {
    format!("{}: {}", name, hex_encode(data))
}

impl CertErrorParams for CertErrorParams2Der {
    fn to_debug_string(&self) -> String {
        let mut result = append_der(self.name1, &self.der1);
        if let Some(name2) = self.name2 {
            result.push('\n');
            result.push_str(&append_der(name2, &self.der2));
        }
        result
    }
}

struct CertErrorParams1SizeT {
    name: &'static str,
    value: u64,
}

impl CertErrorParams for CertErrorParams1SizeT {
    fn to_debug_string(&self) -> String {
        format!("{}: {}", self.name, self.value)
    }
}

struct CertErrorParams2SizeT {
    name1: &'static str,
    value1: u64,
    name2: &'static str,
    value2: u64,
}

impl CertErrorParams for CertErrorParams2SizeT {
    fn to_debug_string(&self) -> String {
        format!("{}: {}\n{}: {}", self.name1, self.value1, self.name2, self.value2)
    }
}

pub fn create_cert_error_params1_der(name: &'static str, data: &Input) -> Arc<dyn CertErrorParams> {
    Arc::new(CertErrorParams2Der { name1: name, der1: data.to_vec(), name2: None, der2: Vec::new() })
}

pub fn create_cert_error_params2_der(name1: &'static str, data1: &Input, name2: &'static str, data2: &Input) -> Arc<dyn CertErrorParams> {
    Arc::new(CertErrorParams2Der { name1, der1: data1.to_vec(), name2: Some(name2), der2: data2.to_vec() })
}

pub fn create_cert_error_params1_size_t(name: &'static str, value: u64) -> Arc<dyn CertErrorParams> {
    Arc::new(CertErrorParams1SizeT { name, value })
}

pub fn create_cert_error_params2_size_t(name1: &'static str, v1: u64, name2: &'static str, v2: u64) -> Arc<dyn CertErrorParams> {
    Arc::new(CertErrorParams2SizeT { name1, value1: v1, name2, value2: v2 })
}
