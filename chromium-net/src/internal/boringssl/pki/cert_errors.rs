// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/cert_errors.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use std::sync::Arc;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    SeverityHigh,
    SeverityWarning,
}

/// An error identifier. Two identifiers are the same error when their text
/// is equal, as in the Go baseline. (C++ compares the address of the
/// constant; every identifier has a single definition, so the result is the
/// same.)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CertErrorID(pub &'static str);

pub fn cert_error_id_to_debug_string(id: CertErrorID) -> &'static str {
    id.0
}

#[derive(Clone)]
pub struct CertError {
    pub severity: Severity,
    pub id: CertErrorID,
    pub params: Option<Arc<dyn CertErrorParams>>,
}

fn append_lines_with_indentation(mut text: &str, indent: &str, out: &mut String) {
    while !text.is_empty() {
        let line;
        (line, text) = match text.split_once('\n') {
            Some((line, rest)) => (line, rest),
            None => (text, ""),
        };
        out.push_str(indent);
        out.push_str(line);
        out.push('\n');
    }
}

impl CertError {
    pub fn to_debug_string(&self) -> String {
        let mut s = String::new();
        match self.severity {
            Severity::SeverityWarning => s.push_str("WARNING: "),
            Severity::SeverityHigh => s.push_str("ERROR: "),
        }
        s.push_str(cert_error_id_to_debug_string(self.id));
        s.push('\n');
        if let Some(params) = &self.params {
            append_lines_with_indentation(&params.to_debug_string(), "  ", &mut s);
        }
        s
    }
}

#[derive(Clone, Default)]
pub struct CertErrors {
    pub(super) nodes: Vec<CertError>,
}

impl CertErrors {
    pub fn new() -> CertErrors {
        CertErrors::default()
    }

    pub fn add(&mut self, severity: Severity, id: CertErrorID, params: Option<Arc<dyn CertErrorParams>>) {
        self.nodes.push(CertError { severity, id, params });
    }

    /// Go's AddError(id) and AddError(id, params) are one variadic function;
    /// here they are add_error and add_error_with_params.
    pub fn add_error(&mut self, id: CertErrorID) {
        self.add(Severity::SeverityHigh, id, None);
    }

    pub fn add_error_with_params(&mut self, id: CertErrorID, params: Arc<dyn CertErrorParams>) {
        self.add(Severity::SeverityHigh, id, Some(params));
    }

    pub fn add_warning(&mut self, id: CertErrorID) {
        self.add(Severity::SeverityWarning, id, None);
    }

    pub fn add_warning_with_params(&mut self, id: CertErrorID, params: Arc<dyn CertErrorParams>) {
        self.add(Severity::SeverityWarning, id, Some(params));
    }

    pub fn to_debug_string(&self) -> String {
        let mut s = String::new();
        for node in &self.nodes {
            s.push_str(&node.to_debug_string());
        }
        s
    }

    pub fn contains_error_with_severity(&self, id: CertErrorID, severity: Severity) -> bool {
        for node in &self.nodes {
            if node.id == id && node.severity == severity {
                return true;
            }
        }
        false
    }

    pub fn contains_error(&self, id: CertErrorID) -> bool {
        self.contains_error_with_severity(id, Severity::SeverityHigh)
    }

    pub fn contains_any_error_with_severity(&self, severity: Severity) -> bool {
        for node in &self.nodes {
            if node.severity == severity {
                return true;
            }
        }
        false
    }
}

#[derive(Clone, Default)]
pub struct CertPathErrors {
    pub(super) cert_errors: Vec<CertErrors>,
    pub(super) other_errors: CertErrors,
}

impl CertPathErrors {
    pub fn new() -> CertPathErrors {
        CertPathErrors::default()
    }

    pub fn get_errors_for_cert(&mut self, index: usize) -> &mut CertErrors {
        if index >= self.cert_errors.len() {
            self.cert_errors.resize_with(index + 1, CertErrors::default);
        }
        &mut self.cert_errors[index]
    }

    pub fn lookup_errors_for_cert(&self, index: usize) -> Option<&CertErrors> {
        if index >= self.cert_errors.len() {
            return None;
        }
        Some(&self.cert_errors[index])
    }

    pub fn get_other_errors(&mut self) -> &mut CertErrors {
        &mut self.other_errors
    }

    /// Read-only access to GetOtherErrors(), for callers that hold `&self`.
    pub fn other_errors(&self) -> &CertErrors {
        &self.other_errors
    }

    pub fn contains_error(&self, id: CertErrorID) -> bool {
        for errors in &self.cert_errors {
            if errors.contains_error(id) {
                return true;
            }
        }
        self.other_errors.contains_error(id)
    }

    pub fn contains_any_error_with_severity(&self, severity: Severity) -> bool {
        for errors in &self.cert_errors {
            if errors.contains_any_error_with_severity(severity) {
                return true;
            }
        }
        self.other_errors.contains_any_error_with_severity(severity)
    }

    pub fn contains_high_severity_errors(&self) -> bool {
        self.contains_any_error_with_severity(Severity::SeverityHigh)
    }

    /// `depth` receives the index of the certificate holding the error, or
    /// -1 for the errors that belong to no certificate.
    pub fn find_single_high_severity_error(&self, depth: &mut isize) -> Option<CertErrorID> {
        let mut seen = CertErrorID::default();
        let mut found = false;
        let mut i: isize = -1;
        while i < self.cert_errors.len() as isize {
            let errors = if i >= 0 { &self.cert_errors[i as usize] } else { &self.other_errors };
            for node in &errors.nodes {
                if node.severity == Severity::SeverityHigh {
                    if !found {
                        seen = node.id;
                        found = true;
                        *depth = i;
                    } else if seen != node.id {
                        return None;
                    }
                }
            }
            i += 1;
        }
        if found {
            Some(seen)
        } else {
            None
        }
    }

    pub fn to_debug_string(&self, certs: &ParsedCertificateList) -> String {
        let mut result = String::new();
        for i in 0..self.cert_errors.len() {
            let s = self.cert_errors[i].to_debug_string();
            if s.is_empty() {
                continue;
            }
            let mut name = String::new();
            if i < certs.len() {
                let mut subject = RDNSequence::default();
                if parse_name(&certs[i].tbs.subject_tlv, &mut subject) && convert_to_rfc2253(&subject, &mut name) {
                    name = format!(" ({name})");
                }
            }
            result.push_str(&format!("----- Certificate i={i}{name} -----\n"));
            result.push_str(&s);
            result.push('\n');
        }
        let s = self.other_errors.to_debug_string();
        if !s.is_empty() {
            result.push_str("----- Other errors (not certificate specific) -----\n");
            result.push_str(&s);
            result.push('\n');
        }
        result
    }
}
