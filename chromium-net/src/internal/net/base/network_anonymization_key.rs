// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/network_anonymization_key.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::base;
use crate::internal::url;
use std::sync::Arc;

/// The proxy only creates same-site transient keys in the general partition.
/// Each new opaque site has its own nonce. Copies of a key share the site.
///
/// Go holds a `*url.OriginNonce`, so two keys are equal when they share the
/// site (pointer identity) and the default value is the empty key. The
/// comparison and hash below keep that: they do not materialize the nonce.
/// The site is shared with `Arc` because the nonce may be read from the
/// preamble getter and from its connections.
#[derive(Clone, Default)]
pub struct NetworkAnonymizationKey {
    top_frame_site: Option<Arc<url::OriginNonce>>,
}

pub fn create_transient() -> NetworkAnonymizationKey {
    let site_with_opaque_origin = Arc::new(url::OriginNonce::default());
    NetworkAnonymizationKey {
        top_frame_site: Some(site_with_opaque_origin),
    }
}

impl NetworkAnonymizationKey {
    /// Token supplies the ordering key for ClientSocketPool::GroupId. An empty
    /// NetworkAnonymizationKey has no site.
    pub fn token(&self) -> Result<base::Token, &std::io::Error> {
        match &self.top_frame_site {
            None => Ok(base::Token::default()),
            Some(top_frame_site) => top_frame_site.token(),
        }
    }
}

impl PartialEq for NetworkAnonymizationKey {
    fn eq(&self, other: &Self) -> bool {
        match (&self.top_frame_site, &other.top_frame_site) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for NetworkAnonymizationKey {}

impl std::hash::Hash for NetworkAnonymizationKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.top_frame_site.as_ref().map(Arc::as_ptr).hash(state);
    }
}

impl std::fmt::Debug for NetworkAnonymizationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkAnonymizationKey")
            .field(
                "top_frame_site",
                &self.top_frame_site.as_ref().map(Arc::as_ptr),
            )
            .finish()
    }
}
