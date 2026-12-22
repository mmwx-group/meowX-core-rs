// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/broken_alternative_services.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use crate::internal::base::LRUCache;
use crate::internal::net::base::{HostPortPair, NetworkAnonymizationKey};

// The explicit proxy uses kProtoQUIC. No HTTP origin job marks the
// alternative service broken for a timed interval.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct BrokenAlternativeService {
    pub(super) alternative_service: HostPortPair,
    pub(super) network_anonymization_key: NetworkAnonymizationKey,
}

pub(super) struct BrokenAlternativeServices {
    pub(super) recently_broken_alternative_services: LRUCache<BrokenAlternativeService, i32>,
}

impl BrokenAlternativeServices {
    pub(super) fn new(max_entries: usize) -> BrokenAlternativeServices {
        BrokenAlternativeServices {
            recently_broken_alternative_services: LRUCache::new(max_entries),
        }
    }

    pub(super) fn mark_recently_broken(&mut self, service: BrokenAlternativeService) {
        if self
            .recently_broken_alternative_services
            .get(&service)
            .is_none()
        {
            self.recently_broken_alternative_services.put(service, 1);
        }
    }

    pub(super) fn was_recently_broken(&mut self, service: &BrokenAlternativeService) -> bool {
        self.recently_broken_alternative_services
            .get(service)
            .is_some()
    }

    pub(super) fn confirm(&mut self, service: &BrokenAlternativeService) {
        let it = self.recently_broken_alternative_services.get(service);
        if let Some(it) = it {
            self.recently_broken_alternative_services.erase(it);
        }
    }
}
