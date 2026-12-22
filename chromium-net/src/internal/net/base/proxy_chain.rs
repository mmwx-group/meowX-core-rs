// Copyright 2023 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/base/proxy_chain.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// ProxyChain has value semantics. The outbound accepts only direct and
/// single-hop chains, so keep the optional list inline. Session keys can
/// compare the entire chain, including the ID of an empty prefix.
///
/// The default value is the invalid chain (C++: `ProxyChain()`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProxyChain {
    proxy_server_list: [ProxyServer; 1],
    length: usize,
    valid: bool,
    ip_protection_chain_id: i32,
}

// Go's zero value: an invalid chain whose ID field is 0.
impl Default for ProxyChain {
    fn default() -> Self {
        ProxyChain {
            proxy_server_list: [ProxyServer::default()],
            length: 0,
            valid: false,
            ip_protection_chain_id: 0,
        }
    }
}

const NOT_IP_PROTECTION_CHAIN_ID: i32 = -1;
const DEFAULT_IP_PROTECTION_CHAIN_ID: i32 = 0;

// Naive's build.sh sets enable_quic_proxy_support=true.
fn should_allow_quic_for_all_chains() -> bool {
    true
}

pub fn direct_proxy_chain() -> ProxyChain {
    ProxyChain::new(Some(&[]))
}

pub fn proxy_chain_for_ip_protection(proxy_server_list: Option<&[ProxyServer]>) -> ProxyChain {
    ProxyChain::new_with_id(proxy_server_list, DEFAULT_IP_PROTECTION_CHAIN_ID)
}

impl ProxyChain {
    /// `None` is Go's nil slice (C++: no list), which gives an invalid chain;
    /// `Some(&[])` is the direct chain.
    pub fn new(proxy_server_list: Option<&[ProxyServer]>) -> ProxyChain {
        ProxyChain::new_with_id(proxy_server_list, NOT_IP_PROTECTION_CHAIN_ID)
    }

    pub fn get_proxy_server(&self, chain_index: usize) -> &ProxyServer {
        &self.proxy_server_list[..self.length][chain_index]
    }

    pub fn prefix(&self, length: usize) -> ProxyChain {
        let chain = ProxyChain::new_with_id(
            Some(&self.proxy_server_list[..self.length][..length]),
            self.ip_protection_chain_id,
        );
        if !chain.is_valid() {
            panic!("invalid proxy chain prefix");
        }
        chain
    }

    pub fn last(&self) -> &ProxyServer {
        self.get_proxy_server(self.length - 1)
    }

    pub fn length(&self) -> usize {
        self.length
    }

    pub fn is_direct(&self) -> bool {
        self.valid && self.length == 0
    }

    pub(super) fn is_single_proxy(&self) -> bool {
        self.valid && self.length == 1
    }

    pub fn is_valid(&self) -> bool {
        self.valid
    }

    pub(super) fn is_for_ip_protection(&self) -> bool {
        self.valid && self.ip_protection_chain_id != NOT_IP_PROTECTION_CHAIN_ID
    }

    fn new_with_id(
        proxy_server_list: Option<&[ProxyServer]>,
        ip_protection_chain_id: i32,
    ) -> ProxyChain {
        let proxy_server_list = match proxy_server_list {
            Some(list) if list.len() <= 1 => list,
            _ => return ProxyChain::default(),
        };
        let mut chain = ProxyChain {
            proxy_server_list: [ProxyServer::default()],
            length: proxy_server_list.len(),
            valid: true,
            ip_protection_chain_id,
        };
        chain.proxy_server_list[..proxy_server_list.len()].clone_from_slice(proxy_server_list);
        if !chain.is_valid_internal() {
            chain = ProxyChain::default();
        }
        chain
    }

    fn is_valid_internal(&self) -> bool {
        if !self.valid {
            return false;
        }
        if self.is_direct() {
            return true;
        }
        let should_allow_quic = self.is_for_ip_protection() || should_allow_quic_for_all_chains();
        if self.is_single_proxy() {
            let mut is_valid = self.proxy_server_list[0].is_valid();
            if self.proxy_server_list[0].is_quic() {
                is_valid = is_valid && should_allow_quic;
            }
            return is_valid;
        }
        // Config supplies exactly one hop and never accepts a proxy chain URI.
        false
    }
}
