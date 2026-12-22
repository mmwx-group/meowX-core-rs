// Copyright 2024 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_config.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::collections::{HashMap, HashSet};

use crate::internal::base;
use crate::internal::net::base as netbase;
use crate::internal::net::http;
use crate::internal::url;

/// Options is the typed subset of the input dictionary. Durations are
/// integer seconds. Zero denotes an omitted numeric key.
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub insecure_concurrency: i32,
    pub tunnel_timeout: i32,
    pub idle_timeout: i32,
    pub extra_headers: Vec<u8>,
    pub proxy: String,
}

fn my_proxy_uri_to_proxy_server(uri: &str) -> netbase::ProxyServer {
    if let Some(rest) = uri.strip_prefix("quic://") {
        return netbase::proxy_scheme_host_and_port_to_proxy_server(
            netbase::ProxyScheme::SchemeQUIC,
            rest.as_bytes(),
        );
    }
    netbase::proxy_uri_to_proxy_server(uri.as_bytes(), netbase::ProxyScheme::SchemeInvalid)
}

#[derive(Clone, Default)]
pub(super) struct PerProxyConfig {
    pub(super) origins_to_force_quic_on: HashSet<url::SchemeHostPort>,
    pub(super) auth_store: HashMap<url::SchemeHostPort, netbase::AuthCredentials>,
}

/// Config is the single-proxy part of NaiveConfig. Timeouts are signed
/// integer seconds until they become TimeDeltas in new_proxy.
#[derive(Clone)]
pub struct Config {
    pub(super) insecure_concurrency: i32,
    pub(super) tunnel_timeout: i32,
    pub(super) idle_timeout: i32,
    pub(super) extra_headers: http::RequestHeaders,
    pub proxy_chain: netbase::ProxyChain,
    pub(super) proxy_config: PerProxyConfig,
}

pub(super) fn default_config(android: bool) -> Config {
    let (tunnel_timeout, idle_timeout) = if android { (600, 300) } else { (1800, 600) };
    Config {
        insecure_concurrency: 1,
        tunnel_timeout,
        idle_timeout,
        extra_headers: http::RequestHeaders::new(),
        proxy_chain: netbase::ProxyChain::default(),
        proxy_config: PerProxyConfig::default(),
    }
}

impl Default for Config {
    fn default() -> Config {
        default_config(cfg!(target_os = "android"))
    }
}

impl Config {
    pub fn new() -> Config {
        Config::default()
    }

    pub fn parse(&mut self, value: &Options) -> Result<(), &'static str> {
        if value.insecure_concurrency != 0 {
            self.insecure_concurrency = value.insecure_concurrency;
            if self.insecure_concurrency < 1 {
                return Err("naive: invalid insecure-concurrency");
            }
        }
        if value.tunnel_timeout != 0 {
            self.tunnel_timeout = value.tunnel_timeout;
            if self.tunnel_timeout < 1 {
                return Err("naive: invalid tunnel-timeout");
            }
        }
        if value.idle_timeout != 0 {
            self.idle_timeout = value.idle_timeout;
            if self.idle_timeout < 1 {
                return Err("naive: invalid idle-timeout");
            }
        }
        if !value.extra_headers.is_empty() {
            self.extra_headers.add_headers_from_string(&value.extra_headers);
        }

        // The outbound supplies exactly one nonempty proxy string.
        if value.proxy.is_empty() {
            return Err("naive: invalid proxy argument");
        }
        let mut proxy_uri_list = base::StringViewTokenizer::new(value.proxy.as_bytes(), b",");
        let mut proxy_servers = Vec::new();
        let mut proxy_config = PerProxyConfig::default();
        let mut seen_tcp = false;
        while proxy_uri_list.get_next() {
            let token = proxy_uri_list.token();
            let proxy_url = url::GURL::new(token);

            let (proxy_user, proxy_pass) = netbase::get_identity_from_url(&proxy_url);
            let mut remove_auth = url::Replacements::default();
            remove_auth.clear_username();
            remove_auth.clear_password();
            let url_no_auth = proxy_url.replace_components(&remove_auth);
            let proxy_uri = url_no_auth.get_with_empty_path();
            let proxy_uri = proxy_uri.spec();
            let last = my_proxy_uri_to_proxy_server(proxy_uri.strip_suffix('/').unwrap_or(proxy_uri));
            if last.is_quic() {
                if seen_tcp {
                    return Err("naive: QUIC proxy cannot follow TCP-based proxies");
                }
                proxy_config.origins_to_force_quic_on.insert(url::scheme_host_port_from_url(&proxy_url));
            } else if last.is_https() || last.is_http() {
                seen_tcp = true;
            } else {
                return Err("naive: invalid server name");
            }
            proxy_servers.push(last);

            let auth = netbase::AuthCredentials::new(&proxy_user, &proxy_pass);
            if !auth.empty() {
                let mut proxy_url = token.to_vec();
                if let Some(rest) = token.strip_prefix(b"quic") {
                    if rest.starts_with(b"://") {
                        proxy_url = [b"https", rest].concat();
                    }
                }
                proxy_config
                    .auth_store
                    .insert(url::scheme_host_port_from_url(&url::GURL::new(&proxy_url)), auth);
            }
        }

        let proxy_chain = if proxy_servers.iter().any(|server| server.is_quic()) {
            netbase::proxy_chain_for_ip_protection(Some(&proxy_servers))
        } else {
            netbase::ProxyChain::new(Some(&proxy_servers))
        };
        if !proxy_chain.is_valid() {
            return Err("naive: invalid proxy chain");
        }
        self.proxy_chain = proxy_chain;
        self.proxy_config = proxy_config;
        Ok(())
    }
}
