// Copyright 2020 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/naive_proxy_delegate.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::rc::Rc;

use super::*;
use crate::internal::base;
use crate::internal::net::base as netbase;
use crate::internal::net::http;
use netbase::NetError;

/// All tunnels of a client share one delegate. Padding and preamble
/// state are indexed by proxy server across network partitions.
pub struct NaiveProxyDelegate {
    pub(super) extra_headers: http::RequestHeaders,
    pub(super) padding_type_by_server: RefCell<HashMap<netbase::ProxyServer, PaddingType>>,
    preamble_request_headers_by_server: RefCell<HashMap<netbase::ProxyServer, Vec<http::RequestHeaders>>>,
    preamble_response_headers_by_server:
        RefCell<HashMap<netbase::ProxyServer, Vec<Option<Rc<http::ResponseHeaders>>>>>,

    /// None is the system generator.
    pub(super) entropy: RefCell<Option<Box<dyn Read>>>,
}

pub(super) fn parse_padding_headers(headers: &http::ResponseHeaders) -> Option<PaddingType> {
    let has_padding = headers.has_header(PADDING_HEADER);
    match headers.get_normalized_header(PADDING_TYPE_REPLY_HEADER) {
        // Legacy peers reply with only the padding header.
        None if has_padding => Some(PaddingType::Variant1),
        None => Some(PaddingType::None),
        Some(padding_type_reply) => parse_padding_type(&padding_type_reply),
    }
}

impl NaiveProxyDelegate {
    pub(super) fn new(
        extra_headers: &http::RequestHeaders,
        supported_padding_types: &[PaddingType],
    ) -> Rc<NaiveProxyDelegate> {
        let mut extra_headers = extra_headers.clone();
        let padding_type_strs: Vec<&str> = supported_padding_types.iter().map(|padding| padding.as_str()).collect();
        extra_headers.set_header(PADDING_TYPE_REQUEST_HEADER, padding_type_strs.join(", "));
        Rc::new(NaiveProxyDelegate {
            extra_headers,
            padding_type_by_server: RefCell::default(),
            preamble_request_headers_by_server: RefCell::default(),
            preamble_response_headers_by_server: RefCell::default(),
            entropy: RefCell::new(None),
        })
    }

    pub(super) fn rand_int_inclusive(&self, min: i32, max: i32) -> Result<i32, NetError> {
        let mut entropy = self.entropy.borrow_mut();
        let source = entropy.as_mut().map(|r| r.as_mut() as &mut dyn Read);
        base::rand_int_inclusive(source, min, max).map_err(|_| netbase::ERR_FAILED)
    }

    fn rand_uint64(&self) -> Result<u64, NetError> {
        let mut entropy = self.entropy.borrow_mut();
        let source = entropy.as_mut().map(|r| r.as_mut() as &mut dyn Read);
        base::rand_uint64(source).map_err(|_| netbase::ERR_FAILED)
    }

    pub(super) fn get_proxy_chain_padding_type(&self, proxy_chain: &netbase::ProxyChain) -> Option<PaddingType> {
        if proxy_chain.is_direct() {
            return Some(PaddingType::None);
        }
        self.padding_type_by_server.borrow().get(proxy_chain.last()).copied()
    }

    pub(super) fn set_preamble_request_headers(
        &self,
        proxy_server: &netbase::ProxyServer,
        preamble_index: usize,
        header: http::RequestHeaders,
    ) {
        let mut by_server = self.preamble_request_headers_by_server.borrow_mut();
        let headers = by_server.entry(proxy_server.clone()).or_default();
        if preamble_index >= headers.len() {
            headers.resize_with(preamble_index + 1, http::RequestHeaders::new);
        }
        headers[preamble_index] = header;
    }

    pub(super) fn get_preamble_response_headers(
        &self,
        proxy_server: &netbase::ProxyServer,
        preamble_index: usize,
    ) -> Option<Rc<http::ResponseHeaders>> {
        self.preamble_response_headers_by_server.borrow().get(proxy_server)?.get(preamble_index)?.clone()
    }
}

fn preamble_proxy_server(proxy_chain: &netbase::ProxyChain, proxy_index: usize) -> &netbase::ProxyServer {
    assert!(!proxy_chain.is_direct(), "preamble requires a proxy");
    assert_eq!(proxy_index, proxy_chain.length() - 1, "preamble requires the last proxy");
    let proxy_server = proxy_chain.get_proxy_server(proxy_index);
    assert!(proxy_server.is_secure_http_like(), "preamble requires a secure HTTP proxy");
    proxy_server
}

impl http::ProxyDelegate for NaiveProxyDelegate {
    fn on_before_tunnel_request(
        &self,
        proxy_chain: &netbase::ProxyChain,
        chain_index: usize,
    ) -> Result<http::RequestHeaders, i32> {
        let mut extra_headers = http::RequestHeaders::new();
        if proxy_chain.is_direct() {
            return Ok(extra_headers);
        }
        let proxy_server = proxy_chain.get_proxy_server(chain_index);
        if chain_index != proxy_chain.length() - 1 {
            return Ok(extra_headers);
        }

        let n = self.rand_int_inclusive(16, 32)?;
        let mut padding = vec![0; n as usize];
        fill_nonindex_header_value(self.rand_uint64()?, &mut padding);
        extra_headers.set_header(PADDING_HEADER, padding);
        if self.padding_type_by_server.borrow().contains_key(proxy_server) {
            extra_headers.set_header("fastopen", "1");
        }
        extra_headers.merge_from(&self.extra_headers);
        Ok(extra_headers)
    }

    fn on_before_preamble_request(
        &self,
        proxy_chain: &netbase::ProxyChain,
        proxy_index: usize,
        preamble_index: i32,
        header: &mut http::RequestHeaders,
    ) {
        let proxy_server = preamble_proxy_server(proxy_chain, proxy_index);
        let by_server = self.preamble_request_headers_by_server.borrow();
        let headers = by_server.get(proxy_server).and_then(|headers| {
            headers.get(usize::try_from(preamble_index).ok()?)
        });
        if let Some(headers) = headers {
            *header = headers.clone();
        }
    }

    fn on_preamble_headers_received(
        &self,
        proxy_chain: &netbase::ProxyChain,
        proxy_index: usize,
        preamble_index: i32,
        response_headers: &Rc<http::ResponseHeaders>,
    ) {
        let proxy_server = preamble_proxy_server(proxy_chain, proxy_index);
        let preamble_index = usize::try_from(preamble_index).expect("negative preamble index");
        let mut by_server = self.preamble_response_headers_by_server.borrow_mut();
        let headers = by_server.entry(proxy_server.clone()).or_default();
        if preamble_index >= headers.len() {
            headers.resize(preamble_index + 1, None);
        }
        headers[preamble_index] = Some(response_headers.clone());
    }

    fn on_tunnel_headers_received(
        &self,
        proxy_chain: &netbase::ProxyChain,
        chain_index: usize,
        response_headers: &http::ResponseHeaders,
    ) -> i32 {
        if proxy_chain.is_direct() || chain_index != proxy_chain.length() - 1 {
            return netbase::OK;
        }
        let proxy_server = proxy_chain.get_proxy_server(chain_index);
        let Some(new_padding_type) = parse_padding_headers(response_headers) else {
            return netbase::ERR_INVALID_RESPONSE;
        };
        self.padding_type_by_server.borrow_mut().insert(proxy_server.clone(), new_padding_type);
        netbase::OK
    }
}
