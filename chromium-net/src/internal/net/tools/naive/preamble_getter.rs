// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/tools/naive/preamble_getter.{h,cc} in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use super::*;
use crate::internal::base;
use crate::internal::components::embedder_support;
use crate::internal::net::base as netbase;
use crate::internal::net::filter;
use crate::internal::net::http;
use crate::internal::net::socket;
use crate::internal::net::spdy;
use crate::internal::url;
use netbase::{IOBuffer, NetError};

const PREAMBLE_BUFFER_SIZE: usize = 64 * 1024;

fn serialize_header_string(value: impl Into<http::Item>) -> Vec<u8> {
    http::serialize_item(&value.into()).unwrap_or_default()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PreambleState {
    ConnectServerComplete,
    Read,
    ReadComplete,
    None,
}
use PreambleState as State;

pub(super) type PreambleCallback = Box<dyn FnOnce(NetError)>;

pub(super) struct PreambleRequest {
    pub(super) path: String,
    pub(super) ext: String,
    pub(super) next_state: Cell<State>,
    pub(super) server_socket_handle: http::ClientSocketHandle,
    pub(super) upstream: RefCell<Option<Rc<dyn filter::SourceStream>>>,
    pub(super) read_buffer: RefCell<Option<IOBuffer>>,
    last_content: RefCell<Vec<u8>>,
    pub(super) callback: RefCell<Option<PreambleCallback>>,

    pub(super) index: usize,
    pub(super) pending: Cell<Option<PreambleJob>>,
}

impl PreambleRequest {
    fn new(index: usize, path: String, ext: String) -> Rc<PreambleRequest> {
        Rc::new(PreambleRequest {
            path,
            ext,
            next_state: Cell::new(State::None),
            server_socket_handle: http::ClientSocketHandle::new(),
            upstream: RefCell::new(None),
            read_buffer: RefCell::new(None),
            last_content: RefCell::new(Vec::new()),
            callback: RefCell::new(None),
            index,
            pending: Cell::new(None),
        })
    }
}

pub(super) struct PreambleGetter {
    weak_self: Weak<PreambleGetter>,
    proxy_server: netbase::ProxyServer,
    session: Rc<http::NetworkSession>,
    network_anonymization_key: netbase::NetworkAnonymizationKey,
    delegate: Rc<NaiveProxyDelegate>,
    pub(super) requests: RefCell<Vec<Rc<PreambleRequest>>>,
    root: url::GURL,
    sec_ch_ua: String,
    sec_ch_ua_mobile: Vec<u8>,
    sec_ch_ua_platform: Vec<u8>,
    user_agent: String,

    pub(super) next_job: Cell<u64>,
    pub(super) canceled: Cell<bool>,
}

impl PreambleGetter {
    pub(super) fn new(
        session: &Rc<http::NetworkSession>,
        network_anonymization_key: netbase::NetworkAnonymizationKey,
        delegate: &Rc<NaiveProxyDelegate>,
    ) -> Rc<PreambleGetter> {
        assert!(!session.context.chain.is_direct(), "preamble requires a proxy");
        let proxy_server = session.context.chain.last().clone();
        assert!(proxy_server.is_secure_http_like(), "preamble requires a secure HTTP proxy");
        let root = url::GURL::new(format!("https://{}", proxy_server.host_port_pair().to_string()).as_bytes());
        let ua_metadata = embedder_support::get_user_agent_metadata(false);
        Rc::new_cyclic(|weak_self| PreambleGetter {
            weak_self: weak_self.clone(),
            proxy_server,
            session: session.clone(),
            network_anonymization_key,
            delegate: delegate.clone(),
            requests: RefCell::new(vec![PreambleRequest::new(0, "/".to_string(), String::new())]),
            root: root.get_as_referrer(),
            sec_ch_ua: ua_metadata.serialize_brand_major_version_list(),
            sec_ch_ua_mobile: serialize_header_string(ua_metadata.mobile),
            sec_ch_ua_platform: serialize_header_string(ua_metadata.platform),
            user_agent: embedder_support::get_user_agent(),
            next_job: Cell::new(0),
            canceled: Cell::new(false),
        })
    }

    fn on_io_complete(&self, job: PreambleJob, req: &Rc<PreambleRequest>, result: i32) {
        if self.canceled.get() || req.pending.get() != Some(job) {
            return;
        }
        let rv = self.do_loop(req, result);
        if rv != netbase::ERR_IO_PENDING {
            self.finish_job(req);
            self.do_callback(req, rv);
        }
    }

    fn do_loop(&self, req: &Rc<PreambleRequest>, result: i32) -> i32 {
        let mut rv = result;
        loop {
            let state = req.next_state.replace(State::None);
            rv = match state {
                State::ConnectServerComplete => self.do_connect_server_complete(req, rv),
                State::Read => self.do_read(req),
                State::ReadComplete => self.do_read_complete(req, rv),
                State::None => netbase::ERR_UNEXPECTED,
            };
            if rv == netbase::ERR_IO_PENDING || req.next_state.get() == State::None {
                return rv;
            }
        }
    }

    pub(super) fn add_root_headers(&self, headers: &mut http::RequestHeaders) {
        headers.set_header("_method", "GET");
        headers.set_header("_path", "/");

        headers.set_header("sec-ch-ua", &self.sec_ch_ua);
        headers.set_header("sec-ch-ua-mobile", &self.sec_ch_ua_mobile);
        headers.set_header("sec-ch-ua-platform", &self.sec_ch_ua_platform);
        headers.set_header("upgrade-insecure-requests", "1");
        headers.set_header("user-agent", &self.user_agent);

        headers.set_header("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7");

        headers.set_header("sec-fetch-site", "none");
        headers.set_header("sec-fetch-mode", "navigate");
        headers.set_header("sec-fetch-user", "?1");
        headers.set_header("sec-fetch-dest", "document");

        headers.set_header("accept-encoding", "gzip, deflate, br, zstd");
        headers.set_header("accept-language", "en-US,en;q=0.9");
        headers.set_header("priority", "u=0, i");
    }

    pub(super) fn add_headers(&self, path: &str, ext: &str, headers: &mut http::RequestHeaders) {
        let method = if ext == "css" || ext == "js" { "GET" } else { "HEAD" };
        headers.set_header("_method", method);
        headers.set_header("_path", path);

        headers.set_header("sec-ch-ua-platform", &self.sec_ch_ua_platform);
        headers.set_header("user-agent", &self.user_agent);
        headers.set_header("sec-ch-ua", &self.sec_ch_ua);
        headers.set_header("sec-ch-ua-mobile", &self.sec_ch_ua_mobile);

        let (accept, dest, priority) = match ext {
            "css" => ("text/css,*/*;q=0.1", "style", "u=0"),
            "js" => ("*/*", "script", "u=2"),
            _ => ("image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8", "image", "i"),
        };
        headers.set_header("accept", accept);
        headers.set_header("sec-fetch-site", "same-origin");
        headers.set_header("sec-fetch-mode", "no-cors");
        headers.set_header("sec-fetch-dest", dest);
        headers.set_header("referer", self.root.spec());

        headers.set_header("accept-encoding", "gzip, deflate, br, zstd");
        headers.set_header("accept-language", "en-US,en;q=0.9");
        headers.set_header("priority", priority);
    }

    /// The socket handle either returns an immediate result or transfers
    /// completion to on_io_complete on the same network sequence.
    pub(super) fn start(&self, callback: Option<PreambleCallback>, preamble_index: usize) -> i32 {
        if self.canceled.get() {
            return netbase::ERR_ABORTED;
        }
        let req = self.requests.borrow()[preamble_index].clone();
        if req.pending.get().is_some() {
            self.cancel_job(&req, false);
        }
        req.next_state.set(State::ConnectServerComplete);
        // The delegate and callback keep the original index. SchemeHostPort
        // narrows only the synthetic port passed to the proxy socket.
        let endpoint = url::SchemeHostPort::new(
            "http",
            "preamble",
            preamble_index as u16,
            url::ConstructPolicy::AlreadyCanonicalized,
        );
        assert!(endpoint.is_valid(), "invalid preamble endpoint");

        req.callback.replace(callback);

        let mut headers = http::RequestHeaders::new();
        if preamble_index == 0 {
            self.add_root_headers(&mut headers);
        } else {
            self.add_headers(&req.path, &req.ext, &mut headers);
        }
        self.delegate.set_preamble_request_headers(&self.proxy_server, preamble_index, headers);

        let priority = if req.path == "/" || req.ext == "css" {
            spdy::Priority::Highest
        } else if req.ext == ".js" {
            // The pool check includes the dot in PreambleGetter::Start.
            spdy::Priority::Low
        } else {
            spdy::Priority::Lowest
        };

        let job = self.new_job(&req);
        let done = self.io_callback(job, &req);
        let rv = self.session.init_socket_handle_for_http_request(
            &endpoint,
            socket::LoadFlags::LOAD_NORMAL,
            priority,
            &self.network_anonymization_key,
            &req.server_socket_handle,
            done,
        );
        if rv != netbase::ERR_IO_PENDING {
            let callback = req.callback.take();
            drop(callback);
            self.finish_job(&req);
        }
        rv
    }

    fn io_callback(&self, job: PreambleJob, req: &Rc<PreambleRequest>) -> netbase::CompletionOnceCallback {
        let weak = self.weak_self.clone();
        let req = Rc::downgrade(req);
        Box::new(move |result| {
            if let (Some(g), Some(req)) = (weak.upgrade(), req.upgrade()) {
                g.on_io_complete(job, &req, result);
            }
        })
    }

    fn do_connect_server_complete(&self, req: &Rc<PreambleRequest>, result: i32) -> i32 {
        if result != netbase::OK {
            return result;
        }
        let Some(headers) = self.delegate.get_preamble_response_headers(&self.proxy_server, req.index) else {
            return netbase::ERR_INVALID_ARGUMENT;
        };

        let mut upstream: Option<Rc<dyn filter::SourceStream>> =
            Some(Rc::new(PreambleGetterSourceStream { socket: req.server_socket_handle.conn() }));
        if req.index == 0 {
            let types = filter::get_content_encoding_types(&*headers);
            upstream = filter::create_decoding_source_stream(upstream.take().unwrap(), &types);
        }
        req.upstream.replace(upstream);
        req.next_state.set(State::Read);
        netbase::OK
    }

    fn do_callback(&self, req: &PreambleRequest, result: i32) {
        let callback = req.callback.take();
        if let Some(callback) = callback {
            callback(result);
        }
        req.read_buffer.take();
    }

    fn do_read(&self, req: &Rc<PreambleRequest>) -> i32 {
        req.next_state.set(State::ReadComplete);
        // The completed read returns ownership before the next DoRead.
        let read_buffer =
            req.read_buffer.borrow_mut().get_or_insert_with(|| IOBuffer::new(PREAMBLE_BUFFER_SIZE)).clone();
        let job = req.pending.get().expect("read without a job");
        let upstream = req.upstream.borrow().clone().expect("read without a source stream");
        upstream.read_data(read_buffer, self.io_callback(job, req))
    }

    /// Zero ends the response. Only the root document is searched for links.
    /// A sub-resource stops after its first block.
    fn do_read_complete(&self, req: &Rc<PreambleRequest>, result: i32) -> i32 {
        if result <= 0 {
            return result;
        }
        if req.index != 0 {
            return netbase::OK;
        }

        let read_buffer = req.read_buffer.borrow().clone().expect("read completed without a buffer");
        let new_data = read_buffer.slice(..result as usize).to_vec();
        let mut last_content = req.last_content.take();
        last_content.extend_from_slice(&new_data);
        for link in extract_link_and_script_urls(&last_content) {
            let gurl = self.root.resolve(link);
            if !gurl.is_valid() {
                continue;
            }
            if gurl.host() != self.proxy_server.get_host()
                || gurl.effective_int_port() != i32::from(self.proxy_server.get_port())
            {
                continue;
            }
            let path = gurl.path_for_request_piece();
            if self.requests.borrow().iter().any(|r| r.path == path) {
                continue;
            }
            let ext = gurl.extract_file_name().rsplit_once('.').map_or("", |(_, ext)| ext);
            if !["css", "js", "png", "gif", "jpg", "jpeg", "webp", "bmp", "avif", "jxl"].contains(&ext) {
                continue;
            }

            let index = self.requests.borrow().len();
            let request = PreambleRequest::new(index, path.to_string(), ext.to_string());
            self.requests.borrow_mut().push(request);
            self.start(None, index);
        }
        req.last_content.replace(new_data);
        req.next_state.set(State::Read);
        netbase::OK
    }

    pub(super) fn start_one(&self) -> i32 {
        let len = self.requests.borrow().len();
        if len == 0 {
            return netbase::OK;
        }
        match self.delegate.rand_int_inclusive(0, len as i32 - 1) {
            Ok(index) => self.start(None, index as usize),
            Err(err) => err,
        }
    }
}

fn consume_attr_value<'a>(input: &'a [u8], i: &mut usize) -> Option<&'a [u8]> {
    let mut pos = *i;
    while pos < input.len() && base::is_ascii_whitespace(input[pos]) {
        pos += 1;
    }
    if pos >= input.len() || input[pos] != b'=' {
        if pos < input.len() {
            pos += 1;
        }
        *i = pos;
        return None;
    }
    pos += 1;
    while pos < input.len() && base::is_ascii_whitespace(input[pos]) {
        pos += 1;
    }
    if pos >= input.len() {
        *i = pos;
        return None;
    }
    let value;
    if input[pos] == b'"' || input[pos] == b'\'' {
        let quote = input[pos];
        pos += 1;
        let start = pos;
        while pos < input.len() && input[pos] != quote {
            pos += 1;
        }
        value = &input[start..pos];
        if pos < input.len() {
            pos += 1;
        }
    } else {
        let start = pos;
        while pos < input.len() && !base::is_ascii_whitespace(input[pos]) && input[pos] != b'>' {
            pos += 1;
        }
        value = &input[start..pos];
    }
    *i = pos;
    Some(value)
}

fn starts_with_tag(tag: &[u8], name: &str) -> bool {
    base::starts_with_case_insensitive_ascii(tag, name.as_bytes())
}

pub(super) fn extract_link_and_script_urls(html: &[u8]) -> Vec<&[u8]> {
    let find = |from: usize, c: u8| html[from..].iter().position(|&b| b == c).map(|i| from + i);
    let mut results = Vec::new();
    let mut pos = 0;
    while pos < html.len() {
        let Some(lt) = find(pos, b'<') else {
            break;
        };
        let Some(gt) = find(lt, b'>') else {
            break;
        };
        pos = gt + 1;
        let tag = base::trim_whitespace_ascii(&html[lt + 1..gt], base::TrimPositions::TrimLeading);
        let wanted = if starts_with_tag(tag, "link") {
            "href"
        } else if starts_with_tag(tag, "script") || starts_with_tag(tag, "img") {
            "src"
        } else {
            continue;
        };
        let mut i = 0;
        while i < tag.len() {
            while i < tag.len() && base::is_ascii_whitespace(tag[i]) {
                i += 1;
            }
            let name_start = i;
            while i < tag.len() && !base::is_ascii_whitespace(tag[i]) && tag[i] != b'=' {
                i += 1;
            }
            let attr = &tag[name_start..i];
            if base::equals_case_insensitive_ascii(attr, wanted.as_bytes()) {
                if let Some(value) = consume_attr_value(tag, &mut i) {
                    results.push(value);
                }
            } else {
                let mut tmp = i;
                if consume_attr_value(tag, &mut tmp).is_some() {
                    i = tmp;
                } else if i < tag.len() {
                    i += 1;
                }
            }
        }
    }
    results
}
