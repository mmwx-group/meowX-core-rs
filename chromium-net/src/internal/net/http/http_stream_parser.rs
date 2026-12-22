// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of net/http/http_stream_parser.{h,cc} (CONNECT request and response headers) in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;
use crate::internal::net::base;
use crate::internal::url;

pub(super) const HEADER_BUF_INITIAL_SIZE: i32 = 4 * 1024;
pub(super) const MAX_HEADER_BUF_SIZE: i32 = HEADER_BUF_INITIAL_SIZE * 64;

// CONNECT has no upload stream and no response body, so C++'s STATE_SEND_BODY,
// STATE_SEND_BODY_COMPLETE, STATE_SEND_REQUEST_READ_BODY_COMPLETE,
// STATE_READ_BODY and STATE_READ_BODY_COMPLETE are absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ParserState {
    ParserNone,
    ParserSendHeaders,
    ParserSendHeadersComplete,
    ParserSendRequestComplete,
    ParserReadHeaders,
    ParserReadHeadersComplete,
    ParserDone,
}

/// HttpProxyClientSocket uses a synthetic HTTPS URL for the CONNECT target,
/// including for a plaintext proxy. A 407 has no body consumer because both
/// Naive socket requests supply a null ProxyAuthCallback.
///
/// The owner holds the parser in an `Rc` and cancels an outstanding operation
/// by dropping it: the socket's callbacks only have a weak reference.
pub(super) struct StreamParser {
    pub(super) io_state: Cell<ParserState>,
    url: url::GURL,
    method: String,
    pub(super) request_headers: RefCell<Option<base::DrainableIOBuffer>>,
    /// Shared with the owner, which can look at what follows the headers.
    read_buf: Rc<RefCell<base::GrowableIOBuffer>>,
    read_buf_unused_offset: Cell<usize>,
    pub(super) response_header_start_offset: Cell<Option<usize>>,
    /// The caller's response, until the final headers have been read.
    pub(super) response: RefCell<Option<Rc<RefCell<ResponseInfo>>>>,
    pub(super) response_body_length: Cell<i64>,
    pub(super) response_is_keep_alive: Cell<bool>,
    has_seen_status_line: Cell<bool>,
    stream_socket: Rc<dyn base::AsyncStream>,
    callback: RefCell<Option<base::CompletionOnceCallback>>,
    connection_is_reused: bool,
}

impl StreamParser {
    pub(super) fn new(
        stream_socket: Rc<dyn base::AsyncStream>,
        connection_is_reused: bool,
        request_url: url::GURL,
        method: impl Into<String>,
        read_buffer: Rc<RefCell<base::GrowableIOBuffer>>,
    ) -> Rc<StreamParser> {
        Rc::new(StreamParser {
            io_state: Cell::new(ParserState::ParserNone),
            url: request_url,
            method: method.into(),
            request_headers: RefCell::new(None),
            read_buf: read_buffer,
            read_buf_unused_offset: Cell::new(0),
            response_header_start_offset: Cell::new(None),
            response: RefCell::new(None),
            response_body_length: Cell::new(-1),
            response_is_keep_alive: Cell::new(false),
            has_seen_status_line: Cell::new(false),
            stream_socket,
            callback: RefCell::new(None),
            connection_is_reused,
        })
    }

    /// These functions implement the interface described in HttpStream with
    /// some additional functionality
    pub(super) fn send_request(
        self: &Rc<Self>,
        request_line: impl AsRef<[u8]>,
        headers: &RequestHeaders,
        response: &Rc<RefCell<ResponseInfo>>,
        callback: base::CompletionOnceCallback,
    ) -> i32 {
        *self.response.borrow_mut() = Some(response.clone());
        // The supplied stream is connected. RemoteAddr has no error return
        // and the proxy does not inspect HttpResponseInfo::remote_endpoint.
        let mut request = request_line.as_ref().to_vec();
        request.extend_from_slice(&headers.to_string());
        self.io_state.set(ParserState::ParserSendHeaders);
        // No upload data can be merged with CONNECT.
        let headers_io_buf = base::DrainableIOBuffer::new(base::IOBuffer::from_vec(request));
        *self.request_headers.borrow_mut() = Some(headers_io_buf);
        let result = self.do_loop(base::OK);
        if result == base::ERR_IO_PENDING {
            *self.callback.borrow_mut() = Some(callback);
        }
        result
    }

    pub(super) fn read_response_headers(
        self: &Rc<Self>,
        callback: base::CompletionOnceCallback,
    ) -> i32 {
        // This function can be called with io_state == ParserDone if the
        // connection is closed after seeing just a 1xx response code.
        if self.io_state.get() == ParserState::ParserDone {
            return base::ERR_CONNECTION_CLOSED;
        }
        let mut result = base::OK;
        self.io_state.set(ParserState::ParserReadHeaders);
        {
            let mut read_buf = self.read_buf.borrow_mut();
            if read_buf.offset() > 0 {
                // Simulate the state where the data was just read from the socket.
                result = read_buf.offset();
                read_buf.set_offset(0);
            }
        }
        if result > 0 {
            self.io_state.set(ParserState::ParserReadHeadersComplete);
        }
        let result = self.do_loop(result);
        if result == base::ERR_IO_PENDING {
            *self.callback.borrow_mut() = Some(callback);
        }
        result
    }

    // The completion passed to every socket operation (C++: io_callback_).
    fn io_callback(self: &Rc<Self>) -> base::CompletionOnceCallback {
        let weak = Rc::downgrade(self);
        Box::new(move |result| {
            if let Some(p) = weak.upgrade() {
                p.on_io_complete(result);
            }
        })
    }

    fn on_io_complete(self: &Rc<Self>, result: i32) {
        // A partial host write may complete after its CONNECT was canceled.
        if self.callback.borrow().is_none() {
            return;
        }
        let rv = self.do_loop(result);
        // The client callback can do anything, including destroying this class,
        // so any pending callback must be issued after everything else is done.
        if rv != base::ERR_IO_PENDING {
            let callback = self.callback.borrow_mut().take();
            if let Some(callback) = callback {
                callback(rv);
            }
        }
    }

    fn do_loop(self: &Rc<Self>, mut result: i32) -> i32 {
        loop {
            let state = self.io_state.replace(ParserState::ParserNone);
            result = match state {
                ParserState::ParserSendHeaders => self.do_send_headers(),
                ParserState::ParserSendHeadersComplete => self.do_send_headers_complete(result),
                ParserState::ParserSendRequestComplete => self.do_send_request_complete(result),
                ParserState::ParserReadHeaders => self.do_read_headers(),
                ParserState::ParserReadHeadersComplete => self.do_read_headers_complete(result),
                _ => return base::ERR_FAILED,
            };
            if result == base::ERR_IO_PENDING
                || self.io_state.get() == ParserState::ParserDone
                || self.io_state.get() == ParserState::ParserNone
            {
                return result;
            }
        }
    }

    fn do_send_headers(self: &Rc<Self>) -> i32 {
        self.io_state.set(ParserState::ParserSendHeadersComplete);
        let buf = self
            .request_headers
            .borrow()
            .as_ref()
            .expect("request headers are being sent")
            .data();
        self.stream_socket.write_async(buf, self.io_callback())
    }

    fn do_send_headers_complete(&self, mut result: i32) -> i32 {
        let mut request_headers = self.request_headers.borrow_mut();
        let request_headers = request_headers
            .as_mut()
            .expect("request headers are being sent");
        // C++ would retry an empty write for ever. Go reports io.ErrShortWrite,
        // which MapSystemError turns into ERR_FAILED.
        if result == 0 || result > request_headers.bytes_remaining() {
            result = base::ERR_FAILED;
        }
        if result < 0 {
            self.io_state.set(ParserState::ParserSendRequestComplete);
            return result;
        }
        request_headers.did_consume(result);
        if request_headers.bytes_remaining() > 0 {
            self.io_state.set(ParserState::ParserSendHeaders);
            return base::OK;
        }
        // Finished sending the request.
        self.io_state.set(ParserState::ParserSendRequestComplete);
        base::OK
    }

    fn do_send_request_complete(&self, result: i32) -> i32 {
        *self.request_headers.borrow_mut() = None;
        result
    }

    fn do_read_headers(self: &Rc<Self>) -> i32 {
        self.io_state.set(ParserState::ParserReadHeadersComplete);
        let buf = {
            let mut read_buf = self.read_buf.borrow_mut();
            // Grow the read buffer if necessary.
            if read_buf.remaining_capacity() == 0 {
                let capacity = read_buf.capacity() + HEADER_BUF_INITIAL_SIZE;
                read_buf.set_capacity(capacity);
            }
            read_buf.data()
        };
        self.stream_socket.read_async(buf, self.io_callback())
    }

    fn do_read_headers_complete(&self, result: i32) -> i32 {
        // DoReadHeadersComplete is called with the result of Socket::Read, which is a
        // (byte_count | error), and returns (error | OK).
        let result = self.handle_read_header_result(result);

        // If still reading the headers, just return the result.
        if self.io_state.get() == ParserState::ParserReadHeaders {
            return result;
        }
        // CONNECT has no upload_error_. Keep the caller's response for
        // informational headers and release it after the final reply.
        let last = self.io_state.get() == ParserState::ParserDone
            || match self.response.borrow().as_ref() {
                Some(response) => match &response.borrow().headers {
                    Some(headers) => headers.status_code / 100 != 1,
                    None => true,
                },
                None => true,
            };
        if last {
            *self.response.borrow_mut() = None;
        }
        result
    }

    fn handle_read_header_result(&self, mut result: i32) -> i32 {
        if result == 0 {
            result = base::ERR_CONNECTION_CLOSED;
        }
        if result == base::ERR_CONNECTION_CLOSED {
            // The connection closed without getting any more data.
            if self.read_buf.borrow().offset() == 0 {
                self.io_state.set(ParserState::ParserDone);
                // If the connection has not been reused, it may have been a 0-length
                // HTTP/0.9 responses, but it was most likely an error, so just return
                // ERR_EMPTY_RESPONSE instead. If the connection was reused, just pass
                // on the original connection close error, as rather than being an
                // empty HTTP/0.9 response it's much more likely the server closed the
                // socket before it received the request.
                if !self.connection_is_reused {
                    return base::ERR_EMPTY_RESPONSE;
                }
                return result;
            }
            // Accepting truncated headers over HTTPS is a potential security
            // vulnerability, so just return an error in that case.
            //
            // The synthetic CONNECT URL is always cryptographic.
            self.io_state.set(ParserState::ParserDone);
            return base::ERR_RESPONSE_HEADERS_TRUNCATED;
        }
        if result < 0 {
            self.io_state.set(ParserState::ParserDone);
            return result;
        }
        {
            let mut read_buf = self.read_buf.borrow_mut();
            let offset = read_buf.offset() + result;
            read_buf.set_offset(offset);
        }
        let end_of_header_offset = match self.find_and_parse_response_headers(result) {
            Ok(end_of_header_offset) => end_of_header_offset,
            Err(rv) => return rv,
        };
        let Some(end_of_header_offset) = end_of_header_offset else {
            self.io_state.set(ParserState::ParserReadHeaders);
            // Prevent growing the headers buffer indefinitely.
            if self.read_buf.borrow().offset() >= MAX_HEADER_BUF_SIZE {
                self.io_state.set(ParserState::ParserDone);
                return base::ERR_RESPONSE_HEADERS_TOO_BIG;
            }
            return base::OK;
        };
        let headers = self.response_headers();
        self.calculate_response_body_size(&headers);
        // If the body is zero length, the caller may not call ReadResponseBody,
        // which is where any extra data is copied to read_buf, so we move the
        // data here.
        if self.response_body_length.get() == 0 {
            let mut read_buf = self.read_buf.borrow_mut();
            let offset = read_buf.offset() as usize;
            let extra_bytes = offset - end_of_header_offset;
            if extra_bytes != 0 {
                read_buf
                    .everything()
                    .with_mut(|data| data.copy_within(end_of_header_offset..offset, 0));
            }
            read_buf.set_capacity(extra_bytes as i32);
            if headers.status_code / 100 == 1 {
                // After processing a 1xx response, the caller will ask for the next
                // header, so reset state to support that. We don't completely ignore a
                // 1xx response because it cannot be returned in reply to a CONNECT
                // request so we return OK here, which lets the caller inspect the
                // response and reject it in the event that we're setting up a CONNECT
                // tunnel.
                self.response_header_start_offset.set(None);
                self.response_body_length.set(-1);
                // Now waiting for the second set of headers to be read.
            } else {
                // Only set keep-alive based on final set of headers.
                self.response_is_keep_alive.set(headers.is_keep_alive());
                self.io_state.set(ParserState::ParserDone);
            }
            return base::OK;
        }
        // Only set keep-alive based on final set of headers.
        self.response_is_keep_alive.set(headers.is_keep_alive());
        // Note where the headers stop.
        self.read_buf_unused_offset.set(end_of_header_offset);
        // Now waiting for the body to be read.
        base::OK
    }

    // The headers that parse_response_headers has just stored.
    fn response_headers(&self) -> Rc<ResponseHeaders> {
        let response = self.response.borrow();
        let response = response.as_ref().expect("the response is attached");
        let headers = response.borrow().headers.clone();
        headers.expect("the response headers were parsed")
    }

    /// Finds the end of the headers and parses them. Ok(None) means that more
    /// data is needed (C++: -1).
    fn find_and_parse_response_headers(
        &self,
        new_bytes: i32,
    ) -> Result<Option<usize>, base::NetError> {
        let (span_before_offset, offset) = {
            let read_buf = self.read_buf.borrow();
            (read_buf.span_before_offset(), read_buf.offset())
        };
        let mut end_offset = None;
        // Look for the start of the status line, if it hasn't been found yet.
        if self.response_header_start_offset.get().is_none() {
            self.response_header_start_offset
                .set(span_before_offset.with(locate_start_of_status_line));
        }
        if let Some(response_header_start_offset) = self.response_header_start_offset.get() {
            // LocateEndOfHeaders looks for two line breaks in a row (With or without
            // carriage returns). So the end of the headers includes at most the last 3
            // bytes of the buffer from the past read. This optimization avoids O(n^2)
            // performance in the case each read only returns a couple bytes. It's not
            // too important in production, but for fuzzers with memory instrumentation,
            // it's needed to avoid timing out.
            let lower_bound = (offset - new_bytes - 3).max(0) as usize;
            let search_start = response_header_start_offset.max(lower_bound);
            end_offset = span_before_offset.with(|data| locate_end_of_headers(data, search_start));
        } else if offset >= 8 {
            // Enough data to decide that this is an HTTP/0.9 response.
            // 8 bytes = (4 bytes of junk) + "http".length()
            end_offset = Some(0);
        }
        let Some(end_offset) = end_offset else {
            return Ok(None);
        };
        let rv = self.parse_response_headers(end_offset);
        if rv != base::OK {
            return Err(rv);
        }
        Ok(Some(end_offset))
    }

    fn parse_response_headers(&self, end_offset: usize) -> i32 {
        let headers;
        if self.response_header_start_offset.get().is_some() {
            let everything = self.read_buf.borrow().everything();
            let Some(h) = everything.with(|data| try_to_create(&data[..end_offset])) else {
                return base::ERR_INVALID_HTTP_RESPONSE;
            };
            headers = h;
            self.has_seen_status_line.set(true);
        } else {
            // Enough data was read -- there is no status line, so this is HTTP/0.9, or
            // the server is broken / doesn't speak HTTP.
            if self.has_seen_status_line.get() {
                // If we saw a status line previously, the server can speak HTTP/1.x so it
                // is not reasonable to interpret the response as an HTTP/0.9 response.
                return base::ERR_INVALID_HTTP_RESPONSE;
            }
            // The proxy constructs an HTTPS URL, so the HTTP-only ICY
            // exception for non-default ports cannot apply.
            let scheme = self.url.scheme();
            if url::default_port_for_scheme(scheme.as_bytes()) != self.url.effective_int_port() {
                // If the port is not the default for the scheme, assume it's not a real
                // HTTP/0.9 response, and fail the request.
                return base::ERR_INVALID_HTTP_RESPONSE;
            }
            headers = parse_raw_headers("HTTP/0.9 200 OK");
        }
        // Check for multiple Content-Length headers when the response is not
        // chunked-encoded.  If they exist, and have distinct values, it's a potential
        // response smuggling attack.
        if !headers.is_chunk_encoded()
            && headers_contain_multiple_copies_of_field(&headers, "Content-Length")
        {
            return base::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH;
        }
        // Check for multiple Content-Disposition or Location headers.  If they exist,
        // it's also a potential response smuggling attack.
        if headers_contain_multiple_copies_of_field(&headers, "Content-Disposition") {
            return base::ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION;
        }
        if headers_contain_multiple_copies_of_field(&headers, "Location") {
            return base::ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION;
        }
        let response = self.response.borrow();
        let mut response = response
            .as_ref()
            .expect("the response is attached")
            .borrow_mut();
        if headers.version == Version::HTTP09 {
            response.connection_info = ConnectionInfo::ConnectionHTTP09;
        } else if headers.version == Version::HTTP10 {
            response.connection_info = ConnectionInfo::ConnectionHTTP10;
        } else if headers.version == Version::HTTP11 {
            response.connection_info = ConnectionInfo::ConnectionHTTP11;
        }
        response.headers = Some(Rc::new(headers));
        base::OK
    }

    fn calculate_response_body_size(&self, headers: &ResponseHeaders) {
        // For certain responses, we know the content length is always 0. From
        // RFC 7230 Section 3.3 Message Body: all 1xx (Informational), 204 (No
        // Content), and 304 (Not Modified) responses do not include a message
        // body. RFC 7231 Section 6.3.6: a server MUST NOT generate a payload in
        // a 205 response.
        if headers.status_code / 100 == 1 {
            self.response_body_length.set(0);
        } else {
            match headers.status_code {
                204 | 205 | 304 => self.response_body_length.set(0),
                _ => {}
            }
        }
        if self.method == "HEAD" {
            self.response_body_length.set(0);
        }
        if self.response_body_length.get() == -1 {
            if headers.is_chunk_encoded() {
                // No response body is read after a failed CONNECT and
                // a successful tunnel passes the socket to its caller.
                return;
            }
            // If the length is still -1, then we have to wait
            // for the server to close the connection.
            self.response_body_length
                .set(headers.get_content_length().unwrap_or(-1));
        }
    }

    /// Returns true if there is more data in the read buffer than the headers.
    pub(super) fn is_more_data_buffered(&self) -> bool {
        let offset = self.read_buf.borrow().offset();
        offset > 0 && offset as usize > self.read_buf_unused_offset.get()
    }
}
