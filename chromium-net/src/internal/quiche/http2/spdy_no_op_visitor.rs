// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/http2/core/spdy_no_op_visitor.{h,cc} in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::internal::quiche::http2::decoder::{ErrorCode, FrameType, SettingsParameter};
use crate::internal::quiche::http2::hpack::{HeadersHandler, HeadersHandlerRef};

/// The FramerVisitor defaults it does not override (OnCommonHeader,
/// OnStreamPadLength, OnSettings, OnGoAwayFrameData) are the trait's
/// provided methods.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoOpVisitor;

impl FramerVisitor for NoOpVisitor {
    fn on_error(&mut self, _: FramerError, _: &str) {}
    fn on_header_frame_start(&mut self, _: u32) -> Option<HeadersHandlerRef> {
        Some(Rc::new(RefCell::new(*self)))
    }
    fn on_header_frame_end(&mut self, _: u32) {}
    fn on_data_frame_header(&mut self, _: u32, _: usize, _: bool) {}
    fn on_stream_frame_data(&mut self, _: u32, _: &[u8]) {}
    fn on_stream_end(&mut self, _: u32) {}
    fn on_stream_padding(&mut self, _: u32, _: usize) {}
    fn on_rst_stream(&mut self, _: u32, _: ErrorCode) {}
    fn on_setting(&mut self, _: SettingsParameter, _: u32) {}
    fn on_ping(&mut self, _: u64, _: bool) {}
    fn on_settings_end(&mut self) {}
    fn on_settings_ack(&mut self) {}
    fn on_go_away(&mut self, _: u32, _: ErrorCode) {}
    fn on_headers(&mut self, _: u32, _: usize, _: bool, _: i32, _: u32, _: bool, _: bool, _: bool) {
    }
    fn on_window_update(&mut self, _: u32, _: i32) {}
    fn on_push_promise(&mut self, _: u32, _: u32, _: bool) {}
    fn on_continuation(&mut self, _: u32, _: usize, _: bool) {}
    fn on_alt_svc(&mut self, _: u32, _: &[u8], _: &[AlternativeService]) {}
    fn on_priority(&mut self, _: u32, _: u32, _: i32, _: bool) {}
    fn on_priority_update(&mut self, _: u32, _: &[u8]) {}
    fn on_unknown_frame(&mut self, _: u32, _: FrameType) -> bool {
        true
    }
    fn on_unknown_frame_start(&mut self, _: u32, _: usize, _: FrameType, _: u8) {}
    fn on_unknown_frame_payload(&mut self, _: u32, _: &[u8]) {}
}

impl HeadersHandler for NoOpVisitor {
    fn on_header_block_start(&mut self) {}
    fn on_header(&mut self, _: &[u8], _: &[u8]) {}
    fn on_header_block_end(&mut self, _: u64, _: u64) {}
}
