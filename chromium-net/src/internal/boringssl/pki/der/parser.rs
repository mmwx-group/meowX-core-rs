// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/parser.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring as bs;

/// Parser's default value is the empty Parser().
///
/// The Go and C++ parsers hold a CBS. A CBS borrows its data, so this one
/// holds the unread remainder as an Input and opens a CBS over it for each
/// operation; values it hands out are spans of the same storage.
#[derive(Clone, Default)]
pub struct Parser {
    data: Input,
    advance_len: usize,
}

impl Parser {
    pub fn new(input: &Input) -> Parser {
        Parser { data: input.clone(), advance_len: 0 }
    }

    pub fn peek_tag_and_value(&mut self, tag: &mut bs::Tag, out: &mut Input) -> bool {
        let mut peeker = bs::CBS::new(self.data.as_bytes());
        let mut tmp_out = bs::CBS::default();
        let mut header_len: usize = 0;
        let mut tag_value = bs::Tag::default();
        if !peeker.get_any_asn1_element(Some(&mut tmp_out), Some(&mut tag_value), Some(&mut header_len)) || !tmp_out.skip(header_len) {
            return false;
        }
        self.advance_len = tmp_out.len() + header_len;
        *tag = tag_value;
        *out = self.data.subspan(header_len, tmp_out.len());
        true
    }

    pub fn advance(&mut self) -> bool {
        if self.advance_len == 0 {
            return false;
        }
        let ret = self.skip(self.advance_len);
        self.advance_len = 0;
        ret
    }

    /// CBS_skip on the unread remainder.
    fn skip(&mut self, len: usize) -> bool {
        if len > self.data.size() {
            return false;
        }
        self.data = self.data.subspan(len, self.data.size() - len);
        true
    }

    pub fn remaining_bytes(&self) -> Input {
        self.data.clone()
    }

    pub fn has_more(&self) -> bool {
        self.data.size() > 0
    }

    pub fn read_raw_tlv(&mut self, out: &mut Input) -> bool {
        let mut cbs = bs::CBS::new(self.data.as_bytes());
        let mut tmp_out = bs::CBS::default();
        if !cbs.get_any_asn1_element(Some(&mut tmp_out), None, None) {
            return false;
        }
        let len = tmp_out.len();
        *out = self.data.first(len);
        self.data = self.data.subspan(len, self.data.size() - len);
        true
    }

    pub fn read_tag_and_value(&mut self, tag: &mut bs::Tag, out: &mut Input) -> bool {
        if !self.peek_tag_and_value(tag, out) {
            return false;
        }
        if !self.advance() {
            panic!("advance after peek");
        }
        true
    }

    pub fn read_optional_tag_value(&mut self, tag: bs::Tag, out: &mut Option<Input>) -> bool {
        if !self.has_more() {
            *out = None;
            return true;
        }
        let mut actual_tag = bs::Tag::default();
        let mut value = Input::default();
        if !self.peek_tag_and_value(&mut actual_tag, &mut value) {
            return false;
        }
        if actual_tag == tag {
            if !self.advance() {
                panic!("advance after peek");
            }
            *out = Some(value);
        } else {
            self.advance_len = 0;
            *out = None;
        }
        true
    }

    pub fn read_optional_tag(&mut self, tag: bs::Tag, out: &mut Input, present: &mut bool) -> bool {
        let mut tmp_out: Option<Input> = None;
        if !self.read_optional_tag_value(tag, &mut tmp_out) {
            return false;
        }
        *present = tmp_out.is_some();
        match tmp_out {
            Some(value) => *out = value,
            None => *out = Input::default(),
        }
        true
    }

    pub fn skip_optional_tag(&mut self, tag: bs::Tag, present: &mut bool) -> bool {
        let mut out = Input::default();
        self.read_optional_tag(tag, &mut out, present)
    }

    pub fn read_tag(&mut self, tag: bs::Tag, out: &mut Input) -> bool {
        let mut actual_tag = bs::Tag::default();
        let mut value = Input::default();
        if !self.peek_tag_and_value(&mut actual_tag, &mut value) || actual_tag != tag {
            return false;
        }
        if !self.advance() {
            panic!("advance after peek");
        }
        *out = value;
        true
    }

    pub fn skip_tag(&mut self, tag: bs::Tag) -> bool {
        let mut out = Input::default();
        self.read_tag(tag, &mut out)
    }

    pub fn read_constructed(&mut self, tag: bs::Tag, out: &mut Parser) -> bool {
        if tag & bs::Tag::CONSTRUCTED == bs::Tag::default() {
            return false;
        }
        let mut data = Input::default();
        if !self.read_tag(tag, &mut data) {
            return false;
        }
        *out = Parser::new(&data);
        true
    }

    pub fn read_sequence(&mut self, out: &mut Parser) -> bool {
        self.read_constructed(bs::Tag::SEQUENCE, out)
    }

    pub fn read_uint8(&mut self, out: &mut u8) -> bool {
        let mut input = Input::default();
        if !self.read_tag(bs::Tag::INTEGER, &mut input) {
            return false;
        }
        parse_uint8(&input, out)
    }

    pub fn read_uint64(&mut self, out: &mut u64) -> bool {
        let mut input = Input::default();
        if !self.read_tag(bs::Tag::INTEGER, &mut input) {
            return false;
        }
        parse_uint64(&input, out)
    }

    pub fn read_bit_string(&mut self) -> Option<BitString> {
        let mut value = Input::default();
        if !self.read_tag(bs::Tag::BIT_STRING, &mut value) {
            return None;
        }
        parse_bit_string(&value)
    }

    pub fn read_generalized_time(&mut self, out: &mut GeneralizedTime) -> bool {
        let mut value = Input::default();
        if !self.read_tag(bs::Tag::GENERALIZED_TIME, &mut value) {
            return false;
        }
        parse_generalized_time(&value, out)
    }
}
