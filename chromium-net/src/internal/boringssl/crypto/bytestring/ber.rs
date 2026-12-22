// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of crypto/bytestring/ber.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;

/// MAX_DEPTH limits the recursion depth to avoid overflowing the stack.
const MAX_DEPTH: u32 = 128;

fn is_string_type(tag: Tag) -> bool {
    // As upstream, constructed BIT STRING is deliberately excluded.
    matches!(
        tag & !Tag::CONSTRUCTED,
        Tag::OCTET_STRING
            | Tag::UTF8_STRING
            | Tag::NUMERIC_STRING
            | Tag::PRINTABLE_STRING
            | Tag::T61_STRING
            | Tag::VIDEOTEX_STRING
            | Tag::IA5_STRING
            | Tag::GRAPHIC_STRING
            | Tag::VISIBLE_STRING
            | Tag::GENERAL_STRING
            | Tag::UNIVERSAL_STRING
            | Tag::BMP_STRING
    )
}

impl<'a> CBS<'a> {
    fn find_ber(&self, found: &mut bool, depth: u32) -> bool {
        let mut c = *self;
        if depth > MAX_DEPTH {
            return false;
        }
        *found = false;
        while c.len() > 0 {
            let mut contents = CBS::default();
            let mut tag = Tag(0);
            let mut n = 0usize;
            let mut indefinite = false;
            if !c.get_any_ber_asn1_element(
                Some(&mut contents),
                Some(&mut tag),
                Some(&mut n),
                Some(&mut *found),
                &mut indefinite,
            ) {
                return false;
            }
            if *found {
                return true;
            }
            if tag & Tag::CONSTRUCTED != Tag(0) {
                if is_string_type(tag) {
                    *found = true;
                    return true;
                }
                if !contents.skip(n) || !contents.find_ber(found, depth + 1) {
                    return false;
                }
                if *found {
                    return true;
                }
            }
        }
        true
    }

    fn get_eoc(&mut self) -> bool {
        if self.len() >= 2 && self.data[0] == 0 && self.data[1] == 0 {
            return self.skip(2);
        }
        false
    }

    fn convert_ber(&mut self, out: &mut CBB, string_tag: Tag, looking_for_eoc: bool, depth: u32) -> bool {
        if depth > MAX_DEPTH {
            return false;
        }
        while self.len() > 0 {
            if looking_for_eoc && self.get_eoc() {
                return true;
            }
            let mut contents = CBS::default();
            let mut tag = Tag(0);
            let mut child_string_tag = string_tag;
            let mut n = 0usize;
            let mut indefinite = false;
            let mut storage = CBB::default();
            let out_contents: &mut CBB;
            if !self.get_any_ber_asn1_element(
                Some(&mut contents),
                Some(&mut tag),
                Some(&mut n),
                None,
                &mut indefinite,
            ) {
                return false;
            }
            if string_tag != Tag(0) {
                if tag & !Tag::CONSTRUCTED != string_tag {
                    return false;
                }
                out_contents = &mut *out;
            } else {
                let mut out_tag = tag;
                if tag & Tag::CONSTRUCTED != Tag(0) && is_string_type(tag) {
                    out_tag = out_tag & !Tag::CONSTRUCTED;
                    child_string_tag = out_tag;
                }
                if !out.add_asn1(&mut storage, out_tag) {
                    return false;
                }
                out_contents = &mut storage;
            }
            if indefinite {
                if !self.convert_ber(out_contents, child_string_tag, true, depth + 1) || !out.flush() {
                    return false;
                }
                continue;
            }
            if !contents.skip(n) {
                return false;
            }
            if tag & Tag::CONSTRUCTED != Tag(0) {
                if !contents.convert_ber(out_contents, child_string_tag, false, depth + 1) {
                    return false;
                }
            } else if !out_contents.add_bytes(contents.data()) {
                return false;
            }
            if !out.flush() {
                return false;
            }
        }
        !looking_for_eoc
    }

    /// ASN1BERToDER reads one BER element. If it already is DER, `out` points into the input
    /// and `out_storage` is set to an empty `Vec`; otherwise `out_storage` receives the DER
    /// form and `out` points to it. `out_storage` therefore stays borrowed as long as `out`
    /// is in use.
    pub fn asn1_ber_to_der<'o>(&mut self, out: &mut CBS<'o>, out_storage: &'o mut Vec<u8>) -> bool
    where
        'a: 'o,
    {
        let mut cbb = CBB::default();
        let mut conversion_needed = false;
        // First, do a quick walk to find any indefinite-length elements. Most of the
        // time we hope that there aren't any and thus we can quickly return.
        if !self.find_ber(&mut conversion_needed, 0) {
            return false;
        }
        if !conversion_needed {
            let mut element = CBS::default();
            if !self.get_any_asn1_element(Some(&mut element), None, None) {
                return false;
            }
            *out = element;
            *out_storage = Vec::new();
            return true;
        }
        if !cbb.init(self.len())
            || !self.convert_ber(&mut cbb, Tag(0), false, 0)
            || !cbb.finish(out_storage)
        {
            return false;
        }
        out.init(out_storage);
        true
    }

    /// GetASN1ImplicitString has the same ownership rules as `asn1_ber_to_der`.
    pub fn get_asn1_implicit_string<'o>(
        &mut self,
        out: &mut CBS<'o>,
        out_storage: &'o mut Vec<u8>,
        outer: Tag,
        inner: Tag,
    ) -> bool
    where
        'a: 'o,
    {
        if self.peek_asn1_tag(outer) {
            // Normal implicitly-tagged string.
            *out_storage = Vec::new();
            let mut element = CBS::default();
            if !self.get_asn1(&mut element, outer) {
                return false;
            }
            *out = element;
            return true;
        }
        // Otherwise, try to parse an implicitly-tagged constructed string.
        // `asn1_ber_to_der` is assumed to have run, so only allow one level deep of
        // nesting.
        let mut result = CBB::default();
        let mut child = CBS::default();
        let mut data = Vec::new();
        if !result.init(self.len()) || !self.get_asn1(&mut child, outer | Tag::CONSTRUCTED) {
            return false;
        }
        while child.len() > 0 {
            let mut chunk = CBS::default();
            if !child.get_asn1(&mut chunk, inner) || !result.add_bytes(chunk.data()) {
                return false;
            }
        }
        if !result.finish(&mut data) {
            return false;
        }
        *out_storage = data;
        out.init(out_storage);
        true
    }
}
