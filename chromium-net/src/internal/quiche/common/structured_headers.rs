// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Rust translation of quiche/common/structured_headers.cc in NaiveProxy v154.0.8037.49-5
// (via naiveproxy-go e610e492).

use std::collections::HashSet;

use super::*;

/// RFC 8941 item, list and dictionary paths of StructuredHeaderSerializer. Priority
/// uses the default (non-strict) version, including lenient byte sequences.
///
/// A bare Item holds an integer, a decimal, a string, a Token, a ByteSequence,
/// or a boolean. `Null` is the nil interface of the Go baseline (kNullType):
/// the value of a default-constructed Item, which does not serialize.
/// Strings are raw bytes; only printable ASCII parses or serializes.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Item {
    #[default]
    Null,
    Integer(i64),
    Decimal(f64),
    String(Vec<u8>),
    Token(Token),
    ByteSequence(ByteSequence),
    Boolean(bool),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Token(pub Vec<u8>);

impl Token {
    pub fn new(value: impl AsRef<[u8]>) -> Token {
        Token(value.as_ref().to_vec())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ByteSequence(pub Vec<u8>);

impl ByteSequence {
    pub fn new(value: impl AsRef<[u8]>) -> ByteSequence {
        ByteSequence(value.as_ref().to_vec())
    }
}

// Go converts a value to the Item interface implicitly; these are the
// corresponding conversions. String-like values become String items.
impl From<i64> for Item {
    fn from(value: i64) -> Item {
        Item::Integer(value)
    }
}

impl From<f64> for Item {
    fn from(value: f64) -> Item {
        Item::Decimal(value)
    }
}

impl From<bool> for Item {
    fn from(value: bool) -> Item {
        Item::Boolean(value)
    }
}

impl From<&str> for Item {
    fn from(value: &str) -> Item {
        Item::String(value.as_bytes().to_vec())
    }
}

impl From<String> for Item {
    fn from(value: String) -> Item {
        Item::String(value.into_bytes())
    }
}

impl From<&[u8]> for Item {
    fn from(value: &[u8]) -> Item {
        Item::String(value.to_vec())
    }
}

impl From<Vec<u8>> for Item {
    fn from(value: Vec<u8>) -> Item {
        Item::String(value)
    }
}

impl From<Token> for Item {
    fn from(value: Token) -> Item {
        Item::Token(value)
    }
}

impl From<ByteSequence> for Item {
    fn from(value: ByteSequence) -> Item {
        Item::ByteSequence(value)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Parameter {
    pub name: Vec<u8>,
    pub value: Item,
}

impl Parameter {
    pub fn new(name: impl AsRef<[u8]>, value: impl Into<Item>) -> Parameter {
        Parameter {
            name: name.as_ref().to_vec(),
            value: value.into(),
        }
    }
}

pub type Parameters = Vec<Parameter>;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParameterizedItem {
    pub item: Item,
    pub params: Parameters,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParameterizedMember {
    pub member: Vec<ParameterizedItem>,
    pub inner_list: bool,
    pub params: Parameters,
}

pub type List = Vec<ParameterizedMember>;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DictionaryEntry {
    pub key: Vec<u8>,
    pub value: ParameterizedMember,
}

/// The ordered members of a dictionary (a Go slice type with methods).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dictionary(pub Vec<DictionaryEntry>);

pub(super) const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub(super) const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
pub(super) const DIGITS: &[u8] = b"0123456789";
/// DIGITS + LOWER + UPPER + "!#$%&'*+-.^_`|~:/"
pub(super) const TOKEN_CHARS: &[u8] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!#$%&'*+-.^_\x60|~:/";
/// DIGITS + LOWER + "_-.*"
pub(super) const KEY_CHARS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz_-.*";
pub(super) const SP: &[u8] = b" ";
pub(super) const OWS: &[u8] = b" \t";
/// DIGITS + UPPER + LOWER + "+/="
pub(super) const BASE64_CHARS: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/=";
pub(super) const MAX_INTEGER: i64 = 999999999999999;
pub(super) const MIN_INTEGER: i64 = -999999999999999;
pub(super) const TOO_LARGE_DECIMAL: f64 = 1e12 - 0.0005;

pub(super) fn lenient_base64_decode(s: &[u8]) -> Option<ByteSequence> {
    let mut base64 = s.to_vec();
    base64.resize((s.len() + 3) / 4 * 4, b'=');
    let binary = base64_unescape(&base64)?;
    Some(binary)
}

pub(super) fn strict_base64_decode(s: &[u8]) -> Option<ByteSequence> {
    if find_first_not_of(s, BASE64_CHARS).is_some() {
        return None;
    }
    let binary = base64_unescape(s)?;
    Some(binary)
}

/// string_view::find_first_not_of compares octets, including malformed UTF-8.
/// None is string_view::npos (-1 in Go).
pub(super) fn find_first_not_of(s: &[u8], set: &[u8]) -> Option<usize> {
    for i in 0..s.len() {
        if !set.contains(&s[i]) {
            return Some(i);
        }
    }
    None
}

pub(super) fn strip_left(s: &mut &[u8], remove: &[u8]) {
    let i = match find_first_not_of(s, remove) {
        Some(i) => i,
        None => s.len(),
    };
    *s = &s[i..];
}

/// The proxy uses StructuredHeaderParser::kFinal with strict=false.
pub(super) struct StructuredHeaderParser<'a> {
    pub(super) input: &'a [u8],
}

impl<'a> StructuredHeaderParser<'a> {
    pub(super) fn new(str: &'a [u8]) -> StructuredHeaderParser<'a> {
        let mut p = StructuredHeaderParser { input: str };
        p.skip_whitespaces();
        p
    }

    pub(super) fn finish_parsing(&mut self) -> bool {
        self.skip_whitespaces();
        self.input.is_empty()
    }

    pub(super) fn read_item(&mut self) -> Option<ParameterizedItem> {
        let item = self.read_bare_item()?;
        let parameters = self.read_parameters()?;
        Some(ParameterizedItem {
            item,
            params: parameters,
        })
    }

    pub(super) fn read_bare_item(&mut self) -> Option<Item> {
        if self.input.is_empty() {
            return None;
        }
        match self.input[0] {
            b'"' => self.read_string(),
            b'*' => self.read_token(),
            b':' => self.read_byte_sequence(),
            b'?' => self.read_boolean(),
            _ => {
                if self.input[0] == b'-' || ascii_is_digit(self.input[0]) {
                    return self.read_number();
                }
                if ascii_is_alpha(self.input[0]) {
                    return self.read_token();
                }
                None
            }
        }
    }

    pub(super) fn read_dictionary(&mut self) -> Option<Dictionary> {
        let mut members = Dictionary::default();
        while !self.input.is_empty() {
            let key = self.read_key()?;
            let member: ParameterizedMember;
            if self.consume_char(b'=') {
                member = self.read_item_or_inner_list()?;
            } else {
                let parameters = self.read_parameters()?;
                member = new_item_member(true, parameters);
            }

            *members.index(key) = member;
            self.skip_ows();
            if self.input.is_empty() {
                break;
            }
            if !self.consume_char(b',') {
                return None;
            }
            self.skip_ows();
            if self.input.is_empty() {
                return None;
            }
        }
        Some(members)
    }

    pub(super) fn read_item_or_inner_list(&mut self) -> Option<ParameterizedMember> {
        let member_is_inner_list = !self.input.is_empty() && self.input[0] == b'(';
        if member_is_inner_list {
            return self.read_inner_list();
        }
        let item = self.read_item()?;
        Some(new_item_member(item.item, item.params))
    }

    pub(super) fn read_parameters(&mut self) -> Option<Parameters> {
        let mut parameters = Parameters::new();
        let mut keys: HashSet<&'a [u8]> = HashSet::new();
        while self.consume_char(b';') {
            self.skip_whitespaces();
            let name = self.read_key()?;
            let is_duplicate_key = !keys.insert(name);
            let mut value = Item::Boolean(true);
            if self.consume_char(b'=') {
                let item = self.read_bare_item()?;
                value = item;
            }
            if is_duplicate_key {
                for i in 0..parameters.len() {
                    if parameters[i].name == name {
                        parameters[i].value = value;
                        break;
                    }
                }
            } else {
                parameters.push(Parameter {
                    name: name.to_vec(),
                    value,
                });
            }
        }
        Some(parameters)
    }

    pub(super) fn read_inner_list(&mut self) -> Option<ParameterizedMember> {
        if !self.consume_char(b'(') {
            return None;
        }
        let mut inner_list: Vec<ParameterizedItem> = Vec::new();
        loop {
            self.skip_whitespaces();
            if self.consume_char(b')') {
                let parameters = self.read_parameters()?;
                return Some(ParameterizedMember {
                    member: inner_list,
                    inner_list: true,
                    params: parameters,
                });
            }
            let item = self.read_item()?;
            inner_list.push(item);
            if self.input.is_empty() || self.input[0] != b' ' && self.input[0] != b')' {
                return None;
            }
        }
    }

    /// A key is never empty; None is the empty string the Go baseline
    /// returns on failure (std::nullopt in QUICHE).
    pub(super) fn read_key(&mut self) -> Option<&'a [u8]> {
        if self.input.is_empty() || !ascii_is_lower(self.input[0]) && self.input[0] != b'*' {
            return None;
        }
        let allowed_chars = KEY_CHARS;
        let length = match find_first_not_of(self.input, allowed_chars) {
            Some(length) => length,
            None => self.input.len(),
        };
        let key = &self.input[..length];
        self.input = &self.input[length..];
        Some(key)
    }

    pub(super) fn read_token(&mut self) -> Option<Item> {
        if self.input.is_empty() || !(ascii_is_alpha(self.input[0]) || self.input[0] == b'*') {
            return None;
        }
        let length = match find_first_not_of(self.input, TOKEN_CHARS) {
            Some(length) => length,
            None => self.input.len(),
        };
        let token = &self.input[..length];
        self.input = &self.input[length..];
        Some(Item::Token(Token(token.to_vec())))
    }

    pub(super) fn read_number(&mut self) -> Option<Item> {
        let is_negative = self.consume_char(b'-');
        let mut is_decimal = false;
        let mut decimal_position = 0;
        let mut i = 0;
        while i < self.input.len() {
            if i > 0 && self.input[i] == b'.' && !is_decimal {
                is_decimal = true;
                decimal_position = i;
                i += 1;
                continue;
            }
            if !ascii_is_digit(self.input[i]) {
                break;
            }
            i += 1;
        }
        if i == 0 {
            return None;
        }
        if !is_decimal {
            if i > 15 {
                return None;
            }
        } else {
            if decimal_position > 12 {
                return None;
            }
            if i - decimal_position > 4 {
                return None;
            }
            // The non-strict parser accepts a trailing decimal point.
        }

        let output_number_string = &self.input[..i];
        self.input = &self.input[i..];
        if is_decimal {
            let mut f: f64 = 0.0;
            if !simple_atod(output_number_string, &mut f) {
                return None;
            }
            if is_negative {
                return Some(Item::Decimal(-f));
            }
            return Some(Item::Decimal(f));
        }
        let mut n: i64 = 0;
        if !simple_atoi(output_number_string, &mut n) {
            return None;
        }
        if is_negative {
            return Some(Item::Integer(n.wrapping_neg()));
        }
        Some(Item::Integer(n))
    }

    pub(super) fn read_string(&mut self) -> Option<Item> {
        let mut s: Vec<u8> = Vec::new();
        if !self.consume_char(b'"') {
            return None;
        }
        while !self.consume_char(b'"') {
            let mut i = 0;
            while i < self.input.len() {
                let c = self.input[i];
                if !ascii_is_print(c) {
                    return None;
                }
                if c == b'"' || c == b'\\' {
                    break;
                }
                i += 1;
            }
            if i == self.input.len() {
                return None;
            }
            s.extend_from_slice(&self.input[..i]);
            self.input = &self.input[i..];
            if self.consume_char(b'\\') {
                if self.input.is_empty() {
                    return None;
                }
                if self.input[0] != b'"' && self.input[0] != b'\\' {
                    return None;
                }
                s.push(self.input[0]);
                self.input = &self.input[1..];
            }
        }
        Some(Item::String(s))
    }

    pub(super) fn read_byte_sequence(&mut self) -> Option<Item> {
        const DELIMITER: u8 = b':';
        if !self.consume_char(DELIMITER) {
            return None;
        }
        let length = self.input.iter().position(|&c| c == DELIMITER)?;
        let encoded = &self.input[..length];
        let mut binary = strict_base64_decode(encoded);
        if binary.is_none() {
            binary = lenient_base64_decode(encoded);
        }
        let binary = binary?;
        self.input = &self.input[length..];
        self.consume_char(DELIMITER);
        Some(Item::ByteSequence(binary))
    }

    pub(super) fn read_boolean(&mut self) -> Option<Item> {
        if !self.consume_char(b'?') {
            return None;
        }
        if self.consume_char(b'1') {
            return Some(Item::Boolean(true));
        }
        if self.consume_char(b'0') {
            return Some(Item::Boolean(false));
        }
        None
    }

    pub(super) fn skip_whitespaces(&mut self) {
        strip_left(&mut self.input, SP);
    }

    pub(super) fn skip_ows(&mut self) {
        strip_left(&mut self.input, OWS);
    }

    pub(super) fn consume_char(&mut self, expected: u8) -> bool {
        if !self.input.is_empty() && self.input[0] == expected {
            self.input = &self.input[1..];
            return true;
        }
        false
    }
}

#[derive(Default)]
pub(super) struct StructuredHeaderSerializer {
    pub(super) output: Vec<u8>,
}

impl StructuredHeaderSerializer {
    /// `std::string Output() &&`: hands over the serialized bytes.
    pub(super) fn output(self) -> Vec<u8> {
        self.output
    }

    pub(super) fn write_list(&mut self, value: &[ParameterizedMember]) -> bool {
        let mut first = true;
        for member in value {
            if !first {
                self.output.extend_from_slice(b", ");
            }
            if !self.write_parameterized_member(member) {
                return false;
            }
            first = false;
        }
        true
    }

    pub(super) fn write_item(&mut self, value: &ParameterizedItem) -> bool {
        if !self.write_bare_item(&value.item) {
            return false;
        }
        self.write_parameters(&value.params)
    }

    pub(super) fn write_bare_item(&mut self, value: &Item) -> bool {
        match value {
            Item::String(v) => {
                self.output.push(b'"');
                for i in 0..v.len() {
                    let c = v[i];
                    if !ascii_is_print(c) {
                        return false;
                    }
                    if c == b'\\' || c == b'"' {
                        self.output.push(b'\\');
                    }
                    self.output.push(c);
                }
                self.output.push(b'"');
                true
            }
            Item::Token(v) => {
                if !is_valid_token(&v.0) {
                    return false;
                }
                self.output.extend_from_slice(&v.0);
                true
            }
            Item::ByteSequence(v) => {
                self.output.push(b':');
                self.output.extend_from_slice(&base64_escape(v));
                self.output.push(b':');
                true
            }
            Item::Integer(v) => {
                let v = *v;
                if v > MAX_INTEGER || v < MIN_INTEGER {
                    return false;
                }
                self.output.extend_from_slice(v.to_string().as_bytes());
                true
            }
            Item::Decimal(v) => {
                let mut decimal_value = *v;
                if decimal_value.is_nan()
                    || decimal_value.is_infinite()
                    || decimal_value.abs() >= TOO_LARGE_DECIMAL
                {
                    return false;
                }
                if decimal_value < 0.0 {
                    self.output.push(b'-');
                }
                decimal_value = decimal_value.abs();
                // fmod: the remainder operator on f64 is exact, like math.Mod.
                let remainder = decimal_value % 0.002;
                if remainder == 0.0005 {
                    decimal_value -= 0.0005;
                } else if remainder == 0.0015 {
                    decimal_value += 0.0005;
                } else {
                    decimal_value = (decimal_value * 1000.0).round() / 1000.0;
                }
                let mut buffer = [0u8; 17];
                let formatted_number = format_structured_decimal(&mut buffer, decimal_value);
                // find_last_not_of('0'): the formatted number always has a '.'.
                let mut trimmed = formatted_number.len();
                while trimmed > 0 && formatted_number[trimmed - 1] == b'0' {
                    trimmed -= 1;
                }
                let mut truncate_index = trimmed - 1;
                if formatted_number[truncate_index] == b'.' {
                    truncate_index += 1;
                }
                self.output
                    .extend_from_slice(&formatted_number[..truncate_index + 1]);
                true
            }
            Item::Boolean(v) => {
                if *v {
                    self.output.extend_from_slice(b"?1");
                } else {
                    self.output.extend_from_slice(b"?0");
                }
                true
            }
            Item::Null => false,
        }
    }

    pub(super) fn write_dictionary(&mut self, value: &Dictionary) -> bool {
        let mut first = true;
        for entry in &value.0 {
            let (dict_key, dict_value) = (&entry.key, &entry.value);
            if !first {
                self.output.extend_from_slice(b", ");
            }
            if !self.write_key(dict_key) {
                return false;
            }
            first = false;
            if !dict_value.inner_list
                && !dict_value.member.is_empty()
                && is_boolean_true(&dict_value.member[0].item)
            {
                if !self.write_parameters(&dict_value.params) {
                    return false;
                }
            } else {
                self.output.push(b'=');
                if !self.write_parameterized_member(dict_value) {
                    return false;
                }
            }
        }
        true
    }

    pub(super) fn write_parameterized_member(&mut self, value: &ParameterizedMember) -> bool {
        if value.inner_list {
            if !self.write_inner_list(&value.member) {
                return false;
            }
        } else {
            if value.member.len() != 1 || !self.write_item(&value.member[0]) {
                return false;
            }
        }
        self.write_parameters(&value.params)
    }

    pub(super) fn write_inner_list(&mut self, value: &[ParameterizedItem]) -> bool {
        self.output.push(b'(');
        let mut first = true;
        for member in value {
            if !first {
                self.output.push(b' ');
            }
            if !self.write_item(member) {
                return false;
            }
            first = false;
        }
        self.output.push(b')');
        true
    }

    pub(super) fn write_parameters(&mut self, value: &[Parameter]) -> bool {
        for param in value {
            let (param_name, param_value) = (&param.name, &param.value);
            self.output.push(b';');
            if !self.write_key(param_name) {
                return false;
            }
            if *param_value == Item::Null || is_boolean_true(param_value) {
                continue;
            }
            self.output.push(b'=');
            if !self.write_bare_item(param_value) {
                return false;
            }
        }
        true
    }

    pub(super) fn write_key(&mut self, value: &[u8]) -> bool {
        if value.is_empty() {
            return false;
        }
        if find_first_not_of(value, KEY_CHARS).is_some() {
            return false;
        }
        if !ascii_is_lower(value[0]) && value[0] != b'*' {
            return false;
        }
        self.output.extend_from_slice(value);
        true
    }
}

pub(super) fn is_boolean_true(item: &Item) -> bool {
    matches!(item, Item::Boolean(true))
}

pub(super) fn is_valid_token(str: &[u8]) -> bool {
    if str.is_empty() || !(ascii_is_alpha(str[0]) || str[0] == b'*') {
        return false;
    }
    if find_first_not_of(str, TOKEN_CHARS).is_some() {
        return false;
    }
    true
}

/// A member holding a single item (`ParameterizedMember(Item, Parameters)`).
pub fn new_item_member(id: impl Into<Item>, ps: Parameters) -> ParameterizedMember {
    ParameterizedMember {
        member: vec![ParameterizedItem {
            item: id.into(),
            params: Parameters::new(),
        }],
        inner_list: false,
        params: ps,
    }
}

impl ParameterizedMember {
    pub fn get_with_params_if_item(&self) -> Option<(&Item, &Parameters)> {
        if self.inner_list || self.member.is_empty() {
            return None;
        }
        Some((&self.member[0].item, &self.params))
    }
}

impl Dictionary {
    /// index is Dictionary::operator[](absl::string_view), including insertion
    /// of an empty member when the key does not yet exist.
    pub fn index(&mut self, key: &[u8]) -> &mut ParameterizedMember {
        if let Some(i) = self.find_index(key) {
            return &mut self.0[i].value;
        }
        self.0.push(DictionaryEntry {
            key: key.to_vec(),
            value: ParameterizedMember::default(),
        });
        let last = self.0.len() - 1;
        &mut self.0[last].value
    }

    pub(super) fn find(&self, key: &[u8]) -> Option<&DictionaryEntry> {
        let i = self.find_index(key)?;
        Some(&self.0[i])
    }

    // The position `find` reports, for callers that go on to modify the entry.
    fn find_index(&self, key: &[u8]) -> Option<usize> {
        for i in 0..self.0.len() {
            if self.0[i].key == key {
                return Some(i);
            }
        }
        None
    }
}

pub fn parse_dictionary(str: &[u8]) -> Option<Dictionary> {
    let mut parser = StructuredHeaderParser::new(str);
    let dictionary = parser.read_dictionary();
    if dictionary.is_some() && parser.finish_parsing() {
        return dictionary;
    }
    None
}

pub fn serialize_item(value: &Item) -> Option<Vec<u8>> {
    let mut s = StructuredHeaderSerializer::default();
    if s.write_bare_item(value) {
        return Some(s.output());
    }
    None
}

pub fn serialize_list(value: &[ParameterizedMember]) -> Option<Vec<u8>> {
    let mut s = StructuredHeaderSerializer::default();
    if s.write_list(value) {
        return Some(s.output());
    }
    None
}

pub fn serialize_dictionary(value: &Dictionary) -> Option<Vec<u8>> {
    let mut s = StructuredHeaderSerializer::default();
    if s.write_dictionary(value) {
        return Some(s.output());
    }
    None
}
