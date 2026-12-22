// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Rust translation of base/strings/string_tokenizer.h in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

/// StringViewTokenizer is the byte tokenizer with kIncludeInTokens used
/// by HttpUtil. The token boundaries index the original string.
///
/// The input must outlive the tokenizer. The delimiters and the quote
/// characters are owned, as in the C++ class.
#[derive(Clone, Debug)]
pub struct StringViewTokenizer<'a> {
    input: &'a [u8],
    pub token_begin: usize,
    pub token_end: usize,
    delims: Vec<u8>,
    pub quote_chars: Vec<u8>,
    pub return_empty_tokens: bool,
    token_is_delim: bool,
}

impl<'a> StringViewTokenizer<'a> {
    pub fn new(input: &'a [u8], delims: &[u8]) -> Self {
        StringViewTokenizer {
            input,
            token_begin: 0,
            token_end: 0,
            delims: delims.to_vec(),
            quote_chars: Vec::new(),
            return_empty_tokens: false,
            token_is_delim: true,
        }
    }

    /// Call this method to advance the tokenizer to the next delimiter. This
    /// returns false if the tokenizer is complete. This method must be called
    /// before calling any of the token* methods.
    pub fn get_next(&mut self) -> bool {
        if self.quote_chars.is_empty() && !self.return_empty_tokens {
            return self.quick_get_next();
        }
        self.full_get_next()
    }

    pub fn token(&self) -> &'a [u8] {
        &self.input[self.token_begin..self.token_end]
    }

    // Implementation of GetNext() for when we have no quote characters. We
    // have two separate implementations because AdvanceOne() is a hot spot
    // in large text files with large tokens.
    fn quick_get_next(&mut self) -> bool {
        self.token_is_delim = false;
        loop {
            self.token_begin = self.token_end;
            if self.token_end == self.input.len() {
                self.token_is_delim = true;
                return false;
            }
            self.token_end += 1;
            if !self.is_delim(self.input[self.token_begin]) {
                break;
            }
            // else skip over delimiter.
        }
        while self.token_end != self.input.len() && !self.is_delim(self.input[self.token_end]) {
            self.token_end += 1;
        }
        true
    }

    // Implementation of GetNext() for when we have to take quotes into
    // account.
    fn full_get_next(&mut self) -> bool {
        let mut state = AdvanceState::default();
        loop {
            if self.token_is_delim {
                // Last token was a delimiter. Note: This is also the case at
                // the start.
                //
                // The next token is always a non-delimiting token. It could be
                // empty, however.
                self.token_is_delim = false;
                self.token_begin = self.token_end;

                // Slurp all non-delimiter characters into the token.
                while self.token_end != self.input.len()
                    && self.advance_one(&mut state, self.input[self.token_end])
                {
                    self.token_end += 1;
                }

                // If it's non-empty, or empty tokens were requested, return
                // the token.
                if self.token_begin != self.token_end || self.return_empty_tokens {
                    return true;
                }
            }

            // Last token was a regular token.
            //
            // The next token is always a delimiter. It could be the end
            // however, but the end is also an implicit delimiter.
            self.token_is_delim = true;
            self.token_begin = self.token_end;

            if self.token_end == self.input.len() {
                return false;
            }

            // Look at the delimiter.
            self.token_end += 1;
        }
    }

    fn is_delim(&self, c: u8) -> bool {
        self.delims.contains(&c)
    }

    fn is_quote(&self, c: u8) -> bool {
        self.quote_chars.contains(&c)
    }

    // Returns true if a delimiter was not hit.
    fn advance_one(&self, state: &mut AdvanceState, c: u8) -> bool {
        if state.in_quote {
            if state.in_escape {
                state.in_escape = false;
            } else if c == b'\\' {
                state.in_escape = true;
            } else if c == state.quote_char {
                state.in_quote = false;
            }
        } else {
            if self.is_delim(c) {
                return false;
            }
            state.quote_char = c;
            state.in_quote = self.is_quote(c);
        }
        true
    }
}

#[derive(Default)]
struct AdvanceState {
    in_quote: bool,
    in_escape: bool,
    quote_char: u8,
}
