// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of ssl/ssl_cipher.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::mem;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CipherRule {
    CipherAdd = 1,
    CipherKill,
    CipherDelete,
    CipherOrder,
    CipherSpecial,
}

use CipherRule::*;

/// An entry of a `CipherOrderList`, which is linked by index into its `entries`.
pub(super) struct CipherOrderEntry {
    pub(super) cipher: &'static CipherSuite,
    pub(super) active: bool,
    pub(super) in_group: bool,
    pub(super) next: Option<usize>,
    pub(super) prev: Option<usize>,
}

pub(super) struct CipherAlias {
    pub(super) name: &'static str,
    pub(super) mkey: KeyExchange,
    pub(super) auth: AuthType,
    pub(super) enc: CipherType,
    pub(super) mac: CipherMAC,
    pub(super) min_version: u16,
    pub(super) include_deprecated: bool,
}

pub(super) const ANY_MKEY: KeyExchange = !0;
pub(super) const ANY_AUTH: AuthType = !0;
pub(super) const ANY_ENC: CipherType = !0;
pub(super) const ANY_MAC: CipherMAC = !0;

const fn alias(
    name: &'static str,
    mkey: KeyExchange,
    auth: AuthType,
    enc: CipherType,
    mac: CipherMAC,
    min_version: u16,
    include_deprecated: bool,
) -> CipherAlias {
    CipherAlias { name, mkey, auth, enc, mac, min_version, include_deprecated }
}

#[rustfmt::skip]
pub(super) static CIPHER_ALIASES: [CipherAlias; 27] = [
    alias("ALL", ANY_MKEY, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("kRSA", K_RSA, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("kECDHE", K_ECDHE, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("kEECDH", K_ECDHE, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("ECDH", K_ECDHE, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("kPSK", K_PSK, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("aRSA", ANY_MKEY, A_RSA_SIGN | A_RSA_DECRYPT, ANY_ENC, ANY_MAC, 0, false),
    alias("aECDSA", ANY_MKEY, A_ECDSA, ANY_ENC, ANY_MAC, 0, false),
    alias("ECDSA", ANY_MKEY, A_ECDSA, ANY_ENC, ANY_MAC, 0, false),
    alias("aPSK", ANY_MKEY, A_PSK, ANY_ENC, ANY_MAC, 0, false),
    alias("ECDHE", K_ECDHE, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("EECDH", K_ECDHE, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("RSA", K_RSA, A_RSA_SIGN | A_RSA_DECRYPT, ANY_ENC, ANY_MAC, 0, false),
    alias("PSK", K_PSK, A_PSK, ANY_ENC, ANY_MAC, 0, false),
    alias("3DES", ANY_MKEY, ANY_AUTH, TRIPLE_DES, ANY_MAC, 0, true),
    alias("AES128", ANY_MKEY, ANY_AUTH, AES128_CBC | AES128_GCM, ANY_MAC, 0, false),
    alias("AES256", ANY_MKEY, ANY_AUTH, AES256_CBC | AES256_GCM, ANY_MAC, 0, false),
    alias("AES", ANY_MKEY, ANY_AUTH, AES_ALL, ANY_MAC, 0, false),
    alias("AESGCM", ANY_MKEY, ANY_AUTH, AES128_GCM | AES256_GCM, ANY_MAC, 0, false),
    alias("CHACHA20", ANY_MKEY, ANY_AUTH, CHACHA20_POLY1305, ANY_MAC, 0, false),
    alias("SHA1", ANY_MKEY, ANY_AUTH, ANY_ENC, MAC_SHA1, 0, false),
    alias("SHA", ANY_MKEY, ANY_AUTH, ANY_ENC, MAC_SHA1, 0, false),
    alias("SSLv3", ANY_MKEY, ANY_AUTH, ANY_ENC, ANY_MAC, SSL3_VERSION, false),
    alias("TLSv1", ANY_MKEY, ANY_AUTH, ANY_ENC, ANY_MAC, SSL3_VERSION, false),
    alias("TLSv1.2", ANY_MKEY, ANY_AUTH, ANY_ENC, ANY_MAC, TLS12, false),
    alias("HIGH", ANY_MKEY, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
    alias("FIPS", ANY_MKEY, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false),
];

pub(super) fn is_cipher_list_separator(ch: u8, strict: bool) -> bool {
    if ch == b':' {
        return true;
    }
    !strict && (ch == b' ' || ch == b';' || ch == b',')
}

pub(super) struct CipherOrderList {
    pub(super) entries: Vec<CipherOrderEntry>,
    pub(super) head: Option<usize>,
    pub(super) tail: Option<usize>,
}

impl CipherOrderList {
    pub(super) fn append_tail(&mut self, curr: usize) {
        if Some(curr) == self.tail {
            return;
        }
        let (next, prev) = (self.entries[curr].next, self.entries[curr].prev);
        if Some(curr) == self.head {
            self.head = next;
        }
        if let Some(prev) = prev {
            self.entries[prev].next = next;
        }
        if let Some(next) = next {
            self.entries[next].prev = prev;
        }
        if let Some(tail) = self.tail {
            self.entries[tail].next = Some(curr);
        }
        self.entries[curr].prev = self.tail;
        self.entries[curr].next = None;
        self.tail = Some(curr);
    }

    pub(super) fn append_head(&mut self, curr: usize) {
        if Some(curr) == self.head {
            return;
        }
        let (next, prev) = (self.entries[curr].next, self.entries[curr].prev);
        if Some(curr) == self.tail {
            self.tail = prev;
        }
        if let Some(next) = next {
            self.entries[next].prev = prev;
        }
        if let Some(prev) = prev {
            self.entries[prev].next = next;
        }
        if let Some(head) = self.head {
            self.entries[head].prev = Some(curr);
        }
        self.entries[curr].next = self.head;
        self.entries[curr].prev = None;
        self.head = Some(curr);
    }

    /// `alias` is only used, and required, if `cipher_id` is zero and `strength_bits` is -1.
    pub(super) fn apply_rule(
        &mut self,
        cipher_id: u16,
        alias: Option<&CipherAlias>,
        rule: CipherRule,
        strength_bits: i32,
        in_group: bool,
    ) {
        if cipher_id == 0 && strength_bits == -1 {
            let Some(alias) = alias else { return };
            if alias.min_version == 0 && (alias.mkey == 0 || alias.auth == 0 || alias.enc == 0 || alias.mac == 0) {
                return;
            }
        }
        let reverse = rule == CipherDelete;
        let (mut next, mut last) = (self.head, self.tail);
        if reverse {
            (next, last) = (self.tail, self.head);
        }
        let mut curr = None;
        while curr != last {
            curr = next;
            let Some(i) = curr else {
                break;
            };
            let entry = &self.entries[i];
            if reverse {
                next = entry.prev;
            } else {
                next = entry.next;
            }
            let cp = entry.cipher;
            if cipher_id != 0 {
                if cipher_id != cp.id {
                    continue;
                }
            } else if strength_bits >= 0 {
                if strength_bits != cp.bits() {
                    continue;
                }
            } else if let Some(alias) = alias {
                if alias.mkey & cp.mkey == 0
                    || alias.auth & cp.auth == 0
                    || alias.enc & cp.enc == 0
                    || alias.mac & cp.mac == 0
                    || (alias.min_version != 0 && cp.min_version() != alias.min_version)
                    || (!alias.include_deprecated && cp.is_deprecated())
                {
                    continue;
                }
            }
            match rule {
                CipherAdd => {
                    if !self.entries[i].active {
                        self.append_tail(i);
                        self.entries[i].active = true;
                        self.entries[i].in_group = in_group;
                    }
                }
                CipherOrder => {
                    if self.entries[i].active {
                        self.append_tail(i);
                        self.entries[i].in_group = false;
                    }
                }
                CipherDelete => {
                    if self.entries[i].active {
                        self.append_head(i);
                        self.entries[i].active = false;
                        self.entries[i].in_group = false;
                    }
                }
                CipherKill => {
                    let (entry_next, entry_prev) = (self.entries[i].next, self.entries[i].prev);
                    if self.head == Some(i) {
                        self.head = entry_next;
                    }
                    if self.tail == Some(i) {
                        self.tail = entry_prev;
                    }
                    self.entries[i].active = false;
                    if let Some(entry_next) = entry_next {
                        self.entries[entry_next].prev = entry_prev;
                    }
                    if let Some(entry_prev) = entry_prev {
                        self.entries[entry_prev].next = entry_next;
                    }
                    self.entries[i].next = None;
                    self.entries[i].prev = None;
                }
                CipherSpecial => {}
            }
        }
    }

    pub(super) fn strength_sort(&mut self) {
        let mut max_strength_bits = 0;
        let mut curr = self.head;
        while let Some(i) = curr {
            let entry = &self.entries[i];
            if entry.active && entry.cipher.bits() > max_strength_bits {
                max_strength_bits = entry.cipher.bits();
            }
            curr = entry.next;
        }
        let mut number_uses = vec![0; max_strength_bits as usize + 1];
        let mut curr = self.head;
        while let Some(i) = curr {
            let entry = &self.entries[i];
            if entry.active {
                number_uses[entry.cipher.bits() as usize] += 1;
            }
            curr = entry.next;
        }
        for i in (0..=max_strength_bits).rev() {
            if number_uses[i as usize] != 0 {
                self.apply_rule(0, None, CipherOrder, i, false);
            }
        }
    }

    pub(super) fn process_rule_string(&mut self, rules: &str, strict: bool) -> Result<(), Error> {
        let rules = rules.as_bytes();
        let (mut in_group, mut has_group) = (false, false);
        let mut i = 0;
        let peek = |i: usize| -> u8 {
            if i == rules.len() {
                return 0;
            }
            rules[i]
        };
        loop {
            let mut ch = peek(i);
            if ch == 0 {
                break;
            }
            let mut rule = CipherAdd;
            if in_group {
                if ch == b']' {
                    if let Some(tail) = self.tail {
                        self.entries[tail].in_group = false;
                    }
                    in_group = false;
                    i += 1;
                    continue;
                }
                if ch == b'|' {
                    i += 1;
                    continue;
                }
                if !mem::is_alnum(ch) {
                    return Err(SSL_R_UNEXPECTED_OPERATOR_IN_GROUP.into());
                }
            } else {
                match ch {
                    b'-' => {
                        rule = CipherDelete;
                        i += 1;
                    }
                    b'+' => {
                        rule = CipherOrder;
                        i += 1;
                    }
                    b'!' => {
                        rule = CipherKill;
                        i += 1;
                    }
                    b'@' => {
                        rule = CipherSpecial;
                        i += 1;
                    }
                    b'[' => {
                        in_group = true;
                        has_group = true;
                        i += 1;
                        continue;
                    }
                    _ => {}
                }
            }
            if has_group && rule != CipherAdd {
                return Err(SSL_R_MIXED_SPECIAL_OPERATOR_WITH_GROUPS.into());
            }
            if is_cipher_list_separator(ch, strict) {
                i += 1;
                continue;
            }
            let mut multi = false;
            let mut cipher_id = 0;
            let mut alias = alias("", ANY_MKEY, ANY_AUTH, ANY_ENC, ANY_MAC, 0, false);
            let mut skip_rule = false;
            alias.include_deprecated = rule != CipherAdd;
            let mut token: &[u8];
            loop {
                ch = peek(i);
                let start = i;
                while mem::is_alnum(ch) || ch == b'-' || ch == b'.' || ch == b'_' {
                    i += 1;
                    ch = peek(i);
                }
                token = &rules[start..i];
                if token.is_empty() {
                    return Err(SSL_R_INVALID_COMMAND.into());
                }
                if rule == CipherSpecial {
                    break;
                }
                if !multi && ch != b'+' {
                    for cipher in &CIPHERS {
                        if cipher.name.as_bytes() == token || cipher.standard_name.as_bytes() == token {
                            cipher_id = cipher.id;
                            break;
                        }
                    }
                }
                if cipher_id == 0 {
                    let mut found = false;
                    for a in &CIPHER_ALIASES {
                        if a.name.as_bytes() != token {
                            continue;
                        }
                        alias.mkey &= a.mkey;
                        alias.auth &= a.auth;
                        alias.enc &= a.enc;
                        alias.mac &= a.mac;
                        alias.include_deprecated = alias.include_deprecated || a.include_deprecated;
                        if alias.min_version != 0 && alias.min_version != a.min_version {
                            skip_rule = true;
                        } else {
                            alias.min_version = a.min_version;
                        }
                        found = true;
                        break;
                    }
                    if !found {
                        skip_rule = true;
                        if strict {
                            return Err(SSL_R_INVALID_COMMAND.into());
                        }
                    }
                }
                if ch != b'+' {
                    break;
                }
                i += 1;
                multi = true;
            }
            if rule == CipherSpecial {
                if token != b"STRENGTH" {
                    return Err(SSL_R_INVALID_COMMAND.into());
                }
                self.strength_sort();
                while peek(i) != 0 && !is_cipher_list_separator(peek(i), strict) {
                    i += 1;
                }
            } else if !skip_rule {
                self.apply_rule(cipher_id, Some(&alias), rule, -1, in_group);
            }
        }
        if in_group {
            return Err(SSL_R_INVALID_COMMAND.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct CipherPreferenceList {
    pub(super) ciphers: Vec<&'static CipherSuite>,
    pub(super) in_group_flags: Vec<bool>,
}

impl CipherPreferenceList {
    pub(super) fn init(&mut self, ciphers: Vec<&'static CipherSuite>, in_group_flags: Vec<bool>) -> bool {
        if ciphers.len() != in_group_flags.len() {
            return false;
        }
        if in_group_flags.last() == Some(&true) {
            return false;
        }
        self.ciphers = ciphers;
        self.in_group_flags = in_group_flags;
        true
    }

    pub(super) fn init_ids(&mut self, cipher_ids: &[u16], in_group_flags: &[bool]) -> bool {
        if cipher_ids.len() != in_group_flags.len() {
            return false;
        }
        let mut ciphers = Vec::with_capacity(cipher_ids.len());
        for &cipher_id in cipher_ids {
            let Some(cipher) = get_cipher_by_value(cipher_id) else {
                return false;
            };
            ciphers.push(cipher);
        }
        self.init(ciphers, in_group_flags.to_vec())
    }

    pub(super) fn copy_from(&mut self, other: &CipherPreferenceList) -> bool {
        self.init(other.ciphers.clone(), other.in_group_flags.clone())
    }

    pub(super) fn contains(&self, cipher_id: u16) -> bool {
        for cipher in &self.ciphers {
            if cipher.id == cipher_id {
                return true;
            }
        }
        false
    }
}

impl CipherSuite {
    pub(super) fn is_deprecated(&self) -> bool {
        self.id == 0xc023 || self.id == 0xc027 || self.enc == TRIPLE_DES
    }
}

pub(super) const DEFAULT_CIPHER_LIST: &str = "ALL";

pub(super) fn create_cipher_list(
    out_cipher_list: &mut CipherPreferenceList,
    rule_str: &str,
    has_aes_hw: bool,
    strict: bool,
) -> Result<(), Error> {
    const AES_CIPHERS: [u16; 4] = [0xc02b, 0xc02f, 0xc02c, 0xc030];
    const CHACHA_CIPHERS: [u16; 3] = [0xcca9, 0xcca8, 0xccac];
    const LEGACY_CIPHERS: [u16; 15] = [
        0xc009, 0xc013, 0xc035, 0xc00a, 0xc014, 0xc036, //
        0xc023, 0xc027, 0x009c, 0x009d, 0x002f, 0x008c, 0x0035, 0x008d, 0x000a,
    ];
    const CO_LIST_LEN: usize = AES_CIPHERS.len() + CHACHA_CIPHERS.len() + LEGACY_CIPHERS.len();

    let mut ids = Vec::with_capacity(CO_LIST_LEN);
    if has_aes_hw {
        ids.extend_from_slice(&AES_CIPHERS);
    }
    ids.extend_from_slice(&CHACHA_CIPHERS);
    if !has_aes_hw {
        ids.extend_from_slice(&AES_CIPHERS);
    }
    ids.extend_from_slice(&LEGACY_CIPHERS);

    let mut co_list = Vec::with_capacity(CO_LIST_LEN);
    for (i, &id) in ids.iter().enumerate() {
        co_list.push(CipherOrderEntry {
            cipher: get_cipher_by_value(id).expect("TLS: unknown cipher in the default order"),
            active: false,
            in_group: false,
            next: if i + 1 < CO_LIST_LEN { Some(i + 1) } else { None },
            prev: i.checked_sub(1),
        });
    }
    let mut order = CipherOrderList { entries: co_list, head: Some(0), tail: Some(CO_LIST_LEN - 1) };

    let mut rule_p = rule_str;
    if let Some(rest) = rule_str.strip_prefix("DEFAULT") {
        order.process_rule_string(DEFAULT_CIPHER_LIST, strict)?;
        rule_p = rest;
        if let Some(rest) = rule_p.strip_prefix(':') {
            rule_p = rest;
        }
    }
    if !rule_p.is_empty() {
        order.process_rule_string(rule_p, strict)?;
    }

    let mut cipher_stack = Vec::with_capacity(CO_LIST_LEN);
    let mut in_group_flags = Vec::with_capacity(CO_LIST_LEN);
    let mut curr = order.head;
    while let Some(i) = curr {
        let entry = &order.entries[i];
        if entry.active {
            cipher_stack.push(entry.cipher);
            in_group_flags.push(entry.in_group);
        }
        curr = entry.next;
    }

    if !out_cipher_list.init(cipher_stack, in_group_flags) {
        return Err(ERR_R_INTERNAL_ERROR.into());
    }
    if out_cipher_list.ciphers.is_empty() {
        return Err(SSL_R_NO_CIPHER_MATCH.into());
    }
    Ok(())
}

pub(super) fn create_default_tls13_cipher_list(
    out_cipher_list: &mut CipherPreferenceList,
    has_aes_hw: bool,
) -> bool {
    const CIPHERS_AES_HARDWARE: [u16; 3] = [0x1301, 0x1302, 0x1303];
    const IN_GROUP_FLAGS_AES_HARDWARE: [bool; 3] = [true, true, false];
    const CIPHERS_NO_AES_HARDWARE: [u16; 3] = [0x1303, 0x1301, 0x1302];
    const IN_GROUP_FLAGS_NO_AES_HARDWARE: [bool; 3] = [false, true, false];

    let (mut ciphers, mut in_group_flags) = (CIPHERS_AES_HARDWARE, IN_GROUP_FLAGS_AES_HARDWARE);
    if !has_aes_hw {
        (ciphers, in_group_flags) = (CIPHERS_NO_AES_HARDWARE, IN_GROUP_FLAGS_NO_AES_HARDWARE);
    }
    *out_cipher_list = CipherPreferenceList::default();
    out_cipher_list.init_ids(&ciphers, &in_group_flags)
}
