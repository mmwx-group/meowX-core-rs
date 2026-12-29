use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic ServerHello.random value.
const HELLO_RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

// Incrementally locate TLS records without making an application wait for a full
// record. Kept for VLESS Vision compatibility.
#[derive(Default)]
pub struct Records {
    header: [u8; 5],
    header_used: usize,
    left: usize,
    hello: Vec<u8>,
    disabled: bool,
}

pub fn ciphertext_len(header: &[u8]) -> Option<usize> {
    if header.len() < 5 || header[..3] != [23, 3, 3] {
        return None;
    }
    let size = u16::from_be_bytes([header[3], header[4]]) as usize;
    (17..=16640).contains(&size).then_some(5 + size)
}

impl Records {
    pub fn is_non_tls(&self) -> bool {
        self.disabled
    }

    // Return the offset immediately after the first complete TLS 1.3
    // application-data record. Its header or content may span several calls.
    pub fn observe(&mut self, bytes: &[u8], server: bool, tls13: &AtomicBool) -> Option<usize> {
        let mut pos = 0;
        while !self.disabled && pos < bytes.len() {
            if self.header_used < 5 {
                let n = (5 - self.header_used).min(bytes.len() - pos);
                self.header[self.header_used..self.header_used + n]
                    .copy_from_slice(&bytes[pos..pos + n]);
                self.header_used += n;
                pos += n;
                if self.header_used < 5 {
                    break;
                }
                self.left = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                if !(20..=23).contains(&self.header[0])
                    || self.header[1] != 3
                    || self.header[2] > 3
                    || self.left > 18432
                {
                    self.disabled = true;
                    return None;
                }
            }
            let n = self.left.min(bytes.len() - pos);
            if server && self.header[0] == 22 && !tls13.load(Ordering::Relaxed) {
                self.hello.extend_from_slice(&bytes[pos..pos + n]);
            }
            self.left -= n;
            pos += n;
            if self.left == 0 {
                self.header_used = 0;
                if !self.hello.is_empty() {
                    if server_hello_13(&self.hello) {
                        tls13.store(true, Ordering::Relaxed)
                    }
                    self.hello.clear();
                }
                if tls13.load(Ordering::Relaxed) && ciphertext_len(&self.header).is_some() {
                    return Some(pos);
                }
            }
        }
        None
    }
}

/// Shared bidirectional state for one Miu v3 stream.
/// Ghost RAW is permitted ONLY after BOTH a valid inner ClientHello on the uplink AND a valid
/// non-HRR TLS 1.3 ServerHello on the downlink have been verified — preventing a malicious
/// plaintext server from forging a ServerHello to strip outer encryption.
#[derive(Default)]
pub struct MiuStreamState {
    pub client_hello: AtomicBool,
    pub server_hello13: AtomicBool,
}

impl MiuStreamState {
    pub fn is_tls13(&self) -> bool {
        self.client_hello.load(Ordering::Acquire) && self.server_hello13.load(Ordering::Acquire)
    }
}

/// Bidirectional inner TLS 1.3 record scanner for Miu v3 (matches Go `scan.go`).
pub struct MiuScan {
    state: Arc<MiuStreamState>,
    hdr: [u8; 5],
    hdr_len: usize,
    need: usize,
    // One pending handshake message, including its four-byte header. A TLS
    // record may end in the middle of either the header or the body.
    hs: Vec<u8>,
    in_hs: bool,
    seen: usize,
    dead: bool,
    ready: bool,
    follow: bool,
    lost: bool,
    check_ch: bool,
    saw_first: bool,
}

impl MiuScan {
    pub fn new_uplink(state: Arc<MiuStreamState>, enabled: bool) -> Self {
        Self {
            state,
            hdr: [0; 5],
            hdr_len: 0,
            need: 0,
            hs: Vec::new(),
            in_hs: false,
            seen: 0,
            dead: !enabled,
            ready: false,
            follow: true,
            lost: false,
            check_ch: true,
            saw_first: false,
        }
    }

    #[cfg(test)]
    pub fn new_uplink_sniff(state: Arc<MiuStreamState>) -> Self {
        Self {
            state,
            hdr: [0; 5],
            hdr_len: 0,
            need: 0,
            hs: Vec::new(),
            in_hs: false,
            seen: 0,
            dead: false,
            ready: false,
            follow: false,
            lost: false,
            check_ch: true,
            saw_first: false,
        }
    }

    pub fn new_downlink(state: Arc<MiuStreamState>, enabled: bool, follow: bool) -> Self {
        Self {
            state,
            hdr: [0; 5],
            hdr_len: 0,
            need: 0,
            hs: Vec::new(),
            in_hs: false,
            seen: 0,
            dead: !enabled,
            ready: false,
            follow,
            lost: false,
            check_ch: false,
            saw_first: false,
        }
    }

    pub fn is_lost(&self) -> bool {
        self.lost
    }

    #[cfg(test)]
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    pub fn at_boundary(&self) -> bool {
        self.need == 0 && self.hdr_len == 0
    }

    #[cfg(test)]
    /// Server uplink sniff: verifies only the opening inner TLS ClientHello.
    pub fn feed_uplink_sniff(&mut self, b: &[u8]) {
        if self.dead || self.state.client_hello.load(Ordering::Relaxed) {
            return;
        }
        self.walk_sniff_prefix(b);
        if self.seen == crate::miu_wire::SNIFF_LIMIT
            && !self.state.client_hello.load(Ordering::Relaxed)
        {
            self.stop_sniffing();
        }
    }

    fn stop_sniffing(&mut self) {
        self.dead = true;
        self.hs = Vec::new();
    }

    // A large read can straddle the limit. Inspect its in-budget prefix before
    // deciding whether the remaining bytes are still part of a handshake.
    fn walk_sniff_prefix<'a>(&mut self, b: &'a [u8]) -> &'a [u8] {
        let left = crate::miu_wire::SNIFF_LIMIT.saturating_sub(self.seen);
        let (head, rest) = b.split_at(left.min(b.len()));
        self.seen += head.len();
        self.walk(head);
        rest
    }

    /// Consumes the next bytes of the direction and reports whether Ghost RAW may start after them.
    pub fn feed(&mut self, b: &[u8]) -> bool {
        if self.dead || self.lost {
            return false;
        }
        let mut rest = b;
        if !self.ready {
            rest = self.walk_sniff_prefix(b);
            if !self.ready {
                if self.seen == crate::miu_wire::SNIFF_LIMIT {
                    self.stop_sniffing();
                }
                return false;
            }
        }
        if self.follow && !rest.is_empty() {
            self.walk(rest);
        }
        !self.lost
    }

    // Parse only complete messages, never borrowing bytes from the next one.
    // HRR has the ServerHello shape but we still need the final ServerHello.
    fn finish_handshake_record(&mut self) {
        let expected = if self.check_ch { 1 } else { 2 };
        if self.hs[0] != expected {
            self.stop_sniffing();
            return;
        }
        let Some(len) = handshake_size(&self.hs) else {
            return;
        };
        if len > crate::miu_wire::SNIFF_LIMIT {
            self.stop_sniffing();
            return;
        }
        if self.hs.len() < len {
            return;
        }
        let msg = &self.hs[..len];
        if self.check_ch {
            if !is_tls_client_hello(msg) {
                self.stop_sniffing();
                return;
            }
            self.state.client_hello.store(true, Ordering::Release);
        } else {
            if !valid_tls13_server_hello(msg) {
                self.stop_sniffing();
                return;
            }
            if msg[6..38] == HELLO_RETRY {
                // A retry ends this flight. The next hello follows the client's response.
                if self.hs.len() != len {
                    self.stop_sniffing();
                } else {
                    self.hs = Vec::new();
                }
                return;
            }
            self.state.server_hello13.store(true, Ordering::Release);
        }
        self.hs = Vec::new();
    }

    /// Advances over `b` and returns `(first, last)` byte offsets immediately past the first and
    /// last inner TLS record that ended within `b`.
    pub fn walk(&mut self, b: &[u8]) -> (Option<usize>, Option<usize>) {
        let mut first = None;
        let mut last = None;
        let mut off = 0;
        while off < b.len() && !self.dead && !self.lost {
            if self.need > 0 {
                let k = self.need.min(b.len() - off);
                if self.in_hs {
                    if self.hs.len() + k > crate::miu_wire::SNIFF_LIMIT {
                        self.stop_sniffing();
                        break;
                    }
                    self.hs.extend_from_slice(&b[off..off + k]);
                }
                self.need -= k;
                off += k;
                if self.need == 0 {
                    if self.in_hs {
                        self.in_hs = false;
                        self.finish_handshake_record();
                    }
                    if first.is_none() {
                        first = Some(off);
                    }
                    last = Some(off);
                }
                continue;
            }
            let k = (5 - self.hdr_len).min(b.len() - off);
            self.hdr[self.hdr_len..self.hdr_len + k].copy_from_slice(&b[off..off + k]);
            self.hdr_len += k;
            off += k;
            if self.hdr_len < 5 {
                break;
            }
            let [typ, maj, min_ver, hi, lo] = self.hdr;
            let rec_len = usize::from(u16::from_be_bytes([hi, lo]));
            if self.ready {
                if ciphertext_len(&self.hdr).is_none() {
                    self.lost = true;
                    break;
                }
            } else {
                if maj != 3
                    || !(1..=3).contains(&min_ver)
                    || !(0x14..=0x17).contains(&typ)
                    || (typ == 0x17 && ciphertext_len(&self.hdr).is_none())
                    || (typ != 0x17 && !(1..=crate::miu_wire::MAX_PLAIN).contains(&rec_len))
                    || (typ != 0x16 && !self.hs.is_empty())
                {
                    self.stop_sniffing();
                    break;
                }
                if !self.saw_first {
                    self.saw_first = true;
                    if self.check_ch && typ != 0x16 {
                        self.stop_sniffing();
                        break;
                    }
                }
            }
            if typ == 0x17 && self.state.is_tls13() {
                self.ready = true;
            }
            self.need = rec_len;
            self.in_hs = if self.check_ch {
                typ == 0x16 && !self.state.client_hello.load(Ordering::Relaxed)
            } else {
                typ == 0x16 && !self.ready && !self.state.server_hello13.load(Ordering::Relaxed)
            };
            self.hdr_len = 0;
            if self.need == 0 {
                if first.is_none() {
                    first = Some(off);
                }
                last = Some(off);
            }
        }
        (first, last)
    }
}

fn handshake_size(b: &[u8]) -> Option<usize> {
    let &[_, hi, mid, lo, ..] = b else {
        return None;
    };
    Some(4 + u32::from_be_bytes([0, hi, mid, lo]) as usize)
}

/// Verifies a ClientHello with the TLS 1.3 legacy version and null compression.
pub fn is_tls_client_hello(b: &[u8]) -> bool {
    if b.len() < 39 || b[0] != 1 || handshake_size(b) != Some(b.len()) {
        return false;
    }
    if b[4..6] != [3, 3] {
        return false;
    }
    let p = &b[38..];
    let sid = usize::from(p[0]);
    if sid > 32 || p.len() < 1 + sid + 2 + 1 {
        return false;
    }
    let p = &p[1 + sid..];
    let cs_len = usize::from(u16::from_be_bytes([p[0], p[1]]));
    if cs_len < 2 || cs_len % 2 != 0 || p.len() < 2 + cs_len + 2 {
        return false;
    }
    if p[2 + cs_len..4 + cs_len] != [1, 0] {
        return false;
    }
    let ext = &p[4 + cs_len..];
    ext.is_empty() || valid_hello_extensions(ext, false)
}

#[cfg(test)]
/// Verifies a genuine TLS 1.3 ServerHello (rejecting HelloRetryRequest) selecting version 0x0304.
pub fn is_tls13_server_hello(b: &[u8]) -> bool {
    valid_tls13_server_hello(b) && b[6..38] != HELLO_RETRY
}

// HRR also has this structure. Only a later non-HRR message completes the scan.
fn valid_tls13_server_hello(b: &[u8]) -> bool {
    if b.len() < 39 || b[0] != 2 || handshake_size(b) != Some(b.len()) || b[4..6] != [3, 3] {
        return false;
    }
    let p = &b[38..];
    let sid = usize::from(p[0]);
    if sid > 32 || p.len() < 1 + sid + 3 + 2 {
        return false;
    }
    p[1 + sid + 2] == 0 && valid_hello_extensions(&p[1 + sid + 3..], true)
}

fn valid_hello_extensions(p: &[u8], server: bool) -> bool {
    if p.len() < 2 {
        return false;
    }
    let ext_len = usize::from(u16::from_be_bytes([p[0], p[1]]));
    let mut ext = &p[2..];
    if ext_len != ext.len() {
        return false;
    }
    let mut has_version = false;
    while ext.len() >= 4 {
        let typ = u16::from_be_bytes([ext[0], ext[1]]);
        let len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        if ext.len() < 4 + len {
            return false;
        }
        if typ == 0x002b {
            if has_version {
                return false;
            }
            if server {
                if ext[4..4 + len] != [3, 4] {
                    return false;
                }
            } else if len < 3 || len % 2 != 1 || usize::from(ext[4]) != len - 1 {
                return false;
            }
            has_version = true;
        }
        ext = &ext[4 + len..];
    }
    ext.is_empty() && (!server || has_version)
}

fn server_hello_13(b: &[u8]) -> bool {
    if b.len() < 44 || b[0] != 2 || b[4..6] != [3, 3] || b[6..38] == HELLO_RETRY {
        return false;
    }
    let end = 4 + u32::from_be_bytes([0, b[1], b[2], b[3]]) as usize;
    if end < 39 || end > b.len() {
        return false;
    }
    let Some(rest) = b[39..end].get(b[38] as usize..) else {
        return false;
    };
    if b[38] > 32
        || rest.len() < 5
        || rest[0] != 0x13
        || !(1..=5).contains(&rest[1])
        || rest[2] != 0
    {
        return false;
    }
    let total = u16::from_be_bytes([rest[3], rest[4]]) as usize;
    if total != rest.len() - 5 {
        return false;
    }
    let mut ext = &rest[5..];
    while ext.len() >= 4 {
        let size = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        if ext.len() < 4 + size {
            return false;
        }
        if ext[..2] == [0, 43] {
            return ext[4..4 + size] == [3, 4];
        }
        ext = &ext[4 + size..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello_record() -> Vec<u8> {
        let mut msg = vec![1, 0, 0, 41, 3, 3];
        msg.extend_from_slice(&[0x11; 32]);
        msg.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        let mut rec = vec![22, 3, 1, 0, msg.len() as u8];
        rec.extend(msg);
        rec
    }

    fn handshake_and_ciphertext(selected_version: u8, hrr: bool) -> Vec<u8> {
        let mut hello = vec![2, 0, 0, 46, 3, 3];
        if hrr {
            hello.extend_from_slice(&HELLO_RETRY);
        } else {
            hello.extend_from_slice(&[0x41; 32]);
        }
        hello.extend_from_slice(&[0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, selected_version]);
        let mut records = vec![22, 3, 3, 0, hello.len() as u8];
        records.extend(hello);
        records.extend_from_slice(&[20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 32]);
        records.extend_from_slice(&[0xa5; 32]);
        records
    }

    fn record(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut rec = vec![typ, 3, 3];
        rec.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        rec.extend_from_slice(body);
        rec
    }

    #[test]
    fn detects_complete_application_record_at_every_tcp_split() {
        let bytes = handshake_and_ciphertext(4, false);
        for split in 1..bytes.len() {
            let mut scan = Records::default();
            let tls13 = AtomicBool::new(false);
            assert_eq!(scan.observe(&bytes[..split], true, &tls13), None);
            assert_eq!(
                scan.observe(&bytes[split..], true, &tls13),
                Some(bytes.len() - split)
            );
            assert!(tls13.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn requires_a_tls13_server_hello_before_enabling_raw_upload() {
        for (version, server) in [(3, true), (4, false)] {
            let mut scan = Records::default();
            let tls13 = AtomicBool::new(false);
            assert_eq!(
                scan.observe(&handshake_and_ciphertext(version, false), server, &tls13),
                None
            );
            assert!(!tls13.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn miu_scan_requires_both_client_hello_and_non_hrr_tls13_server_hello() {
        // Forged ServerHello without ClientHello must NEVER activate Ghost RAW.
        let st = Arc::new(MiuStreamState::default());
        let mut down = MiuScan::new_downlink(st.clone(), true, true);
        assert!(!down.feed(&handshake_and_ciphertext(4, false)));
        assert!(!st.is_tls13());

        // ClientHello + HRR must NOT activate Ghost RAW.
        let st2 = Arc::new(MiuStreamState::default());
        let mut up2 = MiuScan::new_uplink_sniff(st2.clone());
        up2.feed_uplink_sniff(&client_hello_record());
        assert!(st2.client_hello.load(Ordering::Relaxed));
        let mut down2 = MiuScan::new_downlink(st2.clone(), true, true);
        assert!(!down2.feed(&handshake_and_ciphertext(4, true)));
        assert!(!st2.is_tls13());

        // ClientHello + genuine TLS 1.3 ServerHello activates Ghost RAW at every split.
        let down_bytes = handshake_and_ciphertext(4, false);
        for split in 1..down_bytes.len() {
            let st3 = Arc::new(MiuStreamState::default());
            let mut up3 = MiuScan::new_uplink(st3.clone(), true);
            assert!(!up3.feed(&client_hello_record()));
            assert!(st3.client_hello.load(Ordering::Relaxed));
            let mut down3 = MiuScan::new_downlink(st3.clone(), true, true);
            let r1 = down3.feed(&down_bytes[..split]);
            let b1 = down3.at_boundary();
            assert!(!(r1 && b1) || split == down_bytes.len());
            let r2 = down3.feed(&down_bytes[split..]);
            assert!(r2);
            assert!(down3.at_boundary());
            assert!(st3.is_tls13());
        }
    }

    #[test]
    fn full_read_preserves_the_inner_record_boundary() {
        let state = Arc::new(MiuStreamState::default());
        let mut up = MiuScan::new_uplink(state.clone(), true);
        let mut down = MiuScan::new_downlink(state, true, true);
        assert!(!up.feed(&client_hello_record()));
        assert!(down.feed(&handshake_and_ciphertext(4, false)));

        // One full 64 KiB app read following the hello, with four complete records.
        let mut record = vec![23, 3, 3, 0x3f, 0xfb];
        record.resize(16384, 0x31);
        let batch = record.repeat(4);
        assert!(up.feed(&batch));
        assert!(up.at_boundary());
        assert!(!up.feed(&[22, 3, 3, 0, 0]));
        assert!(up.is_lost());
    }

    #[test]
    fn sniffing_never_uses_a_header_outside_the_budget() {
        let state = Arc::new(MiuStreamState::default());
        let mut up = MiuScan::new_uplink(state.clone(), true);
        let mut down = MiuScan::new_downlink(state, true, true);
        assert!(!up.feed(&client_hello_record()));
        assert!(down.feed(&handshake_and_ciphertext(4, false)));
        up.seen = crate::miu_wire::SNIFF_LIMIT - 4;
        assert!(!up.feed(&record(23, &[7; 17])));
        assert!(up.is_dead());
    }

    #[test]
    fn miu_reassembles_hellos_at_every_record_split() {
        let ch = client_hello_record();
        let sh = handshake_and_ciphertext(4, false);
        let client = &ch[5..];
        let server = &sh[5..5 + usize::from(sh[4])];
        for (uplink, hello) in [(true, client), (false, server)] {
            for split in 1..hello.len() {
                let state = Arc::new(MiuStreamState::default());
                let mut scan = if uplink {
                    MiuScan::new_uplink(state.clone(), true)
                } else {
                    state.client_hello.store(true, Ordering::Relaxed);
                    MiuScan::new_downlink(state.clone(), true, true)
                };
                for byte in record(22, &hello[..split]).chunks(1) {
                    assert!(!scan.feed(byte));
                }
                assert!(!scan.is_dead());
                assert_eq!(state.client_hello.load(Ordering::Relaxed), !uplink);
                assert!(!state.server_hello13.load(Ordering::Relaxed));

                // A later handshake message in the same record is outside the hello.
                let mut tail = hello[split..].to_vec();
                tail.extend_from_slice(&[14, 0, 0, 0]);
                for byte in record(22, &tail).chunks(1) {
                    assert!(!scan.feed(byte));
                }
                assert!(state.client_hello.load(Ordering::Relaxed));
                if uplink {
                    let mut down = MiuScan::new_downlink(state, true, false);
                    assert!(down.feed(&sh));
                }
                assert!(scan.feed(&record(23, &[9; 17])));
                assert!(scan.at_boundary());
            }
        }
    }

    #[test]
    fn miu_fragmented_retry_needs_a_final_tls13_server_hello() {
        for version in [3, 4] {
            let state = Arc::new(MiuStreamState::default());
            let mut up = MiuScan::new_uplink_sniff(state.clone());
            for byte in client_hello_record()[5..].chunks(1) {
                up.feed_uplink_sniff(&record(22, byte));
            }
            assert!(state.client_hello.load(Ordering::Relaxed));
            let mut down = MiuScan::new_downlink(state.clone(), true, true);
            for (ver, retry) in [(4, true), (version, false)] {
                let flight = handshake_and_ciphertext(ver, retry);
                for fragment in flight[5..5 + usize::from(flight[4])].chunks(2) {
                    assert!(!down.feed(&record(22, fragment)));
                }
                assert_eq!(state.is_tls13(), !retry && version == 4);
                assert!(!down.feed(&record(20, &[1])));
            }
            assert_eq!(down.feed(&record(23, &[9; 17])), version == 4);
        }
    }

    #[test]
    fn miu_does_not_join_handshake_fragments_across_other_records() {
        let ch = client_hello_record();
        let sh = handshake_and_ciphertext(4, false);
        for (uplink, hello) in [(true, &ch[5..]), (false, &sh[5..5 + usize::from(sh[4])])] {
            for split in [2, hello.len() - 1] {
                let state = Arc::new(MiuStreamState::default());
                let mut scan = if uplink {
                    state.server_hello13.store(true, Ordering::Relaxed);
                    MiuScan::new_uplink(state.clone(), true)
                } else {
                    state.client_hello.store(true, Ordering::Relaxed);
                    MiuScan::new_downlink(state.clone(), true, true)
                };
                assert!(!scan.feed(&record(22, &hello[..split])));
                assert!(!state.is_tls13());
                assert!(!scan.feed(&record(20, &[1])));
                assert!(!scan.feed(&record(22, &hello[split..])));
                assert!(!scan.feed(&record(23, &[9; 17])));
                assert!(!state.is_tls13());
                assert!(scan.is_dead());
            }
        }
    }

    #[test]
    fn miu_fragmented_hello_requires_consistent_legacy_and_version_fields() {
        let mut ch = client_hello_record()[5..].to_vec();
        ch.extend_from_slice(&[0, 7, 0, 43, 0, 3, 2, 3, 4]);
        ch[3] += 9;
        assert!(is_tls_client_hello(&ch));
        for (field, value) in [(5, 1), (44, 1), (51, 4)] {
            let mut bad = ch.clone();
            bad[field] = value;
            let state = Arc::new(MiuStreamState::default());
            let mut up = MiuScan::new_uplink_sniff(state.clone());
            up.feed_uplink_sniff(&record(22, &bad[..2]));
            up.feed_uplink_sniff(&record(22, &bad[2..]));
            assert!(up.is_dead() && !state.client_hello.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn miu_declared_lengths_cannot_borrow_from_a_following_message() {
        let mut client = client_hello_record()[5..].to_vec();
        client[3] -= 1; // The compression-method byte is outside the message.
        let state = Arc::new(MiuStreamState::default());
        let mut up = MiuScan::new_uplink_sniff(state.clone());
        up.feed_uplink_sniff(&record(22, &client));
        assert!(!state.client_hello.load(Ordering::Relaxed));
        assert!(up.is_dead());

        let sh = handshake_and_ciphertext(4, false);
        let mut server = sh[5..5 + usize::from(sh[4])].to_vec();
        assert!(is_tls13_server_hello(&server));
        server[43] += 1; // Extension block extends past the message boundary.
        assert!(!is_tls13_server_hello(&server));
        server.push(0);
        server[3] += 1; // Trailing partial extension after supported_versions.
        assert!(!is_tls13_server_hello(&server));
    }

    #[test]
    fn miu_fragmented_client_hello_counts_record_headers_in_the_budget() {
        for over in [0, 1] {
            let mut hello = client_hello_record()[5..].to_vec();
            let size = crate::miu_wire::SNIFF_LIMIT - 4 * 5 + over;
            hello[1..4].copy_from_slice(&((size - 4) as u32).to_be_bytes()[1..]);
            let ext_len = (size - hello.len() - 2) as u16;
            hello.extend_from_slice(&ext_len.to_be_bytes());
            hello.extend_from_slice(&21u16.to_be_bytes()); // padding
            hello.extend_from_slice(&(ext_len - 4).to_be_bytes());
            hello.resize(size, 0);
            let mut bytes = Vec::new();
            for part in hello.chunks(16384) {
                bytes.extend(record(22, part));
            }
            assert_eq!(bytes.len(), crate::miu_wire::SNIFF_LIMIT + over);
            let state = Arc::new(MiuStreamState::default());
            let mut up = MiuScan::new_uplink_sniff(state.clone());
            up.feed_uplink_sniff(&bytes);
            assert_eq!(state.client_hello.load(Ordering::Relaxed), over == 0);
            assert_eq!(up.is_dead(), over != 0);
            assert!(up.hs.is_empty());
        }
    }

    #[test]
    fn miu_short_ciphertext_never_starts_or_continues_raw() {
        for n in [0, 1, 16] {
            for active in [false, true] {
                let state = Arc::new(MiuStreamState::default());
                state.server_hello13.store(true, Ordering::Relaxed);
                let mut up = MiuScan::new_uplink(state, true);
                assert!(!up.feed(&client_hello_record()));
                if active {
                    assert!(up.feed(&record(23, &[9; 17])));
                }
                assert!(!up.feed(&record(23, &vec![9; n])));
                assert_eq!(up.is_lost(), active);
                assert_eq!(up.is_dead(), !active);
                assert!(!up.feed(&record(23, &[9; 17])));
            }
        }
    }
}
