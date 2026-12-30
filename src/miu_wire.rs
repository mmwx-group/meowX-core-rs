//! Miu v3 wire format, channel-bound authentication, handshake morphing,
//! ALPN-aware small-record padding and shared TLS 1.3
//! record cipher helpers (including zero-alloc stateless trial-decrypt for Ghost RAW).
use ring::{
    aead, digest, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
};

pub const PROTOCOL_VERSION: u8 = 3;
pub const PSK_MIN_LEN: usize = 16;

// Fixed 52-byte channel-bound auth header:
//   nonce(16) · wireUID(16) · encMeta(4) · authMAC(16) · randomPad(padLen)
pub const AUTH_NONCE_LEN: usize = 16;
pub const AUTH_UID_LEN: usize = 16;
pub const AUTH_META_LEN: usize = 4;
pub const AUTH_MAC_LEN: usize = 16;
pub const AUTH_HEAD: usize = AUTH_NONCE_LEN + AUTH_UID_LEN + AUTH_META_LEN + AUTH_MAC_LEN; // 52
#[cfg(test)]
pub const AUTH_MAX_PAD: usize = 512;

// Capability flags carried inside encrypted meta[1] and SERVER_CAPS payload[0].
pub const CAP_GHOST_RAW: u8 = 1 << 0;
pub const CAP_ALPN_H2: u8 = 1 << 1;

pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-miu-v3-auth";
pub const EPOCH_EKM_STEP: u64 = 120;

// Frame types: type(1) · len(u16 BE) · payload
pub const PAD: u8 = 0;
pub const SERVER_CAPS: u8 = 2;
pub const OPEN: u8 = 4;
pub const DATA: u8 = 5;
pub const GHOST_ENTER: u8 = 6;
pub const END: u8 = 7;
pub const RESET: u8 = 8;
pub const GHOST_EXIT: u8 = 9;

pub const FRAME_HEAD: usize = 3;
pub const MAX_PLAIN: usize = 16384;
/// Exact 16384B TLS record alignment: 3-byte DATA header + 16381-byte payload = 16384B plaintext (16401B on wire).
pub const MAX_DATA: usize = MAX_PLAIN - FRAME_HEAD; // 16381
pub const MAX_BATCH: usize = 2 * MAX_DATA; // 32762
pub const MAX_SEG: usize = 1 << 20;
pub const RAW_MIN_UP: usize = 16384;
pub const SNIFF_LIMIT: usize = 64 << 10;
pub const MAX_INNER_RECORD: usize = 16384 + 256; // 16640
pub const RECORD_OVERHEAD: usize = 17; // 1-byte inner content type + 16-byte AEAD tag
pub const SMALL_LIMIT: usize = 300;
pub const MAX_GHOST_OUTER_RECORD: usize = 320;

#[cfg(test)]
/// Legacy SHA-256 token of the trimmed PSK, retained for billing/policy user indexing.
pub fn token(psk: &str) -> [u8; 32] {
    Sha256::digest(psk.trim().as_bytes()).into()
}

pub fn frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    debug_assert!(payload.len() <= u16::MAX as usize);
    out.push(kind);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Encode `payload` as one or more `DATA` frames of at most `MAX_DATA` (16381) bytes each.
pub fn append_data(out: &mut Vec<u8>, mut payload: &[u8]) {
    while !payload.is_empty() {
        let k = payload.len().min(MAX_DATA);
        frame(out, DATA, &payload[..k]);
        payload = &payload[k..];
    }
}

/// Bytes to flush before appending a four-byte GHOST_ENTER, or None if it fits.
/// The caller flushes a full prefix first. Leave a useful tail when possible
/// so that padding the last record does not undo the split.
pub fn ghost_frame_cut(frames_len: usize, room: usize) -> Option<usize> {
    debug_assert!(room > SMALL_LIMIT + 4);
    if frames_len <= room.saturating_sub(4) {
        return None;
    }
    let tail = if room > 1024 { 512 } else { 0 };
    Some(room.min(frames_len.saturating_sub(tail)))
}

#[cfg(test)]
pub fn encode_server_caps(flags: u8, idle_seconds: u16) -> [u8; 3] {
    let b = idle_seconds.to_be_bytes();
    [flags, b[0], b[1]]
}

pub fn decode_server_caps(b: &[u8]) -> Option<(u8, u16)> {
    if b.len() < 3 {
        return None;
    }
    Some((b[0], u16::from_be_bytes([b[1], b[2]])))
}

#[cfg(test)]
/// OPEN addresses are untrusted. Never resolve them before the routing decision.
pub fn target(bytes: &[u8]) -> Option<(String, u16)> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let (address, port) = bytes.split_at_checked(bytes.len().checked_sub(2)?)?;
    let port = u16::from_be_bytes(port.try_into().ok()?);
    if port == 0 {
        return None;
    }
    let host = match address {
        [1, a, b, c, d] => Ipv4Addr::new(*a, *b, *c, *d).to_string(),
        [4, ip @ ..] if ip.len() == 16 => {
            Ipv6Addr::from(<[u8; 16]>::try_from(ip).ok()?).to_string()
        }
        [3, n, domain @ ..] if *n > 0 && usize::from(*n) == domain.len() => {
            let name = std::str::from_utf8(domain).ok()?;
            if !domain
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(b))
                || name.trim_end_matches('.').is_empty()
                || name
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
                    .ends_with("udp-over-tcp.arpa")
            {
                return None;
            }
            name.to_owned()
        }
        _ => return None,
    };
    Some((host, port))
}

// ---- Dynamic Channel-Bound Authentication ----

struct HkdfLen(usize);
impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, salt), ikm);
    tag.as_ref().try_into().unwrap()
}

fn hkdf_expand_sha256(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk)
        .expand(&[info], HkdfLen(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF-SHA256 output length");
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserCred {
    pub user_key: [u8; 32],
    pub uid: [u8; AUTH_UID_LEN],
}

impl UserCred {
    pub fn derive(psk: &str) -> Option<Self> {
        let psk = psk.trim();
        if psk.len() < PSK_MIN_LEN {
            return None;
        }
        let user_key = hkdf_extract_sha256(b"miu/v3/psk-salt", psk.as_bytes());
        let mut uid = [0u8; AUTH_UID_LEN];
        hkdf_expand_sha256(&user_key, b"miu/v3/uid", &mut uid);
        Some(Self { user_key, uid })
    }
}

/// Synthetic channel-binding value used ONLY when the underlying transport lacks a TLS 1.3 Exporter
/// (e.g., in-memory pipes or non-TLS test transports).
pub fn epoch_ekm(slot: u64) -> [u8; 32] {
    let mut buf = [0u8; 17 + 8];
    buf[..17].copy_from_slice(b"miu/v3/epoch-ekm\0");
    buf[17..].copy_from_slice(&slot.to_be_bytes());
    Sha256::digest(buf).into()
}

pub fn current_epoch_slot() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / EPOCH_EKM_STEP)
        .unwrap_or(0)
}

fn compute_uid_mask(ekm: &[u8; 32], nonce: &[u8; AUTH_NONCE_LEN]) -> [u8; AUTH_UID_LEN] {
    let prk = hkdf_extract_sha256(ekm, nonce);
    let mut mask = [0u8; AUTH_UID_LEN];
    hkdf_expand_sha256(&prk, b"miu/v3/uid-mask", &mut mask);
    mask
}

fn compute_meta_key(
    user_key: &[u8; 32],
    ekm: &[u8; 32],
    nonce: &[u8; AUTH_NONCE_LEN],
) -> [u8; AUTH_META_LEN + 32] {
    let mut info = [0u8; 12 + 32 + AUTH_NONCE_LEN];
    info[..12].copy_from_slice(b"miu/v3/meta/");
    info[12..44].copy_from_slice(ekm);
    info[44..60].copy_from_slice(nonce);
    let mut out = [0u8; AUTH_META_LEN + 32];
    hkdf_expand_sha256(user_key, &info, &mut out);
    out
}

fn compute_auth_mac(mac_key: &[u8], ekm: &[u8; 32], hdr36: &[u8]) -> [u8; AUTH_MAC_LEN] {
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, mac_key));
    ctx.update(ekm);
    ctx.update(hdr36);
    let tag = ctx.sign();
    tag.as_ref()[..AUTH_MAC_LEN].try_into().unwrap()
}

/// Constructs the per-lane 52-byte dynamic authentication prefix + skewed random padding (`24..=184B`).
pub fn build_client_hello(cred: &UserCred, ekm: &[u8; 32], flags: u8) -> io::Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let mut seed = [0u8; AUTH_NONCE_LEN + 4];
    rng.fill(&mut seed)
        .map_err(|_| io::Error::other("miu: entropy unavailable"))?;
    let nonce: [u8; AUTH_NONCE_LEN] = seed[..AUTH_NONCE_LEN].try_into().unwrap();
    let r1 = usize::from(u16::from_be_bytes([seed[16], seed[17]])) % 17;
    let r2 = 1 + (usize::from(u16::from_be_bytes([seed[18], seed[19]])) % 10);
    let pad_len = 24 + r1 * r2; // 24..=184

    let mut out = vec![0u8; AUTH_HEAD + pad_len];
    out[..AUTH_NONCE_LEN].copy_from_slice(&nonce);

    let mask = compute_uid_mask(ekm, &nonce);
    for i in 0..AUTH_UID_LEN {
        out[AUTH_NONCE_LEN + i] = cred.uid[i] ^ mask[i];
    }

    let key_mat = compute_meta_key(&cred.user_key, ekm, &nonce);
    let meta = [PROTOCOL_VERSION, flags, (pad_len >> 8) as u8, pad_len as u8];
    for i in 0..AUTH_META_LEN {
        out[32 + i] = meta[i] ^ key_mat[i];
    }

    let tag = compute_auth_mac(&key_mat[AUTH_META_LEN..], ekm, &out[..36]);
    out[36..AUTH_HEAD].copy_from_slice(&tag);

    rng.fill(&mut out[AUTH_HEAD..])
        .map_err(|_| io::Error::other("miu: entropy unavailable"))?;
    Ok(out)
}

// Only the in-process test peer needs to validate client authentication.
#[cfg(test)]
pub use test_peer::verify_client_hello_adaptive;

#[cfg(test)]
mod test_peer {
    use super::*;
    use std::{
        collections::HashSet,
        sync::Mutex,
        time::{Duration, Instant},
    };

    /// Authenticates a 52-byte header under a specific 32-byte channel-binding value in O(1) time.
    pub fn verify_client_hello<T, F>(
        lookup: &F,
        ekm: &[u8; 32],
        hdr: &[u8; AUTH_HEAD],
    ) -> Option<(T, u8, usize)>
    where
        F: Fn(&[u8; AUTH_UID_LEN]) -> Option<([u8; 32], T)>,
    {
        let nonce: [u8; AUTH_NONCE_LEN] = hdr[..AUTH_NONCE_LEN].try_into().unwrap();
        let mask = compute_uid_mask(ekm, &nonce);
        let mut uid = [0u8; AUTH_UID_LEN];
        for i in 0..AUTH_UID_LEN {
            uid[i] = hdr[AUTH_NONCE_LEN + i] ^ mask[i];
        }
        let (user_key, item) = lookup(&uid)?;
        let key_mat = compute_meta_key(&user_key, ekm, &nonce);
        let want_tag = compute_auth_mac(&key_mat[AUTH_META_LEN..], ekm, &hdr[..36]);
        let mut diff = 0u8;
        for (&a, &b) in want_tag.iter().zip(&hdr[36..AUTH_HEAD]) {
            diff |= a ^ b;
        }
        if std::hint::black_box(diff) != 0 {
            return None;
        }
        let mut meta = [0u8; AUTH_META_LEN];
        for i in 0..AUTH_META_LEN {
            meta[i] = hdr[32 + i] ^ key_mat[i];
        }
        if meta[0] != PROTOCOL_VERSION {
            return None;
        }
        let pad = (usize::from(meta[2]) << 8) | usize::from(meta[3]);
        if pad > AUTH_MAX_PAD {
            return None;
        }
        Some((item, meta[1], pad))
    }

    /// Verifies `hdr` under TLS 1.3 Exporter `ekm` when present, or across `[slot, slot-1, slot+1]`
    /// when the transport lacks an Exporter.
    pub fn verify_client_hello_adaptive<T, F>(
        lookup: F,
        ekm: Option<&[u8; 32]>,
        hdr: &[u8; AUTH_HEAD],
    ) -> Option<(T, u8, usize)>
    where
        F: Fn(&[u8; AUTH_UID_LEN]) -> Option<([u8; 32], T)>,
    {
        if let Some(ekm) = ekm {
            return verify_client_hello(&lookup, ekm, hdr);
        }
        let slot = current_epoch_slot();
        for candidate in [slot, slot.saturating_sub(1), slot.saturating_add(1)] {
            let derived = epoch_ekm(candidate);
            if let Some(found) = verify_client_hello(&lookup, &derived, hdr) {
                return Some(found);
            }
        }
        None
    }

    // ---- Sharded 2-Generation Nonce Anti-Replay Filter ----

    const REPLAY_SHARDS: usize = 16;
    const REPLAY_GEN_TTL: Duration = Duration::from_secs(180);
    const REPLAY_MAX_PER_SHARD: usize = 2048; // 16 * 2048 = 32768 unique nonces per generation

    struct ReplayShard {
        curr: HashSet<[u8; AUTH_NONCE_LEN]>,
        prev: HashSet<[u8; AUTH_NONCE_LEN]>,
        rotated: Instant,
    }

    pub struct NonceReplayFilter {
        shards: [Mutex<ReplayShard>; REPLAY_SHARDS],
    }

    impl Default for NonceReplayFilter {
        fn default() -> Self {
            Self::new()
        }
    }

    impl NonceReplayFilter {
        pub fn new() -> Self {
            let now = Instant::now();
            Self {
                shards: std::array::from_fn(|_| {
                    Mutex::new(ReplayShard {
                        curr: HashSet::new(),
                        prev: HashSet::new(),
                        rotated: now,
                    })
                }),
            }
        }

        /// Returns `true` if `nonce` was already seen within the sliding window (180..360s);
        /// otherwise records `nonce` and returns `false`.
        pub fn seen_or_add(&self, nonce: [u8; AUTH_NONCE_LEN]) -> bool {
            let shard = &self.shards[usize::from(nonce[0]) & (REPLAY_SHARDS - 1)];
            let now = Instant::now();
            let mut guard = shard.lock().unwrap_or_else(|e| e.into_inner());
            if now.duration_since(guard.rotated) >= REPLAY_GEN_TTL
                || guard.curr.len() >= REPLAY_MAX_PER_SHARD
            {
                guard.prev = std::mem::take(&mut guard.curr);
                guard.rotated = now;
            }
            if guard.curr.contains(&nonce) || guard.prev.contains(&nonce) {
                return true;
            }
            guard.curr.insert(nonce);
            false
        }
    }
}

// ---- Lock-Free CSPRNG-Seeded Morphing PRNG & Per-Stream Morph Window ----

fn next_seed() -> u64 {
    static COUNTER: OnceLock<AtomicU64> = OnceLock::new();
    let counter = COUNTER.get_or_init(|| {
        let mut b = [0u8; 8];
        let _ = SystemRandom::new().fill(&mut b);
        let mut v = u64::from_le_bytes(b);
        if v == 0 {
            v = 0x9e3779b97f4a7c15;
        }
        AtomicU64::new(v)
    });
    let mut z = counter
        .fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed)
        .wrapping_add(0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^= z >> 31;
    if z == 0 {
        0x2545f4914f6cdd1d
    } else {
        z
    }
}

#[derive(Clone, Debug)]
pub struct MorphRng {
    s: u64,
}

impl Default for MorphRng {
    fn default() -> Self {
        Self::new()
    }
}

impl MorphRng {
    pub fn new() -> Self {
        Self { s: next_seed() }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.s;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.s = x;
        x.wrapping_mul(0x2545f4914f6cdd1d)
    }

    pub fn intn(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        (self.next_u64() % (n as u64)) as usize
    }

    pub fn float64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    pub fn between(&mut self, lo: usize, hi: usize) -> usize {
        if hi <= lo {
            return lo;
        }
        lo + self.intn(hi - lo)
    }

    /// NaiveProxy-inspired right-skewed padding length in `[min_pad, max_pad]`.
    pub fn skewed_pad(&mut self, min_pad: usize, max_pad: usize) -> usize {
        if max_pad <= min_pad {
            return min_pad;
        }
        let span = max_pad - min_pad;
        let a = self.intn(17); // 0..16
        let b = 1 + self.intn(16); // 1..16
        let v = (a * b * span) / 256;
        let jitter = self.intn(24.min(span + 1));
        min_pad + span.min(v + jitter)
    }
}

#[derive(Clone, Debug)]
pub struct StreamMorph {
    sent: u32,
    limit: u32,
}

impl StreamMorph {
    pub fn new(rng: &mut MorphRng) -> Self {
        Self {
            sent: 0,
            limit: (6 + rng.intn(4)) as u32, // 6..=9 packets per stream direction
        }
    }

    pub fn should_morph(&mut self) -> bool {
        self.sent = self.sent.saturating_add(1);
        self.sent <= self.limit
    }
}

// ---- ALPN-Aware Small-Record Distributions (< 300B, without 87B h2 preface spike) ----

const SMALL_UP_H2: &[(u16, u16)] = &[
    (26, 220),
    (30, 260),
    (31, 140),
    (34, 240),
    (55, 14),
    (56, 19),
    (57, 23),
    (58, 18),
    (59, 16),
    (60, 21),
    (61, 22),
    (62, 20),
    (63, 22),
    (64, 26),
    (65, 26),
    (66, 42),
    (67, 45),
    (68, 77),
    (69, 46),
    (70, 38),
    (71, 63),
    (72, 75),
    (73, 114),
    (74, 85),
    (75, 122),
    (76, 131),
    (77, 52),
    (78, 106),
    (79, 108),
    (80, 84),
    (81, 103),
    (82, 112),
    (83, 80),
    (84, 88),
    (85, 72),
    (86, 83),
    (88, 76),
    (89, 86),
    (90, 101),
    (91, 63),
    (92, 78),
    (93, 44),
    (94, 33),
    (95, 32),
    (96, 28),
    (97, 66),
    (98, 55),
    (99, 49),
    (100, 58),
    (101, 48),
    (102, 49),
    (103, 77),
    (104, 89),
    (105, 57),
    (106, 44),
    (107, 45),
    (108, 46),
    (109, 37),
    (110, 25),
    (111, 29),
    (112, 30),
    (113, 79),
    (114, 21),
    (115, 26),
    (116, 27),
    (117, 14),
    (118, 18),
    (119, 24),
    (120, 22),
    (121, 28),
    (122, 28),
    (123, 15),
    (124, 20),
    (125, 13),
    (126, 17),
    (127, 21),
    (128, 26),
    (129, 29),
    (130, 23),
    (131, 22),
    (132, 56),
    (133, 54),
    (134, 72),
    (135, 52),
    (136, 33),
    (137, 25),
    (138, 25),
    (139, 22),
    (140, 16),
    (142, 26),
    (144, 40),
    (146, 20),
    (148, 14),
    (150, 13),
    (154, 11),
    (158, 9),
    (162, 13),
    (166, 8),
    (170, 7),
    (176, 8),
    (182, 7),
    (187, 6),
    (192, 6),
    (198, 8),
    (200, 24),
    (204, 6),
    (209, 6),
    (214, 6),
    (224, 5),
    (231, 7),
    (240, 6),
    (246, 10),
    (254, 6),
    (260, 10),
    (267, 6),
    (276, 5),
    (283, 5),
    (291, 5),
    (296, 4),
    (299, 3),
];

const SMALL_DOWN_H2: &[(u16, u16)] = &[
    (26, 420),
    (30, 84),
    (34, 260),
    (35, 92),
    (36, 42),
    (39, 24),
    (43, 18),
    (46, 14),
    (50, 29),
    (53, 160),
    (56, 51),
    (57, 210),
    (62, 28),
    (63, 16),
    (64, 25),
    (66, 150),
    (68, 35),
    (69, 90),
    (71, 26),
    (72, 29),
    (74, 69),
    (75, 25),
    (77, 33),
    (78, 25),
    (80, 18),
    (82, 18),
    (84, 16),
    (88, 29),
    (89, 150),
    (90, 23),
    (91, 29),
    (93, 29),
    (95, 23),
    (100, 16),
    (105, 15),
    (110, 16),
    (116, 18),
    (118, 22),
    (125, 37),
    (131, 17),
    (142, 19),
    (148, 24),
    (152, 27),
    (158, 19),
    (163, 20),
    (172, 15),
    (174, 79),
    (176, 40),
    (180, 19),
    (184, 20),
    (190, 22),
    (193, 21),
    (203, 27),
    (205, 24),
    (207, 24),
    (212, 20),
    (222, 16),
    (231, 17),
    (236, 24),
    (240, 20),
    (246, 20),
    (250, 43),
    (259, 22),
    (262, 23),
    (264, 28),
    (266, 95),
    (270, 27),
    (272, 25),
    (274, 62),
    (281, 21),
    (282, 94),
    (285, 23),
    (288, 41),
    (290, 90),
    (293, 71),
    (295, 26),
    (297, 22),
    (298, 67),
    (299, 8),
];

const SMALL_UP_H1: &[(u16, u16)] = &[
    (64, 18),
    (66, 20),
    (68, 22),
    (70, 24),
    (72, 26),
    (74, 28),
    (76, 30),
    (79, 34),
    (81, 36),
    (83, 39),
    (85, 42),
    (88, 45),
    (91, 48),
    (93, 51),
    (96, 55),
    (99, 58),
    (102, 62),
    (105, 65),
    (108, 68),
    (111, 71),
    (115, 74),
    (118, 76),
    (121, 78),
    (124, 80),
    (128, 82),
    (131, 84),
    (135, 85),
    (138, 85),
    (142, 84),
    (145, 82),
    (149, 80),
    (152, 78),
    (156, 76),
    (160, 74),
    (164, 72),
    (168, 70),
    (172, 68),
    (176, 66),
    (180, 65),
    (184, 62),
    (188, 60),
    (192, 58),
    (196, 56),
    (200, 54),
    (205, 52),
    (209, 50),
    (214, 48),
    (218, 46),
    (223, 44),
    (227, 42),
    (232, 40),
    (237, 38),
    (242, 36),
    (246, 34),
    (251, 32),
    (256, 30),
    (260, 28),
    (265, 26),
    (270, 25),
    (275, 23),
    (280, 22),
    (285, 20),
    (290, 18),
    (294, 15),
    (298, 12),
];

const SMALL_DOWN_H1: &[(u16, u16)] = &[
    (54, 18),
    (58, 20),
    (62, 22),
    (66, 25),
    (71, 28),
    (76, 30),
    (82, 34),
    (88, 38),
    (94, 42),
    (102, 46),
    (109, 50),
    (116, 54),
    (123, 59),
    (130, 64),
    (137, 68),
    (144, 72),
    (151, 75),
    (158, 78),
    (165, 80),
    (172, 82),
    (179, 81),
    (186, 80),
    (192, 78),
    (198, 76),
    (204, 73),
    (210, 70),
    (216, 67),
    (222, 64),
    (228, 61),
    (234, 58),
    (240, 55),
    (246, 52),
    (252, 50),
    (258, 48),
    (263, 46),
    (268, 44),
    (273, 41),
    (278, 38),
    (283, 35),
    (288, 32),
    (292, 28),
    (296, 24),
    (299, 14),
];

struct LengthSampler {
    lens: Vec<usize>,
    cum: Vec<usize>,
}

impl LengthSampler {
    fn new(table: &[(u16, u16)]) -> Self {
        let mut lens = Vec::with_capacity(table.len());
        let mut cum = Vec::with_capacity(table.len());
        let mut total = 0usize;
        for &(n, count) in table {
            total += usize::from(count);
            lens.push(usize::from(n));
            cum.push(total);
        }
        Self { lens, cum }
    }

    fn pick(&self, rng: &mut MorphRng, min: usize) -> usize {
        let i = self.lens.partition_point(|&v| v < min);
        if i >= self.lens.len() {
            return 0;
        }
        let base = if i > 0 { self.cum[i - 1] } else { 0 };
        let span = self.cum[self.cum.len() - 1] - base;
        let off = rng.intn(span);
        let idx = self.cum.partition_point(|&c| c < base + off + 1);
        self.lens[idx]
    }
}

fn sampler_for(alpn_h2: bool, server: bool) -> &'static LengthSampler {
    static UP_H2: OnceLock<LengthSampler> = OnceLock::new();
    static DOWN_H2: OnceLock<LengthSampler> = OnceLock::new();
    static UP_H1: OnceLock<LengthSampler> = OnceLock::new();
    static DOWN_H1: OnceLock<LengthSampler> = OnceLock::new();
    match (alpn_h2, server) {
        (true, false) => UP_H2.get_or_init(|| LengthSampler::new(SMALL_UP_H2)),
        (true, true) => DOWN_H2.get_or_init(|| LengthSampler::new(SMALL_DOWN_H2)),
        (false, false) => UP_H1.get_or_init(|| LengthSampler::new(SMALL_UP_H1)),
        (false, true) => DOWN_H1.get_or_init(|| LengthSampler::new(SMALL_DOWN_H1)),
    }
}

/// Returns the padding payload length (excluding the 3-byte `PAD` frame header) to prepend to a
/// record carrying `prefix_len + frames_len` plaintext bytes, or `None` if no `PAD` frame is needed.
pub fn pick_small_pad_len(
    rng: &mut MorphRng,
    alpn_h2: bool,
    server: bool,
    prefix_len: usize,
    frames_len: usize,
) -> Option<usize> {
    let have = prefix_len + frames_len + RECORD_OVERHEAD;
    if have >= SMALL_LIMIT {
        return None;
    }
    let s = sampler_for(alpn_h2, server);
    let mut want = 0;
    for _ in 0..4 {
        let w = s.pick(rng, have);
        if w == have || w >= have + FRAME_HEAD {
            want = w;
            break;
        }
    }
    if want == 0 {
        want = s.pick(rng, have + FRAME_HEAD);
    }
    if want <= have {
        return None;
    }
    Some(want - have - FRAME_HEAD)
}

/// Appends `[PAD(pad_len zero bytes)]` (if chosen) + `frames` into `out` (cleared first).
/// Returns `true` if a leading `PAD` frame was added (so callers can skip copying when false).
pub fn pad_small_into(
    rng: &mut MorphRng,
    alpn_h2: bool,
    server: bool,
    prefix_len: usize,
    frames: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let Some(pad_len) = pick_small_pad_len(rng, alpn_h2, server, prefix_len, frames.len()) else {
        return false;
    };
    out.clear();
    out.reserve(FRAME_HEAD + pad_len + frames.len());
    out.push(PAD);
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
    out.resize(FRAME_HEAD + pad_len, 0);
    out.extend_from_slice(frames);
    true
}

/// Reports whether `b` is a single complete small encrypted TLS 1.3 record (`24..=300` bytes).
pub fn looks_like_inner_tls13_alert(b: &[u8]) -> bool {
    if !(24..=300).contains(&b.len()) {
        return false;
    }
    if b[0] != 0x17 || b[1] != 0x03 || b[2] != 0x03 {
        return false;
    }
    let rec_len = usize::from(u16::from_be_bytes([b[3], b[4]]));
    5 + rec_len == b.len()
}

// ---- TLS 1.3 record cipher ----

#[derive(Clone, Copy, Debug)]
pub enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub fn aead_alg(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    pub fn hash_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256GcmSha384 => &digest::SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => &digest::SHA256,
        }
    }

    pub fn hkdf_alg(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hkdf::HKDF_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hkdf::HKDF_SHA256,
        }
    }

    pub fn hash_len(self) -> usize {
        self.hash_alg().output_len()
    }

    pub fn expand_label(self, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let length = (len as u16).to_be_bytes();
        let label_len = [6 + label.len() as u8];
        let context_len = [context.len() as u8];
        let info = [
            &length[..],
            &label_len,
            b"tls13 ",
            label,
            &context_len,
            context,
        ];
        let mut out = vec![0u8; len];
        hkdf::Prk::new_less_safe(self.hkdf_alg(), secret)
            .expand(&info, HkdfLen(len))
            .and_then(|okm| okm.fill(&mut out))
            .expect("TLS 1.3 HKDF output length");
        out
    }

    /// RFC 8446 §7.5 `TLS-Exporter(label, context, key_length)`.
    pub fn export_keying_material(
        self,
        exporter_master_secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let empty_hash = digest::digest(self.hash_alg(), &[]);
        let derived = self.expand_label(
            exporter_master_secret,
            label,
            empty_hash.as_ref(),
            self.hash_len(),
        );
        let ctx_hash = digest::digest(self.hash_alg(), context);
        self.expand_label(&derived, b"exporter", ctx_hash.as_ref(), len)
    }
}

mod post_handshake;
pub use post_handshake::MiuTrafficSecrets;

/// One direction of a TLS 1.3 record cipher, supporting in-place sealing/opening and
/// zero-allocation stateless trial-decrypt for Miu v3 Ghost RAW exit detection.
pub struct Tls13Cipher {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
    upd: Option<(Tls13Suite, zeroize::Zeroizing<Vec<u8>>)>,
    post: post_handshake::PostHandshake,
}

impl Tls13Cipher {
    pub fn from_raw(
        alg: &'static aead::Algorithm,
        key: &[u8],
        iv: [u8; 12],
        seq: u64,
    ) -> io::Result<Self> {
        let unbound = aead::UnboundKey::new(alg, key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad AEAD key"))?;
        Ok(Self {
            key: aead::LessSafeKey::new(unbound),
            iv,
            seq,
            upd: None,
            post: Default::default(),
        })
    }

    pub fn from_secret(suite: Tls13Suite, secret: Vec<u8>) -> Self {
        let key_bytes = suite.expand_label(&secret, b"key", &[], suite.aead_alg().key_len());
        let iv_bytes = suite.expand_label(&secret, b"iv", &[], 12);
        let unbound = aead::UnboundKey::new(suite.aead_alg(), &key_bytes).expect("AEAD key");
        Self {
            key: aead::LessSafeKey::new(unbound),
            iv: iv_bytes.try_into().unwrap(),
            seq: 0,
            upd: Some((suite, zeroize::Zeroizing::new(secret))),
            post: Default::default(),
        }
    }

    #[cfg(test)]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn update_traffic_secret(&mut self) -> io::Result<()> {
        let Some((suite, secret)) = &self.upd else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TLS 1.3 KeyUpdate not supported on extracted keys",
            ));
        };
        let next = suite.expand_label(secret, b"traffic upd", &[], suite.hash_len());
        let mut updated = Self::from_secret(*suite, next);
        updated.post = std::mem::take(&mut self.post);
        *self = updated;
        Ok(())
    }

    #[inline]
    fn make_nonce(&self, seq: u64) -> aead::Nonce {
        let mut nonce = self.iv;
        for (n, s) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        aead::Nonce::assume_unique_for_key(nonce)
    }

    /// Append a TLS 1.3 record, replying to any pending KeyUpdate before application data.
    pub fn seal_into(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        if inner_type == 0x17 {
            self.answer_key_update(out)?;
        }
        self.seal_record(inner_type, plaintext, out)
    }

    fn seal_record(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let seq = self.seq;
        self.seq = seq
            .checked_add(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TLS seq exhausted"))?;
        let body_len = plaintext.len() + 1 + self.key.algorithm().tag_len();
        let header = [0x17, 3, 3, (body_len >> 8) as u8, body_len as u8];
        out.reserve(5 + body_len);
        out.extend_from_slice(&header);
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.push(inner_type);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                self.make_nonce(seq),
                aead::Aad::from(&header),
                &mut out[start..],
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Decrypts one TLS 1.3 record in-place. Returns `(inner_content_type, plaintext_len)`.
    pub fn open_in_place(&mut self, header: [u8; 5], body: &mut [u8]) -> io::Result<(u8, usize)> {
        if header[0] != 0x17 || header[1] != 3 || header[2] != 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected TLS 1.3 record header",
            ));
        }
        let seq = self.seq;
        self.seq = seq
            .checked_add(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TLS seq exhausted"))?;
        let plain = self
            .key
            .open_in_place(self.make_nonce(seq), aead::Aad::from(&header), body)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS bad record MAC"))?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS record without content type",
            ));
        }
        let kind = plain[end - 1];
        if kind != 0x16 {
            self.check_handshake_boundary()?;
        }
        Ok((kind, end - 1))
    }

    /// Stateless trial-AEAD decryption for Ghost RAW `<= MAX_GHOST_OUTER_RECORD` records.
    ///
    /// If decryption fails (the record belongs to inner TLS 1.3), returns `None` without advancing
    /// `self.seq`. If decryption succeeds (an outer TLS 1.3 control record arrived), strips trailing
    /// padding, advances `self.seq` by 1, and returns `Some((inner_content_type, plaintext_len))`
    /// with the decrypted plaintext placed in `scratch[..plaintext_len]`.
    pub fn trial_open_small(
        &mut self,
        header: [u8; 5],
        body: &[u8],
        scratch: &mut [u8; MAX_GHOST_OUTER_RECORD],
    ) -> Option<(u8, usize)> {
        if header[0] != 0x17
            || header[1] != 3
            || header[2] != 3
            || body.len() < RECORD_OVERHEAD
            || body.len() > MAX_GHOST_OUTER_RECORD
        {
            return None;
        }
        let buf = &mut scratch[..body.len()];
        buf.copy_from_slice(body);
        let plain = self
            .key
            .open_in_place(self.make_nonce(self.seq), aead::Aad::from(&header), buf)
            .ok()?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return None;
        }
        let kind = plain[end - 1];
        self.seq = self.seq.checked_add(1)?;
        Some((kind, end - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::test_peer::{verify_client_hello, NonceReplayFilter};
    use super::*;

    #[test]
    fn ghost_cut_accounts_for_prefix_and_enter_frame() {
        for prefix in [0, 6, 52 + 512, MAX_PLAIN - 1024, MAX_PLAIN - 305] {
            let room = MAX_PLAIN - prefix;
            for len in (room - 5..=room + 5).chain([0, MAX_PLAIN * 4 + room - 2]) {
                let mut left = len;
                let mut space = room;
                while let Some(cut) = ghost_frame_cut(left, space) {
                    assert!(left + 4 > space);
                    assert!((1..=space.min(left)).contains(&cut));
                    if space > 1024 {
                        assert!(left - cut >= 512);
                    }
                    left -= cut;
                    space = MAX_PLAIN;
                }
                assert!(left + 4 <= space);
            }
        }
    }

    #[test]
    fn v3_vectors_and_target_validation() {
        let mut v = vec![];
        frame(&mut v, DATA, b"abc");
        assert_eq!(&v, b"\x05\x00\x03abc");
        assert_eq!(
            &token(" abc\n")[..8],
            &[0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea]
        );
        assert_eq!(
            target(&[1, 127, 0, 0, 1, 1, 187]),
            Some(("127.0.0.1".into(), 443))
        );
        assert_eq!(target(b"\x03\x03a.b\x00\x50"), Some(("a.b".into(), 80)));
        let mut v6 = [0u8; 19];
        v6[0] = 4;
        v6[16] = 1;
        v6[18] = 80;
        assert_eq!(target(&v6), Some(("::1".into(), 80)));
        for bad in [
            &[][..],
            &[1],
            &[1, 1, 1, 1, 1, 0, 0],
            b"\x03\x03a.b\x00\x50X",
            b"\x03\x03a\nb\x00\x50",
            b"\x03\x17sp.v2.udp-over-tcp.arpa\x00\x50",
        ] {
            assert!(target(bad).is_none());
        }
        assert_eq!(
            decode_server_caps(&encode_server_caps(3, 60)),
            Some((3, 60))
        );
        assert!(decode_server_caps(&[1, 2]).is_none());
    }

    #[test]
    fn v3_auth_round_trip_channel_binding_and_replay_filter() {
        let cred = UserCred::derive("  miu-v3-test-secret-key-2026  ").unwrap();
        assert!(UserCred::derive("short").is_none());
        let ekm_a = [0x11u8; 32];
        let ekm_b = [0x22u8; 32];
        let flags = CAP_GHOST_RAW | CAP_ALPN_H2;

        let h1 = build_client_hello(&cred, &ekm_a, flags).unwrap();
        let h2 = build_client_hello(&cred, &ekm_a, flags).unwrap();
        assert!(h1.len() >= AUTH_HEAD + 24 && h1.len() <= AUTH_HEAD + 184);
        assert_ne!(&h1[..AUTH_HEAD], &h2[..AUTH_HEAD]);

        let lookup = |uid: &[u8; AUTH_UID_LEN]| {
            if uid == &cred.uid {
                Some((cred.user_key, "alice"))
            } else {
                None
            }
        };
        let hdr1: [u8; AUTH_HEAD] = h1[..AUTH_HEAD].try_into().unwrap();
        let (who, got_flags, pad_len) = verify_client_hello(&lookup, &ekm_a, &hdr1).unwrap();
        assert_eq!(who, "alice");
        assert_eq!(got_flags, flags);
        assert_eq!(AUTH_HEAD + pad_len, h1.len());

        // Cross-session replay (different EKM) must fail.
        assert!(verify_client_hello(&lookup, &ekm_b, &hdr1).is_none());

        // Tampering any byte of the 52B header must fail.
        let mut bad = hdr1;
        bad[35] ^= 0x01;
        assert!(verify_client_hello(&lookup, &ekm_a, &bad).is_none());

        // Replay filter accepts once, rejects duplicate.
        let filter = NonceReplayFilter::new();
        let nonce: [u8; AUTH_NONCE_LEN] = hdr1[..AUTH_NONCE_LEN].try_into().unwrap();
        assert!(!filter.seen_or_add(nonce));
        assert!(filter.seen_or_add(nonce));
    }

    #[test]
    fn small_record_tables_respect_alpn_and_no_87b_spike() {
        let mut rng = MorphRng::new();
        let mut h2_out = Vec::new();
        let mut seen_87 = 0usize;
        for _ in 0..500 {
            let frames = [END, 0, 0];
            if pad_small_into(&mut rng, true, false, 0, &frames, &mut h2_out) {
                let wire_len = h2_out.len() + RECORD_OVERHEAD;
                assert!(wire_len < SMALL_LIMIT);
                if wire_len == 87 {
                    seen_87 += 1;
                }
            }
        }
        assert_eq!(seen_87, 0, "87B h2 preface spike must not appear");

        // HTTP/1.1 table never produces 26/30/34B h2 control frame spikes.
        for _ in 0..200 {
            let frames = [END, 0, 0];
            assert!(pad_small_into(
                &mut rng,
                false,
                false,
                0,
                &frames,
                &mut h2_out
            ));
            let wire_len = h2_out.len() + RECORD_OVERHEAD;
            assert!((64..SMALL_LIMIT).contains(&wire_len));
        }
    }

    #[test]
    fn tls13_cipher_seal_open_and_stateless_trial_decrypt() {
        let suite = Tls13Suite::Aes128GcmSha256;
        let secret = vec![0x42u8; 32];
        let mut tx = Tls13Cipher::from_secret(suite, secret.clone());
        let mut rx = Tls13Cipher::from_secret(suite, secret);

        // Encrypt an outer control frame.
        let mut wire = Vec::new();
        tx.seal_into(0x17, &[END, 0, 0], &mut wire).unwrap();
        let hdr: [u8; 5] = wire[..5].try_into().unwrap();
        let body = &wire[5..];

        // Trial decrypt on a fake inner TLS 1.3 record must fail and NOT advance rx.seq.
        let fake_hdr = [0x17, 3, 3, 0, 32];
        let fake_body = [0xAAu8; 32];
        let mut scratch = [0u8; MAX_GHOST_OUTER_RECORD];
        assert!(rx
            .trial_open_small(fake_hdr, &fake_body, &mut scratch)
            .is_none());
        assert_eq!(rx.seq(), 0);

        // Now trial decrypt on the genuine outer record succeeds and advances rx.seq to 1.
        let (kind, n) = rx.trial_open_small(hdr, body, &mut scratch).unwrap();
        assert_eq!(kind, 0x17);
        assert_eq!(&scratch[..n], &[END, 0, 0]);
        assert_eq!(rx.seq(), 1);

        // Subsequent normal open_in_place stays in lockstep.
        wire.clear();
        tx.seal_into(0x17, b"hello v3", &mut wire).unwrap();
        let hdr2: [u8; 5] = wire[..5].try_into().unwrap();
        let mut body2 = wire[5..].to_vec();
        let (kind2, n2) = rx.open_in_place(hdr2, &mut body2).unwrap();
        assert_eq!(kind2, 0x17);
        assert_eq!(&body2[..n2], b"hello v3");
        assert_eq!(rx.seq(), 2);
    }

    #[test]
    fn looks_like_inner_alert_bounds() {
        let mut rec = vec![0x17, 0x03, 0x03, 0x00, 19];
        rec.extend_from_slice(&[0u8; 19]);
        assert_eq!(rec.len(), 24);
        assert!(looks_like_inner_tls13_alert(&rec));
        assert!(!looks_like_inner_tls13_alert(&rec[..23]));
        let mut big = vec![0x17, 0x03, 0x03, 0x01, 0x2c]; // 300 body -> 305 total
        big.extend_from_slice(&[0u8; 300]);
        assert!(!looks_like_inner_tls13_alert(&big));
    }
}
