//! Miu UDP-in-UDP. TLS delivers fresh directional keys per association.
//! Packets do not depend on completion of any lower sequence number.
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::{
    io,
    time::{Duration, Instant},
};
pub const HYBRID_PORT: u16 = 0x5545;
pub const PORT: u16 = 0x5544;
pub const MAX: usize = 1200;
const HEAD: usize = 20;
const PART: usize = MAX - HEAD - 16;
const LIMIT: usize = 65535 + 261;
pub const OFFER: usize = 76;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

struct Key {
    id: [u8; 8],
    key: LessSafeKey,
}
pub struct Tx {
    key: Key,
    seq: u64,
    pub repair: bool,
    frames: Vec<Vec<u8>>,
}
struct Group {
    born: Instant,
    seq: u64,
    data: Vec<u8>,
    mask: u64,
    last: usize,
    parity: Option<Vec<u8>>,
}
pub struct Rx {
    key: Key,
    high: u64,
    seen: [u64; 256],
    partial: Vec<Group>,
}

pub fn keys(offer: &[u8], server: bool) -> io::Result<(Tx, Rx)> {
    if offer.len() != OFFER || (&offer[..4] != b"UoU1" && &offer[..4] != b"UoU2") {
        return Err(invalid());
    }
    let key = |bytes: &[u8]| -> io::Result<Key> {
        let k = UnboundKey::new(&aead::AES_256_GCM, bytes).map_err(|_| invalid())?;
        Ok(Key {
            id: offer[4..12].try_into().unwrap(),
            key: LessSafeKey::new(k),
        })
    };
    let (mut up, mut down) = (key(&offer[12..44])?, key(&offer[44..])?);
    if server {
        std::mem::swap(&mut up, &mut down)
    }
    Ok((
        Tx {
            key: up,
            seq: 0,
            repair: false,
            frames: Vec::new(),
        },
        Rx {
            key: down,
            high: 0,
            seen: [0; 256],
            partial: Vec::new(),
        },
    ))
}
pub const WANT: u8 = 0x80;
pub const ACCEPT: u8 = 0xc0;
const PARITY: usize = 0x8000;

// Work in full words with an unaligned tail. The final shard is implicitly
// zero-padded, so XOR only its actual length.
fn xor(dst: &mut [u8], src: &[u8]) {
    let (left, tail) = dst[..src.len()].as_chunks_mut::<16>();
    let (right, rest) = src.as_chunks::<16>();
    for (x, y) in left.iter_mut().zip(right) {
        *x = (u128::from_ne_bytes(*x) ^ u128::from_ne_bytes(*y)).to_ne_bytes();
    }
    for (x, y) in tail.iter_mut().zip(rest) {
        *x ^= *y;
    }
}

impl Tx {
    // Retain only a small working set across sends, even after a 64 KiB
    // packet. Borrowed frames cannot outlive the next call to seal_batch.
    pub fn seal_batch(&mut self, p: &[u8]) -> io::Result<&[Vec<u8>]> {
        if p.len() > LIMIT || (self.seq == 0) != p.is_empty() {
            return Err(invalid());
        }
        self.seq = self.seq.checked_add(1).ok_or_else(invalid)?;
        let count = p.len().div_ceil(PART).max(1);
        let protect = self.repair && (4..=8).contains(&count);
        let total = count + usize::from(protect);
        self.frames.truncate(total.max(5));
        if self.frames.len() < total {
            self.frames.resize_with(total, || Vec::with_capacity(MAX));
        }
        let mut h = [0u8; HEAD];
        h[..8].copy_from_slice(&self.key.id);
        h[8..16].copy_from_slice(&self.seq.to_be_bytes());
        h[18..].copy_from_slice(&(count as u16).to_be_bytes());
        for (idx, v) in self.frames[..total].iter_mut().enumerate() {
            v.clear();
            let index = if idx == count {
                PARITY | (p.len() - (count - 1) * PART)
            } else {
                idx
            };
            h[16..18].copy_from_slice(&(index as u16).to_be_bytes());
            v.extend_from_slice(&h);
            if idx == count {
                v.extend_from_slice(&p[..PART]);
                for shard in p[PART..].chunks(PART) {
                    xor(&mut v[HEAD..], shard);
                }
            } else {
                v.extend_from_slice(&p[idx * PART..p.len().min((idx + 1) * PART)]);
            }
            let tag = self
                .key
                .key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(h[8..].try_into().unwrap()),
                    Aad::from(&h),
                    &mut v[HEAD..],
                )
                .map_err(|_| invalid())?;
            v.extend_from_slice(tag.as_ref());
        }
        Ok(&self.frames[..total])
    }
    #[cfg(test)]
    pub fn seal(&mut self, p: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        Ok(self.seal_batch(p)?.to_vec())
    }
}
impl Rx {
    pub fn open(&mut self, buf: &mut [u8]) -> Option<Vec<u8>> {
        if !(HEAD + 16..=MAX).contains(&buf.len()) || buf[..8] != self.key.id {
            return None;
        }
        let (h, body) = buf.split_at_mut(HEAD);
        let seq = u64::from_be_bytes(h[8..16].try_into().ok()?);
        let idx = u16::from_be_bytes(h[16..18].try_into().ok()?) as usize;
        let count = u16::from_be_bytes(h[18..].try_into().ok()?) as usize;
        let is_parity = idx & PARITY != 0;
        let tail = idx & !PARITY;
        let slot = seq as usize % 256;
        if seq == 0
            || self.high.saturating_sub(seq) >= 256
            || !(1..=LIMIT.div_ceil(PART)).contains(&count)
        {
            return None;
        }
        if is_parity {
            if !(4..=8).contains(&count) || !(1..=PART).contains(&tail) || body.len() != PART + 16 {
                return None;
            }
        } else if idx >= count {
            return None;
        }
        let current = if self.seen[slot] == seq {
            if count == 1 {
                return None;
            }
            Some(self.partial.iter().position(|g| g.seq == seq)?)
        } else {
            None
        };
        let nonce = Nonce::try_assume_unique_for_key(&h[8..]).ok()?;
        let p = self
            .key
            .key
            .open_in_place(nonce, Aad::from(&h[..]), body)
            .ok()?;
        if (seq == 1) != p.is_empty()
            || (!is_parity
                && ((idx + 1 < count && p.len() != PART) || idx * PART + p.len() > LIMIT))
        {
            return None;
        }
        self.high = self.high.max(seq);
        if count == 1 {
            self.seen[slot] = seq;
            return Some(p.to_vec());
        }
        let now = Instant::now();
        let at = if let Some(at) = current {
            if now.duration_since(self.partial[at].born) >= Duration::from_secs(3) {
                self.partial.swap_remove(at);
                return None;
            }
            at
        } else {
            if self.partial.len() >= 8 {
                let (at, g) = self.partial.iter().enumerate().min_by_key(|(_, g)| g.seq)?;
                if g.seq > seq && now.duration_since(g.born) < Duration::from_secs(3) {
                    return None;
                }
                self.partial.swap_remove(at);
            }
            self.seen[slot] = seq;
            self.partial.push(Group {
                seq,
                born: now,
                data: vec![0; count * PART],
                mask: 0,
                last: 0,
                parity: None,
            });
            self.partial.len() - 1
        };
        let g = &mut self.partial[at];
        if g.data.len() != count * PART {
            return None;
        }
        if is_parity {
            if g.parity.is_some() || (g.last != 0 && g.last != tail) {
                return None;
            }
            g.parity = Some(p.to_vec());
            g.last = tail;
        } else {
            let bit = 1u64 << idx;
            if g.mask & bit != 0 {
                return None;
            }
            if idx + 1 == count {
                if g.last != 0 && g.last != p.len() {
                    return None;
                }
                g.last = p.len();
            }
            g.data[idx * PART..idx * PART + p.len()].copy_from_slice(p);
            g.mask |= bit;
        }
        let missing = ((1u64 << count) - 1) & !g.mask;
        if missing != 0 {
            if !missing.is_power_of_two() {
                return None;
            }
            let mut repaired = g.parity.take()?;
            let lost = missing.trailing_zeros() as usize;
            for (i, chunk) in g.data.chunks_exact(PART).enumerate() {
                if i != lost {
                    xor(&mut repaired, chunk);
                }
            }
            g.data[lost * PART..(lost + 1) * PART].copy_from_slice(&repaired);
        }
        let mut g = self.partial.swap_remove(at);
        g.data.truncate((count - 1) * PART + g.last);
        Some(g.data)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn datagram_boundaries() {
        let mut b = [7; OFFER];
        b[..4].copy_from_slice(b"UoU1");
        b[44..].fill(9);
        let (mut tx, mut reflect) = keys(&b, false).unwrap();
        let (_, mut rx) = keys(&b, true).unwrap();
        let mut check = tx.seal(&[]).unwrap().pop().unwrap();
        assert!(reflect.open(&mut check.clone()).is_none());
        assert_eq!(rx.open(&mut check), Some(vec![]));
        let mut lost = tx.seal(&vec![4; 4609]).unwrap();
        assert!(rx.open(&mut lost[0]).is_none());
        for n in [1, PART, PART + 1, 4609, LIMIT] {
            let payload = (0..n).map(|i| i as u8).collect::<Vec<_>>();
            let mut frames = tx.seal(&payload).unwrap();
            let mut bad = frames[0].clone();
            bad[HEAD] ^= 1;
            assert!(rx.open(&mut bad).is_none());
            let replay = frames[0].clone();
            while frames.len() > 1 {
                let mut f = frames.pop().unwrap();
                assert!(f.len() <= MAX);
                assert!(rx.open(&mut f.clone()).is_none());
                assert!(rx.open(&mut f).is_none());
            }
            assert_eq!(rx.open(&mut frames[0]), Some(payload));
            assert!(rx.open(&mut replay.clone()).is_none());
        }
        assert!(tx.seal(&vec![0; LIMIT + 1]).is_err());
    }

    #[test]
    fn partial_groups_do_not_starve_new_data() {
        let mut offer = [7; OFFER];
        offer[..4].copy_from_slice(b"UoU2");
        offer[44..].fill(9);
        let (mut tx, _) = keys(&offer, false).unwrap();
        let (_, mut rx) = keys(&offer, true).unwrap();
        tx.seal(&[]).unwrap();
        let body = vec![42; 4609];
        let mut oldest = tx.seal(&body).unwrap();
        assert!(rx.open(&mut oldest[0]).is_none());
        for _ in 0..7 {
            let mut fragments = tx.seal(&body).unwrap();
            assert!(rx.open(&mut fragments[0]).is_none());
        }
        let mut valid = tx.seal(&body).unwrap();
        for f in &mut valid[1..] {
            assert!(rx.open(f).is_none());
            assert_eq!(rx.partial.len(), 8);
        }
        assert_eq!(rx.open(&mut valid[0]), Some(body));
        for f in &mut oldest[1..] {
            assert!(rx.open(f).is_none());
        }
        assert_eq!(rx.partial.len(), 7);
    }
    #[test]
    fn repair_in_reverse_order_and_late_original() {
        let mut offer = [7; OFFER];
        offer[..4].copy_from_slice(b"UoU2");
        offer[44..].fill(9);
        let (mut tx, _) = keys(&offer, false).unwrap();
        let (_, mut rx) = keys(&offer, true).unwrap();
        tx.seal(&[]).unwrap();
        tx.repair = true;
        for len in [3 * PART + 1, 4609, 4 * PART, 8 * PART] {
            let body = (0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            for lost in 0..=len.div_ceil(PART) {
                let mut frames = tx.seal(&body).unwrap();
                assert_eq!(frames.len(), len.div_ceil(PART) + 1);
                let mut omitted = frames.remove(lost);
                for frame in frames[1..].iter_mut().rev() {
                    assert!(rx.open(frame).is_none());
                }
                assert_eq!(rx.open(&mut frames[0]).as_deref(), Some(body.as_slice()));
                assert!(rx.open(&mut omitted).is_none());
            }
        }
    }
}
