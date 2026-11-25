use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct Decoder {
    fragments: HashMap<([u8; 32], u32), Parts>,
}
struct Parts {
    head: [u8; 40],
    next: u8,
    at: Instant,
    pieces: BTreeMap<usize, Vec<u8>>,
    end: Option<usize>,
    bytes: usize,
}
impl Decoder {
    pub fn accept(&mut self, mut p: Vec<u8>, now: Instant) -> Option<Vec<u8>> {
        if p.first()? >> 4 != 6 {
            return Some(p);
        }
        let head: [u8; 40] = p.get(..40)?.try_into().ok()?;
        let mut len = 40 + usize::from(u16::from_be_bytes([head[4], head[5]]));
        if len > p.len() {
            return None;
        }
        p.truncate(len);
        let mut protocol = head[6];
        let mut offset = 40;
        for _ in 0..8 {
            match protocol {
                0 | 60 | 43 => {
                    let ext = p.get(offset..offset + 4)?;
                    if protocol == 43 && ext[3] != 0 {
                        return None;
                    }
                    let size = (usize::from(ext[1]) + 1) * 8;
                    protocol = ext[0];
                    offset += size;
                    if offset > len {
                        return None;
                    }
                }
                44 => {
                    let h = p.get(offset..offset + 8)?;
                    let next = h[0];
                    if h[1] != 0 || !matches!(next, 6 | 17 | 58 | 60) {
                        return None;
                    }
                    let flags = u16::from_be_bytes([h[2], h[3]]);
                    if flags & 6 != 0 {
                        return None;
                    }
                    let start = usize::from(flags & !7);
                    let more = flags & 1 != 0;
                    if start == 0 && !more {
                        protocol = next;
                        offset += 8;
                        continue;
                    }
                    let data = &p[offset + 8..];
                    let end = start + data.len();
                    if end > 65535 || data.is_empty() || (more && data.len() % 8 != 0) {
                        return None;
                    }
                    let key = (
                        head[8..40].try_into().ok()?,
                        u32::from_be_bytes(h[4..8].try_into().ok()?),
                    );
                    self.fragments
                        .retain(|_, f| now.duration_since(f.at) < Duration::from_secs(30));
                    if self.fragments.len() >= 64 && !self.fragments.contains_key(&key) {
                        return None;
                    }
                    let f = self.fragments.entry(key).or_insert_with(|| Parts {
                        head,
                        next,
                        at: now,
                        pieces: Default::default(),
                        end: None,
                        bytes: 0,
                    });
                    if next != f.next
                        || f.pieces.len() >= 256
                        || f.end.is_some_and(|n| end > n || (!more && end != n))
                        || f.pieces
                            .range(..end)
                            .next_back()
                            .is_some_and(|(&s, b)| s + b.len() > start)
                        || (!more
                            && f.pieces
                                .last_key_value()
                                .is_some_and(|(&s, b)| s + b.len() > end))
                    {
                        self.fragments.remove(&key);
                        return None;
                    }
                    if !more {
                        f.end = Some(end);
                    }
                    if start == 0 {
                        f.head = head;
                    }
                    f.bytes += data.len();
                    f.pieces.insert(start, data.to_vec());
                    if f.end != Some(f.bytes) {
                        return None;
                    }
                    let f = self.fragments.remove(&key)?;
                    let mut assembled = Vec::with_capacity(40 + f.bytes);
                    assembled.extend(f.head);
                    assembled[6] = next;
                    assembled[4..6].copy_from_slice(&(f.bytes as u16).to_be_bytes());
                    for b in f.pieces.into_values() {
                        assembled.extend(b);
                    }
                    p = assembled;
                    len = p.len();
                    offset = 40;
                    protocol = next;
                }
                6 | 17 | 58 => {
                    if offset != 40 {
                        let size = p.len() - offset;
                        p.copy_within(offset.., 40);
                        p.truncate(40 + size);
                        p[4..6].copy_from_slice(&(size as u16).to_be_bytes());
                        p[6] = protocol;
                    }
                    return Some(p);
                }
                _ => return None,
            }
        }
        None
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_udp6_roundtrip_and_overlap() {
        let src = "[2001:db8::1]:100".parse().unwrap();
        let dst = "[2001:db8::2]:200".parse().unwrap();
        let data = vec![0x57; 16384];
        let frames = crate::ip_stack::udp6_reply(src, dst, &data, 1280);
        let mut d = Decoder::default();
        let now = Instant::now();
        let p = frames
            .iter()
            .rev()
            .find_map(|f| d.accept(f.clone(), now))
            .unwrap();
        assert_eq!(&p[48..], data);
        assert_eq!(p[6], 17);
        assert!(d.accept(frames[0].clone(), now).is_none());
        assert!(d.accept(frames[0].clone(), now).is_none());
        assert!(frames[1..]
            .iter()
            .all(|f| d.accept(f.clone(), now).is_none()));
    }
}
