//! Reassembly is per receive direction and association. Hold at most one
//! short window of in-flight packets, including their fragment tables.
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};
pub(crate) const TTL: Duration = Duration::from_millis(250);
const LIMIT: usize = 32;
const SESSION: usize = 128 << 10;
const CONNECTION: usize = 2 << 20;
const PROCESS: usize = 16 << 20;
static RETAINED: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
pub(crate) struct Budget {
    used: AtomicUsize,
    pub(crate) expired: AtomicUsize,
    pub(crate) rejected: AtomicUsize,
}

struct Group {
    until: Instant,
    addr: Box<[u8]>,
    packet: u16,
    got: usize,
    len: usize,
    // Empty after completion so an immediate duplicate cannot redeliver.
    parts: Box<[Option<Box<[u8]>>]>,
}
impl Group {
    fn cost(&self) -> usize {
        size_of::<Self>() + self.addr.len() + size_of_val(&*self.parts) + self.len
    }
}

pub(crate) struct Fragments {
    groups: Vec<Group>,
    used: usize,
    budget: Arc<Budget>,
}

impl Drop for Fragments {
    fn drop(&mut self) {
        self.release(self.used)
    }
}
impl Fragments {
    pub(crate) fn new(budget: Arc<Budget>) -> Self {
        Self {
            groups: Vec::new(),
            used: 0,
            budget,
        }
    }
    pub(crate) fn deadline(&self) -> Option<Instant> {
        self.groups.first().map(|g| g.until)
    }
    fn reserve(&mut self, n: usize) -> bool {
        if self.used + n <= SESSION {
            let old = self.budget.used.fetch_add(n, Relaxed);
            if old + n <= CONNECTION {
                if RETAINED.fetch_add(n, Relaxed) + n <= PROCESS {
                    self.used += n;
                    return true;
                }
                RETAINED.fetch_sub(n, Relaxed);
            }
            self.budget.used.fetch_sub(n, Relaxed);
        }
        self.budget.rejected.fetch_add(1, Relaxed);
        false
    }
    fn release(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        self.used -= n;
        self.budget.used.fetch_sub(n, Relaxed);
        RETAINED.fetch_sub(n, Relaxed);
    }
    pub(crate) fn expire(&mut self, now: Instant) {
        let n = self.groups.partition_point(|g| g.until <= now);
        if n == 0 {
            return;
        }
        let mut cost = 0;
        for g in self.groups.drain(..n) {
            if !g.parts.is_empty() {
                self.budget.expired.fetch_add(1, Relaxed);
            }
            cost += g.cost();
        }
        self.release(cost);
        if self.groups.is_empty() {
            self.groups = Vec::new();
        }
    }
    pub(crate) fn push(
        &mut self,
        now: Instant,
        addr: &[u8],
        packet: u16,
        part: u8,
        parts: u8,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        if parts < 2 || part >= parts || addr.len() > 512 || data.is_empty() || data.len() > 65535 {
            return None;
        }
        self.expire(now);
        let (part, parts) = (part as usize, parts as usize);
        let pos = if let Some(i) = self
            .groups
            .iter()
            .position(|g| g.packet == packet && *g.addr == *addr)
        {
            let g = &self.groups[i];
            if g.parts.len() != parts || g.parts[part].is_some() {
                return None;
            }
            if g.len + data.len() > 65535 {
                let g = self.groups.remove(i);
                self.release(g.cost());
                self.budget.rejected.fetch_add(1, Relaxed);
                return None;
            }
            // Two jumbo payloads plus their tables can exceed SESSION.
            // Reclaim the oldest partial data first. Keep the key until
            // expiry so a late piece cannot start the same group again.
            if self.used + data.len() > SESSION {
                for j in 0..=i {
                    let old = &mut self.groups[j];
                    if old.parts.is_empty() {
                        continue;
                    }
                    let cost = old.len + size_of_val(&*old.parts);
                    old.parts = Box::default();
                    old.len = 0;
                    old.got = 0;
                    self.release(cost);
                    self.budget.rejected.fetch_add(1, Relaxed);
                    if j == i {
                        return None;
                    }
                    if self.used + data.len() <= SESSION {
                        break;
                    }
                }
            }
            if !self.reserve(data.len()) {
                return None;
            }
            i
        } else {
            if self.groups.len() == LIMIT {
                let Some(done) = self.groups.iter().position(|g| g.parts.is_empty()) else {
                    self.budget.rejected.fetch_add(1, Relaxed);
                    return None;
                };
                let g = self.groups.remove(done);
                self.release(g.cost());
            }
            let cost = size_of::<Group>()
                + addr.len()
                + parts * size_of::<Option<Box<[u8]>>>()
                + data.len();
            if !self.reserve(cost) {
                return None;
            }
            self.groups.push(Group {
                until: now + TTL,
                addr: addr.into(),
                packet,
                got: 0,
                len: 0,
                parts: vec![None; parts].into_boxed_slice(),
            });
            self.groups.len() - 1
        };
        let g = &mut self.groups[pos];
        g.parts[part] = Some(data.into());
        g.len += data.len();
        g.got += 1;
        if g.got != parts {
            return None;
        }
        let mut out = Vec::with_capacity(g.len);
        let cost = g.len + size_of_val(&*g.parts);
        for chunk in std::mem::take(&mut g.parts)
            .into_vec()
            .into_iter()
            .flatten()
        {
            out.extend_from_slice(&chunk)
        }
        g.len = 0;
        self.release(cost);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interleaved_wrapped_and_repeated() {
        let now = Instant::now();
        let mut f = Fragments::new(Arc::default());
        for (addr, id, i, d, want) in [
            ("a", 65535, 1, "b", ""),
            ("a", 0, 0, "c", ""),
            ("b", 0, 1, "f", ""),
            ("a", 0, 0, "x", ""),
            ("a", 0, 1, "d", "cd"),
            ("a", 65535, 0, "a", "ab"),
            ("b", 0, 0, "e", "ef"),
            ("a", 0, 0, "c", ""),
            ("a", 0, 1, "d", ""),
        ] {
            assert_eq!(
                f.push(now, addr.as_bytes(), id, i, 2, d.as_bytes())
                    .unwrap_or_default(),
                want.as_bytes()
            );
        }
    }
    #[test]
    fn deadline_and_accounting() {
        let now = Instant::now();
        let budget = Arc::new(Budget::default());
        let mut f = Fragments::new(budget.clone());
        for id in 0..33 {
            f.push(now, b"a", id, 0, 3, b"x");
        }
        assert_eq!(budget.rejected.load(Relaxed), 1);
        f.push(now + TTL / 2, b"a", 1, 1, 3, b"y");
        assert_eq!(f.push(now + TTL, b"a", 1, 2, 3, b"z"), None);
        assert_eq!(budget.expired.load(Relaxed), 32);
        let block = vec![1; 34000];
        for id in 0..12 {
            f.push(now + TTL, b"b", id, 0, 2, &block);
        }
        assert!(f.used <= SESSION && budget.rejected.load(Relaxed) > 1);
        assert_eq!(f.push(now + TTL, b"b", 1, 1, 2, &block), None);
        drop(f);
        assert_eq!(budget.used.load(Relaxed), 0);
    }
    #[test]
    fn missing_tail_does_not_block_next_jumbo() {
        let now = Instant::now();
        let mut f = Fragments::new(Arc::default());
        let data: Vec<_> = (0..65507).map(|i| i as u8).collect();
        let count = data.len().div_ceil(1150) as u8;
        for id in 1..=3 {
            let mut result = None;
            for (i, b) in data.chunks(1150).enumerate() {
                if id == 1 && i as u8 == count - 1 {
                    break;
                }
                result = f.push(now, b"a", id, i as u8, count, b);
                assert!(f.used <= SESSION);
            }
            if id != 1 {
                assert!(result.as_ref() == Some(&data));
            }
        }
        assert_eq!(f.budget.rejected.load(Relaxed), 1);
        assert!(f.used < 1024);
        f.push(now, b"a", 1, count - 1, count, &data[64400..]);
        assert!(f.used < 1024);
        f.expire(now + TTL);
        assert_eq!(f.used, 0);
    }

    #[test]
    fn changing_mtu() {
        let mut f = Fragments::new(Arc::default());
        for (id, room) in [512, 1150, 1410].into_iter().enumerate() {
            for n in [4600usize, 9000, 65507] {
                let data: Vec<_> = (0..n).map(|i| (i * 17 + i / 255) as u8).collect();
                let mut result = None;
                for (k, b) in data.chunks(room).enumerate().rev() {
                    result = f.push(
                        Instant::now(),
                        b"source",
                        (n + id) as u16,
                        k as u8,
                        n.div_ceil(room) as u8,
                        b,
                    );
                }
                assert_eq!(result.as_deref(), Some(data.as_slice()));
            }
        }
    }
}
