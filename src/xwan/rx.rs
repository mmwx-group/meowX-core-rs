//! 下载方向的接收端：每个符号一到、或一解出来就交出去（不按顺序），并告诉服务端还缺什么。
use super::{fec, tracker::Tracker, wire::*};
use crate::http_carrier::random_index;
use bytes::{Bytes, BytesMut};
use std::{
    collections::VecDeque,
    io,
    time::{Duration, Instant},
};

/// 一个符号的去处。不能堵住
pub type Deliver = Box<dyn FnMut(Bytes) -> io::Result<()> + Send>;

pub struct Receiver {
    deliver: Deliver,
    decoder: fec::Decoder,
    /// 顺序收到的符号只用当前块的 64 位。出现跨块乱序才分配后续块。
    got: u64,
    ahead: VecDeque<u64>,
    report_holes: Vec<(i64, u64)>,
    report_buf: BytesMut,
    pub base: i64,
    pub high: i64,
    tracker: Tracker,
    fresh: fec::Fresh,
    /// 上一次报告：那时的最大序号、`base` 和时间
    reported: (u32, i64),
    last: Option<Instant>,
    /// 解码赶不上，不留方程
    behind: bool,
}

// 首个缺口可能让其他流已经读完的数据一直留在纠错窗口里。
// 新收齐一块时，每侧最多看两倍跨度。只有距新块不超过一个跨度的
// 块可能刚满足条件，每块只释放一次。两边各留一整个最大校验跨度，
// 后来的校验凡是涉及已释放块都不可能再覆盖缺口。
fn retire_interior(ahead: &VecDeque<u64>, first: i64, at: usize, decoder: &mut fec::Decoder) {
    const MARGIN: usize = ((MAX_SPAN + BLOCK - 1) / BLOCK) as usize;
    if ahead.len() <= 2 * MARGIN {
        return;
    }
    let mut lo = at;
    let mut hi = at + 1;
    while lo > at.saturating_sub(2 * MARGIN) && ahead[lo - 1] == u64::MAX {
        lo -= 1;
    }
    while hi < ahead.len().min(at + 1 + 2 * MARGIN) && ahead[hi] == u64::MAX {
        hi += 1;
    }
    if hi - lo > 2 * MARGIN {
        decoder.retire(
            (first + (lo + MARGIN) as i64) * BLOCK,
            (first + (hi - MARGIN) as i64) * BLOCK,
        );
    }
}

impl Receiver {
    pub fn new(now: Instant, deliver: Deliver) -> Self {
        Self {
            deliver,
            decoder: fec::Decoder::default(),
            got: 0,
            ahead: VecDeque::new(),
            report_holes: Vec::new(),
            report_buf: BytesMut::new(),
            base: 0,
            high: 0,
            tracker: Tracker::new(now),
            fresh: Vec::new(),
            reported: (0, 0),
            last: None,
            behind: false,
        }
    }

    /// 解码赶不上收包时不用校验包，缺的让服务端重发，不然就再也赶不上了：方程越多，每个包花的时间越长，这时没地方放
    /// 的包又会丢，方程就更多
    pub fn hurry(&mut self, behind: bool) {
        if behind && !self.behind {
            self.decoder.forget();
        }
        self.behind = behind;
    }

    pub(super) fn can_pack_more(&self) -> bool {
        !self.behind && self.tracker.loss == 0 && self.high == self.base
    }

    fn word(&self, block: i64) -> u64 {
        match (block - self.base / BLOCK) as usize {
            0 => self.got,
            n => self.ahead.get(n - 1).copied().unwrap_or(0),
        }
    }

    fn has(&self, id: i64) -> bool {
        id < self.base || self.word(id / BLOCK) >> (id % BLOCK) & 1 != 0
    }

    /// 一个数据报，`now` 是它到达的时间
    pub fn take(&mut self, mut b: Bytes, now: Instant) -> io::Result<()> {
        let len = b.len();
        let limit = self.base + WINDOW - BLOCK;
        match Packet::read(&mut b, self.base, self.tracker.latest)? {
            Packet::Original { serial, id } => {
                self.tracker.take(serial, len, now);
                if id >= limit {
                    return Err(malformed());
                }
                if !self.has(id) {
                    self.decoder.original(id, b, &mut self.fresh);
                }
            }
            Packet::Check {
                serial,
                end,
                span,
                sparse,
            } => {
                if i64::from(self.tracker.latest) - i64::from(serial) >= 0x3_ffff - WINDOW {
                    return Ok(()); // 太晚了，它的编号可能已经指别的符号
                }
                self.tracker.take(serial, len, now);
                if end <= self.base {
                    return Ok(());
                }
                if end > limit || end < span {
                    return Err(malformed());
                }
                self.high = self.high.max(end);
                if self.behind {
                    return Ok(());
                }
                let data = &b[..b.len().min(SYMBOL)];
                self.decoder.check(
                    serial,
                    (end, span, sparse),
                    self.base,
                    data,
                    &mut self.fresh,
                );
            }
            Packet::Probe { serial, next } => {
                if next > limit {
                    return Err(malformed());
                }
                self.tracker.take(serial, len, now);
                self.high = self.high.max(next);
            }
        }
        let mut result = Ok(());
        for (id, symbol) in self.fresh.drain(..) {
            let bit = 1 << (id % BLOCK);
            let distance = (id / BLOCK - self.base / BLOCK) as usize;
            if distance == 0 {
                self.got |= bit;
            } else {
                // take 已检查 WINDOW 上限，解出来的符号也在这个范围内。
                if self.ahead.len() < distance {
                    self.ahead.resize(distance, 0);
                }
                let at = distance - 1;
                self.ahead[at] |= bit;
                if self.ahead[at] == u64::MAX {
                    retire_interior(&self.ahead, self.base / BLOCK + 1, at, &mut self.decoder);
                }
            }
            self.high = self.high.max(id + 1);
            result = result.and((self.deliver)(symbol));
        }
        self.advance();
        result
    }

    /// 把 `base` 移到第一个缺的符号
    fn advance(&mut self) {
        while self.base < self.high {
            let at = self.base % BLOCK;
            let here = i64::from((!(self.got >> at)).trailing_zeros());
            self.base += here;
            if at + here < BLOCK {
                break;
            }
            self.got = self.ahead.pop_front().unwrap_or_default();
        }
        self.decoder.advance(self.base);
    }

    /// 缺的符号，按块。已经有方程、再来几个包就能解出来的不算
    pub fn holes(&self) -> impl Iterator<Item = (i64, u64)> + '_ {
        let first = self.base / BLOCK;
        (first..(self.high + BLOCK - 1) / BLOCK).filter_map(move |block| {
            let mut missing = !self.word(block);
            if block == first {
                missing &= u64::MAX << (self.base % BLOCK);
            }
            if self.high < (block + 1) * BLOCK {
                missing &= (1 << (self.high % BLOCK)) - 1;
            }
            Some((block, self.decoder.need(block, missing))).filter(|(_, need)| *need != 0)
        })
    }

    pub fn report(&mut self, now: Instant) -> Bytes {
        let mut holes = std::mem::take(&mut self.report_holes);
        holes.clear();
        holes.extend(self.holes().take(MAX_HOLES));
        let t = &self.tracker;
        let report = Report {
            quiet: t
                .last
                .map_or(Duration::ZERO, |last| now.duration_since(last)),
            base: self.base,
            high: self.high,
            echo: t.latest,
            arrival: t.stamp,
            total: t.arrived,
            loss: t.loss,
            run: t.run,
            reorder: t.reorder,
            holes,
        };
        // 长度不总是一样；丢包多时省着点
        let padding = random_index(16).unwrap_or(0) + if t.loss < 200 { 16 } else { 0 };
        self.reported = (t.latest, self.base);
        self.last = Some(now);
        let packet = report.encode(padding, &mut self.report_buf);
        self.report_holes = report.holes;
        packet
    }

    /// 上一次报告之后隔多久再报告，None 是不必了。`least` 是线路最小的往返时间
    fn interval(&self, now: Instant, least: impl FnOnce() -> Duration) -> Option<Duration> {
        let t = &self.tracker;
        let open = self.high > self.base;
        let ms = Duration::from_millis;
        // 晚到的包可能补上最后一个缺口，最大序号却没变
        if (t.latest, self.base) == self.reported {
            let quiet = t
                .last
                .map_or(Duration::ZERO, |last| now.duration_since(last));
            return match quiet.as_secs() {
                _ if !open => None, // 没收到的话，服务端会来问
                0..4 => Some(ms(20)),
                4..12 => Some(ms(50)),
                _ => Some(ms(200)),
            };
        }
        Some(if t.loss >= 200 {
            (least() / 16).clamp(ms(16), ms(32))
        } else if !open {
            ms(22)
        } else if t.run >= 4 {
            ms(10)
        } else {
            ms(14)
        })
    }

    /// 该报告了就给出报告。第二个返回值：以后还要不要定时来问
    pub fn due(&mut self, now: Instant, least: impl FnOnce() -> Duration) -> (Option<Bytes>, bool) {
        if self.tracker.latest == 0 {
            return (None, false);
        }
        let Some(wait) = self.interval(now, least) else {
            return (None, false);
        };
        let due = self
            .last
            .is_none_or(|last| now.duration_since(last) >= wait);
        (due.then(|| self.report(now)), true)
    }

    /// 收一个包，必要时马上报告：停了一阵之后的第一个包，和第一次知道丢包率的时候。速率高时等到下一次报告，
    /// 队列已经积起来了，会被当成线路本来的延迟
    pub fn arrive(&mut self, b: Bytes, at: Instant) -> io::Result<Option<Bytes>> {
        let (before, known) = (self.tracker.last, self.tracker.loss >= 0);
        self.take(b, at)?;
        let paused =
            before.is_none_or(|last| at.duration_since(last) >= Duration::from_millis(400));
        let urgent = paused || !known && self.tracker.loss >= 0;
        let recent = self
            .last
            .is_some_and(|last| at.duration_since(last) < Duration::from_millis(6));
        Ok((urgent && !recent).then(|| self.report(at)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn original(id: i64) -> Bytes {
        let mut packet = [0; 8];
        packet[..4].copy_from_slice(&(id as u32 + 1).to_be_bytes());
        packet[4..7].copy_from_slice(&(id as u32).to_be_bytes()[1..]);
        Bytes::copy_from_slice(&packet)
    }

    #[test]
    fn packing_waits_for_clean_delivery_and_falls_back_on_holes_or_lag() {
        let now = Instant::now();
        let mut rx = Receiver::new(now, Box::new(|_| Ok(())));
        assert!(!rx.can_pack_more());
        rx.tracker.loss = 0;
        rx.take(original(0), now).unwrap();
        assert!(rx.can_pack_more());
        rx.take(original(2), now).unwrap();
        assert!(!rx.can_pack_more());
        rx.take(original(1), now).unwrap();
        assert!(rx.can_pack_more());
        rx.hurry(true);
        assert!(!rx.can_pack_more());
        rx.hurry(false);
        assert!(rx.can_pack_more());
        rx.tracker.loss = 1;
        assert!(!rx.can_pack_more());
    }

    #[test]
    fn only_reordering_across_blocks_allocates_the_bitmap() {
        let now = Instant::now();
        let mut rx = Receiver::new(now, Box::new(|_| Ok(())));
        for id in 0..3 * BLOCK - 1 {
            rx.take(original(id), now).unwrap();
        }
        assert_eq!(rx.ahead.capacity(), 0);
        let gap = rx.base;
        for id in [gap + 1, gap + 2 * BLOCK + 1, gap + 1] {
            rx.take(original(id), now).unwrap();
        }
        assert_eq!(rx.ahead.len(), 3);
        assert_eq!(rx.holes().next(), Some((2, 1 << 63)));
        let held = rx.report(now);
        let expected = held.to_vec();
        for id in gap..=gap + 2 * BLOCK {
            rx.take(original(id), now).unwrap();
            drop(rx.report(now));
        }
        assert_eq!(rx.base, gap + 2 * BLOCK + 2);
        assert!(rx.ahead.is_empty());
        assert!(rx.holes().next().is_none());
        assert_eq!(held, expected);
    }

    #[test]
    fn report_storage_is_bounded_and_clears_padding_after_a_long_report() {
        let now = Instant::now();
        let mut rx = Receiver::new(now, Box::new(|_| Ok(())));
        // A probe tells the sender's high watermark without supplying symbols.
        rx.high = WINDOW - BLOCK;
        let report = rx.report(now);
        assert_eq!(report.len(), MAX_DATAGRAM);
        assert_eq!(report[1] as usize, MAX_HOLES);
        let ptr = rx.report_holes.as_ptr();
        drop(report);
        rx.high = 0;
        let clean = rx.report(now);
        assert_eq!(clean[1], 0);
        assert!(clean[28..].iter().all(|b| *b == 0));
        assert_eq!(rx.report_holes.as_ptr(), ptr);
    }

    #[test]
    fn a_late_middle_block_releases_only_protected_interior() {
        let now = Instant::now();
        let mut rx = Receiver::new(now, Box::new(|_| Ok(())));
        let end = 4 * MAX_SPAN + 2 * BLOCK;
        let mid = BLOCK + 2 * MAX_SPAN;
        for id in (1..end).rev().filter(|&id| id != mid) {
            rx.take(original(id), now).unwrap();
        }
        assert_eq!(rx.decoder.retired_count(), 0);
        rx.take(original(mid), now).unwrap();
        assert_eq!(rx.decoder.retired_count(), (2 * MAX_SPAN + BLOCK) as usize);
        assert_eq!(rx.holes().collect::<Vec<_>>(), vec![(0, 1)]);
        // 迟到校验只涉及已齐区间，不能把已释放数据当作新缺口。
        for span in [MAX_SPAN as u64, 1024] {
            let head = 0x40u64 << 48 | (end as u64 + span) << 28 | (mid as u64) << 10 | (span - 1);
            let mut b = head.to_be_bytes()[1..].to_vec();
            b.push(0);
            rx.take(b.into(), now).unwrap();
            assert_eq!(rx.holes().collect::<Vec<_>>(), vec![(0, 1)]);
        }
        rx.take(original(0), now).unwrap();
        assert_eq!((rx.base, rx.high), (end, end));
        assert_eq!(rx.decoder.retired_count(), 0);
    }
}
