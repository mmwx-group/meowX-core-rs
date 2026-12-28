//! 下载方向的接收端：每个符号一到、或一解出来就交出去（不按顺序），并告诉服务端还缺什么。
use super::{fec, tracker::Tracker, wire::*};
use crate::http_carrier::random_index;
use bytes::Bytes;
use std::{
    io,
    time::{Duration, Instant},
};

/// 一个符号的去处。不能堵住
pub type Deliver = Box<dyn FnMut(Bytes) -> io::Result<()> + Send>;

pub struct Receiver {
    deliver: Deliver,
    decoder: fec::Decoder,
    /// 到了哪些符号，按块，循环使用
    got: Box<[u64; BLOCKS]>,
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

const BLOCKS: usize = (WINDOW / BLOCK) as usize;

fn slot(block: i64) -> usize {
    block as usize % BLOCKS
}

/// 补上线上省掉的 0
fn padded(mut b: Bytes) -> Bytes {
    if b.len() >= SYMBOL {
        b.truncate(SYMBOL);
        return b;
    }
    let mut full = Vec::with_capacity(SYMBOL);
    full.extend_from_slice(&b);
    full.resize(SYMBOL, 0);
    full.into()
}

impl Receiver {
    pub fn new(now: Instant, deliver: Deliver) -> Self {
        Self {
            deliver,
            decoder: fec::Decoder::default(),
            got: Box::new([0; BLOCKS]),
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

    fn has(&self, id: i64) -> bool {
        id < self.base || self.got[slot(id / BLOCK)] >> (id % BLOCK) & 1 != 0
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
                    self.decoder.original(id, padded(b), &mut self.fresh);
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
            self.got[slot(id / BLOCK)] |= 1 << (id % BLOCK);
            self.high = self.high.max(id + 1);
            result = result.and((self.deliver)(symbol));
        }
        self.advance();
        result
    }

    /// 把 `base` 移到第一个缺的符号
    fn advance(&mut self) {
        while self.base < self.high {
            let word = &mut self.got[slot(self.base / BLOCK)];
            let at = self.base % BLOCK;
            let here = i64::from((!(*word >> at)).trailing_zeros());
            self.base += here;
            if at + here < BLOCK {
                break;
            }
            *word = 0;
        }
        self.decoder.advance(self.base);
    }

    /// 缺的符号，按块。已经有方程、再来几个包就能解出来的不算
    pub fn holes(&self) -> impl Iterator<Item = (i64, u64)> + '_ {
        let first = self.base / BLOCK;
        (first..(self.high + BLOCK - 1) / BLOCK).filter_map(move |block| {
            let mut missing = !self.got[slot(block)];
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
            holes: self.holes().take(MAX_HOLES).collect(),
        };
        // 长度不总是一样；丢包多时省着点
        let padding = random_index(16).unwrap_or(0) + if t.loss < 200 { 16 } else { 0 };
        self.reported = (t.latest, self.base);
        self.last = Some(now);
        report.encode(padding).into()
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
