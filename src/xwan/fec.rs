//! 滑动窗口纠错的解码端：GF(256) 上的方程组，边收边消元。
//!
//! 校验包第一次管到一个还没到的符号时，这个符号得到一个列号，列号按符号编号的顺序给。每个方程的主元是它最新的那个
//! 符号，系数是 1，别的方程里没有这个符号；这样最老的符号留作自由变量，报告里马上能说出缺哪些。先算系数、后算数据，
//! 没有新信息的方程几乎不花时间。
use super::{gf, wire::*};
use bytes::{Bytes, BytesMut};
use std::collections::VecDeque;

/// 最多留多少个方程：300 Mbps × 600 ms 丢 40% 时剩下的，还有富余
const MAX_ROWS: usize = 8192;
/// 仅缓存本解码器补零或解码时分配的块。一次补齐很多缺口时也只留 18 KiB。
const SPARE_SYMBOLS: usize = 16;
/// 只复用小方程。16 个空行最多保留 2 KiB 系数，不留已解出的符号。
const SPARE_ROWS: usize = 16;
const SPARE_COEFFICIENTS: usize = 128;

/// 序号为 `serial` 的校验包里，离它的终点 `distance` 个符号的那个符号的系数
pub fn coefficient(serial: u32, distance: u32, sparse: bool) -> u8 {
    let mut x = serial
        .wrapping_mul(0x9e37_79b9)
        .wrapping_add(distance.wrapping_mul(0x85eb_ca6b));
    x = (x ^ x >> 16).wrapping_mul(0x7feb_352d);
    x = (x ^ x >> 15).wrapping_mul(0x846c_a68b);
    x ^= x >> 16;
    if sparse && x & 768 != 0 || distance >= BLOCK as u32 && x & 256 != 0 {
        return 0;
    }
    (x as u8).max(1)
}

#[derive(Clone)]
enum Symbol {
    /// 还没有校验包管到它
    Unknown,
    /// 缺，列号是这个
    Missing(i64),
    /// 已收到，所有可能覆盖它的校验区间也都已收齐。
    Retired,
    Here {
        data: Bytes,
        local: bool,
    },
}

/// 一个方程：`coef[i]` 乘第 `lo + i` 列的符号，加起来是 `data`。第一个系数不是 0，最后一个是主元的，等于 1
struct Row {
    lo: i64,
    coef: Vec<u8>,
    data: BytesMut,
}

struct Column {
    id: i64,
    /// 主元是这一列的方程
    row: Option<Box<Row>>,
}

/// 算一个方程的数据时要加上的一项
enum Term {
    Symbol(i64),
    Row(usize),
}

/// 刚到的或解出来的符号
pub type Fresh = Vec<(i64, Bytes)>;

#[derive(Default)]
pub struct Decoder {
    /// 从 `kept` 号开始的符号
    symbols: VecDeque<Symbol>,
    kept: i64,
    /// 从第 `first` 列开始
    columns: VecDeque<Column>,
    first: i64,
    /// 这之前的符号要么到了，要么有列号
    end: i64,
    rows: usize,
    // 重复使用的缓冲区
    coef: Vec<u8>,
    terms: Vec<(Term, u8)>,
    spare: Vec<BytesMut>,
    // 列只持有指针，复用原来的 Box 可以省去再次装箱。
    #[allow(clippy::vec_box)]
    spare_rows: Vec<Box<Row>>,
}

impl Decoder {
    /// `base` 之前的符号都齐了。它们的列不再需要；数据还要留 768 个，校验包可能往回管这么远
    pub fn advance(&mut self, base: i64) {
        while self.columns.front().is_some_and(|c| c.id < base) {
            self.columns.pop_front();
            self.first += 1;
        }
        let kept = base - MAX_SPAN;
        if kept > self.kept {
            let n = self.symbols.len().min((kept - self.kept) as usize);
            for symbol in self.symbols.drain(..n) {
                if let Symbol::Here { data, local: true } = symbol {
                    // Inbox 和 App 可能还持有数据的切片。只有最后一个引用才能改写。
                    if self.spare.len() < SPARE_SYMBOLS {
                        if let Ok(buf) = data.try_into_mut() {
                            self.spare.push(buf);
                        }
                    }
                }
            }
            self.kept = kept;
        }
    }

    #[cfg(test)]
    pub(super) fn retired_count(&self) -> usize {
        self.symbols
            .iter()
            .filter(|s| matches!(s, Symbol::Retired))
            .count()
    }

    /// 只放掉解码器的引用。已交给各条流的切片独立保留。
    pub(super) fn retire(&mut self, start: i64, end: i64) {
        let from = (start - self.kept) as usize;
        let to = (end - self.kept) as usize;
        for symbol in self.symbols.range_mut(from..to) {
            debug_assert!(matches!(symbol, Symbol::Here { .. }));
            *symbol = Symbol::Retired;
        }
    }

    /// 丢掉所有方程。缺的符号照旧缺着
    pub fn forget(&mut self) {
        for i in 0..self.columns.len() {
            self.discard(i);
        }
    }

    fn discard(&mut self, at: usize) {
        let Some(mut row) = self.columns[at].row.take() else {
            return;
        };
        self.rows -= 1;
        // 未解出的方程仍独占本地块，可以直接复用，不会引用收包缓冲。
        let data = std::mem::take(&mut row.data);
        if self.spare.len() < SPARE_SYMBOLS {
            self.spare.push(data);
        }
        self.recycle(row);
    }

    fn recycle(&mut self, mut row: Box<Row>) {
        if self.spare_rows.len() < SPARE_ROWS {
            debug_assert_eq!(row.data.capacity(), 0);
            if row.coef.capacity() > SPARE_COEFFICIENTS {
                row.coef = Vec::new();
            } else {
                row.coef.clear();
            }
            self.spare_rows.push(row);
        }
    }

    fn symbol(&mut self, id: i64) -> &mut Symbol {
        let at = (id - self.kept) as usize;
        if at >= self.symbols.len() {
            self.symbols.resize(at + 1, Symbol::Unknown);
        }
        &mut self.symbols[at]
    }

    /// 补上线上省掉的 0。split 让 freeze 和独占时的 try_into_mut 复用同一份引用计数。
    fn buffer(&mut self, prefix: &[u8]) -> BytesMut {
        if let Some(mut data) = self.spare.pop() {
            data[..prefix.len()].copy_from_slice(prefix);
            data[prefix.len()..].fill(0);
            data
        } else {
            let mut data = BytesMut::with_capacity(SYMBOL);
            data.extend_from_slice(prefix);
            data.resize(SYMBOL, 0);
            data.split()
        }
    }

    /// 符号 `id` 到了，之前没有过
    pub fn original(&mut self, id: i64, mut data: Bytes, fresh: &mut Fresh) {
        let local = data.len() < SYMBOL;
        if local {
            data = self.buffer(&data).freeze();
        } else {
            // 整包直接引用接收缓冲，不能把可能来自 GRO 的大块纳入缓存。
            data.truncate(SYMBOL);
        }
        let here = Symbol::Here {
            data: data.clone(),
            local,
        };
        let Symbol::Missing(column) = std::mem::replace(self.symbol(id), here) else {
            return fresh.push((id, data));
        };
        fresh.push((id, data.clone()));
        let at = (column - self.first) as usize;
        if let Some(mut row) = self.columns[at].row.take() {
            // 去掉主元，剩下的说的是更老的符号
            self.rows -= 1;
            gf::add(&mut row.data, &data, 1);
            row.coef.pop();
            while row.coef.last() == Some(&0) {
                row.coef.pop();
            }
            let factor = gf::inverse(row.coef[row.coef.len() - 1]);
            gf::scale(&mut row.coef, factor);
            gf::scale(&mut row.data, factor);
            self.insert(row, fresh);
            return;
        }
        for i in at + 1..self.columns.len() {
            let Some(row) = &mut self.columns[i].row else {
                continue;
            };
            if row.lo > column {
                continue;
            }
            let c = std::mem::take(&mut row.coef[(column - row.lo) as usize]);
            if c != 0 {
                gf::add(&mut row.data, &data, c);
                self.settle(i, fresh);
            }
        }
    }

    /// 一个校验包。`base` 之前的符号都齐了
    pub fn check(
        &mut self,
        serial: u32,
        (end, span, sparse): (i64, i64, bool),
        base: i64,
        data: &[u8],
        fresh: &mut Fresh,
    ) {
        for id in self.end.max(base)..end {
            let column = self.first + self.columns.len() as i64;
            let symbol = self.symbol(id);
            if !matches!(symbol, Symbol::Here { .. } | Symbol::Retired) {
                *symbol = Symbol::Missing(column);
                self.columns.push_back(Column { id, row: None });
            }
        }
        self.end = self.end.max(end);
        let mut coef = std::mem::take(&mut self.coef);
        coef.clear();
        coef.resize(self.columns.len(), 0);
        if let Some(row) = self.reduce(serial, (end, span, sparse), data, &mut coef) {
            self.insert(row, fresh);
        }
        self.coef = coef;
    }

    /// 校验包去掉已知的符号和别的方程的主元后剩下的方程。`coef` 每列一个 0
    fn reduce(
        &mut self,
        serial: u32,
        (end, span, sparse): (i64, i64, bool),
        data: &[u8],
        coef: &mut [u8],
    ) -> Option<Box<Row>> {
        self.terms.clear();
        let (mut lo, mut hi) = (usize::MAX, 0);
        for id in (end - span..end).rev() {
            let c = coefficient(serial, (end - 1 - id) as u32, sparse);
            if c == 0 {
                continue;
            }
            match self.symbols.get((id - self.kept) as usize) {
                Some(Symbol::Here { .. }) => self.terms.push((Term::Symbol(id), c)),
                Some(Symbol::Missing(column)) => {
                    let at = (column - self.first) as usize;
                    coef[at] = c;
                    (lo, hi) = (lo.min(at), hi.max(at));
                }
                _ => return None, // 已经不留了
            }
        }
        if lo == usize::MAX {
            return None;
        }
        // 从新到老去掉别的方程的主元，每次可能带进更老的列
        let mut at = hi;
        loop {
            let c = coef[at];
            if let Some(row) = self.columns[at].row.as_ref().filter(|_| c != 0) {
                let from = (row.lo - self.first) as usize;
                gf::add(&mut coef[from..], &row.coef, c);
                self.terms.push((Term::Row(at), c));
                lo = lo.min(from);
            }
            if at == lo {
                break;
            }
            at -= 1;
        }
        let coef = &coef[lo..=hi];
        let skip = coef.iter().position(|c| *c != 0)?; // 全是 0：没有新信息
        let coef = &coef[skip..=coef.iter().rposition(|c| *c != 0)?];
        let factor = gf::inverse(coef[coef.len() - 1]);
        let mut row = self.spare_rows.pop().unwrap_or_else(|| {
            Box::new(Row {
                lo: 0,
                coef: Vec::new(),
                data: BytesMut::new(),
            })
        });
        row.lo = self.first + (lo + skip) as i64;
        row.coef.resize(coef.len(), 0);
        row.data = self.buffer(&[]);
        gf::add(&mut row.coef, coef, factor);
        gf::add(&mut row.data, data, factor);
        for (term, c) in &self.terms {
            let source: &[u8] = match term {
                Term::Symbol(id) => match &self.symbols[(id - self.kept) as usize] {
                    Symbol::Here { data, .. } => data,
                    _ => unreachable!("上面看过"),
                },
                Term::Row(at) => &self.columns[*at].row.as_ref()?.data,
            };
            gf::add(
                &mut row.data,
                source,
                gf::MUL[usize::from(factor)][usize::from(*c)],
            );
        }
        Some(row)
    }

    /// 加进一个方程，里面没有别的方程的主元。把它的主元从更新的方程里去掉
    fn insert(&mut self, row: Box<Row>, fresh: &mut Fresh) {
        let pivot = row.lo + row.coef.len() as i64 - 1;
        let at = (pivot - self.first) as usize;
        for i in at + 1..self.columns.len() {
            let Some(other) = &mut self.columns[i].row else {
                continue;
            };
            if other.lo > pivot || other.coef[(pivot - other.lo) as usize] == 0 {
                continue;
            }
            let c = other.coef[(pivot - other.lo) as usize];
            if row.lo < other.lo {
                other
                    .coef
                    .splice(..0, std::iter::repeat_n(0, (other.lo - row.lo) as usize));
                other.lo = row.lo;
            }
            gf::add(
                &mut other.coef[(row.lo - other.lo) as usize..],
                &row.coef,
                c,
            );
            gf::add(&mut other.data, &row.data, c);
            self.settle(i, fresh);
        }
        if row.coef.len() == 1 {
            return self.solved(at, row, fresh);
        }
        self.columns[at].row = Some(row);
        self.rows += 1;
        if self.rows > MAX_ROWS {
            // 丢最新的：老的正挡着交付
            if let Some(at) = self.columns.iter().rposition(|c| c.row.is_some()) {
                self.discard(at);
            }
        }
    }

    /// 第 `at` 列的方程变短了；只剩主元时，主元就解出来了
    fn settle(&mut self, at: usize, fresh: &mut Fresh) {
        let Some(row) = &mut self.columns[at].row else {
            return;
        };
        let zeros = row.coef.iter().take_while(|c| **c == 0).count();
        if zeros + 1 < row.coef.len() {
            row.coef.drain(..zeros);
            row.lo += zeros as i64;
        } else if let Some(row) = self.columns[at].row.take() {
            self.rows -= 1;
            self.solved(at, row, fresh);
        }
    }

    fn solved(&mut self, at: usize, mut row: Box<Row>, fresh: &mut Fresh) {
        let id = self.columns[at].id;
        let data = std::mem::take(&mut row.data).freeze();
        self.recycle(row);
        *self.symbol(id) = Symbol::Here {
            data: data.clone(),
            local: true,
        };
        fresh.push((id, data));
    }

    /// `missing` 是第 `block` 块里缺的符号。去掉已经有方程的：再来几个包就能解出来，不必都要
    pub fn need(&self, block: i64, missing: u64) -> u64 {
        let mut need = missing;
        let mut bits = missing;
        while bits != 0 {
            let bit = i64::from(bits.trailing_zeros());
            bits &= bits - 1;
            if let Some(Symbol::Missing(column)) =
                self.symbols.get((block * BLOCK + bit - self.kept) as usize)
            {
                if self.columns[(column - self.first) as usize].row.is_some() {
                    need &= !(1 << bit);
                }
            }
        }
        need
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exclusive_local_symbols_are_reused_and_padding_is_cleared() {
        let mut decoder = Decoder::default();
        let mut fresh = Fresh::new();
        let full = Bytes::from_static(&[7; SYMBOL]);
        let mut held = Bytes::new();
        let mut reusable = std::ptr::null();
        for id in 0..MAX_SPAN + 2 {
            let data = if id < 2 {
                full.slice(..SYMBOL - 1)
            } else {
                full.clone()
            };
            decoder.original(id, data, &mut fresh);
            let (_, delivered) = fresh.pop().unwrap();
            match id {
                0 => held = delivered.slice(1..10),
                1 => reusable = delivered.as_ptr(),
                _ => assert_eq!(delivered.as_ptr(), full.as_ptr()),
            }
            decoder.advance(id + 1);
            if id == MAX_SPAN {
                // The reader still owns a slice of the first symbol.
                assert!(decoder.spare.is_empty());
            }
        }
        assert_eq!(decoder.spare.len(), 1);

        // Recover a one-byte symbol from a check. Any stale tail would now
        // corrupt both this delivery and subsequent equations.
        let id = MAX_SPAN + 2;
        decoder.check(
            11,
            (id + 1, 1, false),
            id,
            &[coefficient(11, 0, false)],
            &mut fresh,
        );
        let (got, data) = fresh.pop().unwrap();
        assert_eq!(got, id);
        assert_eq!(data.as_ptr(), reusable);
        assert_eq!(data[0], 1);
        assert!(data[1..].iter().all(|b| *b == 0));
        assert_eq!(&held[..], &[7; 9]);
        decoder.advance(id + 1);
        assert!(decoder.spare.is_empty()); // third symbol was an unmodified datagram
    }

    #[test]
    fn discarded_equations_reuse_only_bounded_local_buffers() {
        let mut decoder = Decoder::default();
        let mut fresh = Fresh::new();
        for serial in 0..SPARE_SYMBOLS + 8 {
            let end = 2 * (serial as i64 + 1);
            decoder.check(serial as u32, (end, 2, false), 0, &[7; SYMBOL], &mut fresh);
        }
        assert_eq!(decoder.rows, SPARE_SYMBOLS + 8);
        assert!(fresh.is_empty());
        decoder.forget();
        assert_eq!(decoder.rows, 0);
        assert_eq!(decoder.spare.len(), SPARE_SYMBOLS);
        assert_eq!(decoder.spare_rows.len(), SPARE_ROWS);
        assert!(decoder
            .spare_rows
            .iter()
            .all(|r| r.data.capacity() == 0 && r.coef.is_empty()));
        let block = decoder.spare.last().unwrap().as_ptr();
        decoder.check(
            11,
            (1, 1, false),
            0,
            &[coefficient(11, 0, false)],
            &mut fresh,
        );
        let (id, data) = fresh.pop().unwrap();
        assert_eq!(id, 0);
        assert_eq!(data.as_ptr(), block);
        assert_eq!(data[0], 1);
        assert!(data[1..].iter().all(|b| *b == 0));
    }

    #[test]
    fn reused_rows_keep_neither_large_coefficients_nor_delivered_bytes() {
        let mut decoder = Decoder::default();
        let mut fresh = Fresh::new();
        let row = Box::new(Row {
            lo: 99,
            coef: vec![3; SPARE_COEFFICIENTS + 1],
            data: BytesMut::new(),
        });
        let ptr = std::ptr::from_ref(row.as_ref());
        decoder.recycle(row);
        assert_eq!(decoder.spare_rows.last().unwrap().coef.capacity(), 0);
        decoder.check(
            12,
            (1, 1, false),
            0,
            &[coefficient(12, 0, false)],
            &mut fresh,
        );
        let held = fresh.pop().unwrap().1;
        let small = decoder.spare_rows.last().unwrap();
        assert_eq!(std::ptr::from_ref(small.as_ref()), ptr);
        let coef = small.coef.as_ptr();
        decoder.check(13, (2, 1, false), 1, &[0], &mut fresh);
        let row = decoder.spare_rows.last().unwrap();
        assert_eq!(std::ptr::from_ref(row.as_ref()), ptr);
        assert_eq!(row.coef.as_ptr(), coef);
        assert_eq!(row.data.capacity(), 0);
        assert_eq!(held[0], 1);
        assert!(held[1..].iter().all(|&b| b == 0));
        assert!(fresh.pop().unwrap().1.iter().all(|&b| b == 0));
    }

    #[test]
    fn catching_up_keeps_bounded_scratch_space() {
        let mut decoder = Decoder::default();
        let mut fresh = Fresh::new();
        let end = MAX_SPAN + 2 * SPARE_SYMBOLS as i64;
        for id in 0..end {
            decoder.original(id, Bytes::from_static(b"x"), &mut fresh);
            fresh.clear();
        }
        decoder.advance(end);
        assert_eq!(decoder.spare.len(), SPARE_SYMBOLS);
        assert!(decoder.spare.iter().all(|b| b.capacity() == SYMBOL));
    }

    #[test]
    fn late_check_still_repairs_at_edge_of_retired_history() {
        let mut d = Decoder::default();
        let mut fresh = Fresh::new();
        for id in 0..3 * MAX_SPAN {
            d.original(id, Bytes::from_static(&[0]), &mut fresh);
        }
        let held = fresh[MAX_SPAN as usize].1.clone();
        d.retire(MAX_SPAN, 2 * MAX_SPAN);
        fresh.clear();
        assert_eq!(held.len(), SYMBOL);
        let end = 3 * MAX_SPAN + 1;
        let serial = 123;
        d.check(
            serial,
            (end, MAX_SPAN, false),
            0,
            &[coefficient(serial, 0, false)],
            &mut fresh,
        );
        assert_eq!(fresh.len(), 1);
        assert_eq!((fresh[0].0, fresh[0].1[0]), (end - 1, 1));
        assert_eq!(d.retired_count(), MAX_SPAN as usize);
    }
}
