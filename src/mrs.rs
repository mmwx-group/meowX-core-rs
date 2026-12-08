use crate::{
    config::invalid,
    ruleset::{self, Set},
};
use std::io;

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (value, next) = self.0.split_at_checked(n).ok_or(invalid("truncated MRS"))?;
        self.0 = next;
        Ok(value)
    }
    fn count(&mut self) -> io::Result<usize> {
        usize::try_from(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
            .map_err(|_| invalid("invalid MRS size"))
    }
    fn words(&mut self) -> io::Result<Vec<u64>> {
        let n = self.count()?;
        let bytes = self.take(n.checked_mul(8).ok_or(invalid("invalid MRS bitmap size"))?)?;
        Ok(bytes
            .chunks_exact(8)
            .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
            .collect())
    }
}
/// MRS 域名集合（LOUDS 字典树，域名反转后插入）。树形只存位图：每个节点是「每条出边一个 0，再一个 1」，
/// 节点 k 的出边是第 k-1 个 1 与第 k 个 1 之间的那些 0；第 e 条边通向节点 e+1。查找时按位图现找第 k 个 1
/// （每 64 个 1 记一次所在的字与该字之前的 1 的个数）。以前把位图展开成每个节点一个 u32，
/// 20 万条的 reject 要 13MB，只存位图约 3.7MB
pub struct Domains {
    leaves: Vec<u64>,
    bitmap: Vec<u64>,
    /// 第 64·i 个 1：(所在的字, 该字之前的 1 的个数)
    samples: Vec<(u32, u32)>,
    labels: Vec<u8>,
}
const STEP: u8 = b'.';
const COMPLEX: u8 = b'+';
impl Domains {
    fn read(r: &mut Reader) -> io::Result<Self> {
        let leaves = r.words()?;
        let bitmap = r.words()?;
        let len = r.count()?;
        if len > 16 << 20 {
            return Err(invalid("MRS domain tree too large"));
        }
        let labels = r.take(len)?.to_vec();
        Self::from_parts(leaves, bitmap, labels)
    }
    /// 校验树形（同以前展开时的检查）并建 select 采样
    fn from_parts(leaves: Vec<u64>, bitmap: Vec<u64>, labels: Vec<u8>) -> io::Result<Self> {
        let len = labels.len();
        let nodes = len + 1;
        if leaves.len() < nodes.div_ceil(64) {
            return Err(invalid("missing MRS leaf bits"));
        }
        let mut samples = Vec::with_capacity(nodes.div_ceil(64));
        let (mut edges, mut ones) = (0usize, 0usize);
        let mut last_end = 0usize;
        'scan: for (w, word) in bitmap.iter().enumerate() {
            let ones_before_word = ones;
            for bit in 0..64 {
                if (word >> bit) & 1 == 0 {
                    edges += 1;
                    if edges > len {
                        return Err(invalid("invalid MRS tree edge"));
                    }
                } else {
                    if ones % 64 == 0 {
                        samples.push((w as u32, ones_before_word as u32));
                    }
                    // 节点 ones 的出边 [last_end, edges)：有出边时子节点 last_end+1 必须在它之后
                    if edges != last_end && last_end < ones {
                        return Err(invalid("invalid MRS domain tree"));
                    }
                    last_end = edges;
                    ones += 1;
                    if ones == nodes {
                        break 'scan;
                    }
                }
            }
        }
        if ones != nodes || edges != len {
            return Err(invalid("invalid MRS domain tree"));
        }
        let mut samples = samples;
        samples.shrink_to_fit();
        Ok(Self {
            leaves,
            bitmap,
            samples,
            labels,
        })
    }
    /// 第 k 个 1（从 0 数）在位图里的位置
    fn select1(&self, k: usize) -> usize {
        let (w, before) = self.samples[k / 64];
        let (mut w, mut need) = (w as usize, k - before as usize);
        loop {
            let word = self.bitmap[w];
            let c = word.count_ones() as usize;
            if need < c {
                let mut x = word;
                for _ in 0..need {
                    x &= x - 1;
                }
                return w * 64 + x.trailing_zeros() as usize;
            }
            need -= c;
            w += 1;
        }
    }
    fn edges(&self, node: usize) -> std::ops::Range<usize> {
        let end = self.select1(node) - node;
        let start = if node == 0 { 0 } else { self.select1(node - 1) + 1 - node };
        start..end
    }
    pub fn matches(&self, host: &str) -> bool {
        if host.is_empty() || host.len() > 253 {
            return false;
        }
        let bytes = host.as_bytes();
        let mut pending = vec![(0usize, bytes.len())];
        while let Some((node, i)) = pending.pop() {
            if i == 0 {
                if (self.leaves[node / 64] >> (node % 64)) & 1 == 1 {
                    return true;
                }
                continue;
            }
            for edge in self.edges(node) {
                let label = self.labels[edge];
                match label {
                    COMPLEX => return true,
                    b'*' if bytes[i - 1] != STEP => pending.push((
                        edge + 1,
                        bytes[..i]
                            .iter()
                            .rposition(|&c| c == STEP)
                            .map_or(0, |n| n + 1),
                    )),
                    c if c == bytes[i - 1] => pending.push((edge + 1, i - 1)),
                    _ => {}
                }
            }
        }
        false
    }
}

/// 在内存里从域名模式建 [`Domains`]（文本 / YAML 规则集用；移植自 iOS 的 `MRSDomainSet.Builder`）。
/// `example.com` 精确、`+.example.com` 自身与任意层子域、`.example.com` 只任意层子域；ASCII 大小写不敏感，
/// 空标签丢弃；`*` 不在这里处理（调用方另走正则）。域名反转后连续存一份，`+.x` 是 `x` 与 `x.+` 两条虚拟 key
#[derive(Default)]
pub struct Builder {
    bytes: Vec<u8>,
    ends: Vec<u32>,
    /// 0 精确、1 `+.`、2 `.`
    kind: Vec<u8>,
}
impl Builder {
    pub fn with_capacity(bytes: usize, entries: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(bytes),
            ends: Vec::with_capacity(entries),
            kind: Vec::with_capacity(entries),
        }
    }
    pub fn insert(&mut self, pattern: &str) {
        let (k, rest) = if let Some(r) = pattern.strip_prefix("+.") {
            (1, r)
        } else if let Some(r) = pattern.strip_prefix('.') {
            (2, r)
        } else {
            (0, pattern)
        };
        self.insert_labels(k, rest);
    }
    pub fn insert_domain(&mut self, domain: &str, include_subdomains: bool) {
        self.insert_labels(u8::from(include_subdomains), domain);
    }
    fn insert_labels(&mut self, k: u8, rest: &str) {
        let mark = self.bytes.len();
        let mut wrote = false;
        for label in rest.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            if wrote {
                self.bytes.push(STEP);
            }
            self.bytes.extend(label.bytes().rev().map(|c| c.to_ascii_lowercase()));
            wrote = true;
        }
        if !wrote {
            self.bytes.truncate(mark);
            return;
        }
        self.ends.push(self.bytes.len() as u32);
        self.kind.push(k);
    }
    pub fn build(self) -> io::Result<Domains> {
        use std::cmp::Ordering;
        let Self { bytes, ends, kind } = self;
        if bytes.len() > u32::MAX as usize {
            return Err(invalid("domain set too large"));
        }
        let n = ends.len();
        if n == 0 {
            return Domains::from_parts(vec![0], vec![1], vec![]);
        }
        let start = |d: usize| if d == 0 { 0 } else { ends[d - 1] as usize };
        let dlen = |d: usize| ends[d] as usize - start(d);
        // 虚拟 key k：域名 k>>1，奇数再接 ".+"
        let len = |k: usize| dlen(k >> 1) + (k & 1) * 2;
        let byte = |k: usize, col: usize| {
            let d = k >> 1;
            let l = dlen(d);
            if col < l {
                bytes[start(d) + col]
            } else if col == l {
                STEP
            } else {
                COMPLEX
            }
        };
        let cmp = |a: usize, b: usize| -> Ordering {
            let (la, lb) = (dlen(a >> 1), dlen(b >> 1));
            let m = la.min(lb);
            let (sa, sb) = (start(a >> 1), start(b >> 1));
            match bytes[sa..sa + m].cmp(&bytes[sb..sb + m]) {
                Ordering::Equal => {}
                o => return o,
            }
            let (ta, tb) = (len(a), len(b));
            for col in m..ta.min(tb) {
                match byte(a, col).cmp(&byte(b, col)) {
                    Ordering::Equal => {}
                    o => return o,
                }
            }
            ta.cmp(&tb)
        };
        let mut keys: Vec<u32> = Vec::with_capacity(n + kind.iter().filter(|&&k| k == 1).count());
        for d in 0..n {
            if kind[d] != 2 {
                keys.push((d << 1) as u32);
            }
            if kind[d] != 0 {
                keys.push((d << 1 | 1) as u32);
            }
        }
        keys.sort_unstable_by(|&a, &b| cmp(a as usize, b as usize));
        keys.dedup_by(|a, b| cmp(*a as usize, *b as usize) == Ordering::Equal);
        let mut nodes = 1usize;
        for i in 0..keys.len() {
            let k = keys[i] as usize;
            let l = len(k);
            let mut lcp = 0;
            if i > 0 {
                let p = keys[i - 1] as usize;
                let m = l.min(len(p));
                while lcp < m && byte(k, lcp) == byte(p, lcp) {
                    lcp += 1;
                }
            }
            nodes += l - lcp;
        }
        if nodes - 1 > 16 << 20 {
            return Err(invalid("domain set too large"));
        }
        let mut labels = vec![0u8; nodes - 1];
        let mut bitmap = vec![0u64; (2 * nodes + 62) >> 6];
        let mut leaves = vec![0u64; nodes.div_ceil(64)];
        // 逐层 BFS：节点 = 同一列上共享前缀的 key 区间 [s, e)
        let mut level: Vec<(u32, u32)> = vec![(0, keys.len() as u32)];
        let mut next: Vec<(u32, u32)> = Vec::new();
        let (mut node, mut edge, mut bit, mut col) = (0usize, 0usize, 0usize, 0usize);
        while !level.is_empty() {
            next.clear();
            for &(s, e) in &level {
                let (mut s, e) = (s as usize, e as usize);
                if len(keys[s] as usize) == col {
                    leaves[node >> 6] |= 1 << (node & 63);
                    s += 1;
                }
                let mut j = s;
                while j < e {
                    let c = byte(keys[j] as usize, col);
                    let from = j;
                    j += 1;
                    while j < e && byte(keys[j] as usize, col) == c {
                        j += 1;
                    }
                    next.push((from as u32, j as u32));
                    labels[edge] = c;
                    edge += 1;
                    bit += 1;
                }
                bitmap[bit >> 6] |= 1 << (bit & 63);
                bit += 1;
                node += 1;
            }
            std::mem::swap(&mut level, &mut next);
            col += 1;
        }
        drop(keys);
        Domains::from_parts(leaves, bitmap, labels)
    }
}
pub fn decode(data: &[u8], behavior: &str) -> io::Result<(Set, usize)> {
    let decoder = ruzstd::decoding::StreamingDecoder::new(data)
        .map_err(|_| invalid("invalid MRS zstd frame"))?;
    let bytes = ruleset::bounded(decoder)?;
    let mut r = Reader(&bytes);
    if r.take(4)? != b"MRS\x01" {
        return Err(invalid("invalid MRS magic"));
    }
    let kind = r.take(1)?[0];
    let count = r.count()?;
    let extra = r.count()?;
    r.take(extra)?;
    if r.take(1)? != [1] {
        return Err(invalid("unsupported MRS version"));
    }
    let set = match (kind, behavior) {
        (0, "domain") => Set::BinaryDomains(Domains::read(&mut r)?),
        (1, "ipcidr") => {
            let n = r.count()?;
            let body = r.take(
                n.checked_mul(32)
                    .ok_or(invalid("invalid MRS range count"))?,
            )?;
            let mut ranges = Vec::with_capacity(n);
            for pair in body.chunks_exact(32) {
                let a = u128::from_be_bytes(pair[..16].try_into().unwrap());
                let b = u128::from_be_bytes(pair[16..].try_into().unwrap());
                if a > b {
                    return Err(invalid("reversed MRS IP range"));
                }
                ranges.push((a, b));
            }
            Set::Ranges(ruleset::merge(ranges))
        }
        _ => return Err(invalid("MRS behavior mismatch or unsupported type")),
    };
    if !r.0.is_empty() {
        return Err(invalid("trailing MRS data"));
    }
    Ok((set, count))
}
