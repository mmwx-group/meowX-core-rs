//! 线上格式。数字都是大端，varint 是 QUIC 的变长整数。
use crate::config::invalid;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::{io, time::Duration};

/// 一个符号的长度：装得进 1200 字节的 QUIC 包，那是一条线路至少要能过的大小
pub const SYMBOL: usize = 1152;
/// 报告里一个缺口管多少个符号
pub const BLOCK: i64 = 64;
/// 同时在路上的符号最多这么多
pub const WINDOW: i64 = 1 << 16;
/// 一个校验包最多管这么多个符号
pub const MAX_SPAN: i64 = 768;
/// 报告里最多多少个缺口
pub const MAX_HOLES: usize = 112;
/// 最长的 DATAGRAM
pub const MAX_DATAGRAM: usize = HEADER + SYMBOL;
const HEADER: usize = 7;
const REPORT: usize = 28;

/// 第一个字节的高 2 位是种类
pub const KIND: u8 = 0xc0;
pub const UDP: u8 = 0xc0;
const ORIGINAL: u8 = 0x00;
const CHECK: u8 = 0x40;
const REPORT_KIND: u8 = 0x80;
const REQUEST: u8 = 0xc1;

/// 流开头的数字：一条 TCP 连接 / 流量控制
const CONNECT: u64 = 0x431;
pub const CREDIT: u64 = 0x432;

pub fn malformed() -> io::Error {
    invalid("xwan: malformed frame")
}

/// 离 `near` 最近的、低位是 `low` 的数
pub fn widen(low: i64, near: i64, mask: i64) -> i64 {
    let half = (mask + 1) / 2;
    near - half + ((low - near + half) & mask)
}

pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff => out.extend((v as u16 | 1 << 14).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend((v as u32 | 2 << 30).to_be_bytes()),
        _ => out.extend((v | 3 << 62).to_be_bytes()),
    }
}

/// 取走开头的 varint，不够长就是 None
pub fn varint(b: &mut Bytes) -> Option<u64> {
    let width = 1usize << (b.first()? >> 6);
    if b.len() < width {
        return None;
    }
    Some(b.get_uint(width) & (u64::MAX >> (66 - 8 * width)))
}

fn put_short(out: &mut Vec<u8>, text: &str) {
    put_varint(out, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

/// 一条 TCP 连接的流的开头
pub fn connect(addr: &str, padding: &str) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, CONNECT);
    put_short(&mut out, addr);
    put_short(&mut out, padding);
    out
}

/// 连接请求的副本
pub fn request(stream: u64, addr: &str) -> Vec<u8> {
    let mut out = vec![REQUEST];
    put_varint(&mut out, stream);
    put_short(&mut out, addr);
    out
}

/// 服务端引擎发来的包，后面跟着符号或校验数据
#[derive(Debug, PartialEq)]
pub enum Packet {
    Original {
        serial: u32,
        id: i64,
    },
    /// `end` 之前 `span` 个符号的线性组合
    Check {
        serial: u32,
        end: i64,
        span: i64,
        sparse: bool,
    },
    /// 只告诉接收端发到了 `next`
    Probe {
        serial: u32,
        next: i64,
    },
}

impl Packet {
    /// `base`、`latest`：接收端收齐到了哪里、见过的最大序号。线上只有低位，取离它们近的
    pub fn read(b: &mut Bytes, base: i64, latest: u32) -> io::Result<Self> {
        if b.len() < HEADER {
            return Err(malformed());
        }
        let kind = b[0] & KIND;
        let near = base + WINDOW / 2;
        let serial = |low: i64| widen(low & 0x3ff_ffff, i64::from(latest), 0x3ff_ffff) as u32;
        if kind == ORIGINAL {
            let serial = serial(b.get_u32().into());
            return Ok(Self::Original {
                serial,
                id: widen(b.get_uint(3) as i64, near, 0xff_ffff),
            });
        }
        if kind == CHECK {
            let v = b.get_uint(HEADER) as i64;
            let (end, span) = (widen(v >> 10 & 0x3_ffff, near, 0x3_ffff), (v & 1023) + 1);
            let sparse = span > MAX_SPAN;
            let span = if sparse { (span - MAX_SPAN) * 3 } else { span };
            return Ok(Self::Check {
                serial: serial(v >> 28),
                end,
                span,
                sparse,
            });
        }
        if b.len() < 8 {
            return Err(malformed());
        }
        Ok(Self::Probe {
            serial: serial(b.get_u32().into()),
            next: b.get_u32().into(),
        })
    }
}

/// 接收端有什么、缺什么
#[derive(Default)]
pub struct Report {
    /// 距离上一个包到达过了多久
    pub quiet: Duration,
    /// 这之前的符号都有了
    pub base: i64,
    /// 这之前的符号到过，或已知发过
    pub high: i64,
    /// 收到的最大序号，和它到达的时间（微秒，自己的时钟）
    pub echo: u32,
    pub arrival: u32,
    /// 累计收到的字节数
    pub total: u32,
    /// 丢包率（千分比），还不知道时是 -1
    pub loss: i32,
    /// 连续丢多少个、乱序多远
    pub run: u32,
    pub reorder: u32,
    /// 块号和其中缺的符号
    pub holes: Vec<(i64, u64)>,
}

impl Report {
    pub fn encode(&self, padding: usize, out: &mut BytesMut) -> Bytes {
        let len = (REPORT + 10 * self.holes.len() + padding).min(MAX_DATAGRAM);
        // 同一个报告可能还在 QUIC 队列里，只能使用未交出去的尾部或独占的存储。
        debug_assert!(out.is_empty());
        if !out.try_reclaim(len) {
            *out = BytesMut::with_capacity(len.max(256));
        }
        out.put_u8(REPORT_KIND);
        out.put_u8(self.holes.len() as u8);
        out.put_u16(self.quiet.as_millis().min(65535) as u16);
        for v in [
            self.base as u32,
            self.high as u32,
            self.echo,
            self.arrival,
            self.total,
        ] {
            out.put_u32(v);
        }
        out.put_u16((self.loss + 1) as u16);
        out.put_u8(self.run.min(64) as u8);
        out.put_u8(self.reorder.min(255) as u8);
        for (block, mask) in &self.holes {
            out.put_u16((block - self.base / BLOCK) as u16);
            out.put_u64(*mask);
        }
        out.resize(len, 0);
        out.split().freeze()
    }
}

/// 符号里的一条记录
#[derive(Debug, PartialEq)]
pub enum Record {
    /// 从 `offset` 开始的数据，`last`：流到这里结束
    Data {
        stream: u64,
        offset: u64,
        data: Bytes,
        last: bool,
    },
    Reset {
        stream: u64,
        code: u64,
    },
}

impl Record {
    /// 取走符号里的下一条，没有了就是 None
    pub fn next(b: &mut Bytes) -> io::Result<Option<Self>> {
        if b.first().is_none_or(|first| *first == 0) {
            return Ok(None);
        }
        let head = varint(b).filter(|v| *v >= 4).ok_or_else(malformed)?;
        let offset = varint(b).ok_or_else(malformed)?;
        let stream = (head >> 2) - 1;
        let last = match head & 3 {
            2 => {
                return Ok(Some(Self::Reset {
                    stream,
                    code: offset,
                }))
            }
            3 => return Err(malformed()),
            kind => kind == 1,
        };
        if b.len() < 2 {
            return Err(malformed());
        }
        let len = usize::from(b.get_u16());
        if b.len() < len {
            return Err(malformed());
        }
        Ok(Some(Self::Data {
            stream,
            offset,
            data: b.split_to(len),
            last,
        }))
    }
}
