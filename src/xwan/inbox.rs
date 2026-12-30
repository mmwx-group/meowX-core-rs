//! 解出来的符号拼回各条流，App 读走多少就让服务端再发多少。
use super::wire::{self, malformed, Record};
use bytes::{Bytes, BytesMut};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    io,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::sync::Notify;

/// 一条流积压到这么多还没读，数据就另存一份：收到的包可能是网卡合并过的一大块，留着其中一小段会占住整块
const STALLED: u64 = 1 << 20;

pub struct Inbox {
    state: Mutex<State>,
    /// 有新的额度要告诉服务端
    granted: Notify,
}

struct State {
    streams: HashMap<u64, Stream>,
    /// 最多能存多少没读走的：所有流合计，单条流
    window: u64,
    stream_window: u64,
    /// 所有流合计到过、读走的字节
    came: u64,
    read: u64,
    limit: u64,
    /// 还没告诉服务端的新上限：流编号 + 1，0 是整条连接
    grants: BTreeMap<u64, u64>,
    /// 有了新内容、还没叫醒读取方的流
    fresh: BTreeSet<u64>,
    failed: Option<String>,
}

#[derive(Default)]
struct Stream {
    /// 按顺序的、还没读的
    ready: VecDeque<Bytes>,
    /// 已经要复制的顺序记录共享这一块，分段与唤醒时机保持不变。
    copies: BytesMut,
    /// 前面还缺的，按流内偏移
    ahead: HashMap<u64, Bytes>,
    /// `ready` 到这个偏移为止
    next: u64,
    read: u64,
    limit: u64,
    /// 流的总长度，知道了才有
    end: Option<u64>,
    error: Option<String>,
    more: Arc<Notify>,
}

impl State {
    /// 又腾出 `n` 字节
    fn consume(&mut self, n: u64) -> bool {
        self.read += n;
        let limit = self.read + self.window;
        let grant = limit - self.limit >= self.window / 4;
        if grant {
            self.limit = limit;
            self.grants.insert(0, limit);
        }
        grant
    }
}

impl Stream {
    fn take(&mut self, offset: u64, mut data: Bytes, last: bool) -> io::Result<()> {
        let end = offset + data.len() as u64;
        if end > self.limit {
            return Err(malformed());
        }
        if last {
            self.end = Some(end);
        }
        let stalled = self.next - self.read > STALLED;
        if !data.is_empty() && (data.len() < wire::SYMBOL / 4 || stalled) {
            // 单条小消息不预留空间，乱序数据也不和队首共享，避免缺口一直卡着整块。
            data = if offset != self.next || self.ready.is_empty() {
                Bytes::copy_from_slice(&data)
            } else {
                if self.copies.capacity() < data.len() {
                    let size = if stalled {
                        (16 * data.len()).clamp(wire::SYMBOL, 16 * wire::SYMBOL)
                    } else {
                        wire::SYMBOL
                    };
                    self.copies = BytesMut::with_capacity(size);
                }
                self.copies.extend_from_slice(&data);
                self.copies.split().freeze()
            };
        }
        if offset != self.next {
            self.ahead.insert(offset, data);
        } else {
            let mut next = Some(data).filter(|d| !d.is_empty());
            while let Some(data) = next {
                self.next += data.len() as u64;
                self.ready.push_back(data);
                next = self.ahead.remove(&self.next).filter(|d| !d.is_empty());
            }
        }
        Ok(())
    }
}

impl Inbox {
    pub fn new(window: u64, stream_window: u64) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                streams: HashMap::new(),
                window,
                stream_window,
                came: 0,
                read: 0,
                limit: window,
                grants: BTreeMap::new(),
                fresh: BTreeSet::new(),
                failed: None,
            }),
            granted: Notify::new(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 叫醒有新内容的流。攒一批符号再叫一次，每个符号都叫的话，写给 App 的全是一小段一小段
    pub fn wake(&self) {
        let mut state = self.state();
        while let Some(id) = state.fresh.pop_first() {
            if let Some(s) = state.streams.get(&id) {
                s.more.notify_one();
            }
        }
    }

    /// 一个符号里的各条记录
    pub fn symbol(&self, mut symbol: Bytes) -> io::Result<()> {
        let mut state = self.state();
        while let Some(record) = Record::next(&mut symbol)? {
            match record {
                Record::Reset { stream, code } => {
                    if let Some(s) = state.streams.get_mut(&stream) {
                        s.error.get_or_insert_with(|| {
                            format!("xwan: stream reset by the server ({code})")
                        });
                        state.fresh.insert(stream);
                    }
                }
                Record::Data {
                    stream,
                    offset,
                    data,
                    last,
                } => {
                    let len = data.len() as u64;
                    state.came += len;
                    if state.came > state.limit {
                        return Err(malformed());
                    }
                    match state.streams.get_mut(&stream) {
                        Some(s) => {
                            s.take(offset, data, last)?;
                            state.fresh.insert(stream);
                        }
                        // 已经关了
                        None => {
                            if state.consume(len) {
                                self.granted.notify_one();
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// 连接断了：所有流都出错，以后开的也是
    pub fn fail(&self, reason: &str) {
        let mut state = self.state();
        let reason = state
            .failed
            .get_or_insert_with(|| reason.to_owned())
            .clone();
        for s in state.streams.values_mut() {
            s.error.get_or_insert_with(|| reason.clone());
            s.more.notify_one();
        }
    }

    /// 等到有新的额度，写成流量控制流上的样子
    pub async fn grants(&self) -> Vec<u8> {
        loop {
            self.granted.notified().await;
            let mut out = Vec::new();
            for (stream, limit) in std::mem::take(&mut self.state().grants) {
                wire::put_varint(&mut out, stream);
                wire::put_varint(&mut out, limit);
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    pub fn open(self: &Arc<Self>, id: u64) -> Incoming {
        let more = Arc::<Notify>::default();
        let mut state = self.state();
        let stream = Stream {
            limit: state.stream_window,
            error: state.failed.clone(),
            more: more.clone(),
            ..Default::default()
        };
        state.streams.insert(id, stream);
        drop(state);
        Incoming {
            inbox: self.clone(),
            id,
            more,
        }
    }
}

/// 一条流的下载方向。丢掉它，之后再来的数据就不要了
pub struct Incoming {
    inbox: Arc<Inbox>,
    id: u64,
    more: Arc<Notify>,
}

impl Incoming {
    /// 流的编号
    pub fn id(&self) -> u64 {
        self.id
    }

    /// 是不是还什么都没收到，也没出错
    pub fn silent(&self) -> bool {
        self.inbox.state().streams.get(&self.id).is_some_and(|s| {
            s.error.is_none() && s.next == 0 && s.ahead.is_empty() && s.end.is_none()
        })
    }

    /// 取接下来的几段数据，返回取了几段，0 是正常结束
    pub async fn read(&self, chunks: &mut [Bytes]) -> io::Result<usize> {
        loop {
            if let Some(n) = self.poll(chunks)? {
                return Ok(n);
            }
            self.more.notified().await;
        }
    }

    fn poll(&self, chunks: &mut [Bytes]) -> io::Result<Option<usize>> {
        let mut state = self.inbox.state();
        let window = state.stream_window;
        let Some(s) = state.streams.get_mut(&self.id) else {
            return Ok(Some(0));
        };
        let n = chunks.len().min(s.ready.len());
        if n == 0 {
            if let Some(error) = &s.error {
                return Err(io::Error::other(error.clone()));
            }
            return Ok((s.end == Some(s.next)).then_some(0));
        }
        let mut len = 0;
        for (chunk, data) in chunks.iter_mut().zip(s.ready.drain(..n)) {
            len += data.len() as u64;
            *chunk = data;
        }
        if s.ready.is_empty() {
            s.copies = BytesMut::new();
        }
        s.read += len;
        let limit = s.read + window;
        let grant = s.end.is_none() && limit - s.limit >= window / 4;
        if grant {
            s.limit = limit;
            state.grants.insert(self.id + 1, limit);
        }
        if state.consume(len) || grant {
            self.inbox.granted.notify_one();
        }
        Ok(Some(n))
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        let mut state = self.inbox.state();
        let Some(s) = state.streams.remove(&self.id) else {
            return;
        };
        state.grants.remove(&(self.id + 1));
        // 收到了没读的也算读走了，不然整条连接的额度越来越少
        let left = s.next - s.read + s.ahead.values().map(|d| d.len() as u64).sum::<u64>();
        if state.consume(left) {
            self.inbox.granted.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn symbol(records: &[(u64, u64, u64, &[u8])]) -> Bytes {
        let mut out = Vec::new();
        for (stream, kind, offset, data) in records {
            wire::put_varint(&mut out, (stream + 1) << 2 | kind);
            wire::put_varint(&mut out, *offset);
            if *kind != 2 {
                out.extend((data.len() as u16).to_be_bytes());
                out.extend_from_slice(data);
            }
        }
        out.into()
    }

    async fn all(incoming: &Incoming) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunks: [Bytes; 3] = Default::default();
        loop {
            match incoming.read(&mut chunks).await? {
                0 => return Ok(out),
                n => chunks[..n].iter().for_each(|c| out.extend_from_slice(c)),
            }
        }
    }

    #[tokio::test]
    async fn records_in_any_order_become_streams() {
        let inbox = Inbox::new(1 << 20, 1 << 20);
        let (a, b) = (inbox.open(2), inbox.open(3));
        assert!(a.silent() && b.silent());
        inbox
            .symbol(symbol(&[
                (2, 1, 5, b"!"),
                (3, 0, 0, b"x"),
                (3, 2, 256, b""),
            ]))
            .unwrap();
        inbox
            .symbol(symbol(&[(2, 0, 3, b"lo"), (2, 0, 0, b"hel")]))
            .unwrap();
        assert!(!a.silent());
        assert_eq!(all(&a).await.unwrap(), b"hello!");
        let mut chunks = [Bytes::new()];
        assert_eq!(b.read(&mut chunks).await.unwrap(), 1);
        assert!(b
            .read(&mut chunks)
            .await
            .unwrap_err()
            .to_string()
            .contains("reset"));
        // 只有结尾、没有数据的记录
        let c = inbox.open(4);
        inbox
            .symbol(symbol(&[(4, 0, 0, b"end"), (4, 1, 3, b"")]))
            .unwrap();
        assert_eq!(all(&c).await.unwrap(), b"end");
        // 连接断了：等着的和以后开的都出错
        let (waiting, _) = tokio::join!(all(&b), async { inbox.fail("gone") });
        assert!(waiting.is_err());
        assert_eq!(all(&inbox.open(5)).await.unwrap_err().to_string(), "gone");
    }

    #[tokio::test]
    async fn closed_streams_give_their_credit_back() {
        let inbox = Inbox::new(4000, 2000);
        let chunk = [7; 1000];
        let (a, b) = (inbox.open(2), inbox.open(3));
        inbox.symbol(symbol(&[(2, 0, 0, &chunk)])).unwrap();
        inbox.symbol(symbol(&[(3, 0, 1000, &chunk)])).unwrap();
        drop(a);
        drop(b); // 它收到的前面还缺一段
        inbox.symbol(symbol(&[(3, 0, 0, &chunk)])).unwrap(); // 关了以后才到
        {
            let state = inbox.state();
            assert_eq!((state.came, state.read, state.limit), (3000, 3000, 7000));
            assert!(state.streams.is_empty());
        }
        let c = inbox.open(4);
        inbox.symbol(symbol(&[(4, 0, 0, &chunk)])).unwrap();
        assert_eq!(c.read(&mut [Bytes::new()]).await.unwrap(), 1);
        let mut want = Vec::new();
        for v in [0, 8000, 5, 3000] {
            wire::put_varint(&mut want, v);
        }
        assert_eq!(inbox.grants().await, want);
    }

    #[tokio::test]
    async fn copied_records_keep_boundaries_and_release_the_unused_tail() {
        let inbox = Inbox::new(8192, 8192);
        let stream = inbox.open(0);
        inbox
            .symbol(symbol(&[
                (0, 0, 0, b"a"),
                (0, 0, 1, b"bc"),
                (0, 0, 3, b"de"),
            ]))
            .unwrap();
        let mut chunks: [Bytes; 4] = Default::default();
        assert_eq!(stream.read(&mut chunks).await.unwrap(), 3);
        assert_eq!(chunks[1].as_ptr().wrapping_add(2), chunks[2].as_ptr());
        assert_eq!(inbox.state().streams[&0].copies.capacity(), 0);
        inbox.symbol(symbol(&[(0, 1, 5, b"f")])).unwrap();
        assert_eq!(all(&stream).await.unwrap(), b"f");
        assert_eq!(&chunks[0][..], b"a");
        assert_eq!(&chunks[1][..], b"bc");
        assert_eq!(&chunks[2][..], b"de");
    }

    #[test]
    fn backlog_copies_share_storage_without_holding_the_original_datagrams() {
        let mut stream = Stream {
            limit: 2 * STALLED,
            ..Default::default()
        };
        let block = Bytes::from_static(&[3; 1024]);
        while stream.next <= STALLED {
            stream.take(stream.next, block.clone(), false).unwrap();
        }
        assert_eq!(stream.ready.back().unwrap().as_ptr(), block.as_ptr());
        let first = stream.ready.len();
        for _ in 0..40 {
            stream.take(stream.next, block.clone(), false).unwrap();
        }
        let copies = &stream.ready;
        assert_ne!(copies[first].as_ptr(), block.as_ptr());
        assert_eq!(
            copies[first].as_ptr().wrapping_add(block.len()),
            copies[first + 1].as_ptr()
        );
        assert!(copies.iter().skip(first).all(|data| data == &block));
    }

    #[test]
    fn a_server_that_sends_more_than_allowed_is_refused() {
        let inbox = Inbox::new(1 << 20, 100);
        let _a = inbox.open(2);
        assert!(inbox.symbol(symbol(&[(2, 0, 1, &[1; 100])])).is_err());
        let inbox = Inbox::new(100, 1 << 20);
        let _a = inbox.open(2);
        inbox.symbol(symbol(&[(2, 0, 0, &[1; 100])])).unwrap();
        assert!(inbox.symbol(symbol(&[(9, 0, 0, b"1")])).is_err());
    }
}
