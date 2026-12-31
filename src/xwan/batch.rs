//! Quinn 为每个 RecvMeta 单独分配收包块。在已有的 GRO 空间里合并同一批、同一来源的等长包。
//! 不再读一次套接字，也不等待凑批。Quinn 仍按 stride 分开解密、计时和报告。
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Weak,
    },
    task::{Context, Poll},
};

/// 短切片可能被未读流持有。限制共享粒度，不增加 Quinn 预先分配的收包空间。
const MAX_BATCH: usize = 8;

// 只扩展已有大量包的批次，避免零散收包时持有更大的块。
fn batch_limit(n: usize, segments: usize, clear: bool) -> usize {
    segments.min(if clear && n >= 16 { MAX_BATCH } else { 4 })
}

#[derive(Debug)]
pub(crate) struct Batch {
    clear: AtomicBool,
    socket: Arc<dyn AsyncUdpSocket>,
    limit: usize,
}

impl Batch {
    pub(super) fn set_clear(&self, clear: bool) {
        self.clear.store(clear, Relaxed);
    }
}

// 解码任务只留弱引用，不延长底层套接字和端口的生命周期。
pub(crate) fn wrap(socket: Arc<dyn AsyncUdpSocket>) -> (Arc<dyn AsyncUdpSocket>, Weak<Batch>) {
    let limit = socket.max_receive_segments().min(MAX_BATCH);
    if limit < 2 {
        return (socket, Weak::new());
    }
    let batch = Arc::new(Batch {
        socket,
        limit,
        clear: AtomicBool::new(false),
    });
    let feedback = Arc::downgrade(&batch);
    (batch, feedback)
}

fn pack(bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta], limit: usize) -> usize {
    let mut used = 0;
    let mut run = 0;
    for i in 0..meta.len() {
        let m = meta[i];
        let single = m.len == m.stride && (1024..=1536).contains(&m.len);
        if single && run > 0 && run < limit {
            let last = &mut meta[used - 1];
            if m.addr == last.addr
                && m.ecn == last.ecn
                && m.dst_ip == last.dst_ip
                && m.stride == last.stride
                && last.len + m.len <= bufs[used - 1].len()
            {
                let (out, rest) = bufs.split_at_mut(i);
                out[used - 1][last.len..last.len + m.len].copy_from_slice(&rest[0][..m.len]);
                last.len += m.len;
                run += 1;
                continue;
            }
        }
        // 交换描述符而不复制下一组首包。已由内核合并的包原样通过。
        if used != i {
            bufs.swap(used, i);
            meta[used] = m;
        }
        used += 1;
        run = usize::from(single);
    }
    used
}

impl AsyncUdpSocket for Batch {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.socket.clone().create_io_poller()
    }
    fn try_send(&self, tx: &Transmit) -> io::Result<()> {
        self.socket.try_send(tx)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(self.socket.poll_recv(cx, bufs, meta))?;
        Poll::Ready(Ok(if n < 2 {
            n
        } else {
            pack(
                bufs,
                &mut meta[..n],
                batch_limit(n, self.limit, self.clear.load(Relaxed)),
            )
        }))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    fn max_receive_segments(&self) -> usize {
        self.socket.max_receive_segments()
    }
    fn max_transmit_segments(&self) -> usize {
        self.socket.max_transmit_segments()
    }
    fn may_fragment(&self) -> bool {
        self.socket.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(mut meta: Vec<RecvMeta>, cap: usize, limit: usize, want: &[usize]) {
        let mut raw: Vec<_> = (0..meta.len()).map(|i| vec![i as u8; cap]).collect();
        let mut bufs: Vec<_> = raw.iter_mut().map(|b| IoSliceMut::new(b)).collect();
        let messages = |bufs: &[IoSliceMut<'_>], meta: &[RecvMeta]| {
            let mut items = vec![];
            for (b, m) in bufs.iter().zip(meta) {
                for d in b[..m.len].chunks(m.stride.max(1)) {
                    items.push((m.addr, m.ecn, m.dst_ip, d.to_vec()));
                }
            }
            items
        };
        let before = messages(&bufs, &meta);
        let n = pack(&mut bufs, &mut meta, limit);
        assert_eq!(meta[..n].iter().map(|m| m.len).collect::<Vec<_>>(), want);
        assert_eq!(messages(&bufs, &meta[..n]), before);
    }
    #[test]
    fn preserve_order_sizes_and_existing_gro() {
        let m = RecvMeta {
            len: 1189,
            stride: 1189,
            ..Default::default()
        };
        check(vec![m; 9], 8192, 4, &[4756, 4756, 1189]);
        check(vec![m; 3], 4096, 2, &[2378, 1189]);
        check(vec![m; 2], 1500, 4, &[1189, 1189]);
        let small = RecvMeta {
            len: 40,
            stride: 40,
            ..m
        };
        let gro = RecvMeta { len: 2444, ..m };
        check(
            vec![m, m, small, gro, m, m],
            8192,
            4,
            &[2378, 40, 2444, 2378],
        );
    }
    #[test]
    fn larger_groups_require_a_busy_socket_and_room() {
        let m = RecvMeta {
            len: 1189,
            stride: 1189,
            ..Default::default()
        };
        assert_eq!(batch_limit(15, 8, true), 4);
        assert_eq!(batch_limit(16, 3, true), 3);
        assert_eq!(batch_limit(16, 64, true), 8);
        assert_eq!(batch_limit(32, 64, false), 4);
        check(
            vec![m; 17],
            12288,
            batch_limit(17, 8, true),
            &[9512, 9512, 1189],
        );
        check(vec![m; 16], 5000, batch_limit(16, 8, true), &[4756; 4]);
    }

    #[test]
    fn never_merge_different_metadata() {
        let m = RecvMeta {
            len: 1189,
            stride: 1189,
            ..Default::default()
        };
        for other in [
            RecvMeta {
                addr: "127.0.0.1:9".parse().unwrap(),
                ..m
            },
            RecvMeta {
                dst_ip: Some("127.0.0.2".parse().unwrap()),
                ..m
            },
            RecvMeta {
                ecn: Some(quinn::udp::EcnCodepoint::Ect0),
                ..m
            },
            RecvMeta {
                len: 1190,
                stride: 1190,
                ..m
            },
        ] {
            check(vec![m, m, other, m, m], 8192, 4, &[2378, other.len, 2378]);
        }
    }
}
