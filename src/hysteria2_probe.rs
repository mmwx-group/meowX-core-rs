//! A short outage can cover several QUIC probe timeouts. Allow one extra
//! ACK-eliciting PING during a gap. Quinn owns retransmission and congestion
//! control; neither application data nor stream lifetimes are changed.
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{sleep, Instant};

#[derive(Default)]
struct Gap {
    acks: u64,
    probes: u64,
    since: Option<Instant>,
    sent: bool,
}

impl Gap {
    fn observe(&mut self, now: Instant, acks: u64, probes: u64, rtt: Duration) -> bool {
        let new_probe = probes > self.probes;
        if acks != self.acks {
            self.since = None;
            self.sent = false;
        }
        self.acks = acks;
        self.probes = probes;
        if new_probe && !self.sent {
            self.since.get_or_insert(now);
        }
        if self.since.is_some_and(|at| {
            now.duration_since(at) >= Duration::from_millis(600).max(rtt.saturating_mul(3))
        }) {
            self.sent = true;
            self.since = None;
            return true;
        }
        false
    }
}

// One bounded wakeup per burst, shared by all streams. Long-lived idle
// sessions wait on the channel without polling Quinn or sending keepalives.
pub(super) async fn monitor(
    conn: quinn::Connection,
    users: watch::Receiver<usize>,
    mut writes: tokio::sync::mpsc::Receiver<()>,
) {
    let mut gap = Gap::default();
    while writes.recv().await.is_some() {
        let initial = conn.stats();
        if gap.acks != initial.frame_rx.acks {
            gap.sent = false;
        }
        gap.acks = initial.frame_rx.acks;
        gap.probes = initial.frame_tx.ping + initial.frame_tx.immediate_ack;
        gap.since = None;
        let mut quiet = 0;
        loop {
            sleep(Duration::from_millis(220)).await;
            if conn.close_reason().is_some() {
                return;
            }
            if *users.borrow() == 0 {
                break;
            }
            quiet = if writes.try_recv().is_ok() {
                0
            } else {
                quiet + 1
            };
            let s = conn.stats();
            let progress = s.frame_rx.acks != gap.acks;
            if gap.observe(
                Instant::now(),
                s.frame_rx.acks,
                s.frame_tx.ping + s.frame_tx.immediate_ack,
                s.path.rtt,
            ) {
                conn.ping();
            }
            if gap.since.is_none() && (quiet >= 3 || (quiet > 0 && progress)) {
                break;
            }
        }
    }
}

#[test]
fn one_ping_per_stall_and_never_on_progress() {
    let t = Instant::now();
    let mut gap = Gap::default();
    let mut check = |ms, acks, probes, rtt| {
        gap.observe(
            t + Duration::from_millis(ms),
            acks,
            probes,
            Duration::from_millis(rtt),
        )
    };
    assert!(!check(0, 0, 0, 50));
    assert!(!check(5000, 0, 0, 50));
    assert!(!check(5100, 1, 1, 50));
    assert!(!check(5800, 2, 1, 50));
    assert!(!check(6000, 2, 3, 50));
    assert!(!check(6599, 2, 4, 50));
    assert!(check(6600, 2, 4, 50));
    assert!(!check(8000, 2, 6, 50));
    assert!(!check(9000, 3, 7, 300));
    assert!(!check(9600, 3, 7, 300));
    assert!(check(9900, 3, 8, 300));
}
