//! A short outage can cover several QUIC probe timeouts. Allow one extra
//! round of at most two ACK-eliciting PINGs during a gap. Quinn owns retransmission and congestion
//! control; neither application data nor stream lifetimes are changed.
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{sleep, Instant};

#[derive(Default)]
struct Gap {
    acks: u64,
    streams: u64,
    probes: u64,
    since: Option<Instant>,
    sent: Option<Instant>,
    retried: bool,
}

impl Gap {
    fn observe(
        &mut self,
        now: Instant,
        acks: u64,
        streams: u64,
        probes: u64,
        peer_probe: bool,
        rtt: Duration,
    ) -> bool {
        let new_probe = probes > self.probes;
        // A peer PTO can carry ACKs for packets sent before the gap. A
        // simultaneous control probe alone does not confirm the new request.
        let stream_progress = streams != self.streams;
        self.streams = streams;
        if stream_progress || (acks != self.acks && !peer_probe) {
            self.since = None;
            self.sent = None;
            self.retried = false;
        }
        self.acks = acks;
        self.probes = probes;
        if let Some(sent) = self.sent {
            // A PING can itself land in the outage and shift the next PTO.
            // Retry once only, never in a loop or after an ACK.
            if !self.retried
                && now.duration_since(sent) >= Duration::from_millis(360).max(rtt.saturating_mul(2))
            {
                self.retried = true;
                return true;
            }
            return false;
        }
        if new_probe && !stream_progress {
            self.since.get_or_insert(now);
        }
        if self.since.is_some_and(|at| {
            let delay = if peer_probe { 350 } else { 620 };
            now.duration_since(at) >= Duration::from_millis(delay).max(rtt.saturating_mul(3))
        }) {
            self.sent = Some(now);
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
    mut writes: watch::Receiver<bool>,
) {
    let mut gap = Gap::default();
    while writes.changed().await.is_ok() {
        if !*writes.borrow_and_update() {
            continue;
        }
        let initial = conn.stats();
        if gap.acks != initial.frame_rx.acks {
            gap.sent = None;
            gap.retried = false;
        }
        gap.acks = initial.frame_rx.acks;
        gap.streams = initial.frame_rx.stream;
        gap.probes = initial.frame_tx.ping + initial.frame_tx.immediate_ack;
        gap.since = None;
        let mut peer = initial.frame_rx.ping + initial.frame_rx.immediate_ack;
        let mut quiet = 0;
        loop {
            let interval = if gap.sent.is_some() && !gap.retried {
                Duration::from_millis(120)
            } else {
                Duration::from_millis(160)
            };
            sleep(interval).await;
            if conn.close_reason().is_some() {
                return;
            }
            if *users.borrow() == 0 {
                break;
            }
            if writes.has_changed().unwrap_or(true) {
                if !*writes.borrow_and_update() {
                    break;
                }
                quiet = 0;
            } else {
                quiet += 1;
            }
            let s = conn.stats();
            let progress = s.frame_rx.acks != gap.acks;
            let next_peer = s.frame_rx.ping + s.frame_rx.immediate_ack;
            if gap.observe(
                Instant::now(),
                s.frame_rx.acks,
                s.frame_rx.stream,
                s.frame_tx.ping + s.frame_tx.immediate_ack,
                next_peer > peer,
                s.path.rtt,
            ) {
                conn.ping();
            }
            peer = next_peer;
            if gap.since.is_none()
                && (gap.sent.is_none() || gap.retried)
                && (quiet >= 3 || (quiet > 0 && progress))
            {
                break;
            }
        }
    }
}

#[test]
fn bounded_round_and_never_on_progress() {
    let t = Instant::now();
    let mut gap = Gap::default();
    let mut check = |ms, acks, probes, rtt| {
        gap.observe(
            t + Duration::from_millis(ms),
            acks,
            0,
            probes,
            false,
            Duration::from_millis(rtt),
        )
    };
    assert!(!check(0, 0, 0, 50));
    assert!(!check(5000, 0, 0, 50));
    assert!(!check(5100, 1, 1, 50));
    assert!(!check(5800, 2, 1, 50));
    assert!(!check(6000, 2, 3, 50));
    assert!(!check(6600, 2, 4, 50));
    assert!(check(6700, 2, 4, 50));
    assert!(!check(7000, 2, 5, 50));
    assert!(check(7060, 2, 6, 50));
    assert!(!check(8000, 2, 7, 50));
    assert!(!check(9000, 3, 8, 450));
    assert!(!check(10100, 3, 8, 450));
    assert!(check(10350, 3, 8, 450));
    assert!(!check(10400, 4, 8, 450));
    assert!(!check(12000, 4, 8, 450));
}

#[test]
fn peer_probe_can_shorten_backoff_only_during_a_gap() {
    let t = Instant::now();
    let mut gap = Gap::default();
    let mut check = |ms, probes, peer| {
        gap.observe(
            t + Duration::from_millis(ms),
            0,
            0,
            probes,
            peer,
            Duration::from_millis(30),
        )
    };
    assert!(!check(0, 0, true));
    assert!(!check(100, 1, false));
    assert!(!check(200, 2, true));
    assert!(!check(700, 3, false));
    assert!(check(900, 3, true));
    assert!(!check(1200, 4, true));
}

#[test]
fn ack_with_peer_probe_does_not_hide_outstanding_stream() {
    let t = Instant::now();
    let mut gap = Gap::default();
    let mut see = |ms, acks, streams, probes, peer| {
        gap.observe(
            t + Duration::from_millis(ms),
            acks,
            streams,
            probes,
            peer,
            Duration::from_millis(40),
        )
    };
    assert!(!see(0, 0, 0, 1, false));
    assert!(see(640, 0, 0, 3, false));
    assert!(see(1020, 1, 0, 4, true));
    assert!(!see(1400, 2, 1, 4, true));
    assert!(!see(1800, 3, 1, 5, false));
    assert!(see(2500, 3, 1, 7, false));
    assert!(!see(2900, 4, 2, 8, true));
}
