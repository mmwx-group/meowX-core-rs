//! Keep the first UDP burst while an IPv4 Fake-IP needs a real address.
//! Finish on the original hub so a direct socket keeps its port across peers.
use super::*;
use crate::flow_context::{Facts, INBOUND};
use std::{collections::hash_map::Entry, sync::atomic::Ordering};

#[derive(Clone, Eq, Hash, PartialEq)]
struct Key {
    config: usize,
    epoch: u64,
    fake: Ipv4Addr,
    host: String,
}
struct Packet {
    flow: Flow,
    facts: Facts,
    bytes: Vec<u8>,
    permit: tokio::sync::OwnedSemaphorePermit,
}
struct Batch {
    id: tokio::task::Id,
    packets: Vec<Packet>,
}
#[derive(Default)]
pub(super) struct Pending {
    waiting: HashMap<Key, Batch>,
    lookups: JoinSet<(Key, Arc<Config>, Option<Ipv4Addr>)>,
}

impl Pending {
    pub(super) fn push<N: Network>(
        &mut self,
        flow: Flow,
        host: String,
        data: &[u8],
        cfg: &Arc<Config>,
        net: Arc<N>,
    ) {
        let key = Key {
            config: Arc::as_ptr(cfg) as usize,
            epoch: crate::dns::network_epoch(),
            fake: *flow.dst.ip(),
            host,
        };
        let full = self.waiting.len() >= 128;
        let entry = self.waiting.entry(key);
        let at_limit = match &entry {
            Entry::Occupied(o) => o.get().packets.len() >= 16,
            Entry::Vacant(_) => full,
        };
        if at_limit {
            QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok(permit) = QUEUED_BYTES
            .clone()
            .try_acquire_many_owned(data.len().max(1) as u32)
        else {
            QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let batch = entry.or_insert_with_key(|key| {
            let key = key.clone();
            let cfg = cfg.clone();
            let handle = self.lookups.spawn(async move {
                let lookup = crate::dns::resolve_direct(&cfg, &key.host, net.as_ref());
                let address = tokio::select! {
                    _ = cfg.retired.cancelled() => None,
                    answer = tokio::time::timeout(Duration::from_secs(8), lookup) =>
                        answer.ok().and_then(Result::ok).and_then(|ips| ips.first().copied()),
                };
                (key, cfg, address)
            });
            Batch {
                id: handle.id(),
                packets: Vec::new(),
            }
        });
        // Preserve the inbound identity for process, user and port rules on retry.
        let facts = INBOUND.with(|f| {
            let mut facts = Facts::new(f.key.src, f.key.dst, true, f.inbound);
            facts.port = f.port;
            facts.user.clone_from(&f.user);
            facts
        });
        batch.packets.push(Packet {
            flow,
            facts,
            bytes: data.to_vec(),
            permit,
        });
    }
}

impl Hub {
    /// Polled alongside TUN / SOCKS reads. No new client packet is needed to wake us.
    pub(crate) async fn resume_v4<N: Network>(&mut self, net: &Arc<N>) {
        let Some(result) = self.pending4.lookups.join_next().await else {
            return std::future::pending().await;
        };
        let (key, cfg, address) = match result {
            Ok(done) => done,
            Err(e) => {
                self.pending4.waiting.retain(|_, batch| batch.id != e.id());
                return;
            }
        };
        let Some(batch) = self.pending4.waiting.remove(&key) else {
            return;
        };
        let Some(ip) = address else { return };
        if cfg.retired.is_cancelled() || crate::dns::network_epoch() != key.epoch {
            return;
        }
        // A pool slot can be evicted and assigned to another name during DNS.
        if !matches!(crate::fake_ip::resolve(key.fake), Ok(Some((name, _))) if name == key.host) {
            return;
        }
        crate::fake_ip::set_real(key.fake, &key.host, ip, key.epoch);
        for Packet {
            flow,
            facts,
            bytes,
            permit,
        } in batch.packets
        {
            let endpoint = SocketAddrV4::new(ip, flow.dst.port());
            INBOUND.sync_scope(facts, || {
                let decision = cfg
                    .decide_http(flow.src, endpoint, true, &key.host, None, false, true)
                    .unwrap_or_else(|| Target::Reject.into());
                // dispatch takes its own budget before enqueuing to the chosen outbound.
                drop(permit);
                self.dispatch(
                    flow,
                    endpoint,
                    key.host.clone(),
                    true,
                    decision,
                    self.inbound,
                    &bytes,
                    &cfg,
                    net.clone(),
                );
            });
        }
    }
}
