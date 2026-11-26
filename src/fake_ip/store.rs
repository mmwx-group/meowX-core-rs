use super::{slots, Cache, Record, CACHE, CAPACITY};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::{self, BufWriter, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{mpsc, LazyLock, Mutex},
    time::Duration,
};

pub(super) static WRITER: Mutex<()> = Mutex::new(());
static WAKE: LazyLock<mpsc::SyncSender<()>> = LazyLock::new(|| {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            std::thread::sleep(Duration::from_millis(500));
            let _ = rx.try_recv();
            super::flush();
        }
    });
    tx
});

#[derive(Serialize, Deserialize)]
struct Snapshot {
    range: ipnet::Ipv4Net,
    range6: Option<ipnet::Ipv6Net>,
    cursor: u32,
    entries: Vec<(Ipv4Addr, String)>,
}
struct Pending {
    path: PathBuf,
    revision: u64,
    data: Snapshot,
}
impl Pending {
    fn capture(c: &Cache) -> Option<Self> {
        if c.saved == c.revision {
            return None;
        }
        Some(Self {
            path: c.path.clone()?,
            revision: c.revision,
            data: Snapshot {
                range: c.range?,
                range6: c.range6,
                cursor: c.cursor,
                entries: c
                    .entries
                    .iter()
                    .map(|(ip, r)| (*ip, r.host.clone()))
                    .collect(),
            },
        })
    }
    fn write(&self) -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
        let mut writer = BufWriter::new(file.as_file_mut());
        serde_json::to_writer(&mut writer, &self.data)?;
        writer.flush()?;
        drop(writer);
        file.as_file().sync_all()?;
        file.persist(&self.path)?;
        Ok(())
    }
}

pub(super) fn changed(c: &mut Cache) {
    if c.path.is_some() {
        c.revision = c.revision.wrapping_add(1);
        let _ = WAKE.try_send(());
    }
}

// Only one snapshot may commit at a time, including during profile changes.
// The normal writer releases the DNS lock while serializing and syncing to disk.
pub(super) fn flush() -> io::Result<()> {
    let _writer = WRITER.lock().unwrap();
    let pending = Pending::capture(&CACHE.lock().unwrap());
    if let Some(pending) = pending {
        pending.write()?;
        CACHE.lock().unwrap().saved = pending.revision;
    }
    Ok(())
}

pub(super) fn save_before_replace(c: &mut Cache) -> io::Result<()> {
    if let Some(pending) = Pending::capture(c) {
        pending.write()?;
        c.saved = pending.revision;
    }
    Ok(())
}

fn read(path: &Path) -> io::Result<Snapshot> {
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > 8 * 1024 * 1024 {
        return Err(super::invalid("oversized Fake-IP snapshot"));
    }
    Ok(serde_json::from_reader(io::BufReader::new(file))?)
}

pub(super) fn restore(c: &mut Cache) {
    let (Some(path), Some(range)) = (&c.path, c.range) else {
        return;
    };
    let snapshot = match read(path) {
        Ok(s) => s,
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                super::warn("Fake-IP 映射文件无法读取，已重新建池");
            }
            return;
        }
    };
    let limit = slots(c, range);
    if snapshot.range != range
        || snapshot.range6 != c.range6
        || snapshot.cursor > limit
        || snapshot.entries.len() > limit.min(CAPACITY) as usize
    {
        return;
    }
    let mut ips = HashSet::new();
    let mut hosts = HashSet::new();
    let base = u32::from(range.network());
    if !snapshot.entries.iter().all(|(ip, host)| {
        u32::from(*ip)
            .checked_sub(base)
            .is_some_and(|slot| (2..=limit + 1).contains(&slot))
            && !host.is_empty()
            && host.len() <= 253
            && ips.insert(*ip)
            && hosts.insert(host.as_str())
    }) {
        return;
    }
    c.cursor = snapshot.cursor;
    for (ip, host) in snapshot.entries {
        c.by_host.insert(host.clone(), ip);
        c.entries.insert(
            ip,
            Record {
                host,
                real: None,
                real6: None,
            },
        );
    }
}
