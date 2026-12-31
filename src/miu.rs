//! Miu v3 client over outer TLS 1.3 or REALITY.
//!
//! Miu v3 features shared with the Go and Swift clients:
//! - Dynamic 52-byte channel-bound auth (`EXPORTER-miu-v3-auth`) deferred onto first `OPEN`+payload
//! - Per-stream non-uniform skewed handshake morphing (`6..=9` packets, cold `h2` lead split)
//! - Exact `16384B` TLS record alignment (`MAX_DATA = 16381`) + ALPN-aware small-record tables
//! - Bidirectional Ghost RAW (`RawBoth`) with zero-copy coalescing and stateless `trial_open_small`
//! - Bidirectional inner TLS 1.3 verification (ClientHello + non-HRR TLS 1.3 ServerHello)
//! - `DATA + END` tail coalescing and `SERVER_CAPS` idle negotiation
//! - Anti-bit-flip `24..=300B` inner TLS 1.3 alert teardown gated on `down_bytes == last_alert_down`
//! - Warm lane pool with pre-write stale-lane retry and dial failure backoff
pub(crate) mod native_udp;
use crate::inner_tls::{MiuScan, MiuStreamState};
use crate::miu_wire::*;
use crate::{
    chrome_tls::MiuTlsParts, config::invalid, observe::Metered, record_tls::Switch,
    transport::BoxStream,
};
use bytes::BytesMut;
use std::{
    future::Future,
    io,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::oneshot,
    time::{timeout, Instant},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_PAYLOAD_WAIT: Duration = Duration::from_millis(20);
const HOLD_WAIT: Duration = Duration::from_millis(20);
const ALERT_ABORT_SPAN: Duration = Duration::from_millis(500);
const MAX_IDLE_LANES: usize = 8;
const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(60);
const RAW_READ_BUF: usize = 64 * 1024;
const PAD_ZEROS: [u8; MAX_PLAIN] = [0u8; MAX_PLAIN];

// ---- Client-Side Zero-Copy TLS 1.3 / Ghost RAW Wire ----

enum ClientReaderInner {
    Tls13 {
        io: ReadHalf<BoxStream>,
        rx: Tls13Cipher,
        raw_buf: Vec<u8>,
        raw_off: usize,
        raw_end: usize,
        plain_buf: Vec<u8>,
        plain_off: usize,
        plain_end: usize,
        in_ghost: bool,
        eof: bool,
        trial_scratch: [u8; MAX_GHOST_OUTER_RECORD],
    },
    Plain(ReadHalf<BoxStream>),
}

enum GhostStep {
    Eof,
    ExitedToOuter,
    InnerSpan(usize),
}

struct ClientReader {
    inner: ClientReaderInner,
}

impl ClientReader {
    fn in_ghost(&self) -> bool {
        matches!(self.inner, ClientReaderInner::Tls13 { in_ghost: true, .. })
    }

    fn enter_ghost(&mut self) -> io::Result<()> {
        match &mut self.inner {
            ClientReaderInner::Tls13 {
                plain_off,
                plain_end,
                in_ghost,
                ..
            } => {
                if *plain_off != *plain_end {
                    return Err(invalid(
                        "Miu GhostEnter is not the last frame of its record",
                    ));
                }
                *in_ghost = true;
                Ok(())
            }
            ClientReaderInner::Plain(_) => Err(invalid("Miu GhostEnter on non-TLS wire")),
        }
    }

    async fn ensure_raw(
        io: &mut ReadHalf<BoxStream>,
        raw_buf: &mut Vec<u8>,
        raw_off: &mut usize,
        raw_end: &mut usize,
        need: usize,
    ) -> io::Result<bool> {
        while *raw_end - *raw_off < need {
            if *raw_off > 0 {
                let rem = *raw_end - *raw_off;
                if rem > 0 {
                    raw_buf.copy_within(*raw_off..*raw_end, 0);
                }
                *raw_off = 0;
                *raw_end = rem;
            }
            if raw_buf.len() < need {
                raw_buf.resize(need, 0);
            }
            let n = io.read(&mut raw_buf[*raw_end..]).await?;
            if n == 0 {
                return Ok(false);
            }
            *raw_end += n;
        }
        Ok(true)
    }

    async fn read_outer(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        match &mut self.inner {
            ClientReaderInner::Plain(io) => io.read(dst).await,
            ClientReaderInner::Tls13 {
                io,
                rx,
                raw_buf,
                raw_off,
                raw_end,
                plain_buf,
                plain_off,
                plain_end,
                in_ghost,
                eof,
                ..
            } => {
                if *in_ghost {
                    return Err(invalid("read_outer while in Ghost RAW"));
                }
                loop {
                    if *plain_off < *plain_end {
                        let k = (*plain_end - *plain_off).min(dst.len());
                        dst[..k].copy_from_slice(&plain_buf[*plain_off..*plain_off + k]);
                        *plain_off += k;
                        return Ok(k);
                    }
                    if *eof {
                        return Ok(0);
                    }
                    if !Self::ensure_raw(io, raw_buf, raw_off, raw_end, 5).await? {
                        if *raw_end > *raw_off {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS record header",
                            ));
                        }
                        rx.check_handshake_boundary()?;
                        *eof = true;
                        return Ok(0);
                    }
                    let hdr: [u8; 5] = raw_buf[*raw_off..*raw_off + 5].try_into().unwrap();
                    let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                    if rec_len > MAX_INNER_RECORD {
                        return Err(invalid("outer TLS record too long"));
                    }
                    if !Self::ensure_raw(io, raw_buf, raw_off, raw_end, 5 + rec_len).await? {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated TLS record body",
                        ));
                    }
                    let body_start = *raw_off + 5;
                    let body_end = body_start + rec_len;
                    *raw_off = body_end;
                    if hdr[0] == 20 {
                        rx.check_handshake_boundary()?;
                        continue;
                    }
                    if hdr[0] != 0x17 {
                        return Err(invalid("unexpected outer plaintext record"));
                    }
                    if plain_buf.len() < rec_len {
                        plain_buf.resize(rec_len, 0);
                    }
                    plain_buf[..rec_len].copy_from_slice(&raw_buf[body_start..body_end]);
                    let (kind, n) = rx.open_in_place(hdr, &mut plain_buf[..rec_len])?;
                    match kind {
                        0x17 => {
                            if n == 0 {
                                continue;
                            }
                            *plain_off = 0;
                            *plain_end = n;
                        }
                        0x16 => rx.handle_post_handshake(&plain_buf[..n])?,
                        0x15 => {
                            if n >= 2 && plain_buf[0] == 1 && plain_buf[1] == 0 {
                                *eof = true;
                                return Ok(0);
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "TLS server alert",
                            ));
                        }
                        _ => return Err(invalid("unexpected outer TLS content type")),
                    }
                }
            }
        }
    }

    async fn read_outer_exact(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        while !dst.is_empty() {
            let n = self.read_outer(dst).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Miu lane closed",
                ));
            }
            dst = &mut dst[n..];
        }
        Ok(())
    }

    async fn next_ghost_step(&mut self) -> io::Result<GhostStep> {
        let ClientReaderInner::Tls13 {
            io,
            rx,
            raw_buf,
            raw_off,
            raw_end,
            plain_buf,
            plain_off,
            plain_end,
            in_ghost,
            eof,
            trial_scratch,
        } = &mut self.inner
        else {
            return Err(invalid("ghost read on plain transport"));
        };
        loop {
            if !Self::ensure_raw(io, raw_buf, raw_off, raw_end, 5).await? {
                if *raw_end > *raw_off {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated ghost header",
                    ));
                }
                rx.check_handshake_boundary()?;
                *eof = true;
                return Ok(GhostStep::Eof);
            }
            let hdr: [u8; 5] = raw_buf[*raw_off..*raw_off + 5].try_into().unwrap();
            let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            if hdr[0] != 0x17
                || hdr[1] != 3
                || hdr[2] != 3
                || !(RECORD_OVERHEAD..=MAX_INNER_RECORD).contains(&rec_len)
            {
                return Err(invalid("invalid TLS record header in Ghost RAW"));
            }
            if rec_len <= MAX_GHOST_OUTER_RECORD {
                if !Self::ensure_raw(io, raw_buf, raw_off, raw_end, 5 + rec_len).await? {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated small ghost record",
                    ));
                }
                let body = &raw_buf[*raw_off + 5..*raw_off + 5 + rec_len];
                if let Some((kind, plain_len)) = rx.trial_open_small(hdr, body, trial_scratch) {
                    *raw_off += 5 + rec_len;
                    if kind == 0x16 {
                        rx.handle_post_handshake(&trial_scratch[..plain_len])?;
                        continue;
                    }
                    rx.check_handshake_boundary()?;
                    *in_ghost = false;
                    match kind {
                        0x17 => {
                            if plain_buf.len() < plain_len {
                                plain_buf.resize(plain_len, 0);
                            }
                            plain_buf[..plain_len].copy_from_slice(&trial_scratch[..plain_len]);
                            *plain_off = 0;
                            *plain_end = plain_len;
                            return Ok(GhostStep::ExitedToOuter);
                        }
                        0x15 => {
                            if plain_len >= 2 && trial_scratch[0] == 1 && trial_scratch[1] == 0 {
                                *eof = true;
                                return Ok(GhostStep::Eof);
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "TLS server alert",
                            ));
                        }
                        _ => return Err(invalid("unexpected outer record in Ghost RAW")),
                    }
                }
                rx.check_handshake_boundary()?;
                return Ok(GhostStep::InnerSpan(5 + rec_len));
            }
            rx.check_handshake_boundary()?;
            let mut total = 5 + rec_len;
            let mut pos = *raw_off + total;
            while pos + 5 <= *raw_end {
                if raw_buf[pos] != 0x17 || raw_buf[pos + 1] != 3 || raw_buf[pos + 2] != 3 {
                    break;
                }
                let next_len =
                    usize::from(u16::from_be_bytes([raw_buf[pos + 3], raw_buf[pos + 4]]));
                if next_len <= MAX_GHOST_OUTER_RECORD || next_len > MAX_INNER_RECORD {
                    break;
                }
                if total + 5 + next_len > MAX_SEG {
                    break;
                }
                total += 5 + next_len;
                pos += 5 + next_len;
            }
            return Ok(GhostStep::InnerSpan(total));
        }
    }

    async fn forward_ghost_span<W>(
        &mut self,
        mut rem: usize,
        to: &mut W,
        down_bytes: &AtomicU64,
    ) -> io::Result<()>
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        let ClientReaderInner::Tls13 {
            io,
            raw_buf,
            raw_off,
            raw_end,
            ..
        } = &mut self.inner
        else {
            return Err(invalid("ghost span on plain transport"));
        };
        while rem > 0 {
            if *raw_off == *raw_end {
                *raw_off = 0;
                *raw_end = io.read(raw_buf).await?;
                if *raw_end == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated ghost span",
                    ));
                }
            }
            let take = (*raw_end - *raw_off).min(rem);
            to.write_all(&raw_buf[*raw_off..*raw_off + take]).await?;
            down_bytes.fetch_add(take as u64, Ordering::Relaxed);
            *raw_off += take;
            rem -= take;
        }
        Ok(())
    }
}

enum ClientWriterInner {
    Tls13 {
        io: WriteHalf<BoxStream>,
        tx: Tls13Cipher,
        out_buf: Vec<u8>,
    },
    Plain(WriteHalf<BoxStream>),
}

struct ClientWriter {
    inner: ClientWriterInner,
    alpn_h2: bool,
    can_send_raw: bool,
    out_ghost: bool,
    // Reset before OPEN and latched on the first accepted outer byte, including partial writes.
    wrote_outer: bool,
    prefix: Vec<u8>,
    rng: MorphRng,
    wbuf: Vec<u8>,
    sbuf: Vec<u8>,
    pbuf: Vec<u8>,
}

impl ClientWriter {
    fn new(
        inner: ClientWriterInner,
        alpn_h2: bool,
        can_send_raw: bool,
        prefix: Vec<u8>,
        rng: MorphRng,
    ) -> Self {
        Self {
            inner,
            alpn_h2,
            can_send_raw,
            out_ghost: false,
            wrote_outer: false,
            prefix,
            rng,
            wbuf: Vec::with_capacity(MAX_PLAIN + 32),
            sbuf: Vec::with_capacity(512),
            pbuf: Vec::with_capacity(MAX_PLAIN + 32),
        }
    }

    // write_all loses partial progress on error. For a pooled OPEN we can only redial if the
    // transport accepted zero bytes across all records, including a possible two-record split.
    async fn write_outer_bytes(
        io: &mut WriteHalf<BoxStream>,
        started: &mut bool,
        mut data: &[u8],
    ) -> io::Result<()> {
        if !*started && !data.is_empty() {
            let n = io.write(data).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            *started = true;
            data = &data[n..];
        }
        io.write_all(data).await
    }

    async fn send_outer_records(&mut self, plaintext: &[u8]) -> io::Result<()> {
        if plaintext.is_empty() {
            return Ok(());
        }
        match &mut self.inner {
            ClientWriterInner::Plain(io) => {
                Self::write_outer_bytes(io, &mut self.wrote_outer, plaintext).await?;
                io.flush().await
            }
            ClientWriterInner::Tls13 { io, tx, out_buf } => {
                out_buf.clear();
                for chunk in plaintext.chunks(MAX_PLAIN) {
                    tx.seal_into(0x17, chunk, out_buf)?;
                }
                Self::write_outer_bytes(io, &mut self.wrote_outer, out_buf).await
            }
        }
    }

    async fn send_two_outer_records(&mut self, first: &[u8], second: &[u8]) -> io::Result<()> {
        match &mut self.inner {
            ClientWriterInner::Plain(io) => {
                Self::write_outer_bytes(io, &mut self.wrote_outer, first).await?;
                Self::write_outer_bytes(io, &mut self.wrote_outer, second).await?;
                io.flush().await
            }
            ClientWriterInner::Tls13 { io, tx, out_buf } => {
                out_buf.clear();
                for chunk in first.chunks(MAX_PLAIN) {
                    tx.seal_into(0x17, chunk, out_buf)?;
                }
                for chunk in second.chunks(MAX_PLAIN) {
                    tx.seal_into(0x17, chunk, out_buf)?;
                }
                Self::write_outer_bytes(io, &mut self.wrote_outer, out_buf).await
            }
        }
    }

    async fn write_outer_raw(&mut self, p: &[u8]) -> io::Result<()> {
        if !self.prefix.is_empty() {
            let mut pbuf = std::mem::take(&mut self.pbuf);
            pbuf.clear();
            pbuf.extend_from_slice(&self.prefix);
            pbuf.extend_from_slice(p);
            self.prefix.clear();
            let res = self.send_outer_records(&pbuf).await;
            self.pbuf = pbuf;
            return res;
        }
        self.send_outer_records(p).await
    }

    async fn write_two_outer_raw(&mut self, first: &[u8], second: &[u8]) -> io::Result<()> {
        if !self.prefix.is_empty() {
            let mut pbuf = std::mem::take(&mut self.pbuf);
            pbuf.clear();
            pbuf.extend_from_slice(&self.prefix);
            pbuf.extend_from_slice(first);
            self.prefix.clear();
            let res = self.send_two_outer_records(&pbuf, second).await;
            self.pbuf = pbuf;
            return res;
        }
        self.send_two_outer_records(first, second).await
    }

    async fn flush_prefix(&mut self) -> io::Result<()> {
        if self.prefix.is_empty() {
            return Ok(());
        }
        let padded = pad_small_into(
            &mut self.rng,
            self.alpn_h2,
            false,
            self.prefix.len(),
            &[],
            &mut self.sbuf,
        );
        if padded {
            let sbuf = std::mem::take(&mut self.sbuf);
            let res = self.write_outer_raw(&sbuf).await;
            self.sbuf = sbuf;
            res
        } else {
            self.write_outer_raw(&[]).await
        }
    }

    async fn write_pad_small(&mut self, frames: &[u8]) -> io::Result<()> {
        let padded = pad_small_into(
            &mut self.rng,
            self.alpn_h2,
            false,
            self.prefix.len(),
            frames,
            &mut self.sbuf,
        );
        if padded {
            let sbuf = std::mem::take(&mut self.sbuf);
            let res = self.write_outer_raw(&sbuf).await;
            self.sbuf = sbuf;
            res
        } else {
            self.write_outer_raw(frames).await
        }
    }

    async fn exit_ghost(&mut self) -> io::Result<()> {
        if !self.out_ghost {
            return Ok(());
        }
        self.out_ghost = false;
        let f = [GHOST_EXIT, 0, 0];
        self.write_pad_small(&f).await
    }

    async fn write_frame(&mut self, typ: u8, payload: &[u8]) -> io::Result<()> {
        if self.out_ghost {
            if typ == END || typ == RESET {
                self.out_ghost = false;
            } else if self.prefix.len() + FRAME_HEAD + payload.len() + RECORD_OVERHEAD
                > MAX_GHOST_OUTER_RECORD
            {
                self.exit_ghost().await?;
            }
        }
        let mut f = Vec::with_capacity(FRAME_HEAD + payload.len());
        frame(&mut f, typ, payload);
        self.write_pad_small(&f).await
    }

    async fn write_aligned(&mut self, mut p: &[u8], at_frame_start: bool) -> io::Result<()> {
        if p.is_empty() {
            return Ok(());
        }
        if self.prefix.is_empty() && p.len() >= MAX_PLAIN && p.len() % MAX_PLAIN == 0 {
            return self.write_outer_raw(p).await;
        }
        let mut first = at_frame_start;
        while !p.is_empty() {
            let mut room = MAX_PLAIN.saturating_sub(self.prefix.len());
            if room <= SMALL_LIMIT {
                self.flush_prefix().await?;
                room = MAX_PLAIN;
            }
            if p.len() <= room {
                if first {
                    return self.write_pad_small(p).await;
                }
                return self.write_outer_raw(p).await;
            }
            let mut cut = room;
            let rem = p.len() - cut;
            if rem < SMALL_LIMIT && cut > 2 * SMALL_LIMIT {
                cut -= SMALL_LIMIT - rem;
            }
            self.write_outer_raw(&p[..cut]).await?;
            p = &p[cut..];
            first = false;
        }
        Ok(())
    }

    async fn write_unshaped(&mut self, frames: &[u8]) -> io::Result<()> {
        self.exit_ghost().await?;
        self.write_aligned(frames, true).await
    }

    async fn write_data_and_end(&mut self, payload: &[u8]) -> io::Result<()> {
        self.exit_ghost().await?;
        let mut wbuf = std::mem::take(&mut self.wbuf);
        wbuf.clear();
        if !payload.is_empty() {
            append_data(&mut wbuf, payload);
        }
        frame(&mut wbuf, END, &[]);
        let res = self.write_aligned(&wbuf, true).await;
        self.wbuf = wbuf;
        res
    }

    async fn write_frames_enter_ghost(&mut self, mut frames: &[u8]) -> io::Result<()> {
        const GE_LEN: usize = 4;
        while !frames.is_empty() {
            let mut room = MAX_PLAIN.saturating_sub(self.prefix.len());
            if room <= GE_LEN + SMALL_LIMIT {
                self.flush_prefix().await?;
                room = MAX_PLAIN;
            }
            let Some(cut) = ghost_frame_cut(frames.len(), room) else {
                break;
            };
            self.write_outer_raw(&frames[..cut]).await?;
            frames = &frames[cut..];
        }
        let mut wbuf = std::mem::take(&mut self.wbuf);
        wbuf.clear();
        wbuf.extend_from_slice(frames);
        wbuf.extend_from_slice(&[GHOST_ENTER, 0, 1, 0]);
        let res = self.write_pad_small(&wbuf).await;
        self.wbuf = wbuf;
        res?;
        self.out_ghost = true;
        Ok(())
    }

    async fn write_morphed(&mut self, frames: &[u8], with_end: bool) -> io::Result<()> {
        let n = frames.len();
        if n == 0 {
            if with_end {
                let f = [END, 0, 0];
                return self.write_pad_small(&f).await;
            }
            return Ok(());
        }
        if n >= MAX_PLAIN {
            if with_end {
                let mut wbuf = std::mem::take(&mut self.wbuf);
                wbuf.clear();
                wbuf.extend_from_slice(frames);
                frame(&mut wbuf, END, &[]);
                let res = self.write_aligned(&wbuf, true).await;
                self.wbuf = wbuf;
                return res;
            }
            return self.write_aligned(frames, true).await;
        }
        let end_reserve = if with_end { FRAME_HEAD } else { 0 };
        let mut wbuf = std::mem::take(&mut self.wbuf);
        wbuf.clear();
        wbuf.extend_from_slice(frames);
        let res = if n < 160 {
            let target = self.rng.between(104, 184) + self.rng.skewed_pad(0, 224);
            let mut pad = target.saturating_sub(n + end_reserve + FRAME_HEAD);
            if pad == 0 || self.prefix.len() + n + end_reserve + FRAME_HEAD + pad > MAX_PLAIN {
                pad = 0;
            }
            if pad > 0 {
                frame(&mut wbuf, PAD, &PAD_ZEROS[..pad]);
            }
            if with_end {
                frame(&mut wbuf, END, &[]);
            }
            self.write_outer_raw(&wbuf).await
        } else if n <= 8192 {
            let mut pad = self.rng.skewed_pad(28, 368);
            if self.prefix.len() + n + end_reserve + FRAME_HEAD + pad > MAX_PLAIN {
                pad = 0;
            }
            if pad > 0 {
                frame(&mut wbuf, PAD, &PAD_ZEROS[..pad]);
            }
            if with_end {
                frame(&mut wbuf, END, &[]);
            }
            // Cold client lane under ALPN h2: browser-like lead split (~55%).
            if !self.prefix.is_empty()
                && self.alpn_h2
                && wbuf.len() >= 420
                && self.rng.intn(100) < 55
            {
                let max_cut = 112.min(wbuf.len().saturating_sub(SMALL_LIMIT));
                if max_cut >= 28 {
                    let cut = self.rng.between(28, max_cut + 1);
                    let r = self.write_two_outer_raw(&wbuf[..cut], &wbuf[cut..]).await;
                    self.wbuf = wbuf;
                    return r;
                }
            }
            if wbuf.len() >= 600 && self.rng.intn(100) < 45 {
                let max_cut = 540.min(wbuf.len().saturating_sub(SMALL_LIMIT));
                if max_cut > 148 {
                    let cut = self.rng.between(148, max_cut);
                    self.write_two_outer_raw(&wbuf[..cut], &wbuf[cut..]).await
                } else {
                    self.write_aligned(&wbuf, true).await
                }
            } else {
                self.write_aligned(&wbuf, true).await
            }
        } else {
            let mut pad = self.rng.skewed_pad(24, 280);
            if self.prefix.len() + n + end_reserve + FRAME_HEAD + pad > MAX_PLAIN {
                pad = 0;
            }
            if pad > 0 {
                frame(&mut wbuf, PAD, &PAD_ZEROS[..pad]);
            }
            if with_end {
                frame(&mut wbuf, END, &[]);
            }
            self.write_aligned(&wbuf, true).await
        };
        self.wbuf = wbuf;
        res
    }

    async fn write_stream_packet(
        &mut self,
        morph: &mut StreamMorph,
        frames: &[u8],
        enter_ghost: bool,
        with_end: bool,
    ) -> io::Result<()> {
        self.exit_ghost().await?;
        if enter_ghost && !with_end && self.can_send_raw {
            return self.write_frames_enter_ghost(frames).await;
        }
        if morph.should_morph() {
            return self.write_morphed(frames, with_end).await;
        }
        if with_end {
            let mut wbuf = std::mem::take(&mut self.wbuf);
            wbuf.clear();
            wbuf.extend_from_slice(frames);
            frame(&mut wbuf, END, &[]);
            let res = self.write_aligned(&wbuf, true).await;
            self.wbuf = wbuf;
            return res;
        }
        self.write_aligned(frames, true).await
    }

    async fn write_data_enter_ghost(&mut self, payload: &[u8]) -> io::Result<()> {
        self.exit_ghost().await?;
        let mut frames = Vec::with_capacity(payload.len() + 16);
        append_data(&mut frames, payload);
        self.write_frames_enter_ghost(&frames).await
    }

    async fn write_raw_pair(&mut self, a: &[u8], b: &[u8]) -> io::Result<()> {
        match (a.is_empty(), b.is_empty()) {
            (true, true) => Ok(()),
            (false, true) => match &mut self.inner {
                ClientWriterInner::Tls13 { io, .. } | ClientWriterInner::Plain(io) => {
                    io.write_all(a).await
                }
            },
            (true, false) => match &mut self.inner {
                ClientWriterInner::Tls13 { io, .. } | ClientWriterInner::Plain(io) => {
                    io.write_all(b).await
                }
            },
            (false, false) => match &mut self.inner {
                ClientWriterInner::Tls13 { io, out_buf, .. } => {
                    if a.len() + b.len() <= 65536 {
                        out_buf.clear();
                        out_buf.extend_from_slice(a);
                        out_buf.extend_from_slice(b);
                        io.write_all(out_buf).await
                    } else {
                        io.write_all(a).await?;
                        io.write_all(b).await
                    }
                }
                ClientWriterInner::Plain(io) => {
                    io.write_all(a).await?;
                    io.write_all(b).await
                }
            },
        }
    }

    async fn write_raw_records(&mut self, mut a: &[u8], mut b: &[u8]) -> io::Result<()> {
        if !self.out_ghost {
            let first = first_record_len(a, b);
            if first == 0 || first > a.len() + b.len() {
                return Err(invalid("raw segment does not start with full inner record"));
            }
            let k = first.min(a.len());
            let mut rec = Vec::with_capacity(first);
            rec.extend_from_slice(&a[..k]);
            rec.extend_from_slice(&b[..first - k]);
            a = &a[k..];
            b = &b[first - k..];
            let mut frames = Vec::with_capacity(rec.len() + 16);
            append_data(&mut frames, &rec);
            if !a.is_empty() || !b.is_empty() {
                const GE_LEN: usize = 4;
                if self.prefix.len() + frames.len() + GE_LEN <= MAX_PLAIN {
                    let mut tail = Vec::with_capacity(self.prefix.len() + frames.len() + GE_LEN);
                    if !self.prefix.is_empty() {
                        tail.extend_from_slice(&self.prefix);
                        self.prefix.clear();
                    }
                    tail.extend_from_slice(&frames);
                    tail.extend_from_slice(&[GHOST_ENTER, 0, 1, 0]);
                    match &mut self.inner {
                        ClientWriterInner::Tls13 { io, tx, out_buf } => {
                            out_buf.clear();
                            tx.seal_into(0x17, &tail, out_buf)?;
                            if a.len() + b.len() <= 65536 {
                                out_buf.extend_from_slice(a);
                                out_buf.extend_from_slice(b);
                                io.write_all(out_buf).await?;
                            } else {
                                io.write_all(out_buf).await?;
                                if !a.is_empty() {
                                    io.write_all(a).await?;
                                }
                                if !b.is_empty() {
                                    io.write_all(b).await?;
                                }
                            }
                        }
                        ClientWriterInner::Plain(io) => {
                            io.write_all(&tail).await?;
                            if !a.is_empty() {
                                io.write_all(a).await?;
                            }
                            if !b.is_empty() {
                                io.write_all(b).await?;
                            }
                        }
                    }
                    self.out_ghost = true;
                    return Ok(());
                }
                self.write_frames_enter_ghost(&frames).await?;
                return self.write_raw_pair(a, b).await;
            }
            return self.write_frames_enter_ghost(&frames).await;
        }
        self.write_raw_pair(a, b).await
    }
}

fn first_record_len(a: &[u8], b: &[u8]) -> usize {
    let mut h = [0u8; 5];
    let k = a.len().min(5);
    h[..k].copy_from_slice(&a[..k]);
    if k < 5 {
        if b.len() < 5 - k {
            return 0;
        }
        h[k..5].copy_from_slice(&b[..5 - k]);
    }
    5 + usize::from(u16::from_be_bytes([h[3], h[4]]))
}

// ---- Pooled Miu v3 Lane ----

struct Lane {
    network: u64,
    reader: ClientReader,
    writer: ClientWriter,
    can_accept_raw: bool,
    peer_raw: AtomicBool,
    peer_idle_secs: AtomicU64,
    raw_tainted: AtomicBool,
    stream_count: u32,
    max_streams: u32,
    born: Instant,
    max_life: Duration,
    idle_since: Instant,
    idle_scale: f64,
}

impl Lane {
    fn from_tls(mut parts: MiuTlsParts, psk: &str) -> io::Result<Self> {
        Tls13Cipher::link_key_updates(&mut parts.tx, &mut parts.rx);
        let cred = UserCred::derive(psk).ok_or_else(|| invalid("invalid Miu PSK"))?;
        let flags = CAP_GHOST_RAW | if parts.alpn_h2 { CAP_ALPN_H2 } else { 0 };
        let auth_prefix = build_client_hello(&cred, &parts.ekm, flags)?;
        let (r, w) = tokio::io::split(parts.io);
        let raw_buf = vec![0u8; RAW_READ_BUF];
        let mut plain_buf = vec![0u8; (MAX_INNER_RECORD + 16).max(parts.initial_plain.len())];
        let plain_end = parts.initial_plain.len();
        plain_buf[..plain_end].copy_from_slice(&parts.initial_plain);
        let mut rng = MorphRng::new();
        let max_streams = (64 + rng.intn(65)) as u32;
        let max_life = Duration::from_secs((120 + rng.intn(121)) as u64);
        let idle_scale = 0.70 + 0.25 * rng.float64();
        let now = Instant::now();
        Ok(Self {
            reader: ClientReader {
                inner: ClientReaderInner::Tls13 {
                    io: r,
                    rx: parts.rx,
                    raw_buf,
                    raw_off: 0,
                    raw_end: 0,
                    plain_buf,
                    plain_off: 0,
                    plain_end,
                    in_ghost: false,
                    eof: false,
                    trial_scratch: [0u8; MAX_GHOST_OUTER_RECORD],
                },
            },
            writer: ClientWriter::new(
                ClientWriterInner::Tls13 {
                    io: w,
                    tx: parts.tx,
                    out_buf: Vec::with_capacity(2 * (MAX_PLAIN + 5 + RECORD_OVERHEAD)),
                },
                parts.alpn_h2,
                true,
                auth_prefix,
                rng,
            ),
            can_accept_raw: true,
            peer_raw: AtomicBool::new(false),
            peer_idle_secs: AtomicU64::new(0),
            raw_tainted: AtomicBool::new(false),
            network: 0,
            stream_count: 0,
            max_streams,
            born: now,
            max_life,
            idle_since: now,
            idle_scale,
        })
    }

    fn from_plain(stream: BoxStream, psk: &str) -> io::Result<Self> {
        let cred = UserCred::derive(psk).ok_or_else(|| invalid("invalid Miu PSK"))?;
        let ekm = epoch_ekm(current_epoch_slot());
        let auth_prefix = build_client_hello(&cred, &ekm, 0)?;
        let (r, w) = tokio::io::split(stream);
        let mut rng = MorphRng::new();
        let max_streams = (64 + rng.intn(65)) as u32;
        let max_life = Duration::from_secs((120 + rng.intn(121)) as u64);
        let idle_scale = 0.70 + 0.25 * rng.float64();
        let now = Instant::now();
        Ok(Self {
            reader: ClientReader {
                inner: ClientReaderInner::Plain(r),
            },
            writer: ClientWriter::new(ClientWriterInner::Plain(w), false, false, auth_prefix, rng),
            can_accept_raw: false,
            peer_raw: AtomicBool::new(false),
            peer_idle_secs: AtomicU64::new(0),
            raw_tainted: AtomicBool::new(false),
            network: 0,
            stream_count: 0,
            max_streams,
            born: now,
            max_life,
            idle_since: now,
            idle_scale,
        })
    }

    fn effective_idle_ttl(&self) -> Duration {
        let peer = self.peer_idle_secs.load(Ordering::Relaxed);
        let base = if peer > 0 {
            Duration::from_secs(peer)
        } else {
            DEFAULT_IDLE_TTL
        };
        // Match Go commit ae26077: only apply idle_scale when TTL > 10s.
        if base > Duration::from_secs(10) {
            Duration::from_secs_f64(base.as_secs_f64() * self.idle_scale)
        } else {
            base
        }
    }

    fn expires_at(&self) -> Instant {
        (self.born + self.max_life).min(self.idle_since + self.effective_idle_ttl())
    }
}

// Each idle task owns the socket and buffers. Even if the node is never used again, the
// reader can drop its lane on timeout, FIN or unexpected data without retaining the pool.
type Checkout = oneshot::Sender<Box<Lane>>;
type IdleReservation = oneshot::Sender<Checkout>;

#[derive(Default)]
struct PoolInner {
    network: u64,
    idle: Vec<IdleReservation>,
    fail_streak: u32,
    backoff_until: Option<Instant>,
}

#[derive(Default)]
pub struct Pool {
    inner: Mutex<PoolInner>,
    isolated: bool,
}

impl Pool {
    pub(crate) fn isolated() -> Self {
        Self {
            isolated: true,
            ..Self::default()
        }
    }

    // Dropping the checkout senders wakes the idle readers. Old active and
    // reserved lanes can finish but must not enter the next network's pool.
    pub(crate) fn network_changed(&self) {
        let mut guard = self.inner.lock().unwrap();
        *guard = PoolInner {
            network: guard.network.wrapping_add(1),
            ..PoolInner::default()
        };
    }

    fn reserve_idle(&self) -> Option<IdleReservation> {
        let mut guard = self.inner.lock().unwrap();
        while let Some(idle) = guard.idle.pop() {
            if !idle.is_closed() {
                return Some(idle);
            }
        }
        None
    }

    async fn take_idle(&self, mut idle: IdleReservation) -> Option<Box<Lane>> {
        loop {
            let (checkout, result) = oneshot::channel();
            if idle.send(checkout).is_ok() {
                if let Ok(lane) = result.await {
                    if Instant::now() < lane.expires_at()
                        && lane.network == self.inner.lock().unwrap().network
                    {
                        return Some(lane);
                    }
                }
            }
            idle = self.reserve_idle()?;
        }
    }

    fn put_idle(&self, mut lane: Box<Lane>) {
        if self.isolated {
            return;
        }
        lane.stream_count = lane.stream_count.saturating_add(1);
        lane.idle_since = Instant::now();
        let deadline = lane.expires_at();
        if lane.stream_count >= lane.max_streams
            || deadline <= lane.idle_since
            || lane.reader.in_ghost()
            || lane.writer.out_ghost
        {
            return;
        }
        let (request, checkout) = oneshot::channel::<Checkout>();
        {
            let mut guard = self.inner.lock().unwrap();
            if lane.network != guard.network {
                return;
            }
            guard.idle.retain(|entry| !entry.is_closed());
            if guard.idle.len() >= MAX_IDLE_LANES {
                return;
            }
            guard.idle.push(request);
        }
        tokio::spawn(async move {
            let mut unexpected = [0];
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => {}
                _ = lane.reader.read_outer(&mut unexpected) => {}
                result = checkout => if let Ok(send) = result {
                    let _ = send.send(lane);
                }
            }
        });
    }

    fn check_backoff(&self) -> Option<Duration> {
        let guard = self.inner.lock().unwrap();
        guard
            .backoff_until
            .and_then(|until| until.checked_duration_since(Instant::now()))
    }

    fn record_dial_result(&self, network: u64, ok: bool) {
        let mut guard = self.inner.lock().unwrap();
        if guard.network != network {
            return;
        }
        if ok {
            guard.fail_streak = 0;
            guard.backoff_until = None;
        } else {
            guard.fail_streak = guard.fail_streak.saturating_add(1).min(6);
            if guard.fail_streak >= 3 {
                let shift = (guard.fail_streak - 3).min(4);
                let delay = Duration::from_millis(200u64 << shift).min(Duration::from_secs(4));
                guard.backoff_until = Some(Instant::now() + delay);
            }
        }
    }

    async fn dial_fresh<W>(
        &self,
        wire: W,
        psk: &str,
        switch: Option<&Switch>,
    ) -> io::Result<Box<Lane>>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        if let Some(wait) = self.check_backoff() {
            tokio::time::sleep(wait.min(Duration::from_secs(2))).await;
        }
        let network = self.inner.lock().unwrap().network;
        let res = timeout(HANDSHAKE_TIMEOUT, wire).await;
        let stream = match res {
            Ok(Ok(s)) => {
                self.record_dial_result(network, true);
                s
            }
            Ok(Err(e)) => {
                self.record_dial_result(network, false);
                return Err(e);
            }
            Err(_) => {
                self.record_dial_result(network, false);
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
        };
        let mut lane = if let Some(parts) = switch.and_then(Switch::take_miu) {
            Lane::from_tls(parts, psk)?
        } else {
            Lane::from_plain(stream, psk)?
        };
        lane.network = network;
        Ok(Box::new(lane))
    }

    pub async fn relay<W>(
        &self,
        mut app: Metered,
        wire: W,
        address: Vec<u8>,
        psk: &str,
        switch: Option<&Switch>,
        udp: bool,
    ) -> io::Result<()>
    where
        W: Future<Output = io::Result<BoxStream>>,
    {
        let half_close = app.session();
        let (mut app_read, mut app_write) = app.split();

        // The read window overlaps a cold handshake. Server-first protocols should not pay
        // FIRST_PAYLOAD_WAIT on top of the dial time.
        let mut buf = vec![0u8; 65536];
        let first_read = async {
            match timeout(FIRST_PAYLOAD_WAIT, app_read.read(&mut buf)).await {
                Ok(result) => result.map(|n| (n, n == 0)),
                Err(_) => Ok((0, false)),
            }
        };
        let ((first_len, app_eof_early), mut lane, mut redial) = if let Some(idle) =
            self.reserve_idle()
        {
            // Keep the idle reader watching for FIN and expiry throughout the opening read.
            let first = first_read.await?;
            match self.take_idle(idle).await {
                Some(lane) => (first, lane, Some(wire)),
                None => (first, self.dial_fresh(wire, psk, switch).await?, None),
            }
        } else {
            let (first, lane) = tokio::try_join!(first_read, self.dial_fresh(wire, psk, switch))?;
            (first, lane, None)
        };
        if let Some(session) = &half_close {
            session.ready();
        }
        let mut frames_buf =
            Vec::with_capacity((address.len() + first_len + 32).max(MAX_BATCH + 32));
        frame(&mut frames_buf, OPEN, &address);
        append_data(&mut frames_buf, &buf[..first_len]);

        // Even a partial OPEN may have delivered an entire request. Retrying after a lost
        // reply could apply the same non-idempotent operation twice.
        let mut up_morph = loop {
            let mut morph = StreamMorph::new(&mut lane.writer.rng);
            lane.writer.wrote_outer = false;
            let Err(err) = lane
                .writer
                .write_stream_packet(&mut morph, &frames_buf, false, app_eof_early)
                .await
            else {
                break morph;
            };
            let Some(wire) = redial.take().filter(|_| !lane.writer.wrote_outer) else {
                return Err(err);
            };
            drop(lane);
            lane = self.dial_fresh(wire, psk, switch).await?;
        };
        drop(redial);

        let state = Arc::new(MiuStreamState::default());
        let down_bytes = AtomicU64::new(0);
        let up_ended = AtomicBool::new(app_eof_early);
        let down_ended = AtomicBool::new(false);
        let Lane {
            reader,
            writer,
            can_accept_raw,
            peer_raw,
            peer_idle_secs,
            raw_tainted,
            ..
        } = &mut *lane;
        raw_tainted.store(false, Ordering::Relaxed);
        let can_accept_raw = !udp && *can_accept_raw;
        let can_send_raw = !udp && writer.can_send_raw;
        let mut up_scan = MiuScan::new_uplink(state.clone(), can_send_raw);
        up_scan.feed(&buf[..first_len]);
        let mut up_bytes_sent = first_len;

        let upload = async {
            if app_eof_early {
                return Ok::<(), io::Error>(());
            }
            let mut raw = false;
            let mut hold: Vec<u8> = Vec::new();
            let mut hold_deadline: Option<Instant> = None;
            let mut last_write_alert = false;
            let mut last_alert_at = Instant::now();
            let mut last_alert_down = 0u64;

            loop {
                let n = tokio::select! {
                    biased;
                    _ = async {
                        if let Some(dl) = hold_deadline {
                            tokio::time::sleep_until(dl).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    }, if hold_deadline.is_some() => {
                        hold_deadline = None;
                        if !hold.is_empty() {
                            frames_buf.clear();
                            append_data(&mut frames_buf, &hold);
                            hold.clear();
                            writer.write_unshaped(&frames_buf).await?;
                        }
                        continue;
                    }
                    res = app_read.read(&mut buf) => res?,
                };
                if n == 0 {
                    // Check anti-bit-flip inner TLS 1.3 alert teardown (Go commit 2979c05).
                    if !udp
                        && !down_ended.load(Ordering::Acquire)
                        && last_write_alert
                        && last_alert_at.elapsed() < ALERT_ABORT_SPAN
                        && down_bytes.load(Ordering::Acquire) == last_alert_down
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "inner TLS 1.3 fatal alert teardown",
                        ));
                    }
                    if !hold.is_empty() {
                        writer.write_data_and_end(&hold).await?;
                        hold.clear();
                    } else {
                        writer.write_frame(END, &[]).await?;
                    }
                    up_ended.store(true, Ordering::Release);
                    return Ok(());
                }

                let mut chunk = &buf[..n];
                if !udp
                    && raw_tainted.load(Ordering::Relaxed)
                    && looks_like_inner_tls13_alert(chunk)
                {
                    last_write_alert = true;
                    last_alert_at = Instant::now();
                    last_alert_down = down_bytes.load(Ordering::Acquire);
                } else {
                    last_write_alert = false;
                }

                up_bytes_sent = up_bytes_sent.saturating_add(chunk.len());
                if !raw {
                    let ready = up_scan.feed(chunk);
                    let can_enter = ready
                        && can_send_raw
                        && peer_raw.load(Ordering::Acquire)
                        && up_bytes_sent >= RAW_MIN_UP;
                    let enter_now = can_enter && up_scan.at_boundary();
                    if enter_now {
                        frames_buf.clear();
                        append_data(&mut frames_buf, chunk);
                        writer
                            .write_stream_packet(&mut up_morph, &frames_buf, true, false)
                            .await?;
                        raw_tainted.store(true, Ordering::Relaxed);
                    } else {
                        while !chunk.is_empty() {
                            let step = chunk.len().min(MAX_BATCH);
                            frames_buf.clear();
                            append_data(&mut frames_buf, &chunk[..step]);
                            writer
                                .write_stream_packet(&mut up_morph, &frames_buf, false, false)
                                .await?;
                            chunk = &chunk[step..];
                        }
                    }
                    if can_enter {
                        raw = true;
                    }
                } else if up_scan.is_lost() {
                    if !hold.is_empty() {
                        frames_buf.clear();
                        append_data(&mut frames_buf, &hold);
                        hold.clear();
                        hold_deadline = None;
                        writer.write_unshaped(&frames_buf).await?;
                    }
                    while !chunk.is_empty() {
                        let step = chunk.len().min(MAX_BATCH);
                        frames_buf.clear();
                        append_data(&mut frames_buf, &chunk[..step]);
                        writer.write_unshaped(&frames_buf).await?;
                        chunk = &chunk[step..];
                    }
                } else {
                    let cont = hold.is_empty() && !up_scan.at_boundary();
                    let (first, mut last) = up_scan.walk(chunk);
                    if up_scan.is_lost() {
                        if !hold.is_empty() {
                            frames_buf.clear();
                            append_data(&mut frames_buf, &hold);
                            hold.clear();
                            hold_deadline = None;
                            writer.write_unshaped(&frames_buf).await?;
                        }
                        while !chunk.is_empty() {
                            let step = chunk.len().min(MAX_BATCH);
                            frames_buf.clear();
                            append_data(&mut frames_buf, &chunk[..step]);
                            writer.write_unshaped(&frames_buf).await?;
                            chunk = &chunk[step..];
                        }
                    } else {
                        if cont {
                            let Some(f) = first else {
                                frames_buf.clear();
                                append_data(&mut frames_buf, chunk);
                                writer.write_unshaped(&frames_buf).await?;
                                continue;
                            };
                            writer.write_data_enter_ghost(&chunk[..f]).await?;
                            raw_tainted.store(true, Ordering::Relaxed);
                            chunk = &chunk[f..];
                            last = last.map(|l| l.saturating_sub(f));
                        }
                        if let Some(l) = last {
                            if l > 0 {
                                let whole = &chunk[..l];
                                chunk = &chunk[l..];
                                hold_deadline = None;
                                writer.write_raw_records(&hold, whole).await?;
                                hold.clear();
                                raw_tainted.store(true, Ordering::Relaxed);
                            }
                        }
                        if !chunk.is_empty() {
                            if hold.is_empty() {
                                hold_deadline = Some(Instant::now() + HOLD_WAIT);
                            }
                            hold.extend_from_slice(chunk);
                        }
                    }
                }
            }
        };

        let download = async {
            let mut down_scan = MiuScan::new_downlink(state, can_send_raw, false);
            let mut body = BytesMut::new();
            loop {
                if reader.in_ghost() {
                    match reader.next_ghost_step().await? {
                        GhostStep::Eof => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "Miu lane EOF in Ghost RAW",
                            ));
                        }
                        GhostStep::ExitedToOuter => continue,
                        GhostStep::InnerSpan(len) => {
                            reader
                                .forward_ghost_span(len, &mut app_write, &down_bytes)
                                .await?;
                            continue;
                        }
                    }
                }
                let mut head = [0u8; FRAME_HEAD];
                reader.read_outer_exact(&mut head).await?;
                let kind = head[0];
                let n = usize::from(u16::from_be_bytes([head[1], head[2]]));
                body.resize(n, 0);
                if n > 0 {
                    reader.read_outer_exact(&mut body).await?;
                }
                match kind {
                    PAD => continue,
                    GHOST_EXIT => {
                        if n != 0 {
                            return Err(invalid("bad Miu GhostExit frame"));
                        }
                    }
                    GHOST_ENTER => {
                        if n != 1 || !can_accept_raw {
                            return Err(invalid("unexpected Miu GhostEnter frame"));
                        }
                        reader.enter_ghost()?;
                        raw_tainted.store(true, Ordering::Relaxed);
                    }
                    SERVER_CAPS => {
                        let (flags, idle) = decode_server_caps(&body)
                            .ok_or_else(|| invalid("malformed Miu ServerCaps"))?;
                        peer_raw.store((flags & CAP_GHOST_RAW) != 0, Ordering::Release);
                        if idle > 0 {
                            peer_idle_secs.store(u64::from(idle), Ordering::Relaxed);
                        }
                    }
                    DATA => {
                        if n == 0 {
                            continue;
                        }
                        down_scan.feed(&body);
                        app_write.write_all(&body).await?;
                        down_bytes.fetch_add(n as u64, Ordering::Release);
                    }
                    END => {
                        if n != 0 {
                            return Err(invalid("bad Miu END frame"));
                        }
                        down_ended.store(true, Ordering::Release);
                        return app_write.shutdown().await;
                    }
                    _ => return Err(invalid("unexpected Miu frame")),
                }
            }
        };

        crate::relay::join_half_closed(half_close, upload, download).await?;
        // Half-close idle timeout also returns Ok, but leaves the peer's stream incomplete.
        if up_ended.load(Ordering::Acquire) && down_ended.load(Ordering::Acquire) {
            self.put_idle(lane);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn client_plain_v3_auth_open_and_lane_reuse() {
        let psk = "miu-v3-client-unit-test-psk";
        let cred = UserCred::derive(psk).unwrap();
        let (wire_cli, mut wire_srv) = duplex(16384);

        let srv = tokio::spawn(async move {
            let mut hdr = [0u8; AUTH_HEAD];
            wire_srv.read_exact(&mut hdr).await.unwrap();
            let ((), flags, pad_len) = verify_client_hello_adaptive(
                |uid| (uid == &cred.uid).then_some((cred.user_key, ())),
                None,
                &hdr,
            )
            .unwrap();
            assert_eq!(flags, 0);
            let mut pad = vec![0u8; pad_len];
            wire_srv.read_exact(&mut pad).await.unwrap();

            for i in 0..2u8 {
                let mut payload = Vec::new();
                loop {
                    let kind = wire_srv.read_u8().await.unwrap();
                    let n = usize::from(wire_srv.read_u16().await.unwrap());
                    let mut body = vec![0u8; n];
                    wire_srv.read_exact(&mut body).await.unwrap();
                    match kind {
                        PAD => {}
                        OPEN => assert_eq!(body, &[1, 127, 0, 0, 1, 0, 80]),
                        DATA => payload.extend_from_slice(&body),
                        END => break,
                        other => panic!("unexpected frame {other}"),
                    }
                }
                assert_eq!(payload, format!("req-{i}").as_bytes());
                let mut reply = Vec::new();
                if i == 0 {
                    frame(&mut reply, SERVER_CAPS, &encode_server_caps(0, 30));
                }
                frame(&mut reply, DATA, format!("resp-{i}").as_bytes());
                frame(&mut reply, END, &[]);
                wire_srv.write_all(&reply).await.unwrap();
                wire_srv.flush().await.unwrap();
            }
        });

        let pool = Pool::default();
        let mut first_wire = Some(Box::new(wire_cli) as BoxStream);
        for i in 0..2u8 {
            let (mut app, client) = duplex(4096);
            let w = first_wire.take();
            let relay_fut = pool.relay(
                Metered::hop(client),
                async move { w.ok_or_else(|| io::Error::other("should have reused warm lane")) },
                vec![1, 127, 0, 0, 1, 0, 80],
                psk,
                None,
                false,
            );
            let app_fut = async move {
                app.write_all(format!("req-{i}").as_bytes()).await.unwrap();
                app.shutdown().await.unwrap();
                let mut got = Vec::new();
                app.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, format!("resp-{i}").as_bytes());
            };
            let (r, ()) = tokio::join!(relay_fut, app_fut);
            r.unwrap();
        }
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn stale_warm_lane_transparently_replays_on_fresh_wire() {
        let psk = "miu-v3-client-replay-test-psk";
        let cred = UserCred::derive(psk).unwrap();
        let (wire1_cli, mut wire1_srv) = duplex(16384);
        let (wire2_cli, mut wire2_srv) = duplex(16384);

        let srv1 = tokio::spawn(async move {
            let mut hdr = [0u8; AUTH_HEAD];
            wire1_srv.read_exact(&mut hdr).await.unwrap();
            let ((), _, pad_len) = verify_client_hello_adaptive(
                |uid| (uid == &cred.uid).then_some((cred.user_key, ())),
                None,
                &hdr,
            )
            .unwrap();
            let mut pad = vec![0u8; pad_len];
            wire1_srv.read_exact(&mut pad).await.unwrap();
            // Handle stream 1 cleanly, then immediately close the lane so stream 2 hits EOF.
            loop {
                let kind = wire1_srv.read_u8().await.unwrap();
                let n = usize::from(wire1_srv.read_u16().await.unwrap());
                let mut body = vec![0u8; n];
                wire1_srv.read_exact(&mut body).await.unwrap();
                if kind == END {
                    break;
                }
            }
            let mut reply = Vec::new();
            frame(&mut reply, DATA, b"ok-1");
            frame(&mut reply, END, &[]);
            wire1_srv.write_all(&reply).await.unwrap();
            wire1_srv.flush().await.unwrap();
            drop(wire1_srv);
        });

        let srv2 = tokio::spawn(async move {
            let mut hdr = [0u8; AUTH_HEAD];
            wire2_srv.read_exact(&mut hdr).await.unwrap();
            let ((), _, pad_len) = verify_client_hello_adaptive(
                |uid| (uid == &cred.uid).then_some((cred.user_key, ())),
                None,
                &hdr,
            )
            .unwrap();
            let mut pad = vec![0u8; pad_len];
            wire2_srv.read_exact(&mut pad).await.unwrap();
            let mut payload = Vec::new();
            loop {
                let kind = wire2_srv.read_u8().await.unwrap();
                let n = usize::from(wire2_srv.read_u16().await.unwrap());
                let mut body = vec![0u8; n];
                wire2_srv.read_exact(&mut body).await.unwrap();
                if kind == DATA {
                    payload.extend_from_slice(&body);
                } else if kind == END {
                    break;
                }
            }
            assert_eq!(payload, b"retry-me");
            let mut reply = Vec::new();
            frame(&mut reply, DATA, b"ok-2");
            frame(&mut reply, END, &[]);
            wire2_srv.write_all(&reply).await.unwrap();
            wire2_srv.flush().await.unwrap();
        });

        let pool = Pool::default();
        // Stream 1 warms the pool.
        {
            let (mut app, client) = duplex(4096);
            let relay_fut = pool.relay(
                Metered::hop(client),
                async move { Ok(Box::new(wire1_cli) as BoxStream) },
                vec![1, 127, 0, 0, 1, 0, 80],
                psk,
                None,
                false,
            );
            let app_fut = async move {
                app.write_all(b"first").await.unwrap();
                app.shutdown().await.unwrap();
                let mut got = Vec::new();
                app.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"ok-1");
            };
            let (r, ()) = tokio::join!(relay_fut, app_fut);
            r.unwrap();
        }
        srv1.await.unwrap();

        // Stream 2 picks dead warm lane 1, gets EOF before downlink, and replays on fresh wire 2.
        {
            let (mut app, client) = duplex(4096);
            let relay_fut = pool.relay(
                Metered::hop(client),
                async move { Ok(Box::new(wire2_cli) as BoxStream) },
                vec![1, 127, 0, 0, 1, 0, 80],
                psk,
                None,
                false,
            );
            let app_fut = async move {
                app.write_all(b"retry-me").await.unwrap();
                app.shutdown().await.unwrap();
                let mut got = Vec::new();
                app.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"ok-2");
            };
            let (r, ()) = tokio::join!(relay_fut, app_fut);
            r.unwrap();
        }
        srv2.await.unwrap();
    }
}

#[cfg(test)]
mod miu_regressions {
    use super::*;
    use tokio::io::{duplex, DuplexStream};

    const PSK: &str = "miu-v3-client-unit-test-psk";
    const ADDRESS: [u8; 7] = [1, 127, 0, 0, 1, 0, 80];

    #[tokio::test]
    async fn miu_key_update_roundtrip_after_handshake() {
        // Exercise the actual rustls and browser handoffs, including old/new
        // write-key sequencing. An unanswered request fails the peer's read.
        for profile in ["none", "chrome"] {
            let (pem, _, config) = crate::chrome_tls::tests::server(|_| {});
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let mut tls =
                crate::transport::Tls::with_trust("localhost".into(), &[pem], &[], None, false)
                    .unwrap();
            tls.set_profile(Some(profile)).unwrap();
            let (c, s) = duplex(65536);
            let (parts, server) = tokio::join!(
                crate::record_tls::connect_miu(&tls, Box::new(c)),
                acceptor.accept(s)
            );
            let mut server = server.unwrap();
            let mut lane = Lane::from_tls(parts.unwrap(), PSK).unwrap();
            for round in 1..=2 {
                server.get_mut().1.refresh_traffic_keys().unwrap();
                server.write_all(&[round]).await.unwrap();
                server.flush().await.unwrap();
                let mut byte = [0];
                lane.reader.read_outer_exact(&mut byte).await.unwrap();
                assert_eq!(byte, [round]);
                lane.writer.send_outer_records(&byte).await.unwrap();
                assert_eq!(server.read_u8().await.unwrap(), round, "{profile}");
                // The response resets the write sequence before the application record.
                let ClientWriterInner::Tls13 { tx, .. } = &lane.writer.inner else {
                    panic!("expected TLS writer");
                };
                assert_eq!(tx.seq(), 1, "{profile} round {round}");
            }
        }
    }

    #[tokio::test]
    async fn miu_key_update_after_ticket_in_outer_and_ghost_records() {
        // A ticket followed by KeyUpdate(0). Split at every byte, including
        // inside the second header, and also send both in one record.
        let messages = [
            4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 7, 0, 0, 1, 42, 0, 0, 24, 0, 0, 1, 0,
        ];
        let cipher = |i| Tls13Cipher::from_secret(Tls13Suite::Aes128GcmSha256, vec![i; 32]);
        for ghost in [false, true] {
            for split in 0..messages.len() {
                let (io, mut peer) = duplex(1024);
                let parts = MiuTlsParts {
                    io: Box::new(io),
                    tx: cipher(1),
                    rx: cipher(2),
                    ekm: [0; 32],
                    alpn_h2: false,
                    initial_plain: Vec::new(),
                };
                let mut lane = Lane::from_tls(parts, PSK).unwrap();
                let mut tx = cipher(2);
                let mut wire = Vec::new();
                for chunk in [&messages[..split], &messages[split..]] {
                    if !chunk.is_empty() {
                        tx.seal_into(0x16, chunk, &mut wire).unwrap();
                    }
                }
                tx.update_traffic_secret().unwrap();
                tx.seal_into(0x17, b"ok", &mut wire).unwrap();
                peer.write_all(&wire).await.unwrap();
                if ghost {
                    lane.reader.enter_ghost().unwrap();
                    assert!(matches!(
                        lane.reader.next_ghost_step().await.unwrap(),
                        GhostStep::ExitedToOuter
                    ));
                }
                let mut reply = [0; 2];
                lane.reader.read_outer_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"ok");
                lane.writer.send_outer_records(b"ok").await.unwrap();
                let mut response = [0; 5 + RECORD_OVERHEAD + 2];
                peer.read_exact(&mut response).await.unwrap();
                let (header, body) = response.split_at_mut(5);
                let mut rx = cipher(1);
                assert_eq!(
                    rx.open_in_place(header.try_into().unwrap(), body).unwrap(),
                    (0x17, 2)
                );
                assert_eq!(&body[..2], b"ok");
            }
        }
    }

    fn established(io: BoxStream) -> Box<Lane> {
        let mut lane = Lane::from_plain(io, PSK).unwrap();
        lane.writer.prefix.clear();
        // Simulate a previous stream having sent its opening flight.
        lane.writer.wrote_outer = true;
        Box::new(lane)
    }

    #[tokio::test(start_paused = true)]
    async fn idle_reader_releases_short_peer_ttl_and_lifetime_without_checkout() {
        let pool = Pool::default();
        for (peer_limit, life) in [(4, 120), (30, 4)] {
            let (wire, mut peer) = duplex(64);
            let mut lane = established(Box::new(wire));
            lane.peer_idle_secs.store(peer_limit, Ordering::Relaxed);
            lane.max_life = Duration::from_secs(life);
            pool.put_idle(lane);
            let mut byte = [0];
            assert!(timeout(Duration::from_secs(3), peer.read(&mut byte))
                .await
                .is_err());
            assert_eq!(
                timeout(Duration::from_millis(1100), peer.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            assert!(pool.reserve_idle().is_none());
        }
    }

    #[tokio::test]
    async fn network_change_discards_idle_and_checked_out_lanes() {
        let cfg = crate::config::Config::parse(
            br#"{"proxies":[{"name":"m","type":"miu","server":"127.0.0.1","port":443,
            "psk":"miu-v3-client-unit-test-psk"}],"rules":["MATCH,m"]}"#,
        )
        .unwrap();
        let pool = &cfg.proxies[0].miu_pool;
        let (a, _a_peer) = duplex(256);
        let (b, _b_peer) = duplex(256);
        let (c, _c_peer) = duplex(256);
        pool.put_idle(established(Box::new(a)));
        let active = pool.take_idle(pool.reserve_idle().unwrap()).await.unwrap();
        pool.put_idle(established(Box::new(b)));
        let reserved = pool.reserve_idle().unwrap();
        pool.put_idle(established(Box::new(c)));

        {
            let _guard = crate::CONNECTION_TEST
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            crate::dns::network_changed(&cfg);
        }
        assert!(pool.reserve_idle().is_none(), "idle lane survived handover");
        assert!(
            pool.take_idle(reserved).await.is_none(),
            "reserved lane survived handover"
        );
        pool.put_idle(active);
        assert!(
            pool.reserve_idle().is_none(),
            "old stream returned to the new network"
        );
    }

    #[tokio::test]
    async fn idle_reader_discards_fin_before_checkout() {
        let pool = Pool::default();
        let (wire, mut peer) = duplex(64);
        pool.put_idle(established(Box::new(wire)));
        let idle = pool.reserve_idle().unwrap();
        peer.shutdown().await.unwrap();
        assert!(pool.take_idle(idle).await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn warm_lane_expiring_during_opening_read_is_not_used() {
        let pool = Pool::default();
        let (wire, mut peer) = duplex(4096);
        let mut lane = established(Box::new(wire));
        lane.max_life = FIRST_PAYLOAD_WAIT / 2;
        pool.put_idle(lane);
        let (client, _app) = duplex(64);
        let err = timeout(
            Duration::from_secs(1),
            pool.relay(
                Metered::hop(client),
                async { Err(io::ErrorKind::ConnectionRefused.into()) },
                ADDRESS.to_vec(),
                PSK,
                None,
                false,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn server_first_cold_dial_overlaps_opening_read() {
        let pool = Pool::default();
        let (client, _app) = duplex(64);
        let started = Instant::now();
        let dial = async {
            assert_eq!(Instant::now(), started);
            tokio::time::sleep(Duration::from_millis(50)).await;
            Err(io::ErrorKind::ConnectionRefused.into())
        };
        let err = pool
            .relay(
                Metered::hop(client),
                dial,
                ADDRESS.to_vec(),
                PSK,
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(started.elapsed(), Duration::from_millis(50));
    }

    #[tokio::test]
    async fn retry_if_first_write_fails_after_checkout_without_accepting_bytes() {
        let pool = Pool::default();
        // The read half remains healthy while the first write gets BrokenPipe.
        let (reader, _peer) = duplex(64);
        let (writer, closed) = duplex(64);
        drop(closed);
        pool.put_idle(established(Box::new(tokio::io::join(reader, writer))));
        let (mut app, client) = duplex(64);
        app.write_all(b"request").await.unwrap();
        let err = pool
            .relay(
                Metered::hop(client),
                async { Err(io::ErrorKind::ConnectionRefused.into()) },
                ADDRESS.to_vec(),
                PSK,
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::ConnectionRefused,
            "expected a fresh dial"
        );
    }

    #[tokio::test]
    async fn partial_open_write_never_retries() {
        let pool = Pool::default();
        let (wire, mut peer) = duplex(16);
        pool.put_idle(established(Box::new(wire)));
        let (mut app, client) = duplex(64);
        app.write_all(&[7; 64]).await.unwrap();
        let relay = pool.relay(
            Metered::hop(client),
            async { panic!("redial after partial write") },
            ADDRESS.to_vec(),
            PSK,
            None,
            false,
        );
        let interrupt = async move {
            let mut partial = [0; 16];
            peer.read_exact(&mut partial).await.unwrap();
            assert_eq!(&partial[13..], &[7; 3]); // OPEN (10B), DATA header (3B), application bytes.
            drop(peer);
        };
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(relay, interrupt)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn app_read_error_after_open_never_retries() {
        let _guard = crate::CONNECTION_TEST
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let pool = Pool::default();
        let (wire, _peer) = duplex(4096);
        pool.put_idle(established(Box::new(wire)));
        let reads = futures_util::stream::iter([Err::<bytes::Bytes, _>(io::Error::other(
            "app read failed",
        ))]);
        let client = tokio::io::join(tokio_util::io::StreamReader::new(reads), tokio::io::sink());
        let cfg = crate::config::Config::parse(b"rules: ['MATCH,DIRECT']").unwrap();
        let flow = crate::nat::Flow {
            src: "127.0.0.1:40002".parse().unwrap(),
            dst: "127.0.0.1:80".parse().unwrap(),
        };
        let (client, _stop) = Metered::new(
            client,
            flow,
            &cfg,
            crate::config::Target::Direct,
            "Tun",
            "app.test",
            b"request".to_vec(),
        );
        let err = pool
            .relay(
                client,
                async { panic!("redial after application error") },
                ADDRESS.to_vec(),
                PSK,
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "app read failed");
    }

    #[tokio::test]
    async fn selected_front_hop_cannot_take_a_node_level_lane() {
        let cfg = crate::config::Config::parse(
            br#"{"proxies":[{"name":"exit","type":"miu",
            "server":"127.0.0.1","port":443,"psk":"miu-v3-client-unit-test-psk",
            "dialer-proxy":"DIRECT"}],"rules":["MATCH,exit"]}"#,
        )
        .unwrap();
        let node = &cfg.proxies[0];
        let (wire, _peer) = duplex(4096);
        node.miu_pool.put_idle(established(Box::new(wire)));
        for chained in [false, true] {
            let s = crate::outbound::Session {
                node,
                dst: "127.0.0.1:80".parse().unwrap(),
                host: None,
                udp: None,
                chained,
                switch: None,
                plain_tcp_trojan: false,
                standard_trojan: false,
            };
            let (client, mut app) = duplex(64);
            app.write_all(b"request").await.unwrap();
            let err = timeout(
                Duration::from_secs(1),
                crate::outbound::relay(&s, Metered::hop(client), async {
                    Err(io::ErrorKind::ConnectionRefused.into())
                }),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        }
        let idle = node.miu_pool.reserve_idle().unwrap();
        assert!(node.miu_pool.take_idle(idle).await.is_some());
    }

    #[tokio::test]
    async fn ghost_enter_fits_near_record_boundary() {
        for n in 16377..=16382 {
            let (local, mut peer) = duplex(65536);
            let (_, io) = tokio::io::split(Box::new(local) as BoxStream);
            let mut writer = ClientWriter::new(
                ClientWriterInner::Plain(io),
                false,
                true,
                Vec::new(),
                MorphRng::new(),
            );
            let mut data = Vec::new();
            append_data(&mut data, &vec![1; n]);
            writer.write_frames_enter_ghost(&data).await.unwrap();
            drop(writer);
            let mut actual = Vec::new();
            peer.read_to_end(&mut actual).await.unwrap();
            frame(&mut data, GHOST_ENTER, &[0]);
            assert_eq!(actual, data, "payload length {n}");
        }
    }

    async fn receive_request(io: &mut DuplexStream) -> Vec<u8> {
        let mut request = Vec::new();
        loop {
            let kind = io.read_u8().await.unwrap();
            let mut body = vec![0; io.read_u16().await.unwrap() as usize];
            io.read_exact(&mut body).await.unwrap();
            match kind {
                OPEN | PAD => {}
                DATA => request.extend_from_slice(&body),
                END => return request,
                _ => panic!("unexpected frame {kind}"),
            }
        }
    }

    #[tokio::test]
    async fn no_duplicate_delivery_when_reply_is_lost() {
        let psk = PSK;
        let (old, mut established_peer) = duplex(16384);
        let pool = Pool::default();
        pool.put_idle(established(Box::new(old)));
        let (new, mut fresh) = duplex(16384);
        let (mut app, local) = duplex(1024);
        let request = b"increment by one";
        app.write_all(request).await.unwrap();
        app.shutdown().await.unwrap();
        let relay = pool.relay(
            Metered::hop(local),
            async move { Ok(Box::new(new) as BoxStream) },
            vec![1, 127, 0, 0, 1, 0, 80],
            psk,
            None,
            false,
        );
        let old_peer = async move {
            let first = receive_request(&mut established_peer).await;
            drop(established_peer); // Request committed, no reply received.
            first
        };
        let new_peer = async move {
            let mut hello = [0; AUTH_HEAD];
            if fresh.read_exact(&mut hello).await.is_err() {
                return Vec::new();
            }
            let cred = UserCred::derive(psk).unwrap();
            let (_, _, pad) =
                verify_client_hello_adaptive(|_| Some((cred.user_key, ())), None, &hello).unwrap();
            fresh.read_exact(&mut vec![0; pad]).await.unwrap();
            receive_request(&mut fresh).await
        };
        let (result, first, duplicate) = timeout(Duration::from_secs(3), async {
            tokio::join!(relay, old_peer, new_peer)
        })
        .await
        .unwrap();
        assert_eq!(first, request);
        assert!(duplicate.is_empty(), "second delivery: {duplicate:?}");
        assert!(result.is_err(), "unsure whether request was committed");
    }
}
