use std::sync::atomic::{AtomicBool, Ordering};

// Incrementally locate TLS records without making an application wait for a full
// record. Only the server-to-client direction can confirm negotiated TLS 1.3.
#[derive(Default)]
pub struct Records {
    header: [u8; 5],
    header_used: usize,
    left: usize,
    hello: Vec<u8>,
    disabled: bool,
}

pub fn ciphertext_len(header: &[u8]) -> Option<usize> {
    if header.len() < 5 || header[..3] != [23, 3, 3] {
        return None;
    }
    let size = u16::from_be_bytes([header[3], header[4]]) as usize;
    (17..=16640).contains(&size).then_some(5 + size)
}

impl Records {
    pub fn is_non_tls(&self) -> bool {
        self.disabled
    }

    // Return the offset immediately after the first complete TLS 1.3
    // application-data record. Its header or content may span several calls.
    pub fn observe(&mut self, bytes: &[u8], server: bool, tls13: &AtomicBool) -> Option<usize> {
        let mut pos = 0;
        while !self.disabled && pos < bytes.len() {
            if self.header_used < 5 {
                let n = (5 - self.header_used).min(bytes.len() - pos);
                self.header[self.header_used..self.header_used + n]
                    .copy_from_slice(&bytes[pos..pos + n]);
                self.header_used += n;
                pos += n;
                if self.header_used < 5 {
                    break;
                }
                self.left = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                if !(20..=23).contains(&self.header[0])
                    || self.header[1] != 3
                    || self.header[2] > 3
                    || self.left > 18432
                {
                    self.disabled = true;
                    return None;
                }
            }
            let n = self.left.min(bytes.len() - pos);
            if server && self.header[0] == 22 && !tls13.load(Ordering::Relaxed) {
                self.hello.extend_from_slice(&bytes[pos..pos + n]);
            }
            self.left -= n;
            pos += n;
            if self.left == 0 {
                self.header_used = 0;
                if !self.hello.is_empty() {
                    if server_hello_13(&self.hello) {
                        tls13.store(true, Ordering::Relaxed)
                    }
                    self.hello.clear();
                }
                if tls13.load(Ordering::Relaxed) && ciphertext_len(&self.header).is_some() {
                    return Some(pos);
                }
            }
        }
        None
    }
}

fn server_hello_13(b: &[u8]) -> bool {
    // handshake header, legacy_version, server_random, session_id length
    if b.len() < 44 || b[0] != 2 || b[4..6] != [3, 3] {
        return false;
    }
    let end = 4 + u32::from_be_bytes([0, b[1], b[2], b[3]]) as usize;
    if end < 39 || end > b.len() {
        return false;
    }
    let Some(rest) = b[39..end].get(b[38] as usize..) else {
        return false;
    };
    if b[38] > 32
        || rest.len() < 5
        || rest[0] != 0x13
        || !(1..=5).contains(&rest[1])
        || rest[2] != 0
    {
        return false;
    }
    let total = u16::from_be_bytes([rest[3], rest[4]]) as usize;
    if total != rest.len() - 5 {
        return false;
    }
    let mut ext = &rest[5..];
    while ext.len() >= 4 {
        let size = u16::from_be_bytes([ext[2], ext[3]]) as usize;
        if ext.len() < 4 + size {
            return false;
        }
        if ext[..2] == [0, 43] {
            return ext[4..4 + size] == [3, 4];
        }
        ext = &ext[4 + size..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake_and_ciphertext(selected_version: u8) -> Vec<u8> {
        let mut hello = vec![2, 0, 0, 46, 3, 3];
        hello.extend_from_slice(&[0x41; 32]);
        hello.extend_from_slice(&[0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, selected_version]);
        let mut records = vec![22, 3, 3, 0, hello.len() as u8];
        records.extend(hello);
        records.extend_from_slice(&[20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 32]);
        records.extend_from_slice(&[0xa5; 32]);
        records
    }

    #[test]
    fn detects_complete_application_record_at_every_tcp_split() {
        let bytes = handshake_and_ciphertext(4);
        for split in 1..bytes.len() {
            let mut scan = Records::default();
            let tls13 = AtomicBool::new(false);
            assert_eq!(scan.observe(&bytes[..split], true, &tls13), None);
            assert_eq!(
                scan.observe(&bytes[split..], true, &tls13),
                Some(bytes.len() - split)
            );
            assert!(tls13.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn requires_a_tls13_server_hello_before_enabling_raw_upload() {
        for (version, server) in [(3, true), (4, false)] {
            let mut scan = Records::default();
            let tls13 = AtomicBool::new(false);
            assert_eq!(
                scan.observe(&handshake_and_ciphertext(version), server, &tls13),
                None
            );
            assert!(!tls13.load(Ordering::Relaxed));
        }
    }
}
