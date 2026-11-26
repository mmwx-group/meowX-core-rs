use crate::config::invalid;
use ring::aead;
use std::io;
enum Key {
    Standard(aead::LessSafeKey),
    Stream(boring::aead::AeadCtx),
}
pub(crate) struct Cipher {
    key: Key,
    counter: u64,
}
impl Cipher {
    pub fn new(alg: &'static aead::Algorithm, bytes: &[u8]) -> io::Result<Self> {
        let key = aead::UnboundKey::new(alg, bytes).map_err(|_| invalid("invalid AEAD key"))?;
        Ok(Self {
            key: Key::Standard(aead::LessSafeKey::new(key)),
            counter: 0,
        })
    }
    pub fn stream(alg: &'static aead::Algorithm, bytes: &[u8]) -> io::Result<Self> {
        let algorithm = if alg == &aead::AES_128_GCM {
            boring::aead::Algorithm::aes_128_gcm()
        } else if alg == &aead::AES_256_GCM {
            boring::aead::Algorithm::aes_256_gcm()
        } else if alg == &aead::CHACHA20_POLY1305 {
            boring::aead::Algorithm::chacha20_poly1305()
        } else {
            return Err(invalid("unsupported stream AEAD"));
        };
        let key = boring::aead::AeadCtx::new(&algorithm, bytes, 16)
            .map_err(|_| invalid("invalid stream AEAD key"))?;
        Ok(Self {
            key: Key::Stream(key),
            counter: 0,
        })
    }

    fn nonce(&mut self) -> io::Result<[u8; 12]> {
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| invalid("AEAD nonce overflow"))?;
        Ok(bytes)
    }
    pub fn seal(&mut self, plain: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
        self.seal_with(plain, &[], dst)
    }
    pub fn seal_with(&mut self, plain: &[u8], aad: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
        let off = dst.len();
        dst.extend_from_slice(plain);
        dst.resize(dst.len() + 16, 0);
        self.seal_record_part(&mut dst[off..], aad)
    }
    /// The last 16 bytes of the slice are reserved for the authentication tag.
    pub fn seal_record_part(&mut self, record: &mut [u8], aad: &[u8]) -> io::Result<()> {
        let (payload, tail) = record.split_at_mut(record.len() - 16);
        let nonce = self.nonce()?;
        match &mut self.key {
            Key::Standard(key) => {
                let tag = key
                    .seal_in_place_separate_tag(
                        aead::Nonce::assume_unique_for_key(nonce),
                        aead::Aad::from(aad),
                        payload,
                    )
                    .map_err(|_| invalid("AEAD seal failed"))?;
                tail.copy_from_slice(tag.as_ref());
            }
            Key::Stream(key) => {
                key.seal_in_place_mut(&nonce, payload, tail, aad)
                    .map_err(|_| invalid("AEAD seal failed"))?;
            }
        }
        Ok(())
    }
    pub fn record(&mut self, plain: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
        self.seal(&(plain.len() as u16).to_be_bytes(), dst)?;
        self.seal(plain, dst)
    }
    pub fn open<'a>(&mut self, wire: &'a mut [u8]) -> io::Result<&'a [u8]> {
        self.open_with(wire, &[])
    }
    pub fn open_with<'a>(&mut self, wire: &'a mut [u8], aad: &[u8]) -> io::Result<&'a [u8]> {
        let nonce = self.nonce()?;
        match &mut self.key {
            Key::Standard(key) => key
                .open_in_place(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(aad),
                    wire,
                )
                .map(|p| &*p)
                .map_err(|_| invalid("AEAD record authentication failed")),
            Key::Stream(key) => {
                let len = wire
                    .len()
                    .checked_sub(16)
                    .ok_or_else(|| invalid("short AEAD record"))?;
                let (data, tag) = wire.split_at_mut(len);
                key.open_in_place_mut(&nonce, data, tag, aad)
                    .map_err(|_| invalid("AEAD record authentication failed"))?;
                Ok(data)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bulk_and_standard_aead_match_across_nonces() {
        for alg in [
            &aead::AES_128_GCM,
            &aead::AES_256_GCM,
            &aead::CHACHA20_POLY1305,
        ] {
            let secret = vec![8; alg.key_len()];
            let mut old = Cipher::new(alg, &secret).unwrap();
            let mut new = Cipher::stream(alg, &secret).unwrap();
            let mut receiver = Cipher::stream(alg, &secret).unwrap();
            for n in [2, 0, 16383, 65535] {
                let plain = vec![43; n];
                let (mut a, mut b) = (Vec::new(), Vec::new());
                old.seal_with(&plain, b"test", &mut a).unwrap();
                new.seal_with(&plain, b"test", &mut b).unwrap();
                assert_eq!(a, b);
                assert_eq!(receiver.open_with(&mut a, b"test").unwrap(), &plain);
            }
            let mut bad = Vec::new();
            old.seal(&[42], &mut bad).unwrap();
            bad[0] ^= 1;
            assert!(receiver.open(&mut bad).is_err());
        }
    }
}
