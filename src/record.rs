use crate::config::invalid;
use ring::aead;
use std::io;
pub(crate) struct Cipher {
    key: aead::LessSafeKey,
    counter: u64,
}
impl Cipher {
    pub fn new(alg: &'static aead::Algorithm, bytes: &[u8]) -> io::Result<Self> {
        let key = aead::UnboundKey::new(alg, bytes).map_err(|_| invalid("invalid AEAD key"))?;
        Ok(Self {
            key: aead::LessSafeKey::new(key),
            counter: 0,
        })
    }
    fn nonce(&mut self) -> io::Result<aead::Nonce> {
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| invalid("AEAD nonce overflow"))?;
        Ok(aead::Nonce::assume_unique_for_key(bytes))
    }
    pub fn seal(&mut self, plain: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
        self.seal_with(plain, &[], dst)
    }
    pub fn seal_with(&mut self, plain: &[u8], aad: &[u8], dst: &mut Vec<u8>) -> io::Result<()> {
        let off = dst.len();
        dst.extend_from_slice(plain);
        let nonce = self.nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(aad), &mut dst[off..])
            .map_err(|_| invalid("AEAD seal failed"))?;
        dst.extend_from_slice(tag.as_ref());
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
        self.key
            .open_in_place(nonce, aead::Aad::from(aad), wire)
            .map(|p| &*p)
            .map_err(|_| invalid("AEAD record authentication failed"))
    }
}
