use crate::bad;
use blake2::{Blake2s256, Digest};
use hmac::{Mac, SimpleHmac};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::io;
use x25519_dalek::{PublicKey, StaticSecret};
type Key = [u8; 32];
fn hash(parts: &[&[u8]]) -> Key {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p)
    }
    h.finalize().into()
}
fn mac(key: &Key, parts: &[&[u8]]) -> Key {
    let mut m = SimpleHmac::<Blake2s256>::new_from_slice(key).expect("HMAC accepts a 32-byte key");
    for p in parts {
        m.update(p)
    }
    m.finalize().into_bytes().into()
}
fn kdf(chain: &Key, input: &[u8]) -> (Key, Key) {
    let temp = mac(chain, &[input]);
    let a = mac(&temp, &[&[1]]);
    (a, mac(&temp, &[&a, &[2]]))
}
pub fn secret() -> io::Result<StaticSecret> {
    let mut k = [0; 32];
    SystemRandom::new()
        .fill(&mut k)
        .map_err(|_| bad("randomness unavailable"))?;
    Ok(StaticSecret::from(k))
}
fn dh(chain: &mut Key, secret: &StaticSecret, peer: PublicKey) -> io::Result<Key> {
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(bad("invalid control peer key"));
    }
    let (next, key) = kdf(chain, shared.as_bytes());
    *chain = next;
    Ok(key)
}
pub struct Cipher {
    key: aead::LessSafeKey,
    seq: u64,
}
impl Cipher {
    fn new(key: Key) -> io::Result<Self> {
        Ok(Self {
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key)
                    .map_err(|_| bad("invalid Noise key"))?,
            ),
            seq: 0,
        })
    }
    fn nonce(&mut self) -> io::Result<aead::Nonce> {
        let mut n = [0; 12];
        n[4..].copy_from_slice(&self.seq.to_be_bytes());
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(bad("Noise sequence exhausted"))?;
        Ok(aead::Nonce::assume_unique_for_key(n))
    }
    pub fn seal(&mut self, b: &mut Vec<u8>, aad: &[u8]) -> io::Result<()> {
        let n = self.nonce()?;
        self.key
            .seal_in_place_append_tag(n, aead::Aad::from(aad), b)
            .map_err(|_| bad("Noise encryption failed"))
    }
    pub fn open(&mut self, b: &mut Vec<u8>, aad: &[u8]) -> io::Result<()> {
        let n = self.nonce()?;
        let size = self
            .key
            .open_in_place(n, aead::Aad::from(aad), b)
            .map_err(|_| bad("Noise authentication failed"))?
            .len();
        b.truncate(size);
        Ok(())
    }
}
pub struct Handshake {
    h: Key,
    chain: Key,
    ephemeral: StaticSecret,
}
impl Handshake {
    pub fn start(machine: &StaticSecret, peer: PublicKey) -> io::Result<(Self, Vec<u8>)> {
        let h0 = hash(&[b"Noise_IK_25519_ChaChaPoly_BLAKE2s"]);
        let prologue = format!("Tailscale Control Protocol v{}", crate::CAPABILITY_VERSION);
        let mut h = hash(&[&h0, prologue.as_bytes()]);
        let mut chain = h0;
        h = hash(&[&h, peer.as_bytes()]);
        let ephemeral = secret()?;
        let public = PublicKey::from(&ephemeral);
        let mut msg = crate::CAPABILITY_VERSION.to_be_bytes().to_vec();
        msg.extend([1, 0, 96]);
        msg.extend_from_slice(public.as_bytes());
        h = hash(&[&h, public.as_bytes()]);
        for (key, mut plaintext) in [
            (&ephemeral, PublicKey::from(machine).as_bytes().to_vec()),
            (machine, vec![]),
        ] {
            let k = dh(&mut chain, key, peer)?;
            Cipher::new(k)?.seal(&mut plaintext, &h)?;
            h = hash(&[&h, &plaintext]);
            msg.extend_from_slice(&plaintext);
        }
        Ok((
            Self {
                h,
                chain,
                ephemeral,
            },
            msg,
        ))
    }
    pub fn finish(
        mut self,
        machine: &StaticSecret,
        reply: &[u8; 51],
    ) -> io::Result<(Cipher, Cipher)> {
        if reply[..3] != [2, 0, 48] {
            return Err(bad("invalid Noise handshake response"));
        }
        let peer = PublicKey::from(<[u8; 32]>::try_from(&reply[3..35]).unwrap());
        self.h = hash(&[&self.h, peer.as_bytes()]);
        dh(&mut self.chain, &self.ephemeral, peer)?;
        let k = dh(&mut self.chain, machine, peer)?;
        let mut tag = reply[35..].to_vec();
        Cipher::new(k)?.open(&mut tag, &self.h)?;
        let (tx, rx) = kdf(&self.chain, &[]);
        Ok((Cipher::new(tx)?, Cipher::new(rx)?))
    }
}
