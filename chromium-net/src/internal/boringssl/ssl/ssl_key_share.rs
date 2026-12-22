// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Rust translation of ssl/ssl_key_share.cc in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).

use super::*;
use crate::internal::boringssl::crypto::bytestring::CBB;
use crate::internal::boringssl::crypto::curve25519;
use crate::internal::boringssl::crypto::ec;
use crate::internal::boringssl::crypto::fipsmodule::mlkem;
use crate::internal::boringssl::crypto::internal::openssl_cleanse;

pub const GROUP_P256: u16 = 23;
pub const GROUP_P384: u16 = 24;
pub const GROUP_P521: u16 = 25;
pub const GROUP_X25519: u16 = 29;
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
/// Recognized by the group filter, not offered by this client.
pub(super) const GROUP_MLKEM1024: u16 = 0x0202;

pub(super) trait KeyShare {
    fn group_id(&self) -> u16;
    fn generate(&mut self, out: &mut CBB) -> Result<(), Error>;
    fn decap(&mut self, out_alert: &mut u8, ciphertext: &[u8]) -> Result<SecretBytes, Error>;

    /// Go's type assertion to `ecdheKeyShare`.
    fn into_ecdhe(self: Box<Self>) -> Option<Box<dyn EcdheKeyShare>> {
        None
    }
}

/// TLS 1.2 ECDHE requires Encap in the client role, while TLS 1.3 only
/// needs Generate and Decap.
pub(super) trait EcdheKeyShare: KeyShare {
    fn encap(&mut self, out: &mut CBB, out_alert: &mut u8, peer: &[u8]) -> Result<SecretBytes, Error>;
}

pub(super) struct EcKeyShare {
    pub(super) key: Option<ec::EcdhPrivateKey>,
    pub(super) curve: &'static ec::Group,
    pub(super) id: u16,
}

impl KeyShare for EcKeyShare {
    fn group_id(&self) -> u16 {
        self.id
    }

    fn generate(&mut self, out: &mut CBB) -> Result<(), Error> {
        let key = self.key.insert(ec::EcdhPrivateKey::generate(self.curve));
        if !out.add_bytes(&key.public_key_bytes()) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }

    fn decap(&mut self, out_alert: &mut u8, ciphertext: &[u8]) -> Result<SecretBytes, Error> {
        *out_alert = SSL_AD_INTERNAL_ERROR;
        let Some(key) = &self.key else {
            return Err(ERR_R_INTERNAL_ERROR.into());
        };
        if ciphertext.first() != Some(&ec::POINT_CONVERSION_UNCOMPRESSED) {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(SSL_R_BAD_ECPOINT.into());
        }
        // The multiplication itself cannot fail for a point that is on the curve.
        let Some(secret) = key.ecdh(ciphertext) else {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(SSL_R_BAD_ECPOINT.into());
        };
        Ok(secret.into())
    }

    fn into_ecdhe(self: Box<Self>) -> Option<Box<dyn EcdheKeyShare>> {
        Some(self)
    }
}

impl EcdheKeyShare for EcKeyShare {
    fn encap(&mut self, out: &mut CBB, out_alert: &mut u8, peer: &[u8]) -> Result<SecretBytes, Error> {
        *out_alert = SSL_AD_INTERNAL_ERROR;
        self.generate(out)?;
        self.decap(out_alert, peer)
    }
}

/// Freshly generated keys are written into their final place on the heap, where `drop` cleanses
/// them.
#[derive(Default)]
pub(super) struct X25519KeyShare {
    pub(super) private: [u8; curve25519::PRIVATE_KEY_LEN],
}

impl KeyShare for X25519KeyShare {
    fn group_id(&self) -> u16 {
        GROUP_X25519
    }

    fn generate(&mut self, out: &mut CBB) -> Result<(), Error> {
        let mut public = [0; curve25519::PUBLIC_VALUE_LEN];
        curve25519::key_pair(&mut public, &mut self.private);
        if !out.add_bytes(&public) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }

    fn decap(&mut self, out_alert: &mut u8, ciphertext: &[u8]) -> Result<SecretBytes, Error> {
        *out_alert = SSL_AD_INTERNAL_ERROR;
        let mut secret = SecretBytes::from(vec![0; curve25519::SHARED_KEY_LEN]);
        if !x25519(&mut secret, &self.private, ciphertext) {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(SSL_R_BAD_ECPOINT.into());
        }
        Ok(secret)
    }

    fn into_ecdhe(self: Box<Self>) -> Option<Box<dyn EcdheKeyShare>> {
        Some(self)
    }
}

impl EcdheKeyShare for X25519KeyShare {
    fn encap(&mut self, out: &mut CBB, out_alert: &mut u8, peer: &[u8]) -> Result<SecretBytes, Error> {
        *out_alert = SSL_AD_INTERNAL_ERROR;
        self.generate(out)?;
        self.decap(out_alert, peer)
    }
}

impl Drop for X25519KeyShare {
    fn drop(&mut self) {
        openssl_cleanse(&mut self.private);
    }
}

/// curve25519.X25519 on slices. Fails if `peer` has the wrong length.
fn x25519(out: &mut [u8], private: &[u8; curve25519::PRIVATE_KEY_LEN], peer: &[u8]) -> bool {
    let (Ok(out), Ok(peer)) = (out.try_into(), peer.try_into()) else {
        return false;
    };
    curve25519::x25519(out, private, peer)
}

pub(super) struct X25519Mlkem768KeyShare {
    pub(super) x25519_private: [u8; curve25519::PRIVATE_KEY_LEN],
    pub(super) mlkem_private: mlkem::PrivateKey768,
}

impl KeyShare for X25519Mlkem768KeyShare {
    fn group_id(&self) -> u16 {
        GROUP_X25519_MLKEM768
    }

    fn generate(&mut self, out: &mut CBB) -> Result<(), Error> {
        let mut mlkem_public = [0; mlkem::PUBLIC_KEY_BYTES];
        mlkem::generate_key768(&mut mlkem_public, &mut self.mlkem_private);
        let mut x25519_public = [0; curve25519::PUBLIC_VALUE_LEN];
        curve25519::key_pair(&mut x25519_public, &mut self.x25519_private);
        if !out.add_bytes(&mlkem_public) || !out.add_bytes(&x25519_public) {
            return Err(ERR_R_INTERNAL_ERROR.into());
        }
        Ok(())
    }

    fn decap(&mut self, out_alert: &mut u8, ciphertext: &[u8]) -> Result<SecretBytes, Error> {
        *out_alert = SSL_AD_INTERNAL_ERROR;
        let mut secret = SecretBytes::from(vec![0; mlkem::SHARED_SECRET_BYTES + curve25519::SHARED_KEY_LEN]);
        let (mlkem_secret, x25519_secret) = secret.split_at_mut(mlkem::SHARED_SECRET_BYTES);
        let mlkem_secret = mlkem_secret.try_into().expect("wrong length");
        if ciphertext.len() != mlkem::CIPHERTEXT_BYTES + curve25519::PUBLIC_VALUE_LEN
            || !mlkem::decap768(mlkem_secret, &ciphertext[..mlkem::CIPHERTEXT_BYTES], &self.mlkem_private)
            || !x25519(x25519_secret, &self.x25519_private, &ciphertext[mlkem::CIPHERTEXT_BYTES..])
        {
            *out_alert = SSL_AD_ILLEGAL_PARAMETER;
            return Err(SSL_R_BAD_ECPOINT.into());
        }
        Ok(secret)
    }
}

impl Drop for X25519Mlkem768KeyShare {
    fn drop(&mut self) {
        openssl_cleanse(&mut self.x25519_private);
    }
}

pub(super) struct NamedGroup {
    pub(super) nid: Option<&'static ec::Group>,
    pub(super) group_id: u16,
}

/// EVP's EC public key identifies named curves by `&ec::Group` instead of a
/// numeric NID. Only these kNamedGroups entries are EC certificate curves.
pub(super) static NAMED_GROUPS: [NamedGroup; 6] = [
    NamedGroup { nid: Some(&ec::P256), group_id: GROUP_P256 },
    NamedGroup { nid: Some(&ec::P384), group_id: GROUP_P384 },
    NamedGroup { nid: Some(&ec::P521), group_id: GROUP_P521 },
    // Only the named curves can occur as an EC certificate's group.
    NamedGroup { nid: None, group_id: GROUP_X25519 },
    NamedGroup { nid: None, group_id: GROUP_X25519_MLKEM768 },
    NamedGroup { nid: None, group_id: GROUP_MLKEM1024 },
];

pub fn default_supported_group_ids() -> Vec<u16> {
    vec![GROUP_X25519_MLKEM768, GROUP_X25519, GROUP_P256, GROUP_P384]
}

pub(super) fn create_key_share(id: u16) -> Option<Box<dyn KeyShare>> {
    match id {
        GROUP_P256 => Some(Box::new(EcKeyShare { id, curve: &ec::P256, key: None })),
        GROUP_P384 => Some(Box::new(EcKeyShare { id, curve: &ec::P384, key: None })),
        GROUP_P521 => Some(Box::new(EcKeyShare { id, curve: &ec::P521, key: None })),
        GROUP_X25519 => Some(Box::new(X25519KeyShare::default())),
        GROUP_X25519_MLKEM768 => Some(Box::new(X25519Mlkem768KeyShare {
            x25519_private: Default::default(),
            mlkem_private: mlkem::PrivateKey768::new(),
        })),
        _ => None,
    }
}

pub(super) fn nid_to_group_id(nid: Option<&'static ec::Group>) -> Option<u16> {
    let nid = nid?;
    NAMED_GROUPS.iter().find(|group| group.nid == Some(nid)).map(|group| group.group_id)
}

pub(super) fn is_known_group_id(id: u16) -> bool {
    NAMED_GROUPS.iter().any(|group| group.group_id == id)
}
