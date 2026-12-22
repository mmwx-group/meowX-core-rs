// Rust-only file: naiveproxy-go checks ssl_key_share.go through whole handshakes.

use ring::agreement;

use super::*;
use crate::internal::boringssl::crypto::bytestring::{CBB, CBS};
use crate::internal::boringssl::crypto::fipsmodule::mlkem;

fn generate(share: &mut dyn KeyShare) -> Vec<u8> {
    let mut out = CBB::default();
    assert!(out.init(0));
    assert_eq!(share.generate(&mut out), Ok(()));
    let public = out.data().to_vec();
    public
}

fn algorithm(id: u16) -> &'static agreement::Algorithm {
    match id {
        GROUP_P256 => &agreement::ECDH_P256,
        GROUP_P384 => &agreement::ECDH_P384,
        _ => &agreement::X25519,
    }
}

/// Generates a key with ring and agrees with `public` on a secret.
fn ring_agree(id: u16, public: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let private = ring_key(id);
    let own = private.compute_public_key().unwrap().as_ref().to_vec();
    let peer = agreement::UnparsedPublicKey::new(algorithm(id), public);
    (own, agreement::agree_ephemeral(private, &peer, |secret| secret.to_vec()).unwrap())
}

fn ring_key(id: u16) -> agreement::EphemeralPrivateKey {
    agreement::EphemeralPrivateKey::generate(algorithm(id), &ring::rand::SystemRandom::new()).unwrap()
}

#[test]
fn test_ecdhe_key_shares() {
    for id in [GROUP_X25519, GROUP_P256, GROUP_P384] {
        let mut share = create_key_share(id).unwrap();
        assert_eq!(share.group_id(), id);
        let public = generate(&mut *share);
        let (peer, want) = ring_agree(id, &public);
        let mut alert = 0;
        let secret = share.decap(&mut alert, &peer).unwrap();
        assert!(secret[..] == want, "group {id}");
        for bad in [&[][..], &peer[1..], &[0; 32], &[peer.clone(), vec![0]].concat(), &[4; 65], &[4; 97]] {
            assert_eq!(share.decap(&mut alert, bad).err(), Some(SSL_R_BAD_ECPOINT.into()), "group {id}");
            assert_eq!(alert, SSL_AD_ILLEGAL_PARAMETER);
        }

        let private = ring_key(id);
        let peer = private.compute_public_key().unwrap();
        let mut share = create_key_share(id).unwrap().into_ecdhe().unwrap();
        let mut out = CBB::default();
        assert!(out.init(0));
        let secret = share.encap(&mut out, &mut alert, peer.as_ref()).unwrap();
        let public = agreement::UnparsedPublicKey::new(algorithm(id), out.data().to_vec());
        let want = agreement::agree_ephemeral(private, &public, |secret| secret.to_vec()).unwrap();
        assert!(secret[..] == want, "group {id}");
    }
}

#[test]
fn test_x25519_mlkem768_key_share() {
    let mut share = create_key_share(GROUP_X25519_MLKEM768).unwrap();
    assert_eq!(share.group_id(), GROUP_X25519_MLKEM768);
    let public = generate(&mut *share);
    let (mlkem_public, x25519_public) = public.split_at(mlkem::PUBLIC_KEY_BYTES);
    let mut key = mlkem::PublicKey768::new();
    assert!(mlkem::parse_public_key768(&mut key, &mut CBS::new(mlkem_public)));
    let (mut ciphertext, mut mlkem_secret) = ([0; mlkem::CIPHERTEXT_BYTES], [0; mlkem::SHARED_SECRET_BYTES]);
    mlkem::encap768(&mut ciphertext, &mut mlkem_secret, &key);
    let (peer, x25519_secret) = ring_agree(GROUP_X25519, x25519_public);
    let message = [&ciphertext[..], &peer].concat();
    let mut alert = 0;
    let secret = share.decap(&mut alert, &message).unwrap();
    assert!(secret[..] == [&mlkem_secret[..], &x25519_secret].concat());
    for bad in [&message[1..], &[&ciphertext[..], &[0; 32]].concat()] {
        assert_eq!(share.decap(&mut alert, bad).err(), Some(SSL_R_BAD_ECPOINT.into()));
        assert_eq!(alert, SSL_AD_ILLEGAL_PARAMETER);
    }
    assert!(share.into_ecdhe().is_none());
}

#[test]
fn test_create_key_share_groups() {
    for id in [GROUP_P256, GROUP_P384, GROUP_P521, GROUP_X25519, GROUP_X25519_MLKEM768] {
        assert!(create_key_share(id).is_some_and(|share| share.group_id() == id) && is_known_group_id(id));
    }
    assert!(create_key_share(GROUP_MLKEM1024).is_none() && is_known_group_id(GROUP_MLKEM1024));
    assert!(create_key_share(0).is_none() && !is_known_group_id(0));
    for group in &NAMED_GROUPS {
        assert_eq!(nid_to_group_id(group.nid), group.nid.map(|_| group.group_id));
    }
}
