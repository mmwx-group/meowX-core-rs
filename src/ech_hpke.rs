//! Bridge RustCrypto HPKE to rustls' ECH suite interface. Key material stays in
//! the HPKE types and is never included in Debug output.
use hpke::{
    aead::{Aead, AeadCtxR, AeadCtxS, AesGcm128, AesGcm256, ChaCha20Poly1305},
    kdf::HkdfSha256,
    kem::{DhP256HkdfSha256, X25519HkdfSha256},
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
};
use rand_core::{OsRng, TryRngCore};
use std::{fmt, marker::PhantomData};
use tokio_rustls::rustls::{
    crypto::hpke::{
        EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
    },
    internal::msgs::handshake::HpkeSymmetricCipherSuite,
    Error,
};

struct Suite<A, K>(PhantomData<(A, K)>);
struct Sealer<A: Aead, K: Kem>(AeadCtxS<A, HkdfSha256, K>);
struct Opener<A: Aead, K: Kem>(AeadCtxR<A, HkdfSha256, K>);

macro_rules! redacted_debug {
    ($name:ident) => {
        impl<A: Aead, K: Kem> fmt::Debug for $name<A, K> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))
            }
        }
    };
}
redacted_debug!(Suite);
redacted_debug!(Sealer);
redacted_debug!(Opener);

fn error(_: hpke::HpkeError) -> Error {
    Error::General("ECH HPKE operation failed".into())
}
impl<A: Aead + 'static, K: Kem + 'static> HpkeSealer for Sealer<A, K>
where
    Self: Send + Sync,
{
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.seal(plaintext, aad).map_err(error)
    }
}
impl<A: Aead + 'static, K: Kem + 'static> HpkeOpener for Opener<A, K>
where
    Self: Send + Sync,
{
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.open(ciphertext, aad).map_err(error)
    }
}
impl<A: Aead + Send + Sync + 'static, K: Kem + Send + Sync + 'static> Hpke for Suite<A, K>
where
    Sealer<A, K>: Send + Sync,
    Opener<A, K>: Send + Sync,
{
    fn setup_sealer(
        &self,
        info: &[u8],
        key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer>), Error> {
        let recipient = K::PublicKey::from_bytes(&key.0).map_err(error)?;
        let (enc, ctx) = hpke::setup_sender::<A, HkdfSha256, K, _>(
            &OpModeS::Base,
            &recipient,
            info,
            &mut OsRng.unwrap_err(),
        )
        .map_err(error)?;
        Ok((
            EncapsulatedSecret(enc.to_bytes().to_vec()),
            Box::new(Sealer(ctx)),
        ))
    }
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), Error> {
        let (enc, mut context) = self.setup_sealer(info, key)?;
        Ok((enc, context.seal(aad, plaintext)?))
    }
    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener>, Error> {
        let recipient = K::PrivateKey::from_bytes(key.secret_bytes()).map_err(error)?;
        let enc = K::EncappedKey::from_bytes(&enc.0).map_err(error)?;
        let ctx = hpke::setup_receiver::<A, HkdfSha256, K>(&OpModeR::Base, &recipient, &enc, info)
            .map_err(error)?;
        Ok(Box::new(Opener(ctx)))
    }
    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ct: &[u8],
        key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, Error> {
        self.setup_opener(enc, info, key)?.open(aad, ct)
    }
    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), Error> {
        let (sk, pk) = K::gen_keypair(&mut OsRng.unwrap_err());
        Ok((
            HpkePublicKey(pk.to_bytes().to_vec()),
            sk.to_bytes().to_vec().into(),
        ))
    }
    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: K::KEM_ID.into(),
            sym: HpkeSymmetricCipherSuite {
                kdf_id: 1u16.into(),
                aead_id: A::AEAD_ID.into(),
            },
        }
    }
}
pub(super) const SUITES: &[&dyn Hpke] = &[
    &Suite::<AesGcm128, X25519HkdfSha256>(PhantomData),
    &Suite::<AesGcm256, X25519HkdfSha256>(PhantomData),
    &Suite::<ChaCha20Poly1305, X25519HkdfSha256>(PhantomData),
    &Suite::<AesGcm128, DhP256HkdfSha256>(PhantomData),
    &Suite::<AesGcm256, DhP256HkdfSha256>(PhantomData),
    &Suite::<ChaCha20Poly1305, DhP256HkdfSha256>(PhantomData),
];
