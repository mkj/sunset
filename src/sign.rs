#![cfg_attr(fuzzing, allow(dead_code))]
#![cfg_attr(fuzzing, allow(unreachable_code))]
#![cfg_attr(fuzzing, allow(unused_variables))]

#[allow(unused_imports)]
use {
    crate::error::*,
    log::{debug, error, info, log, trace, warn},
};

#[cfg(feature = "ed25519")]
use ed25519_dalek as dalek;
use zeroize::ZeroizeOnDrop;

use crate::*;
use packets::{PubKey, Signature};
use sshnames::*;
#[allow(unused_imports)]
use sshwire::{BinString, SSHDecode, SSHEncode, WireError, WireResult};

use core::mem::discriminant;

#[cfg(feature = "ed25519")]
use packets::{Ed25519PubKey, Ed25519Sig};

// RSA requires alloc.
#[cfg(feature = "rsa")]
use packets::RSAPubKey;
#[cfg(feature = "rsa")]
use rsa::signature::{DigestSigner as _, DigestVerifier as _};

#[cfg(feature = "_ecdsa")]
use crate::packets::ECDSAPubKey;
#[cfg(feature = "_ecdsa")]
use ecdsa::elliptic_curve::Generate as _;

#[cfg(feature = "mldsa44")]
use crate::mldsa::MLDSA44Ed25519Key;
#[cfg(feature = "mldsa87")]
use crate::mldsa::MLDSA87P384Key;
#[cfg(feature = "mldsa44")]
use packets::MLDSA44Ed25519PubKey;
#[cfg(feature = "mldsa87")]
use packets::MLDSA87P384PubKey;

// only required for some configurations
#[allow(unused_imports)]
use digest::Digest;

#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy)]
pub enum SigType {
    #[cfg(feature = "ed25519")]
    Ed25519,
    #[cfg(feature = "rsa")]
    RSA,
    #[cfg(feature = "ecdsa256")]
    ECDSA256,
    #[cfg(feature = "ecdsa384")]
    ECDSA384,
    #[cfg(feature = "mldsa44")]
    MLDSA44Ed25519,
    #[cfg(feature = "mldsa87")]
    MLDSA87P384,
}

impl SigType {
    /// Must be a valid name
    pub fn from_name(name: &'static str) -> Result<Self> {
        match name {
            #[cfg(feature = "ed25519")]
            SSH_NAME_ED25519 => Ok(SigType::Ed25519),
            #[cfg(feature = "rsa")]
            SSH_NAME_RSA_SHA256 => Ok(SigType::RSA),
            #[cfg(feature = "ecdsa256")]
            SSH_NAME_ECDSA256 => Ok(SigType::ECDSA256),
            #[cfg(feature = "ecdsa384")]
            SSH_NAME_ECDSA384 => Ok(SigType::ECDSA384),
            #[cfg(feature = "mldsa44")]
            SSH_NAME_MLDSA44_ED25519 => Ok(SigType::MLDSA44Ed25519),
            #[cfg(feature = "mldsa87")]
            SSH_NAME_MLDSA87_P384 => Ok(SigType::MLDSA87P384),
            _ => Error::bug(),
        }
    }

    /// Returns a valid name
    pub fn algorithm_name(&self) -> &'static str {
        match self {
            #[cfg(feature = "ed25519")]
            SigType::Ed25519 => SSH_NAME_ED25519,
            #[cfg(feature = "rsa")]
            SigType::RSA => SSH_NAME_RSA_SHA256,
            #[cfg(feature = "ecdsa256")]
            SigType::ECDSA256 => SSH_NAME_ECDSA256,
            #[cfg(feature = "ecdsa384")]
            SigType::ECDSA384 => SSH_NAME_ECDSA384,
            #[cfg(feature = "mldsa44")]
            SigType::MLDSA44Ed25519 => SSH_NAME_MLDSA44_ED25519,
            #[cfg(feature = "mldsa87")]
            SigType::MLDSA87P384 => SSH_NAME_MLDSA87_P384,
        }
    }

    #[cfg(fuzzing)]
    fn fuzz_fake_verify(&self, sig: &Signature) -> Result<()> {
        let b = match &sig {
            #[cfg(feature = "ed25519")]
            Signature::Ed25519(e) => e.sig.0,
            #[cfg(feature = "rsa")]
            Signature::RSA(e) => e.sig.0,
            #[cfg(feature = "mldsa44")]
            Signature::MLDSA44Ed25519(e) => e.sig.0,
            #[cfg(feature = "mldsa87")]
            Signature::MLDSA87P384(e) => e.sig.0,
            Signature::Unknown(_) => panic!(),
        };

        if b.get(..3) == Some(b"bad") { Err(Error::BadSig) } else { Ok(()) }
    }

    /// Returns `Ok(())` on success
    pub fn verify(
        &self,
        pubkey: &PubKey,
        msg: &dyn SSHEncode,
        sig: &Signature,
    ) -> Result<()> {
        // Check that the signature type is known
        let sig_type = sig.sig_type().map_err(|_| Error::BadSig)?;

        // `self` is the expected signature type from kex/auth packet
        // This would also get caught by SignatureMismatch below
        // but that error message is intended for mismatch key vs sig.
        if discriminant(&sig_type) != discriminant(self) {
            warn!(
                "Received {:?} signature, expecting {}",
                sig.algorithm_name(),
                self.algorithm_name()
            );
            return Err(Error::BadSig);
        }

        let ret = match (self, pubkey, sig) {
            #[cfg(feature = "ed25519")]
            (SigType::Ed25519, PubKey::Ed25519(k), Signature::Ed25519(s)) => {
                Self::verify_ed25519(k, msg, s)
            }

            #[cfg(feature = "rsa")]
            (SigType::RSA, PubKey::RSA(k), Signature::RSA(s)) => {
                Self::verify_rsa(k, msg, s)
            }

            #[cfg(feature = "ecdsa256")]
            (
                SigType::ECDSA256,
                PubKey::ECDSA256(ECDSAPubKey { key }),
                Signature::ECDSA256(s),
            ) => ecsig::verify_ecdsa(key, msg, &s.0),

            #[cfg(feature = "ecdsa384")]
            (
                SigType::ECDSA384,
                PubKey::ECDSA384(ECDSAPubKey { key }),
                Signature::ECDSA384(s),
            ) => ecsig::verify_ecdsa(key, msg, &s.0),

            #[cfg(feature = "mldsa44")]
            (
                SigType::MLDSA44Ed25519,
                PubKey::MLDSA44Ed25519(k),
                Signature::MLDSA44Ed25519(s),
            ) => MLDSA44Ed25519Key::verify(k.key.0, msg, s.sig.0),

            #[cfg(feature = "mldsa87")]
            (
                SigType::MLDSA87P384,
                PubKey::MLDSA87P384(k),
                Signature::MLDSA87P384(s),
            ) => MLDSA87P384Key::verify(k.key.0, msg, s.sig.0),

            _ => {
                warn!(
                    "Signature \"{:?}\" doesn't match key type \"{:?}\"",
                    sig.algorithm_name(),
                    pubkey.algorithm_name(),
                );
                Err(Error::BadSig)
            }
        };

        #[cfg(fuzzing)]
        return self.fuzz_fake_verify(sig);

        ret
    }

    #[cfg(feature = "ed25519")]
    fn verify_ed25519(
        k: &Ed25519PubKey,
        msg: &dyn SSHEncode,
        s: &Ed25519Sig,
    ) -> Result<()> {
        let k: &[u8; 32] = &k.key.0;
        let k = dalek::VerifyingKey::from_bytes(k).map_err(|_| Error::BadKey)?;

        let s: &[u8; 64] = s.sig.0.try_into().map_err(|_| Error::BadSig)?;
        let s: dalek::Signature = s.into();

        let mut v = k.verify_stream(&s).map_err(|_| Error::BadSig)?;
        sshwire::hash_ser(&mut v, msg).map_err(|_| Error::BadSig)?;
        v.finalize_and_verify().map_err(|_| Error::BadSig)
    }

    #[cfg(feature = "rsa")]
    fn verify_rsa(
        k: &packets::RSAPubKey,
        msg: &dyn SSHEncode,
        s: &packets::RSASig,
    ) -> Result<()> {
        let verifying_key =
            rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(k.key.clone());
        let signature = s.sig.0.try_into().map_err(|e| {
            trace!("RSA bad signature: {e}");
            Error::BadSig
        })?;

        verifying_key
            .verify_digest(
                |h| {
                    sshwire::hash_ser(h, msg)
                        .map_err(|_| rsa::signature::Error::new())
                },
                &signature,
            )
            .map_err(|e| {
                trace!("RSA verify failed: {e}");
                Error::BadSig
            })
    }
}

#[derive(Debug, Clone)]
pub enum OwnedSig {
    // just store raw bytes here.
    #[cfg(feature = "ed25519")]
    Ed25519([u8; 64]),
    #[cfg(feature = "rsa")]
    RSA(Box<[u8]>),
    #[cfg(feature = "ecdsa256")]
    ECDSA256 { r: [u8; 32], s: [u8; 32] },
    #[cfg(feature = "ecdsa384")]
    ECDSA384 { r: [u8; 48], s: [u8; 48] },
    #[cfg(feature = "mldsa44")]
    MLDSA44Ed25519([u8; MLDSA44Ed25519Key::SIG_LEN]),
    #[cfg(feature = "mldsa87")]
    MLDSA87P384(heapless::Vec<u8, { MLDSA87P384Key::MAX_SIG_LEN }>),
}

#[cfg(feature = "rsa")]
impl From<rsa::pkcs1v15::Signature> for OwnedSig {
    fn from(s: rsa::pkcs1v15::Signature) -> Self {
        OwnedSig::RSA(s.into())
    }
}

impl TryFrom<Signature<'_>> for OwnedSig {
    type Error = Error;
    fn try_from(s: Signature) -> Result<Self> {
        match s {
            #[cfg(feature = "ed25519")]
            Signature::Ed25519(s) => {
                let s: [u8; 64] = s.sig.0.try_into().map_err(|_| Error::BadSig)?;
                Ok(OwnedSig::Ed25519(s))
            }
            #[cfg(feature = "rsa")]
            Signature::RSA(s) => Ok(OwnedSig::RSA(s.sig.0.into())),
            #[cfg(feature = "ecdsa256")]
            Signature::ECDSA256(sig) => {
                let sig = sig.0;
                let r = sig.r.fixed_bytes().map_err(|_| {
                    debug!("Bad signature r");
                    error::BadSig.build()
                })?;
                let s = sig.s.fixed_bytes().map_err(|_| {
                    debug!("Bad signature r");
                    error::BadSig.build()
                })?;
                Ok(OwnedSig::ECDSA256 { r, s })
            }
            #[cfg(feature = "ecdsa384")]
            Signature::ECDSA384(sig) => {
                let sig = sig.0;
                let r = sig.r.fixed_bytes().map_err(|_| {
                    debug!("Bad signature r");
                    error::BadSig.build()
                })?;
                let s = sig.s.fixed_bytes().map_err(|_| {
                    debug!("Bad signature r");
                    error::BadSig.build()
                })?;
                Ok(OwnedSig::ECDSA384 { r, s })
            }
            #[cfg(feature = "mldsa44")]
            Signature::MLDSA44Ed25519(s) => {
                let s = s.sig.0.try_into().map_err(|_| Error::BadSig)?;
                Ok(OwnedSig::MLDSA44Ed25519(s))
            }
            #[cfg(feature = "mldsa87")]
            Signature::MLDSA87P384(s) => {
                let s =
                    heapless::Vec::from_slice(s.sig.0).map_err(|_| Error::BadSig)?;
                Ok(OwnedSig::MLDSA87P384(s))
            }
            Signature::Unknown(u) => {
                debug!("Unknown {u} signature");
                Err(Error::UnknownMethod { kind: "signature" })
            }
        }
    }
}
/// Signing key types.
#[derive(Debug, Clone, Copy)]
pub enum KeyType {
    #[cfg(feature = "ed25519")]
    Ed25519,
    #[cfg(feature = "rsa")]
    RSA,
    #[cfg(feature = "ecdsa256")]
    ECDSA256,
    #[cfg(feature = "ecdsa384")]
    ECDSA384,
    #[cfg(feature = "mldsa44")]
    MLDSA44Ed25519,
    #[cfg(feature = "mldsa87")]
    MLDSA87P384,
}

/// A SSH signing key.
///
/// This may hold the private key part locally
/// or potentially send the signing requests to an SSH agent or other entity.
#[derive(ZeroizeOnDrop, Clone, PartialEq, Eq)]
pub enum SignKey {
    // TODO: we could just have the 32 byte seed here to save memory, but
    // computing the public part may be slow.
    #[cfg(feature = "ed25519")]
    Ed25519(dalek::SigningKey),

    #[zeroize(skip)]
    #[cfg(feature = "ed25519")]
    AgentEd25519(dalek::VerifyingKey),

    #[cfg(feature = "rsa")]
    // TODO zeroize doesn't seem supported? though BigUint has Zeroize
    RSA(rsa::PrivateKey),

    #[cfg(feature = "rsa")]
    #[zeroize(skip)]
    AgentRSA(rsa::PublicKey),

    #[cfg(feature = "ecdsa256")]
    ECDSA256(ecdsa::SigningKey<p256::NistP256>),

    #[cfg(feature = "ecdsa256")]
    #[zeroize(skip)]
    AgentECDSA256(ecdsa::VerifyingKey<p256::NistP256>),

    #[cfg(feature = "ecdsa384")]
    ECDSA384(ecdsa::SigningKey<p384::NistP384>),

    #[cfg(feature = "ecdsa384")]
    #[zeroize(skip)]
    AgentECDSA384(ecdsa::VerifyingKey<p384::NistP384>),

    #[cfg(feature = "mldsa44")]
    MLDSA44Ed25519(MLDSA44Ed25519Key),

    /// Composite public key.
    #[cfg(feature = "mldsa44")]
    #[zeroize(skip)]
    AgentMLDSA44Ed25519([u8; MLDSA44Ed25519Key::PUBKEY_LEN]),

    #[cfg(feature = "mldsa87")]
    MLDSA87P384(MLDSA87P384Key),

    /// Composite public key.
    #[cfg(feature = "mldsa87")]
    #[zeroize(skip)]
    AgentMLDSA87P384([u8; MLDSA87P384Key::PUBKEY_LEN]),
}

impl SignKey {
    pub fn generate(ty: KeyType, bits: Option<usize>) -> Result<Self> {
        let _ = bits;
        match ty {
            #[cfg(feature = "ed25519")]
            KeyType::Ed25519 => {
                if bits.unwrap_or(256) != 256 {
                    return Err(Error::msg("Bad key size"));
                }
                let k = dalek::SigningKey::generate(&mut random::rng());
                Ok(Self::Ed25519(k))
            }

            #[cfg(feature = "rsa")]
            KeyType::RSA => {
                let bits = bits.unwrap_or(config::RSA_DEFAULT_KEYSIZE);
                let size_range = config::RSA_MIN_KEYSIZE..=rsa::PublicKey::MAX_SIZE;
                if !(size_range.contains(&bits) && bits.is_multiple_of(8)) {
                    return Err(Error::msg("Bad key size"));
                }

                let k =
                    rsa::PrivateKey::new(&mut random::rng(), bits).map_err(|e| {
                        debug!("RSA key generation error {e}");
                        // RNG shouldn't fail, keysize has been checked
                        Error::build_bug()
                    })?;
                Ok(Self::RSA(k))
            }
            #[cfg(feature = "ecdsa256")]
            KeyType::ECDSA256 => {
                let k =
                    p256::SecretKey::generate_from_rng(&mut crate::random::rng());
                Ok(Self::ECDSA256(k.into()))
            }
            #[cfg(feature = "ecdsa384")]
            KeyType::ECDSA384 => {
                let k =
                    p384::SecretKey::generate_from_rng(&mut crate::random::rng());
                Ok(Self::ECDSA384(k.into()))
            }
            #[cfg(feature = "mldsa44")]
            KeyType::MLDSA44Ed25519 => {
                if bits.is_some() {
                    return Err(Error::msg("Bad key size"));
                }
                Ok(Self::MLDSA44Ed25519(MLDSA44Ed25519Key::generate()?))
            }
            #[cfg(feature = "mldsa87")]
            KeyType::MLDSA87P384 => {
                if bits.is_some() {
                    return Err(Error::msg("Bad key size"));
                }
                Ok(Self::MLDSA87P384(MLDSA87P384Key::generate()?))
            }
        }
    }

    pub fn pubkey(&self) -> PubKey<'_> {
        match self {
            #[cfg(feature = "ed25519")]
            SignKey::Ed25519(k) => {
                let pubk = k.verifying_key().to_bytes();
                PubKey::Ed25519(Ed25519PubKey { key: sshwire::Blob(pubk) })
            }

            #[cfg(feature = "ed25519")]
            SignKey::AgentEd25519(pk) => {
                PubKey::Ed25519(Ed25519PubKey { key: sshwire::Blob(pk.to_bytes()) })
            }

            #[cfg(feature = "rsa")]
            SignKey::RSA(k) => PubKey::RSA(RSAPubKey { key: k.into() }),

            #[cfg(feature = "rsa")]
            SignKey::AgentRSA(pk) => PubKey::RSA(RSAPubKey { key: pk.clone() }),

            #[cfg(feature = "ecdsa256")]
            SignKey::ECDSA256(k) => PubKey::ECDSA256(ECDSAPubKey { key: k.into() }),

            #[cfg(feature = "ecdsa256")]
            SignKey::AgentECDSA256(pk) => PubKey::ECDSA256(ECDSAPubKey { key: *pk }),

            #[cfg(feature = "ecdsa384")]
            SignKey::ECDSA384(k) => PubKey::ECDSA384(ECDSAPubKey { key: k.into() }),

            #[cfg(feature = "ecdsa384")]
            SignKey::AgentECDSA384(pk) => PubKey::ECDSA384(ECDSAPubKey { key: *pk }),

            #[cfg(feature = "mldsa44")]
            SignKey::MLDSA44Ed25519(k) => {
                PubKey::MLDSA44Ed25519(MLDSA44Ed25519PubKey {
                    key: BinString(k.pubkey()),
                })
            }

            #[cfg(feature = "mldsa44")]
            SignKey::AgentMLDSA44Ed25519(pk) => {
                PubKey::MLDSA44Ed25519(MLDSA44Ed25519PubKey { key: BinString(pk) })
            }

            #[cfg(feature = "mldsa87")]
            SignKey::MLDSA87P384(k) => {
                PubKey::MLDSA87P384(MLDSA87P384PubKey { key: BinString(k.pubkey()) })
            }

            #[cfg(feature = "mldsa87")]
            SignKey::AgentMLDSA87P384(pk) => {
                PubKey::MLDSA87P384(MLDSA87P384PubKey { key: BinString(pk) })
            }
        }
    }

    #[cfg(feature = "openssh-key")]
    pub fn from_openssh(k: impl AsRef<[u8]>) -> Result<Self> {
        let k = ssh_key::PrivateKey::from_openssh(k)
            .map_err(|_| Error::msg("Unsupported OpenSSH key"))?;

        k.try_into()
    }

    pub fn from_agent_pubkey(pk: &PubKey) -> Result<Self> {
        match pk {
            #[cfg(feature = "ed25519")]
            PubKey::Ed25519(k) => {
                let k: dalek::VerifyingKey =
                    k.key.0.as_slice().try_into().map_err(|_| Error::BadKey)?;
                Ok(Self::AgentEd25519(k))
            }

            #[cfg(feature = "rsa")]
            PubKey::RSA(k) => Ok(Self::AgentRSA(k.key.clone())),
            #[cfg(feature = "ecdsa256")]
            PubKey::ECDSA256(k) => Ok(Self::AgentECDSA256(k.key)),
            #[cfg(feature = "ecdsa384")]
            PubKey::ECDSA384(k) => Ok(Self::AgentECDSA384(k.key)),
            #[cfg(feature = "mldsa44")]
            PubKey::MLDSA44Ed25519(k) => Ok(Self::AgentMLDSA44Ed25519(
                k.key.0.try_into().map_err(|_| Error::BadKey)?,
            )),
            #[cfg(feature = "mldsa87")]
            PubKey::MLDSA87P384(k) => Ok(Self::AgentMLDSA87P384(
                k.key.0.try_into().map_err(|_| Error::BadKey)?,
            )),

            PubKey::Unknown(_) => Err(Error::msg("Unsupported agent key")),
        }
    }

    /// Returns whether this `SignKey` can create a given signature type
    pub(crate) fn can_sign(&self, sig_type: SigType) -> bool {
        match self {
            #[cfg(feature = "ed25519")]
            SignKey::Ed25519(_) | SignKey::AgentEd25519(_) => {
                matches!(sig_type, SigType::Ed25519)
            }

            #[cfg(feature = "rsa")]
            SignKey::RSA(_) | SignKey::AgentRSA(_) => {
                matches!(sig_type, SigType::RSA)
            }
            #[cfg(feature = "ecdsa256")]
            SignKey::ECDSA256(_) | SignKey::AgentECDSA256(_) => {
                matches!(sig_type, SigType::ECDSA256)
            }
            #[cfg(feature = "ecdsa384")]
            SignKey::ECDSA384(_) | SignKey::AgentECDSA384(_) => {
                matches!(sig_type, SigType::ECDSA384)
            }
            #[cfg(feature = "mldsa44")]
            SignKey::MLDSA44Ed25519(_) | SignKey::AgentMLDSA44Ed25519(_) => {
                matches!(sig_type, SigType::MLDSA44Ed25519)
            }
            #[cfg(feature = "mldsa87")]
            SignKey::MLDSA87P384(_) | SignKey::AgentMLDSA87P384(_) => {
                matches!(sig_type, SigType::MLDSA87P384)
            }
        }
    }

    pub(crate) fn sign(&self, msg: &impl SSHEncode) -> Result<OwnedSig> {
        let sig: OwnedSig = match self {
            #[cfg(feature = "ed25519")]
            SignKey::Ed25519(k) => {
                let exk: dalek::hazmat::ExpandedSecretKey = (&k.to_bytes()).into();
                let sig = dalek::hazmat::raw_sign_byupdate(
                    &exk,
                    |h: &mut sha2::Sha512| {
                        sshwire::hash_ser(h, msg)
                            .map_err(|_| dalek::SignatureError::new())
                    },
                    &k.verifying_key(),
                )
                .trap()?;
                OwnedSig::Ed25519(sig.to_bytes())
            }

            #[cfg(feature = "rsa")]
            SignKey::RSA(k) => {
                let signing_key =
                    rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(k.clone());
                let sig = signing_key
                    .try_sign_digest(|h| {
                        sshwire::hash_ser(h, msg)
                            .map_err(|_| rsa::signature::Error::new())
                    })
                    .map_err(|e| {
                        trace!("RSA signing failed: {e:?}");
                        Error::build_bug()
                    })?;
                OwnedSig::RSA(sig.into())
            }

            #[cfg(feature = "ecdsa256")]
            SignKey::ECDSA256(k) => {
                let (r, s) = ecsig::sign(k, msg)?.split_bytes();
                OwnedSig::ECDSA256 { r: r.into(), s: s.into() }
            }

            #[cfg(feature = "ecdsa384")]
            SignKey::ECDSA384(k) => {
                let (r, s) = ecsig::sign(k, msg)?.split_bytes();
                OwnedSig::ECDSA384 { r: r.into(), s: s.into() }
            }

            #[cfg(feature = "mldsa44")]
            SignKey::MLDSA44Ed25519(k) => OwnedSig::MLDSA44Ed25519(k.sign(msg)?),
            #[cfg(feature = "mldsa87")]
            SignKey::MLDSA87P384(k) => OwnedSig::MLDSA87P384(k.sign(msg)?),

            // callers should check for agent keys first
            #[cfg(feature = "ed25519")]
            SignKey::AgentEd25519(_) => unreachable!(),
            #[cfg(feature = "rsa")]
            SignKey::AgentRSA(_) => unreachable!(),
            #[cfg(feature = "ecdsa256")]
            SignKey::AgentECDSA256(_) => unreachable!(),
            #[cfg(feature = "ecdsa384")]
            SignKey::AgentECDSA384(_) => unreachable!(),
            #[cfg(feature = "mldsa44")]
            SignKey::AgentMLDSA44Ed25519(_) => unreachable!(),
            #[cfg(feature = "mldsa87")]
            SignKey::AgentMLDSA87P384(_) => unreachable!(),
        };

        // {
        //     // Faults in signing can expose the private key. We verify the signature
        //     // just created to avoid this problem.
        //     // TODO: Maybe this needs to be configurable for slow platforms?
        //     let vsig: Signature = (&sig).into();
        //     let sig_type = vsig.sig_type().unwrap();
        //     sig_type.verify(&self.pubkey(), msg, &vsig, parse_ctx)?;
        // }

        Ok(sig)
    }

    pub(crate) fn is_agent(&self) -> bool {
        match self {
            #[cfg(feature = "ed25519")]
            SignKey::Ed25519(_) => false,
            #[cfg(feature = "rsa")]
            SignKey::RSA(_) => false,
            #[cfg(feature = "ecdsa256")]
            SignKey::ECDSA256(_) => false,
            #[cfg(feature = "ecdsa384")]
            SignKey::ECDSA384(_) => false,
            #[cfg(feature = "mldsa44")]
            SignKey::MLDSA44Ed25519(_) => false,
            #[cfg(feature = "mldsa87")]
            SignKey::MLDSA87P384(_) => false,

            #[cfg(feature = "ed25519")]
            SignKey::AgentEd25519(_) => true,
            #[cfg(feature = "rsa")]
            SignKey::AgentRSA(_) => true,
            #[cfg(feature = "ecdsa256")]
            SignKey::AgentECDSA256(_) => true,
            #[cfg(feature = "ecdsa384")]
            SignKey::AgentECDSA384(_) => true,
            #[cfg(feature = "mldsa44")]
            SignKey::AgentMLDSA44Ed25519(_) => true,
            #[cfg(feature = "mldsa87")]
            SignKey::AgentMLDSA87P384(_) => true,
        }
    }
}

impl core::fmt::Debug for SignKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            #[cfg(feature = "ed25519")]
            Self::Ed25519(_) => "Ed25519",
            #[cfg(feature = "ed25519")]
            Self::AgentEd25519(_) => "AgentEd25519",
            #[cfg(feature = "rsa")]
            Self::RSA(_) => "RSA",
            #[cfg(feature = "rsa")]
            Self::AgentRSA(_) => "AgentRSA",
            #[cfg(feature = "ecdsa256")]
            Self::ECDSA256(_) => "ECDSA256",
            #[cfg(feature = "ecdsa256")]
            Self::AgentECDSA256(_) => "AgentECDSA256",
            #[cfg(feature = "ecdsa384")]
            Self::ECDSA384(_) => "ECDSA384",
            #[cfg(feature = "ecdsa384")]
            Self::AgentECDSA384(_) => "AgentECDSA384",
            #[cfg(feature = "mldsa44")]
            Self::MLDSA44Ed25519(_) => "MLDSA44Ed25519",
            #[cfg(feature = "mldsa44")]
            Self::AgentMLDSA44Ed25519(_) => "AgentMLDSA44Ed25519",
            #[cfg(feature = "mldsa87")]
            Self::MLDSA87P384(_) => "MLDSA87P384",
            #[cfg(feature = "mldsa87")]
            Self::AgentMLDSA87P384(_) => "AgentMLDSA87P384",
        };
        write!(f, "SignKey::{s}")
    }
}

/// An unspecified encoding of the private key.
///
/// This does not correspond to a SSH RFC, only used internally.
impl sshwire::SSHEncode for SignKey {
    // An arbitrary encoding, similar to
    fn enc(&self, s: &mut dyn sshwire::SSHSink) -> sshwire::WireResult<()> {
        match self {
            #[cfg(feature = "ed25519")]
            SignKey::Ed25519(k) => {
                SSH_NAME_ED25519.enc(s)?;
                BinString(&k.to_bytes()).enc(s)?;
            }
            #[cfg(feature = "rsa")]
            SignKey::RSA(k) => {
                use rsa::traits::{PrivateKeyParts, PublicKeyParts};

                SSH_NAME_RSA.enc(s)?;
                let [p, q]: &[_; _] =
                    k.primes().try_into().map_err(|_| WireError::BadKey)?;
                k.n().enc(s)?;
                k.e().enc(s)?;
                k.d().enc(s)?;
                p.enc(s)?;
                q.enc(s)?;
            }
            #[cfg(feature = "ecdsa256")]
            SignKey::ECDSA256(k) => {
                SSH_NAME_ECDSA256.enc(s)?;
                sshwire::BinString(&k.to_bytes()).enc(s)?;
            }
            #[cfg(feature = "ecdsa384")]
            SignKey::ECDSA384(k) => {
                SSH_NAME_ECDSA384.enc(s)?;
                sshwire::BinString(&k.to_bytes()).enc(s)?;
            }
            #[cfg(feature = "mldsa44")]
            SignKey::MLDSA44Ed25519(k) => {
                SSH_NAME_MLDSA44_ED25519.enc(s)?;
                BinString(k.seeds().as_ref()).enc(s)?;
            }
            #[cfg(feature = "mldsa87")]
            SignKey::MLDSA87P384(k) => {
                SSH_NAME_MLDSA87_P384.enc(s)?;
                k.enc(s)?;
            }
            _ => {
                trace!("Can't encode agent signkeys");
                return Err(WireError::BadKey);
            }
        }
        Ok(())
    }
}

/// Matches `SSHEncode`.
///
/// This does not correspond to a SSH RFC, only used internally.
impl<'de> SSHDecode<'de> for SignKey {
    fn dec<S>(s: &mut S) -> WireResult<Self>
    where
        S: sshwire::SSHSource<'de>,
    {
        let t = <&str>::dec(s)?;
        Ok(match t {
            #[cfg(feature = "ed25519")]
            SSH_NAME_ED25519 => {
                let k = BinString::dec(s)?;
                let k = k.0.try_into().map_err(|_| WireError::BadKey)?;
                let k = dalek::SigningKey::from_bytes(k);
                Self::Ed25519(k)
            }
            #[cfg(feature = "rsa")]
            SSH_NAME_RSA => {
                let n: rsa::BoxedUint = SSHDecode::dec(s)?;
                let e = SSHDecode::dec(s)?;
                let d = dec_rsa_secret(s, &n)?;
                let p = dec_rsa_secret(s, &n)?;
                let q = dec_rsa_secret(s, &n)?;
                let k = rsa::PrivateKey::from_components(n, e, d, vec![p, q])
                    .map_err(|_| WireError::BadKey)?;
                Self::RSA(k)
            }
            #[cfg(feature = "ecdsa256")]
            SSH_NAME_ECDSA256 => {
                let d = BinString::dec(s)?;
                Self::ECDSA256(
                    p256::SecretKey::from_slice(d.0)
                        .map_err(|_| WireError::BadKey)?
                        .into(),
                )
            }
            #[cfg(feature = "ecdsa384")]
            SSH_NAME_ECDSA384 => {
                let d = BinString::dec(s)?;
                Self::ECDSA384(
                    p384::SecretKey::from_slice(&d.0)
                        .map_err(|_| WireError::BadKey)?
                        .into(),
                )
            }
            #[cfg(feature = "mldsa44")]
            SSH_NAME_MLDSA44_ED25519 => {
                let k = BinString::dec(s)?;
                let k = k.0.try_into().map_err(|_| WireError::BadKey)?;
                Self::MLDSA44Ed25519(MLDSA44Ed25519Key::from_seeds(k))
            }
            #[cfg(feature = "mldsa87")]
            SSH_NAME_MLDSA87_P384 => Self::MLDSA87P384(SSHDecode::dec(s)?),
            _ => return Err(WireError::UnknownVariant),
        })
    }
}

/// Decodes a private RSA key part, sized to match the modulus.
///
/// Sizing a secret to its own encoded length, as `BoxedUint::dec()` does,
/// would make later operations' timing depend on that length.
#[cfg(feature = "rsa")]
fn dec_rsa_secret<'de, S>(
    s: &mut S,
    n: &rsa::BoxedUint,
) -> WireResult<rsa::BoxedUint>
where
    S: sshwire::SSHSource<'de>,
{
    let m = sshwire::Mpint::dec(s)?;
    rsa::BoxedUint::from_be_slice(m.as_ref(), n.bits_precision())
        .map_err(|_| WireError::BadKey)
}

#[cfg(feature = "openssh-key")]
impl TryFrom<ssh_key::PrivateKey> for SignKey {
    type Error = Error;
    fn try_from(k: ssh_key::PrivateKey) -> Result<Self> {
        match k.key_data() {
            ssh_key::private::KeypairData::Ed25519(k) => {
                Ok(SignKey::Ed25519(k.private.to_bytes().into()))
            }

            #[cfg(feature = "rsa")]
            ssh_key::private::KeypairData::Rsa(k) => {
                Ok(SignKey::RSA(k.try_into().map_err(|_| Error::BadKey)?))
            }

            #[cfg(feature = "mldsa44")]
            ssh_key::private::KeypairData::MlDsa44Ed25519(k) => {
                let seeds = zeroize::Zeroizing::new(k.private.to_bytes());
                Ok(SignKey::MLDSA44Ed25519(MLDSA44Ed25519Key::from_seeds(&seeds)))
            }

            #[cfg(feature = "mldsa87")]
            ssh_key::private::KeypairData::MlDsa87P384(k) => {
                Ok(SignKey::MLDSA87P384(MLDSA87P384Key::from_ssh_key(k)?))
            }
            _ => {
                debug!("Unknown ssh-key algorithm {}", k.algorithm().as_str());
                Err(Error::NotAvailable { what: "ssh key algorithm" })
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::sshwire::{read_ssh, ssh_push_vec};

    // TODO: tests for sign()/verify() and invalid signatures

    #[test]
    fn signkey_enc_dec() {
        let tys = [
            KeyType::Ed25519,
            #[cfg(feature = "rsa")]
            KeyType::RSA,
            #[cfg(feature = "ecdsa256")]
            KeyType::ECDSA256,
            #[cfg(feature = "ecdsa384")]
            KeyType::ECDSA384,
            #[cfg(feature = "mldsa44")]
            KeyType::MLDSA44Ed25519,
            #[cfg(feature = "mldsa87")]
            KeyType::MLDSA87P384,
        ];

        // Multiple iterations since some seen failures depend
        // on random key structure.
        for _ in 0..20 {
            for ty in tys {
                let k = SignKey::generate(ty, None).unwrap();
                let mut v = vec![];
                ssh_push_vec(&mut v, &k).unwrap();
                let (dk, l) = read_ssh(&v, None).unwrap();

                assert_eq!(l, v.len());
                assert_eq!(k, dk);
            }
        }
    }

    /// Keys and signatures still verify after being encoded and decoded,
    /// as when sunset checks the other side's key.
    #[test]
    fn wire_signature_verifies() {
        let keys = [
            (KeyType::Ed25519, None, SigType::Ed25519),
            #[cfg(feature = "rsa")]
            (KeyType::RSA, Some(2048), SigType::RSA),
            #[cfg(feature = "rsa")]
            (KeyType::RSA, Some(3072), SigType::RSA),
            #[cfg(feature = "ecdsa256")]
            (KeyType::ECDSA256, None, SigType::ECDSA256),
            #[cfg(feature = "ecdsa384")]
            (KeyType::ECDSA384, None, SigType::ECDSA384),
            #[cfg(feature = "mldsa44")]
            (KeyType::MLDSA44Ed25519, None, SigType::MLDSA44Ed25519),
            #[cfg(feature = "mldsa87")]
            (KeyType::MLDSA87P384, None, SigType::MLDSA87P384),
        ];
        let msg = BinString(b"signed message");

        for (ty, bits, sig_type) in keys {
            let generated = SignKey::generate(ty, bits).unwrap();
            let mut k = vec![];
            ssh_push_vec(&mut k, &generated).unwrap();
            let (k, _): (SignKey, _) = read_ssh(&k, None).unwrap();
            let owned = k.sign(&msg).unwrap();

            let mut pubkey = vec![];
            ssh_push_vec(&mut pubkey, &k.pubkey()).unwrap();
            let (pubkey, _): (PubKey, _) = read_ssh(&pubkey, None).unwrap();

            let mut sig = vec![];
            ssh_push_vec(&mut sig, &Signature::from(&owned)).unwrap();
            let (sig, _): (Signature, _) = read_ssh(&sig, None).unwrap();

            sig_type.verify(&pubkey, &msg, &sig).unwrap();
            assert!(
                sig_type
                    .verify(&pubkey, &BinString(b"another message"), &sig)
                    .is_err()
            );
        }
    }
}
