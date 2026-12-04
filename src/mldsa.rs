//! `ssh-mldsa44-ed25519` composite signatures.
//!
//! [draft-ietf-sshm-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/)

#[allow(unused_imports)]
use {
    crate::error::*,
    log::{debug, error, info, log, trace, warn},
};

use digest::Digest;
use ed25519_dalek as dalek;
use ed25519_dalek::{Signer as _, Verifier as _};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::*;
use sshwire::SSHEncode;

const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// `ssh-mldsa44-ed25519` private key.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct MLDSA44Ed25519Key {
    mldsa_seed: ml_dsa::Seed,
    ed25519: dalek::SigningKey,
    #[zeroize(skip)]
    pubkey: [u8; MLDSA44Ed25519Key::PUBKEY_LEN],
}

impl MLDSA44Ed25519Key {
    const LABEL: &[u8; 30] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

    const MLDSA_PK_LEN: usize = 1312;
    const MLDSA_SIG_LEN: usize = 2420;

    /// Composite public key length (ML-DSA-44 key || Ed25519 key).
    pub(crate) const PUBKEY_LEN: usize = Self::MLDSA_PK_LEN + 32;
    /// Composite signature length (ML-DSA-44 signature || Ed25519 signature).
    pub(crate) const SIG_LEN: usize = Self::MLDSA_SIG_LEN + 64;
    /// Composite private key length (ML-DSA-44 seed || Ed25519 seed).
    pub(crate) const SEEDS_LEN: usize = 64;

    /// Length of M' = Prefix || Label || len(ctx) || ctx || SHA512(M).
    const MESSAGE_LEN: usize = PREFIX.len() + Self::LABEL.len() + 1 + 64;

    /// Derives a key from composite private key `seeds`.
    pub(crate) fn from_seeds(seeds: &[u8; Self::SEEDS_LEN]) -> Self {
        let (mldsa_seed, ed25519_seed) = seeds.split_at(32);
        // OK unwrap: 32 byte halves
        let mldsa_seed = ml_dsa::Seed::try_from(mldsa_seed).unwrap();
        let ed25519 =
            dalek::SigningKey::from_bytes(ed25519_seed.try_into().unwrap());

        let mldsa = ml_dsa::ExpandedSigningKey::<MlDsa44>::from_seed(&mldsa_seed);
        let mut pubkey = [0; Self::PUBKEY_LEN];
        let (mldsa_pk, ed25519_pk) = pubkey.split_at_mut(Self::MLDSA_PK_LEN);
        mldsa_pk.copy_from_slice(&mldsa.verifying_key().encode());
        ed25519_pk.copy_from_slice(ed25519.verifying_key().as_bytes());

        Self { mldsa_seed, ed25519, pubkey }
    }

    pub(crate) fn generate() -> Result<Self> {
        let mut seeds = Zeroizing::new([0; Self::SEEDS_LEN]);
        random::fill_random(seeds.as_mut())?;
        Ok(Self::from_seeds(&seeds))
    }

    /// Returns composite private key (ML-DSA-44 seed || Ed25519 seed).
    pub(crate) fn seeds(&self) -> Zeroizing<[u8; Self::SEEDS_LEN]> {
        let mut seeds = Zeroizing::new([0; Self::SEEDS_LEN]);
        let (mldsa_seed, ed25519_seed) = seeds.split_at_mut(32);
        mldsa_seed.copy_from_slice(&self.mldsa_seed);
        ed25519_seed.copy_from_slice(self.ed25519.as_bytes());
        seeds
    }

    pub(crate) fn pubkey(&self) -> &[u8; Self::PUBKEY_LEN] {
        &self.pubkey
    }

    pub(crate) fn sign(&self, msg: &dyn SSHEncode) -> Result<[u8; Self::SIG_LEN]> {
        let m = Self::message(msg)?;

        let mldsa =
            ml_dsa::ExpandedSigningKey::<MlDsa44>::from_seed(&self.mldsa_seed);
        let mldsa_sig = mldsa
            .sign_randomized(&m, Self::LABEL, &mut random::rng())
            .map_err(|_| {
            trace!("ML-DSA signing failed");
            Error::build_bug()
        })?;

        let mut sig = [0; Self::SIG_LEN];
        let (sig_mldsa, sig_ed25519) = sig.split_at_mut(Self::MLDSA_SIG_LEN);
        sig_mldsa.copy_from_slice(&mldsa_sig.encode());
        sig_ed25519.copy_from_slice(&self.ed25519.sign(&m).to_bytes());
        Ok(sig)
    }

    /// Verifies a composite signature.
    ///
    /// Fails unless both ML-DSA-44 and Ed25519 signatures verify.
    pub(crate) fn verify(
        pubkey: &[u8],
        msg: &dyn SSHEncode,
        sig: &[u8],
    ) -> Result<()> {
        if pubkey.len() != Self::PUBKEY_LEN {
            return Err(Error::BadKey);
        }
        if sig.len() != Self::SIG_LEN {
            return Err(Error::BadSig);
        }
        let (mldsa_pk, ed25519_pk) = pubkey.split_at(Self::MLDSA_PK_LEN);
        let (mldsa_sig, ed25519_sig) = sig.split_at(Self::MLDSA_SIG_LEN);

        let m = Self::message(msg)?;

        let mldsa_pk = EncodedVerifyingKey::<MlDsa44>::try_from(mldsa_pk)
            .map_err(|_| Error::BadKey)?;
        let mldsa_pk = ml_dsa::VerifyingKey::<MlDsa44>::decode(&mldsa_pk);
        let mldsa_sig = EncodedSignature::<MlDsa44>::try_from(mldsa_sig)
            .ok()
            .and_then(|s| ml_dsa::Signature::decode(&s))
            .ok_or(Error::BadSig)?;
        let mldsa_ok = mldsa_pk.verify_with_context(&m, Self::LABEL, &mldsa_sig);

        let ed25519_pk: &[u8; 32] =
            ed25519_pk.try_into().map_err(|_| Error::BadKey)?;
        let ed25519_pk = dalek::VerifyingKey::from_bytes(ed25519_pk)
            .map_err(|_| Error::BadKey)?;
        let ed25519_sig: &[u8; 64] =
            ed25519_sig.try_into().map_err(|_| Error::BadSig)?;
        let ed25519_ok = ed25519_pk.verify(&m, &ed25519_sig.into()).is_ok();

        if mldsa_ok && ed25519_ok {
            Ok(())
        } else {
            trace!(
                "mldsa44-ed25519 verify failed: mldsa {mldsa_ok} ed25519 {ed25519_ok}"
            );
            Err(Error::BadSig)
        }
    }

    /// Builds M' for `msg`, with empty ctx (draft section 4.2.1).
    fn message(msg: &dyn SSHEncode) -> Result<[u8; Self::MESSAGE_LEN]> {
        let mut h = sha2::Sha512::new();
        sshwire::hash_ser(&mut h, msg)?;

        let mut m = [0; Self::MESSAGE_LEN];
        let (prefix, rest) = m.split_at_mut(PREFIX.len());
        prefix.copy_from_slice(PREFIX);
        let (label, rest) = rest.split_at_mut(Self::LABEL.len());
        label.copy_from_slice(Self::LABEL);
        // rest[0]: len(ctx), 0
        rest[1..].copy_from_slice(&h.finalize());
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::{MLDSA44Ed25519PubKey, PubKey};
    use crate::sshwire::{BinString, ssh_push_vec};

    type Key = MLDSA44Ed25519Key;

    /// SSHFP SHA-256 record of example key (draft section 6).
    const EXAMPLE_FINGERPRINT: &str =
        "2eb99bdc32f68032042d5e9865fac1b6a90496ffe7f5f1099c46822fa2287928";

    /// Example key seeds (draft-ietf-sshm-composite-sigs-01 appendix).
    fn example_seeds() -> [u8; Key::SEEDS_LEN] {
        sha2::Sha512::digest(b"Astride of a grave and a difficult birth").into()
    }

    fn example_key() -> Key {
        Key::from_seeds(&example_seeds())
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn example_key_fingerprint() {
        let k = example_key();
        let pubkey = PubKey::MLDSA44Ed25519(MLDSA44Ed25519PubKey {
            key: BinString(k.pubkey()),
        });
        let mut blob = vec![];
        ssh_push_vec(&mut blob, &pubkey).unwrap();
        assert_eq!(blob.len(), 1371);
        assert_eq!(hex(&sha2::Sha256::digest(&blob)), EXAMPLE_FINGERPRINT);
    }

    /// Loads example key from an OpenSSH private key written by `ssh-key`.
    #[cfg(all(feature = "openssh-key", feature = "alloc"))]
    #[test]
    fn example_key_openssh() {
        let k = ssh_key::private::MlDsa44Ed25519Keypair::from_seed(&example_seeds())
            .unwrap();
        let k = ssh_key::PrivateKey::from(k)
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        let k = SignKey::from_openssh(k.as_bytes()).unwrap();
        assert!(k == SignKey::MLDSA44Ed25519(example_key()));

        let fp = k.pubkey().fingerprint().unwrap();
        assert_eq!(hex(fp.as_bytes()), EXAMPLE_FINGERPRINT);
    }

    #[test]
    fn seeds_round_trip() {
        let k = Key::generate().unwrap();
        assert!(Key::from_seeds(&k.seeds()) == k);
    }

    #[test]
    fn both_components_checked() {
        let k = example_key();
        let msg = BinString(b"signed message");
        let sig = k.sign(&msg).unwrap();
        Key::verify(k.pubkey(), &msg, &sig).unwrap();

        // Byte in ML-DSA half, byte in Ed25519 half
        for pos in [10, Key::MLDSA_SIG_LEN + 10] {
            let mut bad = sig;
            bad[pos] ^= 1;
            assert!(Key::verify(k.pubkey(), &msg, &bad).is_err(), "pos {pos}");
        }

        let other = BinString(b"another message");
        assert!(Key::verify(k.pubkey(), &other, &sig).is_err());
        assert!(Key::verify(k.pubkey(), &msg, &sig[..Key::SIG_LEN - 1]).is_err());
        assert!(
            Key::verify(&k.pubkey()[..Key::PUBKEY_LEN - 1], &msg, &sig).is_err()
        );
    }
}
