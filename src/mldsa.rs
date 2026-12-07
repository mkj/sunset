//! `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` composite signatures.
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

#[cfg(feature = "mldsa87")]
use {
    ml_dsa::MlDsa87,
    sshwire::{Blob, Mpint, SSHDecode, SSHSink, SSHSource, WireError, WireResult},
    sunset_sshwire_derive::{SSHDecode, SSHEncode},
};

use crate::*;
use sshwire::SSHEncode;

const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// Builds M' = Prefix || Label || len(ctx) || ctx || SHA512(M), with empty ctx
/// (draft section 4.2.1).
fn message<const N: usize>(label: &[u8], msg: &dyn SSHEncode) -> Result<[u8; N]> {
    let mut h = sha2::Sha512::new();
    sshwire::hash_ser(&mut h, msg)?;

    let mut m = [0; N];
    let (prefix, rest) = m.split_at_mut(PREFIX.len());
    prefix.copy_from_slice(PREFIX);
    let (l, rest) = rest.split_at_mut(label.len());
    l.copy_from_slice(label);
    // rest[0]: len(ctx), 0
    rest[1..].copy_from_slice(&h.finalize());
    Ok(m)
}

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
        let m: [u8; Self::MESSAGE_LEN] = message(Self::LABEL, msg)?;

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

        let m: [u8; Self::MESSAGE_LEN] = message(Self::LABEL, msg)?;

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
}

/// `ssh-mldsa87-p384` private key.
#[cfg(feature = "mldsa87")]
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct MLDSA87P384Key {
    mldsa_seed: ml_dsa::Seed,
    p384: p384::ecdsa::SigningKey,
    #[zeroize(skip)]
    pubkey: [u8; MLDSA87P384Key::PUBKEY_LEN],
}

#[cfg(feature = "mldsa87")]
impl MLDSA87P384Key {
    const LABEL: &[u8; 33] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

    const MLDSA_PK_LEN: usize = 2592;
    const MLDSA_SIG_LEN: usize = 4627;
    /// Uncompressed SEC1 point length.
    const Q_LEN: usize = 97;

    /// Composite public key length (ML-DSA-87 key || string Q).
    pub(crate) const PUBKEY_LEN: usize = Self::MLDSA_PK_LEN + 4 + Self::Q_LEN;
    /// Maximum composite signature length (ML-DSA-87 signature || mpint r || mpint s).
    pub(crate) const MAX_SIG_LEN: usize = Self::MLDSA_SIG_LEN + 2 * (4 + 1 + 48);

    /// Length of M' = Prefix || Label || len(ctx) || ctx || SHA512(M).
    const MESSAGE_LEN: usize = PREFIX.len() + Self::LABEL.len() + 1 + 64;

    /// Creates a key from an ML-DSA-87 seed and big-endian P-384 scalar `d`.
    pub(crate) fn new(mldsa_seed: &[u8; 32], d: &[u8]) -> Result<Self> {
        let mut padded = Zeroizing::new(p384::FieldBytes::default());
        sign::copy_right_aligned(d, &mut padded).map_err(|_| Error::BadKey)?;
        let d = p384::SecretKey::from_bytes(&padded).map_err(|_| Error::BadKey)?;
        Ok(Self::from_parts(mldsa_seed, d.into()))
    }

    fn from_parts(mldsa_seed: &[u8; 32], p384: p384::ecdsa::SigningKey) -> Self {
        let mldsa_seed = ml_dsa::Seed::from(*mldsa_seed);
        let mldsa = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&mldsa_seed);

        let mut pubkey = [0; Self::PUBKEY_LEN];
        let (mldsa_pk, q) = pubkey.split_at_mut(Self::MLDSA_PK_LEN);
        mldsa_pk.copy_from_slice(&mldsa.verifying_key().encode());
        let (q_len, q) = q.split_at_mut(4);
        q_len.copy_from_slice(&(Self::Q_LEN as u32).to_be_bytes());
        q.copy_from_slice(p384.verifying_key().to_sec1_point(false).as_bytes());

        Self { mldsa_seed, p384, pubkey }
    }

    pub(crate) fn generate() -> Result<Self> {
        use p384::elliptic_curve::Generate;

        let mut mldsa_seed = Zeroizing::new([0; 32]);
        random::fill_random(mldsa_seed.as_mut())?;
        let d = p384::SecretKey::generate_from_rng(&mut random::rng());
        Ok(Self::from_parts(&mldsa_seed, d.into()))
    }

    /// Loads a key from `ssh-key`.
    #[cfg(feature = "openssh-key")]
    pub(crate) fn from_ssh_key(
        k: &ssh_key::private::MlDsa87P384Keypair,
    ) -> Result<Self> {
        use ssh_key::encoding::Encode;

        // string composite_private_key
        let mut buf = Zeroizing::new([0; 4 + 32 + 4 + 1 + 48]);
        k.private().encode(&mut buf.as_mut_slice()).map_err(|_| Error::BadKey)?;
        let (k, _) = sshwire::read_ssh::<Self>(buf.as_ref(), None)?;
        Ok(k)
    }

    pub(crate) fn pubkey(&self) -> &[u8; Self::PUBKEY_LEN] {
        &self.pubkey
    }

    pub(crate) fn sign(
        &self,
        msg: &dyn SSHEncode,
    ) -> Result<heapless::Vec<u8, { Self::MAX_SIG_LEN }>> {
        let m: [u8; Self::MESSAGE_LEN] = message(Self::LABEL, msg)?;

        let mldsa =
            ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&self.mldsa_seed);
        let mldsa_sig = mldsa
            .sign_randomized(&m, Self::LABEL, &mut random::rng())
            .map_err(|_| {
            trace!("ML-DSA signing failed");
            Error::build_bug()
        })?;

        let ecdsa_sig: p384::ecdsa::Signature =
            self.p384.try_sign(&m).map_err(|_| {
                trace!("ECDSA signing failed");
                Error::build_bug()
            })?;
        let (r, s) = ecdsa_sig.split_bytes();
        let rs = packets::ECDSASig { r: Mpint::new(&r), s: Mpint::new(&s) };

        let mut sig = heapless::Vec::new();
        // OK unwrap: capacity is MAX_SIG_LEN
        sig.resize_default(Self::MAX_SIG_LEN).unwrap();
        let (sig_mldsa, sig_rs) = sig.split_at_mut(Self::MLDSA_SIG_LEN);
        sig_mldsa.copy_from_slice(&mldsa_sig.encode());
        let rs_len = sshwire::write_ssh(sig_rs, &rs)?;
        sig.truncate(Self::MLDSA_SIG_LEN + rs_len);
        Ok(sig)
    }

    /// Verifies a composite signature.
    ///
    /// Fails unless both ML-DSA-87 and ECDSA P-384 signatures verify.
    pub(crate) fn verify(
        pubkey: &[u8],
        msg: &dyn SSHEncode,
        sig: &[u8],
    ) -> Result<()> {
        if pubkey.len() != Self::PUBKEY_LEN {
            return Err(Error::BadKey);
        }
        let (mldsa_pk, q) = pubkey.split_at(Self::MLDSA_PK_LEN);
        let (q_len, q) = q.split_at(4);
        if q_len != (Self::Q_LEN as u32).to_be_bytes() {
            return Err(Error::BadKey);
        }
        let (mldsa_sig, rs) =
            sig.split_at_checked(Self::MLDSA_SIG_LEN).ok_or(Error::BadSig)?;

        let m: [u8; Self::MESSAGE_LEN] = message(Self::LABEL, msg)?;

        let mldsa_pk = EncodedVerifyingKey::<MlDsa87>::try_from(mldsa_pk)
            .map_err(|_| Error::BadKey)?;
        let mldsa_pk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&mldsa_pk);
        let mldsa_sig = EncodedSignature::<MlDsa87>::try_from(mldsa_sig)
            .ok()
            .and_then(|s| ml_dsa::Signature::decode(&s))
            .ok_or(Error::BadSig)?;
        let mldsa_ok = mldsa_pk.verify_with_context(&m, Self::LABEL, &mldsa_sig);

        let q = p384::ecdsa::VerifyingKey::from_sec1_bytes(q)
            .map_err(|_| Error::BadKey)?;
        let (packets::ECDSASig { r, s }, rs_len) =
            sshwire::read_ssh::<packets::ECDSASig>(rs, None)
                .map_err(|_| Error::BadSig)?;
        if rs_len != rs.len() {
            return Err(Error::BadSig);
        }
        let mut pad_r = p384::FieldBytes::default();
        let mut pad_s = p384::FieldBytes::default();
        sign::copy_right_aligned(r.as_ref(), &mut pad_r)
            .map_err(|_| Error::BadSig)?;
        sign::copy_right_aligned(s.as_ref(), &mut pad_s)
            .map_err(|_| Error::BadSig)?;
        let ecdsa_sig = p384::ecdsa::Signature::from_scalars(pad_r, pad_s)
            .map_err(|_| Error::BadSig)?;
        let ecdsa_ok = q.verify(&m, &ecdsa_sig).is_ok();

        if mldsa_ok && ecdsa_ok {
            Ok(())
        } else {
            trace!("mldsa87-p384 verify failed: mldsa {mldsa_ok} ecdsa {ecdsa_ok}");
            Err(Error::BadSig)
        }
    }
}

/// Composite private key (ML-DSA-87 seed || mpint d), draft section 4.1.2.2.
#[cfg(feature = "mldsa87")]
#[derive(SSHEncode, SSHDecode)]
struct MLDSA87P384Private<'a> {
    mldsa_seed: &'a [u8; 32],
    d: Mpint<'a>,
}

/// Encodes `string composite_private_key`.
#[cfg(feature = "mldsa87")]
impl SSHEncode for MLDSA87P384Key {
    fn enc(&self, s: &mut dyn SSHSink) -> WireResult<()> {
        let mldsa_seed = Zeroizing::new(self.mldsa_seed.into());
        let d = Zeroizing::new(self.p384.to_bytes());
        Blob(MLDSA87P384Private { mldsa_seed: &mldsa_seed, d: Mpint::new(&d) })
            .enc(s)
    }
}

#[cfg(feature = "mldsa87")]
impl<'de> SSHDecode<'de> for MLDSA87P384Key {
    fn dec<S>(s: &mut S) -> WireResult<Self>
    where
        S: SSHSource<'de>,
    {
        let Blob(k) = Blob::<MLDSA87P384Private>::dec(s)?;
        Self::new(k.mldsa_seed, k.d.as_ref()).map_err(|_| WireError::BadKey)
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

#[cfg(all(test, feature = "mldsa87"))]
mod tests_mldsa87 {
    use super::*;
    use crate::packets::{MLDSA87P384PubKey, PubKey};
    use crate::sshnames::SSH_NAME_MLDSA87_P384;
    use crate::sshwire::{BinString, ssh_push_vec};

    type Key = MLDSA87P384Key;

    /// SSHFP SHA-256 record of example key (draft section 6).
    const EXAMPLE_FINGERPRINT: &str =
        "db7feec102ec9bad805f2a068069c5a324ab928e9bca04ce20c4742c9b893cdd";

    /// SHA-256 of example key in agent format (draft appendix).
    const EXAMPLE_PRIVATE_SHA256: &str =
        "a77a3941f7c852cf408bf0a6cbeadda9a3a3d610ec8d83260f050851bd4af275";

    /// Example key ML-DSA-87 seed || P-384 `d` (draft-ietf-sshm-composite-sigs-01 appendix).
    const EXAMPLE_SEED: [u8; 80] = [
        0x68, 0x92, 0xe5, 0xd6, 0x80, 0x2b, 0x31, 0xb0, 0xf8, 0xe2, 0xf1, 0xff,
        0x55, 0x41, 0x84, 0xaa, 0x0f, 0x2c, 0x54, 0x68, 0x8d, 0xa7, 0x59, 0x6c,
        0x12, 0xc5, 0x55, 0x61, 0x7e, 0x7c, 0x8e, 0x54, 0x95, 0x37, 0x4a, 0x69,
        0xaa, 0xd6, 0x21, 0xa5, 0x35, 0x34, 0xd7, 0x11, 0xfc, 0x4c, 0x39, 0x4b,
        0xa4, 0x30, 0x35, 0x29, 0x98, 0x20, 0x91, 0xbf, 0xd2, 0x1a, 0xc4, 0x6a,
        0x48, 0x92, 0xa2, 0xe3, 0x4d, 0xa5, 0xe4, 0x37, 0x8a, 0x0c, 0x38, 0x51,
        0xda, 0x64, 0x4e, 0x19, 0xbe, 0x64, 0xe6, 0xd2,
    ];

    fn example_key() -> Key {
        let (mldsa_seed, d) = EXAMPLE_SEED.split_at(32);
        Key::new(mldsa_seed.try_into().unwrap(), d).unwrap()
    }

    #[cfg(all(feature = "openssh-key", feature = "alloc"))]
    fn example_ssh_key() -> ssh_key::private::MlDsa87P384Keypair {
        let (mldsa_seed, d) = EXAMPLE_SEED.split_at(32);
        ssh_key::private::MlDsa87P384PrivateKey::new(
            mldsa_seed.try_into().unwrap(),
            p384::SecretKey::from_slice(d).unwrap(),
        )
        .into()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn example_key_fingerprint() {
        let k = example_key();
        let pubkey =
            PubKey::MLDSA87P384(MLDSA87P384PubKey { key: BinString(k.pubkey()) });
        let mut blob = vec![];
        ssh_push_vec(&mut blob, &pubkey).unwrap();
        assert_eq!(blob.len(), 2717);
        assert_eq!(hex(&sha2::Sha256::digest(&blob)), EXAMPLE_FINGERPRINT);
    }

    #[test]
    fn example_key_private() {
        let k = example_key();
        let mut h = sha2::Sha256::new();
        sshwire::hash_ser(&mut h, &SSH_NAME_MLDSA87_P384).unwrap();
        sshwire::hash_ser(&mut h, &BinString(k.pubkey())).unwrap();
        sshwire::hash_ser(&mut h, &k).unwrap();
        assert_eq!(hex(&h.finalize()), EXAMPLE_PRIVATE_SHA256);

        let mut enc = vec![];
        ssh_push_vec(&mut enc, &k).unwrap();
        let (dec, _) = sshwire::read_ssh::<Key>(&enc, None).unwrap();
        assert!(dec == k);
    }

    /// Loads example key from an OpenSSH private key written by `ssh-key`.
    #[cfg(all(feature = "openssh-key", feature = "alloc"))]
    #[test]
    fn example_key_openssh() {
        let k = ssh_key::PrivateKey::from(example_ssh_key())
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();
        let k = SignKey::from_openssh(k.as_bytes()).unwrap();
        assert!(k == SignKey::MLDSA87P384(example_key()));

        let fp = k.pubkey().fingerprint().unwrap();
        assert_eq!(hex(fp.as_bytes()), EXAMPLE_FINGERPRINT);
    }

    /// Cross-checks signatures with `ssh-key`.
    #[cfg(all(feature = "openssh-key", feature = "alloc"))]
    #[test]
    fn ssh_key_signatures() {
        use p384::ecdsa::signature::{Signer, Verifier};

        let k = example_key();
        let theirs = example_ssh_key();
        let msg = BinString(b"signed message");
        let mut raw = vec![];
        ssh_push_vec(&mut raw, &msg).unwrap();

        let sig: ssh_key::Signature = theirs.try_sign(&raw).unwrap();
        Key::verify(k.pubkey(), &msg, sig.as_bytes()).unwrap();

        let sig = k.sign(&msg).unwrap();
        let sig =
            ssh_key::Signature::new(ssh_key::Algorithm::MlDsa87P384, sig.to_vec())
                .unwrap();
        let theirs: &ssh_key::public::MlDsa87P384PublicKey = theirs.as_ref();
        theirs.verify(&raw, &sig).unwrap();
    }

    #[test]
    fn both_components_checked() {
        let k = example_key();
        let msg = BinString(b"signed message");
        let sig = k.sign(&msg).unwrap();
        Key::verify(k.pubkey(), &msg, &sig).unwrap();

        // Byte in ML-DSA signature, byte in r
        for pos in [10, Key::MLDSA_SIG_LEN + 10] {
            let mut bad = sig.clone();
            bad[pos] ^= 1;
            assert!(Key::verify(k.pubkey(), &msg, &bad).is_err(), "pos {pos}");
        }

        let other = BinString(b"another message");
        assert!(Key::verify(k.pubkey(), &other, &sig).is_err());
        assert!(Key::verify(k.pubkey(), &msg, &sig[..sig.len() - 1]).is_err());
        let mut long = sig.clone();
        long.push(0).unwrap();
        assert!(Key::verify(k.pubkey(), &msg, &long).is_err());
        assert!(
            Key::verify(&k.pubkey()[..Key::PUBKEY_LEN - 1], &msg, &sig).is_err()
        );
    }
}
