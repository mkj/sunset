#[allow(unused_imports)]
use {
    crate::error::*,
    log::{debug, error, info, log, trace, warn},
};

use ecdsa::elliptic_curve::{self as ec, sec1};
use ecdsa::{SigningKey, VerifyingKey};

#[cfg(feature = "ecdsa256")]
use p256::NistP256;
#[cfg(feature = "ecdsa384")]
use p384::NistP384;
use sha2::Digest;

use crate::error;
use crate::packets;
use crate::sshwire::{self, SSHEncode};

use ecdsa::signature::{DigestVerifier as _, hazmat::PrehashSigner as _};

pub trait SunsetEcCurve:
    ecdsa::EcdsaCurve
    + ec::CurveArithmetic<
        AffinePoint: sec1::FromSec1Point<Self> + sec1::ToSec1Point<Self>,
    > + ec::Curve<FieldBytesSize: sec1::ModulusSize>
{
    /// RFC5656 6.1 identifier
    const IDENTIFIER: &str;
    type Hash: sshwire::SSHWireDigestUpdate
        + digest::Update
        + digest::HashMarker
        + Default
        + digest::FixedOutput;
}

#[cfg(feature = "ecdsa256")]
impl SunsetEcCurve for NistP256 {
    const IDENTIFIER: &str = "nistp256";
    type Hash = sha2::Sha256;
}
#[cfg(feature = "ecdsa384")]
impl SunsetEcCurve for NistP384 {
    const IDENTIFIER: &str = "nistp384";
    type Hash = sha2::Sha384;
}

// TODO: Ideally we could get rid of this and use Mpint::fixed_bytes() everywhere,
// but hybrid_array sizing is too hard.
pub(crate) fn copy_right_aligned(src: &[u8], dest: &mut [u8]) -> Result<(), ()> {
    let Some(offset) = dest.len().checked_sub(src.len()) else { return Err(()) };
    dest[offset..].copy_from_slice(src);
    Ok(())
}

pub fn verify_ecdsa<C: SunsetEcCurve>(
    k: &VerifyingKey<C>,
    msg: &dyn SSHEncode,
    sig: &packets::ECDSASig,
) -> Result<()>
where
    ecdsa::SignatureSize<C>: ec::array::ArraySize,
{
    // RFC5656 defined r and s as mpint, so SSH will trim leading zeros.
    // ecdsa crate requires exact sized inputs, so copy them in
    // zero padded (big endian).

    let mut pad_r = ecdsa::elliptic_curve::FieldBytes::<C>::default();
    let mut pad_s = ecdsa::elliptic_curve::FieldBytes::<C>::default();
    copy_right_aligned(sig.r.as_ref(), &mut pad_r).map_err(|_| {
        debug!("Bad signature r");
        error::BadSig.build()
    })?;
    copy_right_aligned(sig.s.as_ref(), &mut pad_s).map_err(|_| {
        debug!("Bad signature s");
        error::BadSig.build()
    })?;

    let sig = ecdsa::Signature::<C>::from_scalars(pad_r, pad_s).map_err(|_| {
        trace!("ECDSA bad signature");
        error::BadSig.build()
    })?;

    k.verify_digest(
        |d: &mut C::Hash| sshwire::hash_ser(d, msg).map_err(|_| ecdsa::Error::new()),
        &sig,
    )
    .map_err(|_| {
        trace!("ECDSA verify failed");
        Error::BadSig
    })
}

pub fn sign<C: SunsetEcCurve>(
    k: &SigningKey<C>,
    msg: &impl SSHEncode,
) -> Result<ecdsa::Signature<C>>
where
    SigningKey<C>: ecdsa::signature::hazmat::PrehashSigner<ecdsa::Signature<C>>,
{
    let mut h = C::Hash::default();
    sshwire::hash_ser(&mut h, msg)?;
    let h = h.finalize();
    k.sign_prehash(&h).map_err(|_| {
        trace!("ECDSA signing failed");
        Error::build_bug()
    })
}
