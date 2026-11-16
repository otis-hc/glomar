//! SM2 signatures (GB/T 32918.2-2016) on [`EcdsaKeyPair`]: the same keys,
//! PKCS#8 and SPKI encodings (`id-ecPublicKey` with SM2's curve, as GM/T
//! 0010 and OpenSSL write them), and signature formats as ECDSA, but SM2's
//! scheme, over `SM3(Z_A || M)`.
//!
//! [`EcdsaKeyPair`]: super::EcdsaKeyPair

use super::{CurveId, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm, Format};
use crate::digest;
use crate::error::Unspecified;
use crate::weierstrass::sm2::dsa;

/// The distinguishing identifier `sign` and `verify` hash into `Z_A`.
///
/// GM/T 0009-2012 §10's default, `"1234567812345678"`, as X.509 (GM/T
/// 0015) and OpenSSL use it. TLS 1.3 (RFC 8998 §3.2.1) uses
/// `"TLSv1.3+GM+Cipher+Suite"` instead: see [`sm2_digest`].
pub const SM2_DEFAULT_ID: &[u8] = b"1234567812345678";

/// SM2 signatures with SM3 (GB/T 32918.2-2016), ASN.1 DER `SEQUENCE { r
/// INTEGER, s INTEGER }` (GM/T 0009-2012 §7.3). Messages are hashed with
/// [`SM2_DEFAULT_ID`]. Not in `ring` or `aws-lc-rs`.
pub static SM2_SM3_ASN1: EcdsaVerificationAlgorithm = EcdsaVerificationAlgorithm {
    curve: CurveId::Sm2,
    digest: &digest::SM3,
    format: Format::Asn1,
    name: "SM2_SM3_ASN1",
};

/// [`SM2_SM3_ASN1`] with fixed-length `r || s` signatures, 64 bytes.
pub static SM2_SM3_FIXED: EcdsaVerificationAlgorithm = EcdsaVerificationAlgorithm {
    curve: CurveId::Sm2,
    digest: &digest::SM3,
    format: Format::Fixed,
    name: "SM2_SM3_FIXED",
};

/// Signing with [`SM2_SM3_ASN1`].
pub static SM2_SM3_ASN1_SIGNING: EcdsaSigningAlgorithm = EcdsaSigningAlgorithm(&SM2_SM3_ASN1);

/// Signing with [`SM2_SM3_FIXED`].
pub static SM2_SM3_FIXED_SIGNING: EcdsaSigningAlgorithm = EcdsaSigningAlgorithm(&SM2_SM3_FIXED);

/// `e = SM3(Z_A || message)` (GB/T 32918.2-2016 §6.1), what an SM2
/// signature signs.
///
/// For `public_key` (uncompressed SEC 1, as
/// [`KeyPair::public_key`](super::super::KeyPair::public_key) gives it) and
/// the distinguishing identifier `id`. Sign it with
/// [`EcdsaKeyPair::sign_digest`](super::EcdsaKeyPair::sign_digest) and
/// check it with `verify_digest`, for an identifier other than
/// [`SM2_DEFAULT_ID`]. Not in `ring` or `aws-lc-rs`.
///
/// # Errors
///
/// [`Unspecified`] if `public_key` is not an uncompressed point's 65
/// bytes, or `id` is longer than 8191 bytes (its bit length must fit in
/// two bytes).
///
/// # Example
///
/// ```
/// use glomar::signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey};
///
/// let key = EcdsaKeyPair::generate(&signature::SM2_SM3_ASN1_SIGNING)?;
/// let id = b"TLSv1.3+GM+Cipher+Suite";
/// let e = signature::sm2_digest(key.public_key().as_ref(), id, b"hello")?;
/// let sig = key.sign_digest(&e)?;
///
/// let peer = UnparsedPublicKey::new(&signature::SM2_SM3_ASN1, key.public_key().as_ref());
/// peer.verify_digest(&e, sig.as_ref())?;
/// # Ok::<(), glomar::error::Unspecified>(())
/// ```
pub fn sm2_digest(
    public_key: &[u8],
    id: &[u8],
    message: &[u8],
) -> Result<digest::Digest, Unspecified> {
    dsa::message_digest(id, public_key, message).ok_or(Unspecified)
}
