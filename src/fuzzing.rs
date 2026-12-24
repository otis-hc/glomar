//! Internal entry points for `fuzz/`. Compiled only with `--cfg fuzzing`,
//! which `cargo fuzz` sets; never part of the public API.

use crate::curve25519;
use crate::platform::dit;

/// Raw X25519, without the all-zero check.
#[must_use]
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    curve25519::x25519(scalar, u, &dit::enable())
}

/// Fixed-base X25519.
#[must_use]
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    curve25519::x25519_base(scalar, &dit::enable())
}

/// Whether `verify` may refuse what `ring` accepts: `public_key` does not
/// decode (RFC 8032 §5.1.3), or it or `r` has small order.
#[must_use]
pub fn ed25519_stricter_than_ring(public_key: &[u8; 32], r: &[u8; 32]) -> bool {
    use curve25519::edwards::{Point, decode_affine};
    let small =
        |p: &[u8; 32]| decode_affine(p).is_some_and(|p| Point::from_affine(p).has_small_order());
    decode_affine(public_key).is_none() || small(public_key) || small(r)
}

/// Deterministic RFC 8032 signing, which the public API hedges.
#[must_use]
pub fn ed25519_sign_deterministic(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let dit = dit::enable();
    let secret = curve25519::ed25519::ExpandedSecret::from_seed(seed, &dit);
    secret.sign(&secret.public_key(&dit), msg, &dit)
}

/// A short Weierstrass curve.
#[derive(Clone, Copy, Debug)]
pub enum Curve {
    /// NIST P-256 (secp256r1).
    P256,
    /// NIST P-384 (secp384r1).
    P384,
    /// NIST P-521 (secp521r1).
    P521,
    /// secp256k1.
    Secp256k1,
    /// brainpoolP256r1.
    BrainpoolP256R1,
    /// brainpoolP384r1.
    BrainpoolP384R1,
    /// brainpoolP512r1.
    BrainpoolP512R1,
}

macro_rules! on_curve {
    ($curve:expr, $f:ident($($arg:expr),*)) => {
        match $curve {
            Curve::P256 => $f::<crate::weierstrass::p256::P256>($($arg),*),
            Curve::P384 => $f::<crate::weierstrass::p384::P384>($($arg),*),
            Curve::P521 => $f::<crate::weierstrass::p521::P521>($($arg),*),
            Curve::Secp256k1 => $f::<crate::weierstrass::secp256k1::Secp256k1>($($arg),*),
            Curve::BrainpoolP256R1 => $f::<crate::weierstrass::brainpool::BrainpoolP256R1>($($arg),*),
            Curve::BrainpoolP384R1 => $f::<crate::weierstrass::brainpool::BrainpoolP384R1>($($arg),*),
            Curve::BrainpoolP512R1 => $f::<crate::weierstrass::brainpool::BrainpoolP512R1>($($arg),*),
        }
    };
}

/// Raw ECDH (SEC 1 §3.3.1): the x-coordinate of `[d]Q` into `out`. `false`
/// unless `d` is in `[1, n - 1]` and `peer` is an uncompressed point on the
/// curve.
#[must_use]
pub fn ecdh(curve: Curve, d: &[u8], peer: &[u8], out: &mut [u8]) -> bool {
    fn on<C: crate::weierstrass::Curve>(d: &[u8], peer: &[u8], out: &mut [u8]) -> bool {
        use crate::field::Field;
        crate::weierstrass::ecdh::<C>(d, peer, &dit::enable(), |s| s.x.write_be(out)).is_ok()
    }
    on_curve!(curve, on(d, peer, out))
}

/// Deterministic RFC 6979 ECDSA, which the public API hedges.
///
/// The curve's usual hash: SHA-256 for 256-bit curves, SHA-384, and SHA-512
/// for P-521 and brainpoolP512r1. `r` and `s` into the two buffers. `false`
/// unless `d` is in `[1, n - 1]`.
#[must_use]
pub fn ecdsa_sign_deterministic(
    curve: Curve,
    d: &[u8],
    msg: &[u8],
    r: &mut [u8],
    s: &mut [u8],
) -> bool {
    fn on<C: crate::weierstrass::Curve>(
        digest: &'static crate::digest::Algorithm,
        d: &[u8],
        msg: &[u8],
        r: &mut [u8],
        s: &mut [u8],
    ) -> bool {
        use crate::field::Field as _;
        let valid = C::Scalar::from_be(d).is_some_and(|d| !d.is_zero().declassify());
        valid
            && crate::weierstrass::ecdsa::sign::<C>(
                d,
                &crate::digest::digest(digest, msg),
                None,
                r,
                s,
                &dit::enable(),
            )
            .is_some()
    }
    let digest = match curve {
        Curve::P256 | Curve::Secp256k1 | Curve::BrainpoolP256R1 => &crate::digest::SHA256,
        Curve::P384 | Curve::BrainpoolP384R1 => &crate::digest::SHA384,
        Curve::P521 | Curve::BrainpoolP512R1 => &crate::digest::SHA512,
    };
    on_curve!(curve, on(digest, d, msg, r, s))
}

/// Deterministic RFC 6979 DSA, which the public API hedges; `r` and `s`,
/// each as long as `q`, into the two buffers.
#[must_use]
pub fn dsa_sign_deterministic(
    key_pair: &crate::signature::DsaKeyPair,
    digest: &crate::digest::Digest,
    r: &mut [u8],
    s: &mut [u8],
) -> bool {
    key_pair.sign_rs(digest, None, r, s).is_some()
}

/// Raw X448, without the all-zero check.
#[must_use]
pub fn x448(scalar: &[u8; 56], u: &[u8; 56]) -> [u8; 56] {
    crate::curve448::x448(scalar, u, &dit::enable())
}

/// Fixed-base X448.
#[must_use]
pub fn x448_base(scalar: &[u8; 56]) -> [u8; 56] {
    crate::curve448::x448_base(scalar, &dit::enable())
}

/// Deterministic RFC 8032 Ed448 signing, which the public API hedges.
#[must_use]
pub fn ed448_sign_deterministic(seed: &[u8; 57], msg: &[u8]) -> [u8; 114] {
    let dit = dit::enable();
    let secret = crate::curve448::ed448::ExpandedSecret::from_seed(seed, &dit);
    secret.sign(&secret.public_key(&dit), msg, &dit)
}

/// Deterministic ML-KEM key generation, `ML-KEM.KeyGen_internal(d, z)`.
///
/// # Errors
///
/// Never for ML-KEM.
pub fn ml_kem_keygen(
    alg: &'static crate::kem::Algorithm,
    d: &[u8; 32],
    z: &[u8; 32],
) -> Result<crate::kem::DecapsulationKey, crate::error::KeyRejected> {
    crate::kem::DecapsulationKey::expand(alg, [*d, *z].as_flattened())
}

/// Deterministic encapsulation: ML-KEM's `ML-KEM.Encaps_internal(ek, m)`
/// (32 bytes), NTRU Prime's `randombytes` stream (32 bytes), HQC's
/// `m || salt` (`k + 16` bytes), or `FrodoKEM`'s `mu || salt` (`3 len_sec / 8`
/// bytes, `len_sec / 8` for `eFrodoKEM`).
///
/// # Errors
///
/// If `m` is not the scheme's length.
pub fn kem_encapsulate(
    ek: &crate::kem::EncapsulationKey,
    m: &[u8],
) -> Result<(crate::kem::Ciphertext<'static>, crate::kem::SharedSecret), crate::error::Unspecified>
{
    ek.encapsulate_with(m)
}

/// ML-DSA or SLH-DSA signing with the given randomness (ML-DSA's 32-byte
/// `rnd`, SLH-DSA's `n`-byte `addrnd`), which the public API draws itself.
/// `signature` must be exactly `signature_len` bytes.
#[must_use]
pub fn pqdsa_sign(
    key_pair: &crate::signature::PqdsaKeyPair,
    msg: &[u8],
    rnd: &[u8],
    signature: &mut [u8],
) -> bool {
    key_pair.sign_with(msg, &[], rnd, signature)
}

/// UOV signing with the given 16-byte salt, which the public API draws
/// itself. `signature` must hold at least `signature_len` bytes.
#[must_use]
pub fn uov_sign(
    key_pair: &crate::signature::UovKeyPair,
    msg: &[u8],
    salt: &[u8; 16],
    signature: &mut [u8],
) -> bool {
    key_pair.sign_with(msg, salt, signature).is_ok()
}

/// AEGIS-128L (16-byte key and nonce) or AEGIS-256 (32-byte) on bitsliced
/// AES rounds, whatever the CPU has: the public API's tier is the other
/// side of the differential. Encrypts `data` in place and returns the tag.
#[must_use]
pub fn aegis_soft(key: &[u8], nonce: &[u8], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    crate::modes::aegis::soft_seal(key, nonce, aad, data)
}
