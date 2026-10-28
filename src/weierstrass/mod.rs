//! Short Weierstrass curves of prime order: NIST P-256, P-384 and P-521
//! (SP 800-186, identical to SEC 2's secp256r1, secp384r1 and secp521r1) and
//! secp256k1 (SEC 2 §2.4.1). Field and scalar arithmetic is fiat-crypto's;
//! P-384 and P-521 scalar multiplication runs on s2n-bignum's verified
//! assembly where it is linked.
//!
//! Every curve has cofactor 1, so a point on the curve other than the
//! identity generates the whole group.

pub(crate) mod ecdsa;
pub(crate) mod p256;
pub(crate) mod p384;
pub(crate) mod p521;
pub(crate) mod point;
pub(crate) mod secp256k1;

use crate::error::Unspecified;
use crate::field::{Field, MAX_LEN, Scalar};
use crate::platform::ct::Choice;
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;
use point::Point;

/// A curve `y^2 = x^3 + ax + b` with `a = -3` or `a = 0`, and its base point
/// `G` of prime order `n`.
pub(crate) trait Curve: Sized + 'static {
    type Fe: Field;
    type Scalar: Scalar;
    const A_IS_ZERO: bool;
    const B: Self::Fe;
    const G: Affine<Self>;
    /// The bit length of `n`.
    const N_BITS: u32;
    /// The named curve's encoded `OBJECT IDENTIFIER` (RFC 5480 §2.1.1.1,
    /// SEC 2 §A.2).
    const OID: &'static [u8];
    /// `(p + 1) / 4`. Every curve here has `p ≡ 3 (mod 4)`, so `a^SQRT_EXP`
    /// is a square root of `a` if `a` has one.
    const SQRT_EXP: &'static [u64];

    /// `[k]P` for `P` on the curve, and whether it is the identity, in which
    /// case the point is `(0, 0)`. Constant time.
    fn mul(k: &Self::Scalar, p: &Affine<Self>) -> (Affine<Self>, Choice) {
        Point::from_affine(p).mul(k).to_affine()
    }
}

/// A point other than the identity, `(x, y)`.
pub(crate) struct Affine<C: Curve> {
    pub(crate) x: C::Fe,
    pub(crate) y: C::Fe,
}

impl<C: Curve> Clone for Affine<C> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<C: Curve> Copy for Affine<C> {}

/// The length of an uncompressed point, `1 + 2 * LEN`.
pub(crate) const fn point_len<C: Curve>() -> usize {
    C::Fe::LEN.saturating_mul(2).saturating_add(1)
}

/// The longest uncompressed point (P-521's), in bytes.
pub(crate) const MAX_POINT_LEN: usize = 1 + 2 * MAX_LEN;

impl<C: Curve> Affine<C> {
    /// SEC 1 §2.3.4 for the uncompressed form `0x04 || X || Y` only, as
    /// `ring` accepts: `None` unless both coordinates are below `p` and the
    /// point is on the curve (SP 800-56A §5.6.2.3.3 full validation, since
    /// the cofactor is 1). Variable time: public keys only.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first()? {
            (0x04, xy) => Self::from_xy(xy),
            _ => None,
        }
    }

    /// SEC 1 §2.3.4 for every form `aws-lc-rs` accepts: uncompressed;
    /// compressed, `0x02 | ỹ || X`; and hybrid, `0x06 | ỹ || X || Y`, whose
    /// `ỹ` must be `Y`'s parity. Validated as [`Self::decode`]. Variable time.
    pub(crate) fn decode_sec1(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first()? {
            (0x04, xy) => Self::from_xy(xy),
            (&tag @ (0x06 | 0x07), xy) => Self::from_xy(xy).filter(|p| p.y_parity() == tag & 1),
            (&tag @ (0x02 | 0x03), x) => Self::decompress(x, tag & 1),
            _ => None,
        }
    }

    fn from_xy(xy: &[u8]) -> Option<Self> {
        if xy.len() != C::Fe::LEN.saturating_mul(2) {
            return None;
        }
        let (x, y) = xy.split_at_checked(C::Fe::LEN)?;
        let point = Self {
            x: C::Fe::from_be(x)?,
            y: C::Fe::from_be(y)?,
        };
        point
            .y
            .square()
            .vartime_eq(&rhs::<C>(&point.x))
            .then_some(point)
    }

    /// The point with x-coordinate `x` and a `y` of parity `parity`. No
    /// point has `y = 0`, which would have order 2 in a group of odd order.
    fn decompress(x: &[u8], parity: u8) -> Option<Self> {
        let x = C::Fe::from_be(x)?;
        let y_squared = rhs::<C>(&x);
        let y = crate::field::pow(&y_squared, C::SQRT_EXP);
        if !y.square().vartime_eq(&y_squared) {
            return None;
        }
        let point = Self { x, y };
        Some(if point.y_parity() == parity {
            point
        } else {
            Self { x, y: y.negate() }
        })
    }

    fn y_parity(&self) -> u8 {
        let mut y = [0; MAX_LEN];
        self.y.write_be(&mut y);
        y.get(C::Fe::LEN.saturating_sub(1)).map_or(0, |b| b & 1)
    }

    /// The SEC 1 §2.3.3 uncompressed encoding, into the first
    /// [`point_len`] bytes of `out`.
    pub(crate) fn encode(&self, out: &mut [u8]) {
        let len = C::Fe::LEN;
        if let Some((tag, xy)) = out.split_first_mut() {
            *tag = 0x04;
            let (x, y) = xy.split_at_mut(len.min(xy.len()));
            self.x.write_be(x);
            self.y.write_be(y);
        }
    }
}

/// `x^3 + ax + b`.
fn rhs<C: Curve>(x: &C::Fe) -> C::Fe {
    let rhs = x.square().mul(x).add(&C::B);
    if C::A_IS_ZERO {
        rhs
    } else {
        rhs.sub(&x.add(x).add(x))
    }
}

/// A uniformly random scalar in `[1, n - 1]`, by FIPS 186-5 §A.2.2's
/// rejection sampling, into the first `LEN` bytes of `out`.
///
/// # Errors
///
/// [`Unspecified`] if `rng` fails, or (with probability below `2^-100`)
/// every candidate is rejected.
pub(crate) fn generate_scalar<C: Curve>(
    rng: &dyn SecureRandom,
    out: &mut [u8],
) -> Result<(), Unspecified> {
    let bytes = out.get_mut(..C::Scalar::LEN).ok_or(Unspecified)?;
    // Each candidate is below n with probability at least 1/2.
    for _ in 0..100 {
        rng.fill(bytes)?;
        if let Some(top) = bytes.first_mut() {
            // Clears the bits above n's top bit (P-521's 7 spare bits).
            *top &= 0xff_u8
                .checked_shr(8u32.wrapping_sub(C::N_BITS & 7))
                .unwrap_or(0xff);
        }
        if let Some(mut k) = C::Scalar::from_be(bytes) {
            let zero = k.is_zero().bit();
            k.zeroize();
            if zero == 0 {
                return Ok(());
            }
        }
    }
    bytes.zeroize();
    Err(Unspecified)
}

/// Whether `d` is a private key: `LEN` bytes encoding a scalar in
/// `[1, n - 1]`. Constant time but for the result.
pub(crate) fn in_range<C: Curve>(d: &[u8]) -> bool {
    C::Scalar::from_be(d).is_some_and(|mut scalar| {
        let zero = scalar.is_zero().bit() == 1;
        scalar.zeroize();
        !zero
    })
}

/// `[d]G`, uncompressed, into `out`. `d` is a valid private key.
pub(crate) fn public_key<C: Curve>(d: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
    let (mut d, valid) = C::Scalar::from_be_ct(d);
    let (point, identity) = C::mul(&d, &C::G);
    d.zeroize();
    if valid.bit() == 0 || identity.bit() == 1 {
        return Err(Unspecified);
    }
    point.encode(out);
    Ok(())
}

/// The SEC 1 §3.3.1 ECDH primitive: the x-coordinate of `[d]Q`, into the
/// first `LEN` bytes of `out`, for a valid private key `d` and a peer key
/// `Q` that [`Affine::decode`] accepts.
///
/// # Errors
///
/// [`Unspecified`] if `peer` is not a valid public key.
pub(crate) fn ecdh<C: Curve>(d: &[u8], peer: &[u8], out: &mut [u8]) -> Result<(), Unspecified> {
    let q = Affine::<C>::decode(peer).ok_or(Unspecified)?;
    let (mut shared, identity) = shared_point::<C>(d, &q);
    // Unreachable for valid inputs: the group has prime order and `d` is
    // in `[1, n - 1]`.
    if identity.bit() == 1 {
        return Err(Unspecified);
    }
    shared.x.write_be(out);
    shared.x.zeroize();
    shared.y.zeroize();
    Ok(())
}

/// `[d]Q` and whether it is the identity; `d` must be a valid scalar
/// encoding. Constant time.
pub(crate) fn shared_point<C: Curve>(d: &[u8], q: &Affine<C>) -> (Affine<C>, Choice) {
    let (mut d, _) = C::Scalar::from_be_ct(d);
    let shared = C::mul(&d, q);
    d.zeroize();
    shared
}

/// [`Curve::mul`] on s2n-bignum's `mul`, which takes and returns words and
/// gives `(0, 0)` for the identity.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    any(target_os = "linux", target_os = "android"),
    not(miri)
))]
fn s2n_mul<C: Curve, const W: usize>(
    k: &C::Scalar,
    point: &Affine<C>,
    mul: impl Fn(&[u64; W], &crate::s2n_bignum::Affine<W>) -> crate::s2n_bignum::Affine<W>,
) -> (Affine<C>, Choice) {
    use crate::platform::zeroize::overwrite;
    let mut buf = [0; MAX_LEN];
    let buf = buf.get_mut(..C::Fe::LEN).unwrap_or_default();
    k.write_be(buf);
    let mut scalar = crate::field::words_from_be::<W>(buf);
    point.x.write_be(buf);
    let x = crate::field::words_from_be::<W>(buf);
    point.y.write_be(buf);
    let y = crate::field::words_from_be::<W>(buf);

    let [x, y] = mul(&scalar, &[x, y]);
    overwrite(&mut scalar, [0; W]);
    let any = x
        .iter()
        .chain(&y)
        .fold(0, |acc, w| crate::platform::ct::opaque(acc | w));
    let identity = Choice::is_zero(any);

    // s2n-bignum's outputs are below p; they are secret, so no branch on it.
    crate::field::words_to_be(&x, buf);
    let (x, _) = C::Fe::from_be_ct(buf);
    crate::field::words_to_be(&y, buf);
    let (y, _) = C::Fe::from_be_ct(buf);
    buf.zeroize();
    (Affine { x, y }, identity)
}

#[cfg(test)]
pub(crate) mod tests;
