//! Short Weierstrass curves of prime order: NIST P-256, P-384 and P-521
//! (SP 800-186, identical to SEC 2's secp256r1, secp384r1 and secp521r1),
//! secp256k1 (SEC 2 §2.4.1), brainpoolP256r1, P384r1 and P512r1 (RFC 5639),
//! SM2's curve (GB/T 32918.5-2017) and those of GOST R 34.10-2012. Field and
//! scalar arithmetic is fiat-crypto's.
//!
//! Every curve has cofactor 1, so a point on the curve other than the
//! identity generates the whole group, but for two of GOST's, with 4
//! ([`Curve::COFACTOR_LOG2`]).

pub(crate) mod brainpool;
pub(crate) mod ecdsa;
pub(crate) mod gost;
pub(crate) mod p256;
pub(crate) mod p384;
pub(crate) mod p521;
pub(crate) mod point;
mod s2n;
pub(crate) mod secp256k1;
pub(crate) mod sm2;

use crate::error::Unspecified;
use crate::field::{Field, MAX_LEN, Scalar};
use crate::platform::cpu::Never;
use crate::platform::ct::{Choice, Lookup};
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;
use crate::rand::SecureRandom;
use point::Point;

/// A curve `y^2 = x^3 + ax + b` and its base point `G` of prime order `n`.
pub(crate) trait Curve: Sized + 'static {
    type Fe: Field + Lookup;
    type Scalar: Scalar;
    const A: CoefficientA<Self::Fe>;
    const B: Self::Fe;
    const G: Affine<Self>;
    /// The static half of [`Point::mul_base`]'s comb.
    const COMB: &'static Comb<Self>;
    /// The bit length of `n`.
    const N_BITS: u32;
    /// The curve has `2^COFACTOR_LOG2 · n` points. Above 0, decoding a point
    /// checks that it is in `G`'s subgroup, where the formulas' exceptions
    /// can't be reached.
    const COFACTOR_LOG2: u32 = 0;
    /// The named curve's encoded `OBJECT IDENTIFIER` (RFC 5480 §2.1.1.1,
    /// SEC 2 §A.2).
    const OID: &'static [u8];
    /// `(p + 1) / 4`. Every curve here has `p ≡ 3 (mod 4)`, so `a^SQRT_EXP`
    /// is a square root of `a` if `a` has one.
    const SQRT_EXP: &'static [u64];

    /// Assembly for `[k]P` in Jacobian coordinates, constant time, where
    /// linked. `[k]G` doesn't use it: the comb is faster.
    fn asm_mul() -> Option<impl JacobianMul<Self>> {
        None::<fn(&_, &_) -> _>
    }

    /// Assembly for Jacobian addition and doubling, constant time, where
    /// linked: [`Point::mul_base`]'s comb runs on it.
    fn asm_ops() -> Option<impl JacobianOps<Self>> {
        None::<Never>
    }

    /// `[k]P` for `P` on the curve, and whether it is the identity, in which
    /// case the point is `(0, 0)`. Constant time.
    fn mul(k: &Self::Scalar, p: &Affine<Self>) -> (Affine<Self>, Choice) {
        Self::asm_mul().map_or_else(
            || Point::from_affine(p).mul(k).to_affine(),
            |asm| point::mul_jacobian(k, p, asm),
        )
    }

    /// [`Self::mul`] for `P = G`.
    fn mul_base(k: &Self::Scalar) -> (Affine<Self>, Choice) {
        Point::mul_base(k).to_affine()
    }
}

/// `[k]P` on `C`, `P` and the result in Jacobian coordinates.
pub(crate) trait JacobianMul<C: Curve>:
    FnOnce(&C::Scalar, &[C::Fe; 3]) -> [C::Fe; 3]
{
}

impl<C: Curve, F: FnOnce(&C::Scalar, &[C::Fe; 3]) -> [C::Fe; 3]> JacobianMul<C> for F {}

/// Jacobian addition, right unless the points are the same one other than
/// the identity, and doubling, on `C` in the assembly's own coordinates.
pub(crate) trait JacobianOps<C: Curve>: Copy {
    type Words: Copy + Zeroize;
    fn to_words(fe: &C::Fe) -> Self::Words;
    fn from_words(words: &Self::Words) -> C::Fe;
    fn add(self, p: &[Self::Words; 3], q: &[Self::Words; 3]) -> [Self::Words; 3];
    fn double(self, p: &[Self::Words; 3]) -> [Self::Words; 3];
}

impl<C: Curve> JacobianOps<C> for Never {
    type Words = [u64; 0];
    fn to_words(_: &C::Fe) -> [u64; 0] {
        []
    }
    fn from_words(_: &[u64; 0]) -> C::Fe {
        C::Fe::ZERO
    }
    fn add(self, _: &[[u64; 0]; 3], _: &[[u64; 0]; 3]) -> [[u64; 0]; 3] {
        match self.0 {}
    }
    fn double(self, _: &[[u64; 0]; 3]) -> [[u64; 0]; 3] {
        match self.0 {}
    }
}

/// A curve's `a`: `0` and `-3` have cheaper formulas than any other value.
#[derive(Clone, Copy)]
pub(crate) enum CoefficientA<F> {
    Zero,
    MinusThree,
    Other(F),
}

/// The static half of [`Point::mul_base`]'s signed comb, from
/// `tools/comb-gen.py`. With `d = ceil(N_BITS / 6)` and `H = [2^-1]G`, entry
/// `m` is `[2^(5d)]H + Σ_{j<5} ±[2^(jd)]H`, `+` where bit `j` of `m` is
/// set; `offset` is `(2^(6d) - 1) / 2 mod n`.
pub(crate) struct Comb<C: Curve> {
    pub(crate) offset: C::Scalar,
    pub(crate) table: [Affine<C>; point::COMB_LEN],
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
    /// point is in `G`'s group (SP 800-56A §5.6.2.3.3 full validation).
    /// Variable time: public keys only.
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
        Self::on_curve(x, y).filter(Self::in_subgroup)
    }

    /// The point `(x, y)`, big-endian, if both are below `p` and it is on
    /// the curve, whichever subgroup it is in.
    fn on_curve(x: &[u8], y: &[u8]) -> Option<Self> {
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

    /// Whether this point on the curve has order `n`.
    fn in_subgroup(&self) -> bool {
        C::COFACTOR_LOG2 == 0 || Point::vartime_in_subgroup(self)
    }

    /// A GOST public key, `X || Y`, both little-endian (RFC 9215 §4.3),
    /// validated as [`Self::decode`].
    pub(crate) fn decode_le(xy: &[u8]) -> Option<Self> {
        Self::decode_le_any_order(xy).filter(Self::in_subgroup)
    }

    /// [`Self::decode_le`] for a point of any order, whose cofactor the
    /// caller clears.
    pub(crate) fn decode_le_any_order(xy: &[u8]) -> Option<Self> {
        if xy.len() != C::Fe::LEN.saturating_mul(2) {
            return None;
        }
        let mut be = [0; 2 * MAX_LEN];
        let be = be.get_mut(..xy.len())?;
        for (o, &b) in be.iter_mut().zip(xy.iter().rev()) {
            *o = b;
        }
        let (y, x) = be.split_at_checked(C::Fe::LEN)?;
        Self::on_curve(x, y)
    }

    /// [`Self::decode_le`]'s inverse, into the first `2 LEN` bytes of `out`.
    /// `None` if `out` is shorter.
    #[must_use]
    pub(crate) fn encode_le(&self, out: &mut [u8]) -> Option<()> {
        let xy = out.get_mut(..C::Fe::LEN.saturating_mul(2))?;
        let (y, x) = xy.split_at_mut(C::Fe::LEN.min(xy.len()));
        self.x.write_be(x)?;
        self.y.write_be(y)?;
        xy.reverse();
        Some(())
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
        let point = if point.y_parity() == parity {
            point
        } else {
            Self { x, y: y.negate() }
        };
        Some(point).filter(Self::in_subgroup)
    }

    pub(crate) fn negate(&self) -> Self {
        Self {
            x: self.x,
            y: self.y.negate(),
        }
    }

    fn y_parity(&self) -> u8 {
        let y = self.y.to_be();
        y.get(C::Fe::LEN.saturating_sub(1)).map_or(0, |b| b & 1)
    }

    /// The SEC 1 §2.3.3 uncompressed encoding, into the first
    /// [`point_len`] bytes of `out`. `None` if `out` is shorter.
    #[must_use]
    pub(crate) fn encode(&self, out: &mut [u8]) -> Option<()> {
        let (tag, xy) = out.get_mut(..point_len::<C>())?.split_first_mut()?;
        let (x, y) = xy.split_at_mut(C::Fe::LEN.min(xy.len()));
        *tag = 0x04;
        self.x.write_be(x)?;
        self.y.write_be(y)
    }
}

/// `x^3 + ax + b`.
fn rhs<C: Curve>(x: &C::Fe) -> C::Fe {
    let rhs = x.square().mul(x).add(&C::B);
    match C::A {
        CoefficientA::Zero => rhs,
        CoefficientA::MinusThree => rhs.sub(&x.add(x).add(x)),
        CoefficientA::Other(a) => rhs.add(&a.mul(x)),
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
    _: &Guard,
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
            let zero = k.is_zero().declassify();
            k.zeroize();
            if !zero {
                return Ok(());
            }
        }
    }
    bytes.zeroize();
    Err(Unspecified)
}

/// Whether `d` is a private key: `LEN` bytes encoding a scalar in
/// `[1, n - 1]`. Constant time but for the result.
pub(crate) fn in_range<C: Curve>(d: &[u8], _: &Guard) -> bool {
    C::Scalar::from_be(d).is_some_and(|mut scalar| {
        let zero = scalar.is_zero().declassify();
        scalar.zeroize();
        !zero
    })
}

/// `[d]G`, uncompressed, into `out`. `d` is a valid private key.
pub(crate) fn public_key<C: Curve>(d: &[u8], out: &mut [u8], _: &Guard) -> Result<(), Unspecified> {
    let (mut d, valid) = C::Scalar::from_be_ct(d);
    let (point, identity) = C::mul_base(&d);
    d.zeroize();
    if !valid.declassify() || identity.declassify() {
        return Err(Unspecified);
    }
    point.encode(out).ok_or(Unspecified)
}

/// The SEC 1 §3.3.1 ECDH primitive: gives `write` the point `[d]Q`, whose
/// x-coordinate is the shared secret, for a valid private key `d` and a peer
/// key `Q` that [`Affine::decode`] accepts.
///
/// # Errors
///
/// [`Unspecified`] if `peer` is not a valid public key, or `write` fails.
pub(crate) fn ecdh<C: Curve>(
    d: &[u8],
    peer: &[u8],
    dit: &Guard,
    write: impl FnOnce(&Affine<C>) -> Option<()>,
) -> Result<(), Unspecified> {
    let q = Affine::<C>::decode(peer).ok_or(Unspecified)?;
    let (mut shared, identity) = shared_point::<C>(d, &q, dit);
    // Unreachable for valid inputs: the group has prime order and `d` is
    // in `[1, n - 1]`.
    if identity.declassify() {
        return Err(Unspecified);
    }
    let written = write(&shared);
    shared.x.zeroize();
    shared.y.zeroize();
    written.ok_or(Unspecified)
}

/// `[d]Q` and whether it is the identity; `d` must be a valid scalar
/// encoding. Constant time.
pub(crate) fn shared_point<C: Curve>(d: &[u8], q: &Affine<C>, _: &Guard) -> (Affine<C>, Choice) {
    let (mut d, _) = C::Scalar::from_be_ct(d);
    let shared = C::mul(&d, q);
    d.zeroize();
    shared
}

#[cfg(test)]
pub(crate) mod tests;
