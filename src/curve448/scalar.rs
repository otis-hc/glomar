//! Integers mod the edwards448 group order
//! `L = 2^446 - 13818066809895115352007386748515426880336692474882178609894547503885`
//! (RFC 8032 §5.2), on fiat-crypto's verified Montgomery arithmetic.
//! RFC 8032 encodes them in 57 little-endian bytes.

mod inner {
    use crate::fiat::curve448_scalar::{
        fiat_curve448_scalar_add as add, fiat_curve448_scalar_from_bytes as from_bytes,
        fiat_curve448_scalar_from_montgomery as from_montgomery,
        fiat_curve448_scalar_montgomery_domain_field_element as Montgomery,
        fiat_curve448_scalar_msat as msat, fiat_curve448_scalar_mul as mul,
        fiat_curve448_scalar_non_montgomery_domain_field_element as Plain,
        fiat_curve448_scalar_nonzero as nonzero, fiat_curve448_scalar_opp as opp,
        fiat_curve448_scalar_selectznz as selectznz, fiat_curve448_scalar_set_one as set_one,
        fiat_curve448_scalar_square as square, fiat_curve448_scalar_sub as sub,
        fiat_curve448_scalar_to_montgomery as to_montgomery,
    };
    use crate::field::montgomery;
    montgomery!(Scalar, 7, 56, scalar);
}

pub(crate) use inner::Scalar;

use crate::field::{Field, reversed};
use crate::platform::zeroize::Zeroize;

/// `2^440`, big-endian: below L, as every 55-byte value is.
const TWO_440: [u8; 56] = {
    let mut be = [0; 56];
    be[0] = 1;
    be
};

/// `x mod L` for a 114-byte little-endian `x` (RFC 8032 §5.2.6 steps 2 and
/// 4): `x = lo + mid 2^440 + hi 2^880`, each part below `2^440`.
pub(crate) fn from_wide_le(x: &[u8; 114]) -> Scalar {
    let part = |chunk: &[u8]| {
        let mut be = [0; 56];
        for (o, &b) in be.iter_mut().rev().zip(chunk) {
            *o = b;
        }
        let (part, _) = Scalar::from_be_ct(&be);
        be.zeroize();
        part
    };
    let (lo, rest) = x.split_at(55);
    let (mid, hi) = rest.split_at(55);
    let two_440 = Scalar::from_be_unchecked(&TWO_440);
    let two_880 = two_440.square();
    part(lo)
        .add(&part(mid).mul(&two_440))
        .add(&part(hi).mul(&two_880))
}

/// `x mod L` for a 57-byte little-endian `x`.
pub(crate) fn from_le_mod_order(x: &[u8; 57]) -> Scalar {
    let mut wide = [0; 114];
    wide.iter_mut().zip(x).for_each(|(w, &b)| *w = b);
    let s = from_wide_le(&wide);
    wide.zeroize();
    s
}

/// `None` unless `x` encodes a value below L (RFC 8032 §5.2.7 step 1).
/// Variable time: public inputs only.
pub(crate) fn from_canonical_le(x: &[u8; 57]) -> Option<Scalar> {
    let (low, top) = x.split_first_chunk::<56>()?;
    if top != [0] {
        return None;
    }
    Scalar::from_be(&reversed(low))
}

/// The 57-byte little-endian encoding.
pub(crate) fn to_le(s: &Scalar) -> [u8; 57] {
    let mut be = [0; 56];
    s.write_be(&mut be);
    let mut out = [0; 57];
    out.iter_mut()
        .zip(be.iter().rev())
        .for_each(|(o, &b)| *o = b);
    be.zeroize();
    out
}
