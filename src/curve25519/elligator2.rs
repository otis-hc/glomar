//! Elligator 2 on Curve25519 (Bernstein, Hamburg, Krasnova and Lange, 2013,
//! §5), with the non-square 2 of RFC 9380 §6.7.1. [`map`] gives the
//! u-coordinate of RFC 9380's `map_to_curve_elligator2`; [`inverse`] picks
//! roots as Monocypher does, so both match its vectors and I2P's encoding.
//! Constant time.

use super::clamp;
use super::edwards::{Point, SQRT_M1};
use super::field::Fe;
use super::scalar::Scalar;
use crate::platform::ct::{self, Choice, Select};
use crate::platform::dit::Guard;
use crate::platform::zeroize::Zeroize;

/// The Montgomery coefficient `A` of `v^2 = u^3 + A u^2 + u`.
const A: Fe = Fe::from_limbs([486_662, 0, 0, 0, 0]);

/// The u-coordinate `representative` maps to. Bits 254 and 255 are padding.
pub(crate) fn map(representative: &[u8; 32], _: &Guard) -> [u8; 32] {
    let mut r = *representative;
    r[31] &= 0x3f;
    let u = map_fe(Fe::from_bytes(&r));
    r.zeroize();
    u.to_bytes()
}

/// `w = -A / (1 + 2 r^2)`, then `w` if it is on the curve, else `-w - A`,
/// which then is. `1 + 2 r^2` is never 0, as `-1/2` is not a square.
fn map_fe(r: Fe) -> Fe {
    let rr = r.square();
    let w = A.negate() * (Fe::ONE + rr + rr).invert();
    let curve = w * (w.square() + A * w + Fe::ONE);
    let off_curve = curve.legendre().ct_eq(Fe::ONE.negate());
    Fe::select(&w, &(w.negate() - A), off_curve)
}

/// A representative of `u` at most `(p - 1) / 2`, with `tweak`'s bits 6
/// and 7 as bits 254 and 255. Of the two, bit 0 picks
/// `sqrt(-u / (2 (u + A)))` if 0 and `sqrt(-(u + A) / (2 u))` if 1.
///
/// `None` if `u` has no representative, or is not a canonical encoding: the
/// result is kept only if it maps back to `u` byte for byte.
pub(crate) fn inverse(u_bytes: &[u8; 32], tweak: u8, _: &Guard) -> Option<[u8; 32]> {
    let u = Fe::from_bytes(u_bytes);
    let u_plus_a = u + A;
    let isr = inverse_sqrt((u + u).negate() * u_plus_a);
    let numerator = Fe::select(&u, &u_plus_a, Choice::from_bit(tweak));
    let r = (numerator * isr).abs();
    let maps_back = ct::bytes_equal(&map_fe(r).to_bytes(), u_bytes);
    let mut out = r.to_bytes();
    out[31] |= tweak & 0xc0;
    if maps_back.declassify() {
        Some(out)
    } else {
        out.zeroize();
        None
    }
}

/// `sqrt(1 / x)` up to sign, for a square `x`; 0 for 0. For a non-square,
/// some other value.
fn inverse_sqrt(x: Fe) -> Fe {
    let isr = x.pow_p58();
    let quartic = x * isr.square();
    Fe::select(&isr, &(isr * SQRT_M1), quartic.ct_eq(Fe::ONE.negate()))
}

/// A point of order 8 on edwards25519; `y` encodes as `26e8958f..fc05`.
const TORSION: Point = Point::from_affine((
    Fe::from_limbs([
        0x6_b9b9_3aba_2ea3,
        0x1_fd83_43b8_e42b,
        0x4_86d5_128f_9b0e,
        0x2_eb8b_6633_66e3,
        0x6_02a4_65ff_9c6b,
    ]),
    Fe::from_limbs([
        0x7_b2c2_8f95_e826,
        0x6_513e_9868_b604,
        0x6_b37f_57c2_63bf,
        0x4_589c_99e3_6982,
        0x0_5fc5_36d8_8023,
    ]),
));

/// `[k]TORSION` for `k < 8`.
static TORSION_MULTIPLES: [Point; 8] = torsion_multiples();

const fn torsion_multiples() -> [Point; 8] {
    let mut out = [Point::IDENTITY; 8];
    let mut next = Point::IDENTITY;
    let mut entries: &mut [Point] = &mut out;
    while let [entry, more @ ..] = entries {
        *entry = next;
        next = next.add(TORSION);
        entries = more;
    }
    out
}

/// The X25519 public key of `raw`, plus `[k mod 8]` of a point of order 8:
/// uniform over the whole curve, as Elligator 2 needs to look random,
/// rather than over the prime-order subgroup. A peer's clamped scalar is a
/// multiple of 8, so it agrees on the same secret as with the plain key.
pub(crate) fn hidden_public_key(raw: &[u8; 32], k: u8, _: &Guard) -> [u8; 32] {
    let mut clamped = clamp(raw);
    let mut s = Scalar::from_bytes_mod_order(&clamped);
    clamped.zeroize();
    let torsion = (0u8..)
        .zip(&TORSION_MULTIPLES)
        .fold(Point::IDENTITY, |out, (i, entry)| {
            Point::select(&out, entry, Choice::equal(i, k & 7))
        });
    let u = (Point::mul_base(s) + torsion).to_montgomery_u();
    s.zeroize();
    u
}

#[cfg(test)]
mod tests {
    use super::super::{edwards::Point, scalar::Scalar};
    use super::*;
    use crate::platform::dit;
    use crate::test_vectors::hex_array;
    use std::string::String;
    use std::vec::Vec;

    /// Monocypher's vectors: blocks of `hex:` lines, blank-line separated.
    fn monocypher(name: &str) -> Vec<Vec<String>> {
        let path = String::from(env!("CARGO_MANIFEST_DIR")) + "/vectors/monocypher/" + name;
        let text = std::fs::read_to_string(&path).unwrap();
        text.split("\n\n")
            .map(|block| {
                block
                    .lines()
                    .filter(|line| !line.starts_with('#'))
                    .map(|line| String::from(line.trim_end_matches(':')))
                    .collect::<Vec<_>>()
            })
            .filter(|block| !block.is_empty())
            .collect()
    }

    #[test]
    fn monocypher_map() {
        let cases = monocypher("elligator_dir");
        for case in &cases {
            let [r, u] = [&case[0], &case[1]].map(|h| hex_array::<32>(h));
            assert_eq!(map(&r, &dit::enable()), u, "{}", case[0]);
        }
        assert_eq!(cases.len(), 38);
    }

    #[test]
    fn monocypher_inverse() {
        let cases = monocypher("elligator_inv");
        for case in &cases {
            let u = hex_array::<32>(&case[0]);
            let [tweak] = hex_array::<1>(&case[1]);
            let expected = (case[2] == "00").then(|| hex_array::<32>(&case[3]));
            assert_eq!(inverse(&u, tweak, &dit::enable()), expected, "{}", case[0]);
        }
        assert_eq!(cases.len(), 3);
    }

    /// The map is two-to-one onto its image: each representative at most
    /// `(p - 1) / 2` comes back from one tweak, and both tweaks map back to
    /// the same point, whatever the padding.
    #[test]
    fn inverse_inverts_map() {
        let dit = dit::enable();
        for _ in 0..64 {
            let r = Fe::from_bytes(&rand::random()).abs().to_bytes();
            let u = map(&r, &dit);
            let pad = rand::random::<u8>() & 0xc0;
            let back = [0, 1].map(|bit| inverse(&u, bit | pad, &dit).unwrap());
            for rep in back {
                assert_eq!(rep[31] & 0xc0, pad);
                assert_eq!(map(&rep, &dit), u);
            }
            let mut padded = r;
            padded[31] |= pad;
            assert!(back.contains(&padded));
        }
    }

    /// The eight offsets give eight distinct keys, `k = 0` the plain one, and
    /// every one agrees with a peer as the plain key does.
    #[test]
    fn hidden_public_keys_agree() {
        let dit = dit::enable();
        let (raw, peer): ([u8; 32], [u8; 32]) = (rand::random(), rand::random());
        let peer_public = super::super::x25519_base(&peer, &dit);
        let shared = super::super::x25519(&raw, &peer_public, &dit);
        let keys = (0..8)
            .map(|k| hidden_public_key(&raw, k, &dit))
            .collect::<Vec<_>>();
        assert_eq!(keys[0], super::super::x25519_base(&raw, &dit));
        for (k, key) in keys.iter().enumerate() {
            assert!(!keys[..k].contains(key), "{k}");
            assert_eq!(super::super::x25519(&peer, key, &dit), shared, "{k}");
        }
    }

    /// About half of all X25519 public keys have a representative, and every
    /// non-canonical encoding is rejected.
    #[test]
    fn inverse_of_public_keys() {
        let dit = dit::enable();
        let encodable = (0..256)
            .filter(|_| {
                let s = Scalar::from_bytes_wide(&core::array::from_fn(|_| rand::random()));
                let u = Point::mul_base(s).to_montgomery_u();
                let mut high = u;
                high[31] |= 0x80;
                assert!(inverse(&high, rand::random(), &dit).is_none());
                inverse(&u, rand::random(), &dit).is_some()
            })
            .count();
        assert!((80..176).contains(&encodable), "{encodable}");
    }
}
