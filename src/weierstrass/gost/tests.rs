use super::*;
use crate::field::{Field, MAX_LEN};
use crate::platform::dit;
use crate::weierstrass::rhs;
use std::vec::Vec;

type Xy<C> = Option<(<C as Curve>::Fe, <C as Curve>::Fe)>;

/// The chord-and-tangent law, with `None` for the identity.
fn textbook_add<C: Curve>(p: Xy<C>, q: Xy<C>) -> Xy<C> {
    let (Some((x1, y1)), Some((x2, y2))) = (p, q) else {
        return p.or(q);
    };
    let slope = if !x1.vartime_eq(&x2) {
        y2.sub(&y1).mul(&x2.sub(&x1).invert())
    } else if y1.vartime_eq(&y2.negate()) {
        return None;
    } else {
        // `a = rhs(1) - 1 - b`.
        let a = rhs::<C>(&C::Fe::ONE).sub(&C::Fe::ONE).sub(&C::B);
        let square = x1.square();
        square
            .add(&square)
            .add(&square)
            .add(&a)
            .mul(&y1.add(&y1).invert())
    };
    let x = slope.square().sub(&x1).sub(&x2);
    Some((x, slope.mul(&x1.sub(&x)).sub(&y1)))
}

/// `[q]P`, from the bits of `q - 1`.
fn times_order<C: Curve>(point: &Affine<C>) -> Option<Affine<C>> {
    let point: Xy<C> = Some((point.x, point.y));
    let mut sum: Xy<C> = point;
    let mut power = point;
    for byte in C::Scalar::ONE.negate().to_be()[..C::Scalar::LEN]
        .iter()
        .rev()
    {
        for bit in 0..8 {
            if byte >> bit & 1 == 1 {
                sum = textbook_add::<C>(sum, power);
            }
            power = textbook_add::<C>(power, power);
        }
    }
    sum.map(|(x, y)| Affine { x, y })
}

/// On the curves of cofactor 4, points outside `G`'s subgroup are keys for
/// neither signatures nor KEG; agreement takes them, but for those of small
/// order, and yields a point of the subgroup. `c` is of `p = 2^n - c`.
fn cofactor<C: Curve>(id: CurveId, c: u64) {
    let len = id.public_key_len();
    let guard = dit::enable();
    // `(p + 1) / 4`.
    let mut root = std::vec![u64::MAX; C::Fe::LEN >> 3];
    root[0] = 0u64.wrapping_sub((c - 1) >> 2);
    *root.last_mut().unwrap() >>= 2;
    let mut classes = [0; 2];
    while classes.contains(&0) {
        let mut bytes: [u8; 2 * MAX_LEN] = rand::random();
        let Some(x) = C::Fe::from_be(&bytes[..C::Fe::LEN]) else {
            continue;
        };
        let y = crate::field::pow(&rhs::<C>(&x), &root);
        if !y.square().vartime_eq(&rhs::<C>(&x)) {
            continue;
        }
        let bytes = &mut bytes[..len];
        let point = Affine::<C> { x, y };
        point.encode_le(bytes).unwrap();
        let torsion = times_order(&point);
        classes[usize::from(torsion.is_none())] += 1;
        assert_eq!(id.is_public_key(bytes), torsion.is_none());

        let mut d = [0; MAX_LEN];
        id.generate(&crate::rand::SystemRandom::new(), &mut d, &guard)
            .unwrap();
        let d = &d[..id.len()];
        let mut out = [0; 2 * MAX_LEN];
        id.agree(d, bytes, &[1], &mut out, &guard).unwrap();
        assert!(id.is_public_key(&out[..len]));

        if let Some(torsion) = torsion {
            torsion.encode_le(bytes).unwrap();
            assert!(!id.is_public_key(bytes), "a small-order key");
            assert!(id.agree(d, bytes, &[1], &mut out, &guard).is_err());
        }
    }
}

#[test]
fn cofactor_curves() {
    cofactor::<Gost256A>(CurveId::Gc256A, 617);
    cofactor::<Gost512C>(CurveId::Gc512C, 569);
}

/// The product of little-endian scalars.
fn product<C: Curve>(factors: &[Vec<u8>]) -> Vec<u8> {
    let product = factors.iter().fold(C::Scalar::ONE, |acc, factor| {
        let be: Vec<u8> = factor.iter().rev().copied().collect();
        acc.mul(&C::Scalar::from_be(&be).unwrap())
    });
    let mut le = product.to_be()[..C::Scalar::LEN].to_vec();
    le.reverse();
    le
}

/// Random masks (RFC 9548 §5.1), in documents that name the curve by any of
/// its OIDs, with and without a digest.
#[test]
fn masked_private_keys() {
    let guard = dit::enable();
    for (id, oid) in [
        (CurveId::Gc256B, "06092a8503070102010102"),
        (CurveId::Gc256B, "06072a850302022301"),
        (CurveId::Gc256B, "06072a850302022400"),
        (CurveId::Gc256C, "06072a850302022302"),
        (CurveId::Gc256D, "06072a850302022303"),
        (CurveId::Gc256D, "06072a850302022401"),
    ] {
        let factors: Vec<Vec<u8>> = (0..rand::random_range(1..5))
            .map(|_| {
                let mut out = [0; MAX_LEN];
                id.generate(&crate::rand::SystemRandom::new(), &mut out, &guard)
                    .unwrap();
                out[..id.len()].to_vec()
            })
            .collect();
        let expected = match id {
            CurveId::Gc256B => product::<Gost256B>(&factors),
            CurveId::Gc256C => product::<Gost256C>(&factors),
            _ => product::<Gost256D>(&factors),
        };
        let key = factors.concat();
        let oid = crate::test_vectors::hex(oid);
        let digest = crate::test_vectors::hex("06082a85030701010202");
        for parameters in [oid.clone(), [oid, digest].concat()] {
            let mut sequence = std::vec![0x30, u8::try_from(parameters.len()).unwrap()];
            sequence.extend(parameters);
            let [algorithm, _] = id.spki_algorithm();
            let document = crate::pkcs8::v1_document([algorithm, &sequence], &key).unwrap();
            let load = |id: CurveId| id.pkcs8_key(document.as_ref(), &guard);
            let (loaded, None) = load(id).ok().unwrap() else {
                panic!()
            };
            assert_eq!(loaded.as_ref(), expected);
            assert!(load(CurveId::Gc256A).is_err());
        }
    }
}
