use super::*;
use std::vec::Vec;

/// `x mod m` by binary long division: independent of the Montgomery code.
fn reduce(x: &[u64], m: &[u64]) -> Vec<u64> {
    let mut r = std::vec![0; m.len()];
    for i in (0..x.len() << 6).rev() {
        let top = shl1(&mut r);
        r[0] |= (x[i >> 6] >> (i & 63)) & 1;
        reduce_top(&mut r, top, m);
    }
    r
}

fn padded(x: &[u64]) -> [u64; MAX_LIMBS] {
    let mut out = [0; MAX_LIMBS];
    out[..x.len()].copy_from_slice(x);
    out
}

/// On random odd moduli of every size: Montgomery multiplication, `add`,
/// `sub`, and both exponentiations against schoolbook arithmetic reduced by
/// long division.
#[test]
fn arithmetic_matches_long_division() {
    for _ in 0..24 {
        let len = rand::random_range(1..=MAX_LIMBS);
        let bits = rand::random_range((len - 1) * 64 + 2..=len * 64);
        let mut m: Vec<u64> = (0..len).map(|_| rand::random()).collect();
        m[len - 1] &= u64::MAX >> (len * 64 - bits);
        m[len - 1] |= 1 << ((bits - 1) & 63);
        m[0] |= 1;
        let modulus = Modulus::new(&padded(&m), bits);
        let random = || {
            let x: Vec<u64> = (0..len).map(|_| rand::random()).collect();
            padded(&reduce(&x, &m))
        };
        let (a, b) = (random(), random());
        let mut product = std::vec![0; 2 * len];
        mul_add(&mut product, &a[..len], &b[..len]);
        let ab = padded(&reduce(&product, &m));
        let mont = |x| modulus.mont_form(x);
        assert_eq!(modulus.normal_form(&modulus.mul(&mont(&a), &mont(&b))), ab);

        let mut sum = a[..len].to_vec();
        let carry = add_masked(&mut sum, &b[..len], u64::MAX);
        sum.push(carry);
        assert_eq!(modulus.add(&a, &b), padded(&reduce(&sum, &m)));
        assert_eq!(modulus.add(&modulus.sub(&a, &b), &b), a);

        let e = rand::random::<u64>() >> rand::random_range(0..64) | 1;
        let mut e_limbs = [0; MAX_LIMBS];
        e_limbs[0] = e;
        let secret = modulus.normal_form(&modulus.pow(&mont(&a), &e_limbs, 64));
        assert_eq!(secret, modulus.pow_vartime(&a, e));

        assert_eq!(modulus.sqr(&a), modulus.mul(&a, &a));

        // `a` and a power of two, far shorter than `m` or as long, against
        // Stein's GCD: a round count too small would report false failures.
        let mut power = [0; MAX_LIMBS];
        let bit = rand::random_range(0..bits - 1);
        power[bit >> 6] = 1 << (bit & 63);
        for value in [a, power] {
            let (inverse, invertible) = modulus.invert(&value);
            let (mut rest, mut gcd) = (value[..len].to_vec(), m.clone());
            if rest.iter().all(|&limb| limb == 0) {
                continue;
            }
            division::gcd(&mut rest, &mut gcd);
            assert_eq!(
                invertible.bit() == 1,
                gcd == padded(&[1])[..len],
                "{value:x?} mod {m:x?}"
            );
            if invertible.bit() == 1 {
                assert_eq!(
                    modulus.normal_form(
                        &modulus.mul(&modulus.mont_form(&value), &modulus.mont_form(&inverse))
                    ),
                    one()
                );
            }
        }
        assert_eq!(modulus.invert(&[0; MAX_LIMBS]).1.bit(), 0);
    }
}

/// The band kernels against the column ones at every length they take,
/// on random operands and `m - 1`, for moduli with their top bit clear too.
#[cfg(target_pointer_width = "64")]
#[test]
fn bands_match_columns() {
    for len in (16..=MAX_LIMBS).step_by(8) {
        let mut m: Vec<u64> = (0..len).map(|_| rand::random()).collect();
        m[0] |= 1;
        m[len - 1] >>= rand::random_range(0..63);
        m[len - 1] |= 1;
        let mut m_rev = m.clone();
        m_rev.reverse();
        let n0 = neg_inv(m[0]);
        let below_m = || reduce(&(0..len).map(|_| rand::random()).collect::<Vec<u64>>(), &m);
        let mut top = m.clone();
        top[0] -= 1;
        for (a, b) in [(below_m(), below_m()), (top.clone(), top.clone())] {
            let run = |f: &dyn Fn(&mut [u64])| {
                let mut out = std::vec![0; len];
                f(&mut out);
                out
            };
            assert_eq!(
                run(&|out| band::mont_mul(out, &a, &b, &m, n0)),
                run(&|out| columns_mul::<MAX_LIMBS>(out, &a, &b, (&m, &m_rev), n0)),
                "mul, {len} limbs"
            );
            let square = run(&|out| columns_sqr::<MAX_LIMBS>(out, &a, (&m, &m_rev), n0));
            assert_eq!(
                run(&|out| band::mont_sqr(out, &a, &m, n0)),
                square,
                "sqr, {len} limbs"
            );
            assert_eq!(
                run(&|out| band::bands(out, &a, &a, &m, n0, true)),
                square,
                "portable sqr, {len} limbs"
            );
        }
    }
}

#[test]
fn at_least_pow2_matches_bit_length() {
    for _ in 0..64 {
        let x: [u64; 4] =
            core::array::from_fn(|_| rand::random::<u64>() >> rand::random_range(0..64));
        let bits = (0..256)
            .rev()
            .find(|&i| x[i >> 6] >> (i & 63) & 1 == 1)
            .map_or(0, |i| i + 1);
        let bit = rand::random_range(0..256);
        assert_eq!(
            at_least_pow2(&x, bit).bit() == 1,
            bits > bit,
            "{x:x?} {bit}"
        );
    }
}

fn random_limbs(len: usize) -> Vec<u64> {
    (0..len)
        .map(|_| rand::random::<u64>() >> rand::random_range(0..64))
        .collect()
}

/// Every key-generation helper against a plain reference: Barrett and long
/// division against long division by `reduce`, Stein's GCD against a
/// variable-time Euclid built on `reduce`, and the secret shifts and
/// counts against `u128`/`u64` arithmetic on the low limbs.
#[test]
fn division_helpers_match_references() {
    use division::*;
    for _ in 0..32 {
        let len = rand::random_range(1..=8);
        let x = random_limbs(len);
        let divisor = rand::random_range(2..1 << 18);
        let mut small_quotient = x.clone();
        let small_rem = SmallDivisor::new(divisor).div_rem(&mut small_quotient);
        assert_eq!(std::vec![small_rem], reduce(&x, &[divisor]));
        assert_eq!(SmallDivisor::new(divisor).rem(&x), small_rem);
        let mut back = std::vec![0; len + 1];
        mul_add(&mut back, &small_quotient, &[divisor]);
        add_masked(&mut back, &padded(&[small_rem])[..=len], u64::MAX);
        assert_eq!(back[..len], x[..]);

        let mut y = random_limbs(rand::random_range(1..=len));
        y[0] |= 1 << rand::random_range(0..64);
        let (mut quotient, mut rem) = (std::vec![0; len], std::vec![0; y.len()]);
        div_rem(&x, &y, &mut quotient, &mut rem);
        assert_eq!(rem, reduce(&x, &y));
        let mut back = std::vec![0; len + y.len()];
        mul_add(&mut back, &quotient, &y);
        let mut rem_wide = rem.clone();
        rem_wide.resize(back.len(), 0);
        add_masked(&mut back, &rem_wide, u64::MAX);
        assert_eq!(back[..len], x[..], "{x:x?} / {y:x?}");

        let (mut u, mut v) = (random_limbs(len), random_limbs(len));
        u[0] |= 1;
        v[0] |= 2;
        let common = rand::random_range(0..8u32);
        let (u, v) = (shifted(&u, common), shifted(&v, common));
        let (mut consumed, mut odd_gcd) = (u.clone(), v.clone());
        let shift = gcd(&mut consumed, &mut odd_gcd);
        assert_eq!(
            shifted(&odd_gcd, u32::try_from(shift).unwrap()),
            euclid(&u, &v)
        );

        let bits = len * 64;
        let tz = trailing_zeros(&u, bits);
        assert_eq!(tz, u64::from(common));
        let mut shifted_back = u.clone();
        shr_secret(&mut shifted_back, tz, 13);
        assert_eq!(shifted(&shifted_back, common), u);
    }
}

/// `x << by`, with as many limbs as `x`.
fn shifted(x: &[u64], by: u32) -> Vec<u64> {
    let mut out = x.to_vec();
    for _ in 0..by {
        shl1(&mut out);
    }
    out
}

fn euclid(a: &[u64], b: &[u64]) -> Vec<u64> {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    while b.iter().any(|&w| w != 0) {
        let r = reduce(&a, &b);
        a = b;
        b = r;
    }
    a
}
