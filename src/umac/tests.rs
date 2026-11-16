use super::*;
use crate::test_vectors::hex;

const KEY: &[u8; 16] = b"abcdefghijklmnop";
const NONCE: &[u8] = b"bcdefghi";

/// RFC 4418's appendix: 32-, 64- and 96-bit tags, with Errata ID 3507's
/// `'a' * 2^25`, the one case that reaches L2-HASH's 128-bit prime.
#[test]
fn rfc_4418_vectors() {
    let cases: [(&[u8], usize, [&str; 3]); 8] = [
        (
            b"",
            0,
            ["113145FB", "6E155FAD26900BE1", "32FEDB100C79AD58F07FF764"],
        ),
        (
            b"a",
            3,
            ["3B91D102", "44B5CB542F220104", "185E4FE905CBA7BD85E4C2DC"],
        ),
        (
            b"a",
            1 << 10,
            ["599B350B", "26BF2F5D60118BD9", "7A54ABE04AF82D60FB298C3C"],
        ),
        (
            b"a",
            1 << 15,
            ["58DCF532", "27F8EF643B0D118D", "7B136BD911E4B734286EF2BE"],
        ),
        (
            b"a",
            1 << 20,
            ["DB6364D1", "A4477E87E9F55853", "F8ACFA3AC31CFEEA047F7B11"],
        ),
        (
            b"a",
            1 << 25,
            ["85EE5CAE", "FACA46F856E9B45F", "A621C2457C0012E64F3FDAE9"],
        ),
        (
            b"abc",
            1,
            ["ABF3A3A0", "D4D7B9F6BD4FBFCF", "883C3D4B97A61976FFCF2323"],
        ),
        (
            b"abc",
            500,
            ["ABEB3C8B", "D4CF26DDEFD5C01A", "8824A260C53C66A36C9260A6"],
        ),
    ];
    for (unit, count, tags) in cases {
        let msg = unit.repeat(count);
        for (alg, expected) in [&UMAC_32, &UMAC_64, &UMAC_96].into_iter().zip(tags) {
            let key = Key::new(alg, KEY).unwrap();
            let tag = sign(&key, NONCE, &msg).unwrap();
            assert_eq!(tag.as_ref(), hex(expected), "{alg:?} {count}");
            verify(&key, NONCE, &msg, &hex(expected)).unwrap();
        }
    }
}

/// A UMAC-128 tag extends UMAC-96's: UHASH's iterations and the 16-byte
/// pad share their first 12 bytes. Any changed bit, a truncated tag, or
/// another nonce fails.
#[test]
fn tags_bind_everything() {
    let raw: [u8; 16] = rand::random();
    let mut buf = [0; 3000];
    let msg = &mut buf[..rand::random_range(0..3000)];
    rand::fill(&mut msg[..]);
    let nonce: [u8; 8] = rand::random();
    let k96 = Key::new(&UMAC_96, &raw).unwrap();
    let k128 = Key::new(&UMAC_128, &raw).unwrap();
    let t96 = sign(&k96, &nonce, msg).unwrap();
    let t128 = sign(&k128, &nonce, msg).unwrap();
    assert_eq!(&t128.as_ref()[..12], t96.as_ref());

    verify(&k128, &nonce, msg, t128.as_ref()).unwrap();
    assert!(verify(&k128, &nonce, msg, &t128.as_ref()[..8]).is_err());
    let mut other = nonce;
    other[rand::random_range(0..8)] ^= 1 << rand::random_range(0..8);
    assert!(verify(&k128, &other, msg, t128.as_ref()).is_err());
    if !msg.is_empty() {
        let i = rand::random_range(0..msg.len());
        msg[i] ^= 1 << rand::random_range(0..8);
        assert!(verify(&k128, &nonce, msg, t128.as_ref()).is_err());
    }
    assert!(sign(&k128, &[], msg).is_err());
    assert!(sign(&k128, &[0; 17], msg).is_err());
}

/// `k y + m mod p` by shift-and-add, for `k, m < p` and any `y`.
fn mul_add_reference(p: u128, k: u128, y: u128, m: u128) -> u128 {
    let add = |a: u128, b: u128| {
        let (sum, carry) = a.overflowing_add(b);
        if carry || sum >= p {
            sum.wrapping_sub(p)
        } else {
            sum
        }
    };
    let ky = (0..128).rev().fold(0, |acc, i| {
        add(add(acc, acc), if (y >> i) & 1 == 1 { k } else { 0 })
    });
    add(ky, m)
}

/// Each prime's Montgomery-form key multiplies plain integers, on random
/// values, 0 and `p - 1`.
#[test]
fn fields_match_reference() {
    let below = |p: u128| match rand::random_range(0..4) {
        0 => 0,
        1 => p - 1,
        _ => rand::random_range(0..p),
    };
    let (p36, p64, p128) = ((1 << 36) - 5, u128::from(P64), P128);
    let narrow = |x: u128| u64::try_from(x).unwrap();
    for _ in 0..10_000 {
        let k: u64 = rand::random();
        let (y, m) = (below(p36), below(p36));
        let k36 = mul_add_reference(p36, 1, u128::from(k), 0);
        assert_eq!(
            u128::from(field::mul_add36(field::key36(k), narrow(y), narrow(m))),
            mul_add_reference(p36, k36, y, m)
        );

        let (k, y, m) = (below(p64), below(p64), below(p64));
        assert_eq!(
            u128::from(field::mul_add64(
                field::key64(narrow(k)),
                narrow(y),
                narrow(m)
            )),
            mul_add_reference(p64, k, y, m)
        );

        let (k, y, m) = (below(p128), below(p128), below(p128));
        assert_eq!(
            field::mul_add128(field::key128(k), y, m),
            mul_add_reference(p128, k, y, m)
        );
    }
}
