use super::*;
use crate::gost::{Kuznyechik, Magma};
use crate::test_vectors::hex;
use std::vec::Vec;

/// RFC 9058 Appendix A.1.1, A.1.2, A.2.1 and A.2.2: key, ICN, associated data,
/// plaintext, ciphertext and tag.
#[test]
fn rfc9058() {
    fn check<C: Cipher<N>, const N: usize>(vectors: [[&str; 6]; 2]) {
        for [key, icn, aad, msg, ct, tag] in vectors {
            let key = Key::<C, N>::new(&hex(key), N).unwrap();
            let mut data = hex(msg);
            let ours = key.seal(&hex(icn), &hex(aad), &mut data).unwrap();
            assert_eq!((&data, &ours[..N]), (&hex(ct), &hex(tag)[..]));
        }
    }
    check::<Kuznyechik, 16>([
        [
            "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef",
            "1122334455667700ffeeddccbbaa9988",
            "0202020202020202010101010101010104040404040404040303030303030303ea0505050505050505",
            "1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011aabbcc",
            "a9757b8147956e9055b8a33de89f42fc8075d2212bf9fd5bd3f7069aadc16b39497ab15915a6ba85936b5d0ea9f6851cc60c14d4d3f883d0ab94420695c76deb2c7552",
            "cf5d656f40c34f5c46e8bb0e29fcdb4c",
        ],
        [
            "99aabbccddeeff0011223344556677fedcba98765432100123456789abcdef88",
            "1122334455667700ffeeddccbbaa9988",
            "01010101010101010101010101010101",
            "",
            "",
            "7901e9ea2085cd247ed249695f9f8a85",
        ],
    ]);
    check::<Magma, 8>([
        [
            "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "12def06b3c130a59",
            "01010101010101010202020202020202030303030303030304040404040404040505050505050505ea",
            "ffeeddccbbaa998811223344556677008899aabbcceeff0a001122334455667799aabbcceeff0a001122334455667788aabbcceeff0a00112233445566778899aabbcc",
            "c795066c5f9ea03b85113342459185ae1f2e00d6bf2b785d940470b8bb9c8e7d9a5dd3731f7ddc70ec27cb0ace6fa57670f65c646abb75d547aa37c3bcb5c34e03bb9c",
            "a7928069aa10fd10",
        ],
        [
            "99aabbccddeeff0011223344556677fedcba98765432100123456789abcdef88",
            "0077665544332211",
            "",
            "22334455667700ff",
            "6a95e1426b259d4e",
            "334ee270450bec9e",
        ],
    ]);
}

/// The product in GF(2^(8N)), a bit of `a` at a time from the top (RFC 9058
/// §3), with the modulus's low terms `poly`.
fn multiply<const N: usize>(a: [u8; N], b: [u8; N], poly: u8) -> [u8; N] {
    let mut out = [0u8; N];
    for bit in a
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |i| byte >> i & 1))
    {
        let carry = out[0] >> 7;
        for i in 0..N {
            out[i] = out[i] << 1 | out.get(i + 1).map_or(0, |next| next >> 7);
        }
        out[N - 1] ^= poly * carry;
        for (o, b) in out.iter_mut().zip(b) {
            *o ^= b * bit;
        }
    }
    out
}

/// RFC 9058 §4.1, a block at a time.
pub(crate) fn reference<C: Cipher<N>, const N: usize>(
    poly: u8,
    [key, icn, aad, msg]: [&[u8]; 4],
) -> (Vec<u8>, Vec<u8>) {
    let cipher = C::new(key).unwrap();
    let pad = |data: &[u8]| -> Vec<[u8; N]> {
        let pad = |chunk: &[u8]| {
            let mut block = [0; N];
            block[..chunk.len()].copy_from_slice(chunk);
            block
        };
        data.chunks(N).map(pad).collect()
    };
    let mut first: [u8; N] = icn.try_into().unwrap();
    let y = cipher.encrypt_one(first);
    first[0] |= 0x80;
    let z = cipher.encrypt_one(first);

    let mut ct = msg.to_vec();
    for (i, chunk) in (0u32..).zip(ct.chunks_mut(N)) {
        xor_into(chunk, &cipher.encrypt_one(C::add_right(y, i)));
    }
    let lengths = [aad, msg].map(|part| (8 * u64::try_from(part.len()).unwrap()).to_be_bytes());
    let lengths = lengths.map(|len| len[8 - (N >> 1)..].to_vec()).concat();
    let mut sum = [0; N];
    for (i, block) in (0u32..).zip([pad(aad), pad(&ct), pad(&lengths)].concat()) {
        let h = cipher.encrypt_one(C::add_left(z, i));
        xor_into(&mut sum, &multiply(h, block, poly));
    }
    (ct, cipher.encrypt_one(sum).to_vec())
}

/// Every tier's sum of products is the definition's.
#[test]
fn products_match_their_definition() {
    fn check<C: Cipher<N>, const N: usize>(poly: u8) {
        let len = rand::random_range(0..20);
        let blocks =
            || -> Vec<[u8; N]> { (0..len).map(|_| [(); N].map(|()| rand::random())).collect() };
        let (h, b) = (blocks(), blocks());
        let mut expected = [0; N];
        for (h, b) in h.iter().zip(&b) {
            xor_into(&mut expected, &multiply(*h, *b, poly));
        }
        for tier in ClmulTier::available() {
            let sum = C::accumulate(tier, C::Sum::default(), &h, &b);
            assert_eq!(C::reduce(sum), expected);
        }
    }
    for _ in 0..50 {
        check::<Kuznyechik, 16>(0x87);
        check::<Magma, 8>(0x1b);
    }
}
