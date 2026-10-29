use super::*;
use crate::platform::dit;
use crate::weierstrass::p256::P256;
use crate::weierstrass::p521::P521;
use crate::weierstrass::tests::fixed;
use crate::weierstrass::{Affine, point_len, public_key};

/// RFC 6979 §A.2.5 and §A.2.7, message "sample": the deterministic nonce
/// gives the published signature, which verifies. With `z`, the hedged
/// signature differs and verifies too. P-521's `qlen` of 521 bits makes
/// `bits2int` shift; SHA-256 there takes three DRBG outputs per candidate.
fn rfc6979<C: Curve>(digest: &'static digest::Algorithm, key: &str, r_hex: &str, s_hex: &str) {
    let len = C::Scalar::LEN;
    let x = fixed(key, len);
    let sample = digest::digest(digest, b"sample");
    let (mut r_out, mut s_out) = (std::vec![0; len], std::vec![0; len]);
    sign::<C>(&x, &sample, None, &mut r_out, &mut s_out, &dit::enable()).unwrap();
    assert_eq!(
        (r_out.clone(), s_out.clone()),
        (fixed(r_hex, len), fixed(s_hex, len))
    );

    let mut public = std::vec![0; point_len::<C>()];
    public_key::<C>(&x, &mut public, &dit::enable()).unwrap();
    let public = Affine::<C>::decode(&public).unwrap();
    assert!(verify::<C>(&public, &sample, &r_out, &s_out));
    assert!(!verify::<C>(
        &public,
        &digest::digest(digest, b"samplf"),
        &r_out,
        &s_out
    ));

    let noise: std::vec::Vec<u8> = (0..len).map(|_| rand::random()).collect();
    let (mut r2, mut s2) = (std::vec![0; len], std::vec![0; len]);
    sign::<C>(&x, &sample, Some(&noise), &mut r2, &mut s2, &dit::enable()).unwrap();
    assert_ne!(r2, r_out);
    assert!(verify::<C>(&public, &sample, &r2, &s2));
}

#[test]
fn rfc6979_vectors() {
    rfc6979::<P256>(
        &digest::SHA256,
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    );
    let x = "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538";
    rfc6979::<P521>(
        &digest::SHA512,
        x,
        "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377fa",
        "00617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b68af282623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a67a",
    );
    rfc6979::<P521>(
        &digest::SHA256,
        x,
        "01511bb4d675114fe266fc4372b87682baecc01d3cc62cf2303c92b3526012659d16876e25c7c1e57648f23b73564d67f61c6f14d527d54972810421e7d87589e1a7",
        "004a171143a83163d6df460aaf61522695f207a58b95c0644d87e52aa1a347916e4f7a72930b1bc06dbe22ce3f58264afd23704cbb63b29b931f7de6c9d949a7ecfc",
    );
}
