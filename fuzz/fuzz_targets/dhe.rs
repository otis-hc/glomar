//! Self-consistency for finite-field DH, which no audited crate implements
//! over these groups:
//!
//! - two arbitrary private keys agree on one secret, `p`'s length;
//! - an arbitrary peer key is accepted exactly when it is in `[2, p - 2]`;
//! - an arbitrary private key is accepted exactly when it is in
//!   `[1, (p - 1) / 2)`.

#![no_main]

use glomar::dhe::{self, PrivateKey};
use libfuzzer_sys::fuzz_target;
use std::cmp::Ordering;

const GROUPS: [&dhe::Group; 10] = [
    &dhe::FFDHE2048,
    &dhe::FFDHE3072,
    &dhe::FFDHE4096,
    &dhe::FFDHE6144,
    &dhe::FFDHE8192,
    &dhe::MODP2048,
    &dhe::MODP3072,
    &dhe::MODP4096,
    &dhe::MODP6144,
    &dhe::MODP8192,
];

fn strip(x: &[u8]) -> &[u8] {
    &x[x.iter().position(|&b| b != 0).unwrap_or(x.len())..]
}

/// Compares big-endian numbers of any length.
fn compare(a: &[u8], b: &[u8]) -> Ordering {
    let (a, b) = (strip(a), strip(b));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fuzz_target!(|input: (u8, [u8; 32], [u8; 32], Vec<u8>, Vec<u8>)| {
    let (choice, a, b, peer, x) = input;
    // The 2048-bit groups most of the time: the others are slow.
    let group = GROUPS[usize::from(choice) % 10];
    let group = if choice & 0xf0 == 0 {
        group
    } else {
        GROUPS[usize::from(choice & 1) * 5]
    };
    let p = group.prime();
    // `p` ends in 64 one bits, so these never borrow.
    let mut p_minus_2 = p.to_vec();
    *p_minus_2.last_mut().unwrap() -= 2;
    let q: Vec<u8> = (0..p.len())
        .map(|i| p[i] >> 1 | if i == 0 { 0 } else { p[i - 1] << 7 })
        .collect();

    let keys = [a, b].map(|x| PrivateKey::from_private_key(group, &x));
    let [Ok(a), Ok(b)] = keys else {
        assert!(strip(&a).is_empty() || strip(&b).is_empty());
        return;
    };
    let (public_a, public_b) = (
        a.compute_public_key().unwrap(),
        b.compute_public_key().unwrap(),
    );
    let z_ab = a.agree(public_b.as_ref(), <[u8]>::to_vec).unwrap();
    let z_ba = b.agree(public_a.as_ref(), <[u8]>::to_vec).unwrap();
    assert_eq!(z_ab, z_ba, "{group:?}");
    assert_eq!(z_ab.len(), p.len());

    let valid_peer = compare(&peer, &[2]).is_ge() && compare(&peer, &p_minus_2).is_le();
    assert_eq!(a.agree(&peer, |_| ()).is_ok(), valid_peer, "{group:?} peer");

    let valid_x = x.len() <= p.len() && !strip(&x).is_empty() && compare(&x, &q) == Ordering::Less;
    assert_eq!(
        PrivateKey::from_private_key(group, &x).is_ok(),
        valid_x,
        "{group:?} x"
    );
});
