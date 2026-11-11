use super::*;
use crate::digest;
use crate::test_vectors::{hex, load};
use ::blake2::digest::Mac;
use std::vec::Vec;

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

/// RFC 7693 Appendices A and B: "abc".
#[test]
fn rfc7693_examples() {
    assert_eq!(
        digest::digest(&digest::BLAKE2B_512, b"abc").as_ref(),
        hex(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
    );
    assert_eq!(
        digest::digest(&digest::BLAKE2S_256, b"abc").as_ref(),
        hex("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    );
}

/// The BLAKE2 team's known answers: messages of 0 to 255 bytes, unkeyed at
/// full length through `digest`, and under a full-length key.
#[test]
fn kat() {
    let mut checked = 0;
    for kat in load("blake2/blake2-kat.json").as_array().unwrap() {
        let field = |name: &str| hex(kat[name].as_str().unwrap());
        let (msg, key, out) = (field("in"), field("key"), field("out"));
        let (algorithm, digest_algorithm) = match kat["hash"].as_str().unwrap() {
            "blake2b" => (&BLAKE2B, &digest::BLAKE2B_512),
            _ => (&BLAKE2S, &digest::BLAKE2S_256),
        };
        let got = if key.is_empty() {
            digest::digest(digest_algorithm, &msg).as_ref().to_vec()
        } else {
            let key = Key::new(algorithm, &key, out.len()).unwrap();
            verify(&key, &msg, &out).unwrap();
            sign(&key, &msg).as_ref().to_vec()
        };
        assert_eq!(got, out, "{kat}");
        checked += 1;
    }
    assert_eq!(checked, 1024);
}

/// `RustCrypto`'s BLAKE2, keyed or not, at the lengths [`LENGTHS`] lists:
/// its output sizes are types.
fn rustcrypto(wide: bool, key: &[u8], len: usize, msg: &[u8]) -> Vec<u8> {
    use ::blake2::digest::consts::{U1, U16, U20, U28, U32, U48, U64};
    use ::blake2::{Blake2bMac, Blake2sMac};
    macro_rules! run {
        ($t:ty) => {{
            let key = (!key.is_empty()).then_some(key);
            let mut h = <$t>::new_with_salt_and_personal(key, &[], &[]).unwrap();
            h.update(msg);
            h.finalize().into_bytes().to_vec()
        }};
    }
    match (wide, len) {
        (true, 1) => run!(Blake2bMac<U1>),
        (true, 16) => run!(Blake2bMac<U16>),
        (true, 20) => run!(Blake2bMac<U20>),
        (true, 28) => run!(Blake2bMac<U28>),
        (true, 32) => run!(Blake2bMac<U32>),
        (true, 48) => run!(Blake2bMac<U48>),
        (true, 64) => run!(Blake2bMac<U64>),
        (false, 1) => run!(Blake2sMac<U1>),
        (false, 16) => run!(Blake2sMac<U16>),
        (false, 20) => run!(Blake2sMac<U20>),
        (false, 28) => run!(Blake2sMac<U28>),
        _ => run!(Blake2sMac<U32>),
    }
}

const LENGTHS: [usize; 7] = [1, 16, 20, 28, 32, 48, 64];

/// Agrees with `RustCrypto`'s `blake2` on random keys (or none), lengths
/// and messages, fed in two random pieces; a flipped bit fails to verify.
#[test]
fn matches_rustcrypto() {
    for _ in 0..300 {
        let wide = rand::random::<bool>();
        let (algorithm, max) = if wide { (&BLAKE2B, 64) } else { (&BLAKE2S, 32) };
        let out_len = *LENGTHS
            .iter()
            .filter(|&&l| l <= max)
            .nth(rand::random_range(0..5))
            .unwrap();
        let key = random_bytes(rand::random_range(0..=max));
        let msg = random_bytes(rand::random_range(0..600));
        let cut = rand::random_range(0..=msg.len());

        let mut ctx = if key.is_empty() {
            Context::new(algorithm, out_len).unwrap()
        } else {
            Context::with_key(&Key::new(algorithm, &key, out_len).unwrap())
        };
        ctx.update(&msg[..cut]);
        ctx.update(&msg[cut..]);
        let theirs = rustcrypto(wide, &key, out_len, &msg);
        assert_eq!(
            ctx.clone().finish().as_ref(),
            theirs,
            "{out_len} bytes, {cut}/{}",
            msg.len()
        );

        let mut forged = theirs.clone();
        forged[rand::random_range(0..out_len)] ^= 1;
        assert!(ctx.clone().verify(&forged).is_err());
        assert!(ctx.verify(&theirs).is_ok());
    }
}

#[test]
fn rejects_bad_lengths() {
    assert!(Context::new(&BLAKE2B, 0).is_err());
    assert!(Context::new(&BLAKE2B, 65).is_err());
    assert!(Context::new(&BLAKE2S, 33).is_err());
    assert!(Key::new(&BLAKE2S, &[0; 33], 32).is_err());
    assert!(Key::new(&BLAKE2B, &[], 32).is_err());
    let key = Key::new(&BLAKE2B, &[1; 16], 32).unwrap();
    let tag = sign(&key, b"m");
    assert!(verify(&key, b"m", &tag.as_ref()[..31]).is_err());
}

/// Every tier this CPU has compresses as the portable code, on random
/// states, blocks and counters, final or not.
#[test]
fn tiers_agree() {
    use super::engine::{Blake2b, Blake2s, compress_b, compress_s};
    use crate::platform::cpu::Blake2Tier;
    for _ in 0..if cfg!(miri) { 2 } else { 32 } {
        let (t, f) = (rand::random(), [0, u64::MAX][rand::random_range(0..2)]);
        let (h, block) = (rand::random::<[u64; 8]>(), rand::random::<[u8; 128]>());
        let mut expected = h;
        Blake2b::portable(&mut expected, &block, t, f);
        let (ts, fs) = (rand::random(), [0, u32::MAX][rand::random_range(0..2)]);
        let (hs, block_s) = (rand::random::<[u32; 8]>(), rand::random::<[u8; 64]>());
        let mut expected_s = hs;
        Blake2s::portable(&mut expected_s, &block_s, ts, fs);
        for tier in Blake2Tier::available() {
            let (mut got, mut got_s) = (h, hs);
            compress_b(tier, &mut got, &block, t, f);
            compress_s(tier, &mut got_s, &block_s, ts, fs);
            assert_eq!(got, expected, "BLAKE2b, {}", tier.backend());
            assert_eq!(got_s, expected_s, "BLAKE2s, {}", tier.backend());
        }
    }
}
