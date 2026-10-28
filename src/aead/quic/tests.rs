use super::*;
use crate::test_vectors::{hex, hex_array};
use ring::aead::quic as theirs;
use std::vec::Vec;

/// RFC 9001 Appendix A.2 (client Initial, AES-128) and A.5 (`ChaCha20`).
#[test]
fn rfc9001_vectors() {
    for (algorithm, key, sample, mask) in [
        (
            &AES_128,
            "9f50449e04a0e810283a1e9933adedd2",
            "d1b1c98dd7689fb8ec11d242b123dc9b",
            "437b9aec36",
        ),
        (
            &CHACHA20,
            "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
            "5e5cd55c41f69080575d7999c25a5bfb",
            "aefefe7d03",
        ),
    ] {
        let key = HeaderProtectionKey::new(algorithm, &hex(key)).unwrap();
        assert_eq!(key.new_mask(&hex(sample)).unwrap(), hex_array::<5>(mask));
    }
}

/// Random keys, given directly or derived with HKDF, mask as in `ring`;
/// wrong key and sample lengths are refused.
#[test]
fn matches_ring() {
    for (ours, theirs) in [
        (&AES_128, &theirs::AES_128),
        (&AES_256, &theirs::AES_256),
        (&CHACHA20, &theirs::CHACHA20),
    ] {
        for _ in 0..16 {
            let key: Vec<u8> = (0..ours.key_len()).map(|_| rand::random()).collect();
            let sample: Sample = rand::random();
            let expected = theirs::HeaderProtectionKey::new(theirs, &key)
                .unwrap()
                .new_mask(&sample)
                .unwrap();
            let key_value = HeaderProtectionKey::new(ours, &key).unwrap();
            assert_eq!(key_value.new_mask(&sample).unwrap(), expected, "{ours:?}");
            assert!(key_value.new_mask(&sample[1..]).is_err());
            assert!(
                key_value
                    .new_mask(&[sample.as_slice(), &[0]].concat())
                    .is_err()
            );
            assert!(HeaderProtectionKey::new(ours, &key[1..]).is_err());

            let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &key);
            let derived: HeaderProtectionKey = prk.expand(&[b"quic hp"], ours).unwrap().into();
            let prk = ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &key);
            let expected: theirs::HeaderProtectionKey =
                prk.expand(&[b"quic hp"], theirs).unwrap().into();
            assert_eq!(
                derived.new_mask(&sample).unwrap(),
                expected.new_mask(&sample).unwrap(),
                "{ours:?}"
            );
        }
    }
}
