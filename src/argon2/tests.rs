use super::*;
use crate::test_vectors::hex;
use std::vec;
use std::vec::Vec;

/// RFC 9106 §5: every variant with a secret key and associated data.
#[test]
fn rfc9106() {
    let params = Params::new(32, 3, 4).unwrap();
    let mut memory = vec![Block::ZERO; params.block_count()];
    for (algorithm, tag) in [
        (
            &ARGON2D,
            "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
        ),
        (
            &ARGON2I,
            "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8",
        ),
        (
            &ARGON2ID,
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
        ),
    ] {
        let argon2 = Argon2::new(algorithm, params)
            .with_secret_key(&[3; 8])
            .with_associated_data(&[4; 12]);
        let mut out = [0; 32];
        argon2
            .derive(&[2; 16], &[1; 32], &mut out, &mut memory)
            .unwrap();
        assert_eq!(out.to_vec(), hex(tag), "{algorithm:?}");
        assert!(memory.iter().all(|b| b.0 == [0; WORDS]), "memory not wiped");
        argon2
            .verify(&[2; 16], &[1; 32], &out, &mut memory)
            .unwrap();
        out[31] ^= 1;
        assert!(
            argon2
                .verify(&[2; 16], &[1; 32], &out, &mut memory)
                .is_err()
        );
    }
}

/// Agrees with `RustCrypto`'s `argon2` on random parameters, inputs and tag
/// lengths, across `H'`'s short and long forms.
#[test]
fn matches_rustcrypto() {
    let bytes = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for _ in 0..40 {
        let (y, algorithm) = match rand::random_range(0..3) {
            0 => (::argon2::Algorithm::Argon2d, &ARGON2D),
            1 => (::argon2::Algorithm::Argon2i, &ARGON2I),
            _ => (::argon2::Algorithm::Argon2id, &ARGON2ID),
        };
        let lanes = rand::random_range(1..=5);
        let memory_kib = rand::random_range(8 * lanes..=300);
        let iterations = rand::random_range(1..=3);
        let tag_len = *[4, 32, 64, 65, 100, 1024]
            .get(rand::random_range(0..6))
            .unwrap();
        let (password, salt) = (bytes(rand::random_range(0..40)), bytes(16));
        let (key, data) = (
            bytes(rand::random_range(0..20)),
            bytes(rand::random_range(0..20)),
        );

        let theirs = ::argon2::ParamsBuilder::new()
            .m_cost(memory_kib)
            .t_cost(iterations)
            .p_cost(lanes)
            .output_len(tag_len)
            .data(::argon2::AssociatedData::new(&data).unwrap())
            .build()
            .unwrap();
        let mut expected = vec![0; tag_len];
        ::argon2::Argon2::new_with_secret(&key, y, ::argon2::Version::V0x13, theirs)
            .unwrap()
            .hash_password_into(&password, &salt, &mut expected)
            .unwrap();

        let params = Params::new(memory_kib, iterations, lanes).unwrap();
        let mut memory = vec![Block::ZERO; params.block_count()];
        let mut out = vec![0; tag_len];
        Argon2::new(algorithm, params)
            .with_secret_key(&key)
            .with_associated_data(&data)
            .derive(&salt, &password, &mut out, &mut memory)
            .unwrap();
        assert_eq!(
            out, expected,
            "{algorithm:?} m={memory_kib} t={iterations} p={lanes}"
        );
    }
}

#[test]
fn rejects_bad_inputs() {
    assert!(Params::new(7, 1, 1).is_err());
    assert!(Params::new(8, 0, 1).is_err());
    assert!(Params::new(64, 1, 0).is_err());
    assert!(Params::new(u32::MAX, 1, 1 << 24).is_err());
    let params = Params::new(37, 1, 2).unwrap();
    assert_eq!(params.block_count(), 32);
    let argon2 = Argon2::new(&ARGON2ID, params);
    let mut memory = vec![Block::ZERO; 32];
    let mut out = [1; 32];
    assert!(
        argon2
            .derive(&[0; 7], b"pw", &mut out, &mut memory)
            .is_err()
    );
    assert_eq!(out, [0; 32]);
    assert!(
        argon2
            .derive(&[0; 8], b"pw", &mut out[..3], &mut memory)
            .is_err()
    );
    assert!(
        argon2
            .derive(&[0; 8], b"pw", &mut out, &mut memory[..31])
            .is_err()
    );
    assert!(argon2.derive(&[0; 8], b"pw", &mut out, &mut memory).is_ok());
    assert!(
        argon2
            .verify(&[0; 8], b"pw", &out[..31], &mut memory)
            .is_err()
    );
}

/// `lane_of` and `div_rem` against `%` and `/`, at random and at the edges.
#[test]
fn division_by_multiplication() {
    for lanes in [1, 2, 3, 4, 7, (1 << 24) - 1]
        .into_iter()
        .chain((0..100).map(|_| rand::random_range(1..1 << 24)))
    {
        let params = Params::new(u32::MAX, 1, lanes).unwrap();
        let layout = Layout::new(params).unwrap();
        for j2 in [0, 1, lanes - 1, lanes, u32::MAX]
            .into_iter()
            .chain((0..100).map(|_| rand::random()))
        {
            assert_eq!(
                layout.lane_of(j2),
                j2.checked_rem(lanes).unwrap(),
                "{j2} mod {lanes}"
            );
        }
        let n: u64 = rand::random();
        let d = u64::from(lanes);
        assert_eq!(
            div_rem(n, d),
            (n.checked_div(d).unwrap(), n.checked_rem(d).unwrap())
        );
    }
}

/// The 32-bit targets' product agrees with the 64-bit one.
#[test]
fn limb_product() {
    for _ in 0..10_000 {
        let (x, y): (u64, u64) = rand::random();
        assert_eq!(mul_low_16(x, y), mul_low(x, y), "{x:x} {y:x}");
    }
    assert_eq!(mul_low_16(u64::MAX, u64::MAX), 0xffff_fffe_0000_0001);
}

/// Every tier this CPU has computes `G` as the portable code, into a
/// block and onto one.
#[test]
fn tiers_agree() {
    use crate::platform::cpu::Blake2Tier;
    let random = || Block(rand::random());
    for _ in 0..32 {
        let (x, y, start) = (random(), random(), random());
        let expected = compress(&x, &y);
        let mut expected_xor = start;
        expected_xor.xor(&expected);
        for tier in Blake2Tier::available() {
            let (mut out, mut out_xor) = (random(), start);
            compress_with(tier, &x, &y, &mut out, false);
            compress_with(tier, &x, &y, &mut out_xor, true);
            assert_eq!(out.0, expected.0, "{}", tier.backend());
            assert_eq!(out_xor.0, expected_xor.0, "{}", tier.backend());
        }
    }
}

/// RFC 9106's first recommendation needs 2 GiB, one byte more than a slice
/// can span on 32-bit targets.
#[test]
fn block_count_fits_a_slice() {
    let expected = if cfg!(target_pointer_width = "64") {
        1 << 21
    } else {
        usize::MAX
    };
    assert_eq!(Params::FIRST_RECOMMENDED.block_count(), expected);
}
