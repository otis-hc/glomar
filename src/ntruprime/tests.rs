use super::encode::{decode_for_test, encode_for_test};
use super::sample::sort_for_test;
use super::*;
use crate::aes::EncryptOnly;
use core::fmt::Write;
use std::{format, string::String, vec, vec::Vec};

const SETS: [(ParameterSet, &str, [usize; 3]); 12] = [
    (ParameterSet::Sntrup653, "sntrup653", [994, 1518, 897]),
    (ParameterSet::Sntrup761, "sntrup761", [1158, 1763, 1039]),
    (ParameterSet::Sntrup857, "sntrup857", [1322, 1999, 1184]),
    (ParameterSet::Sntrup953, "sntrup953", [1505, 2254, 1349]),
    (ParameterSet::Sntrup1013, "sntrup1013", [1623, 2417, 1455]),
    (ParameterSet::Sntrup1277, "sntrup1277", [2067, 3059, 1847]),
    (ParameterSet::Ntrulpr653, "ntrulpr653", [897, 1125, 1025]),
    (ParameterSet::Ntrulpr761, "ntrulpr761", [1039, 1294, 1167]),
    (ParameterSet::Ntrulpr857, "ntrulpr857", [1184, 1463, 1312]),
    (ParameterSet::Ntrulpr953, "ntrulpr953", [1349, 1652, 1477]),
    (ParameterSet::Ntrulpr1013, "ntrulpr1013", [1455, 1773, 1583]),
    (ParameterSet::Ntrulpr1277, "ntrulpr1277", [1847, 2231, 1975]),
];

/// The NIST PQC AES-256 `CTR_DRBG` (`rng.c`) the known answers come from.
pub(crate) struct Drbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl Drbg {
    pub(crate) fn new(entropy: &[u8; 48]) -> Self {
        let mut drbg = Self {
            key: [0; 32],
            v: [0; 16],
        };
        drbg.update(Some(entropy));
        drbg
    }

    fn block(&mut self) -> [u8; 16] {
        self.v = u128::from_be_bytes(self.v).wrapping_add(1).to_be_bytes();
        let (key, v) = (self.key, self.v);
        EncryptOnly::with(&key, |aes| aes.encrypt_block(v))
    }

    fn update(&mut self, data: Option<&[u8; 48]>) {
        let mut t = [0; 48];
        for chunk in t.chunks_mut(16) {
            chunk.copy_from_slice(&self.block());
        }
        for (t, d) in t.iter_mut().zip(data.unwrap_or(&[0; 48])) {
            *t ^= d;
        }
        self.key.copy_from_slice(&t[..32]);
        self.v.copy_from_slice(&t[32..]);
    }
}

impl Randomness for Drbg {
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(16) {
            let block = self.block();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        self.update(None);
    }
}

pub(crate) fn upper_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02X}").unwrap();
        s
    })
}

/// The submission's `kat_kem.rsp` files, regenerated as its `kat_kem.c`
/// does for as many entries as `vectors/ntruprime` keeps.
#[test]
fn known_answers() {
    for (set, name, _) in SETS {
        let path = format!(
            "{}/vectors/ntruprime/{name}.rsp",
            env!("CARGO_MANIFEST_DIR")
        );
        let expected = std::fs::read_to_string(&path).unwrap();
        let params = set.params();
        let entropy = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let mut seeds = Drbg::new(&entropy);
        let mut regenerated = format!("# kem/{name}\n\n");
        for count in 0..expected.matches("count = ").count() {
            let mut seed = [0; 48];
            seeds.fill(&mut seed);
            let mut rng = Drbg::new(&seed);
            let mut sk = vec![0; params.sk_len()];
            params.keygen(&mut rng, &mut sk);
            let (pk, cache) = params.public_parts(&sk).unwrap();
            let mut ct = vec![0; params.ct_len()];
            let ss = params.encap(&mut rng, pk, cache, &mut ct);
            assert_eq!(params.decap(&sk, &ct), ss, "{name} {count}");
            write!(
                regenerated,
                "count = {count}\nseed = {}\npk = {}\nsk = {}\nct = {}\nss = {}\n\n",
                upper_hex(&seed),
                upper_hex(pk),
                upper_hex(&sk),
                upper_hex(&ct),
                upper_hex(&ss),
            )
            .unwrap();
        }
        for (line, (got, want)) in regenerated.lines().zip(expected.lines()).enumerate() {
            assert_eq!(got, want, "{name}.rsp line {}", line + 1);
        }
        assert_eq!(regenerated.len(), expected.len(), "{name}");
    }
}

/// `api.h`'s sizes, the encodings' lengths in `params.h`, and Streamlined's
/// condition for never failing to decrypt, `q >= 16w + 1`.
#[test]
fn parameter_sets() {
    for (set, name, [pk, sk, ct]) in SETS {
        let params = set.params();
        assert_eq!(
            [params.pk_len(), params.sk_len(), params.ct_len()],
            [pk, sk, ct],
            "{name}"
        );
        let mut out = [0; MAX_PK_LEN];
        assert_eq!(
            params.rounded_encode(&[0; P_MAX], &mut out),
            params.rounded_len,
            "{name}"
        );
        if params.lpr.is_none() {
            assert_eq!(
                params.rq_encode(&[0; P_MAX], &mut out),
                params.rq_len,
                "{name}"
            );
            assert!(
                usize::try_from(params.q.get()).unwrap() > 16 * params.w,
                "{name}"
            );
        }
    }
}

#[test]
fn division_by_multiplication() {
    for _ in 0..10_000 {
        let m = rand::random_range(1..1u32 << 14);
        let modulus = Modulus::new(u16::try_from(m).unwrap());
        let x: u32 = rand::random();
        assert_eq!(
            modulus.divmod(x),
            (x.checked_div(m).unwrap(), x.checked_rem(m).unwrap())
        );
        let y: i32 = rand::random();
        assert_eq!(
            i64::from(modulus.rem_signed(y)),
            i64::from(y).rem_euclid(i64::from(m))
        );
    }
}

/// Every tier decodes what `encode` wrote, and agrees on arbitrary bytes.
#[test]
fn encode_round_trips() {
    let tiers = crate::platform::cpu::NtruPrimeTier::available();
    for _ in 0..200 {
        let m = rand::random_range(1..1u32 << 14);
        let len = rand::random_range(1..=P_MAX);
        let values: Vec<u32> = (0..len).map(|_| rand::random_range(0..m)).collect();
        let mut bytes = vec![0; 2 * len + 2];
        let written = encode_for_test(&mut values.clone(), m, &mut bytes);
        let noise: Vec<u8> = (0..written).map(|_| rand::random()).collect();
        for &tier in &tiers {
            let mut decoded = vec![0; len];
            decode_for_test(tier, &bytes[..written], m, &mut decoded);
            assert_eq!(decoded, values, "m = {m}, len = {len}");
        }
        let decoded: Vec<Vec<u32>> = tiers
            .iter()
            .map(|&tier| {
                let mut decoded = vec![0; len];
                decode_for_test(tier, &noise, m, &mut decoded);
                decoded
            })
            .collect();
        assert!(
            decoded.windows(2).all(|w| w[0] == w[1]),
            "m = {m}, len = {len}"
        );
    }
}

/// Every tier sorts, ties and the extremes included.
#[test]
fn sorts() {
    for tier in crate::platform::cpu::NtruPrimeTier::available() {
        for _ in 0..100 {
            let mut values: Vec<u32> = (0..rand::random_range(0..=P_MAX))
                .map(|_| match rand::random_range(0..4) {
                    0 => 0,
                    1 => u32::MAX,
                    _ => rand::random(),
                })
                .collect();
            let mut expected = values.clone();
            expected.sort_unstable();
            sort_for_test(tier, &mut values);
            assert_eq!(values, expected, "{:?}", tier.backend());
        }
    }
}

/// Every tier this CPU runs computes the same products and inverses, at
/// the bounds the callers rely on: `g` in `[-1, 2]`, as a secret key's
/// `small_decode` may give.
#[test]
fn tiers_agree() {
    use crate::platform::cpu::NtruPrimeTier;
    use arith::Field;
    let tiers = NtruPrimeTier::available();
    for set in ParameterSet::ALL {
        let params = set.params();
        let poly = |low: i16, high: i16| -> Poly {
            core::array::from_fn(|i| {
                if i < params.p {
                    rand::random_range(low..=high)
                } else {
                    0
                }
            })
        };
        for _ in 0..4 {
            let (f, g, small) = (poly(-params.q12, params.q12), poly(-1, 2), poly(-1, 1));
            for (field, f) in [(Field::Q, &f), (Field::Three, &small)] {
                let results: Vec<_> = tiers
                    .iter()
                    .map(|&tier| {
                        let (mut product, mut inverse) = (*f, [0; P_MAX]);
                        params.mult(tier, field, &mut product, &g);
                        let mask = params.recip_divsteps(tier, field, &small, &mut inverse);
                        (product, inverse, mask)
                    })
                    .collect();
                assert!(
                    results.windows(2).all(|w| w[0] == w[1]),
                    "{set:?} {field:?}"
                );
            }
        }
    }
}

/// `randombytes` from the OS, for tests that need no known answer.
struct Os;

impl Randomness for Os {
    fn fill(&mut self, out: &mut [u8]) {
        rand::fill(out);
    }
}

/// Against `RustCrypto`'s `sntrup-kem`, an independent Streamlined port:
/// keys, ciphertexts and shared secrets cross in both directions, and a
/// tampered ciphertext gets the same implicit-rejection key from both.
#[test]
fn matches_rustcrypto() {
    fn check<P: sntrup_kem::SntrupParams>(set: ParameterSet) {
        use sntrup_kem::{Ciphertext, DecapsulationKey, EncapsulationKey, SntrupKem};
        let params = set.params();
        let tamper = |ct: &[u8]| {
            let mut ct = ct.to_vec();
            let i = rand::random_range(0..ct.len());
            ct[i] ^= 1 << rand::random_range(0..8);
            ct
        };
        for _ in 0..8 {
            // Their keys, our decapsulation.
            let (ek, dk) = SntrupKem::<P>::generate_key(&mut rand::rng());
            let (pk, cache) = params.public_parts(dk.as_ref()).unwrap();
            assert_eq!(pk, ek.as_ref(), "{set:?}");
            assert!(params.check_pk(pk), "{set:?} pk");
            assert!(hash(4, &[pk]) == *cache, "{set:?} cache");
            let (ct, ss) = ek.encapsulate(&mut rand::rng());
            assert_eq!(
                params.decap(dk.as_ref(), ct.as_ref()),
                ss.as_ref(),
                "{set:?}"
            );
            let bad = tamper(ct.as_ref());
            assert_eq!(
                params.decap(dk.as_ref(), &bad),
                dk.decapsulate(&Ciphertext::try_from(&bad).unwrap())
                    .as_ref(),
                "{set:?}"
            );

            // Our keys, their decapsulation.
            let mut sk = vec![0; params.sk_len()];
            params.keygen(&mut Os, &mut sk);
            let (pk, cache) = params.public_parts(&sk).unwrap();
            let dk = DecapsulationKey::<P>::try_from(sk.as_slice()).unwrap();
            assert_eq!(
                dk.encapsulation_key(),
                EncapsulationKey::try_from(pk).unwrap()
            );
            let mut ct = vec![0; params.ct_len()];
            let ss = params.encap(&mut Os, pk, cache, &mut ct);
            let theirs = Ciphertext::try_from(ct.as_slice()).unwrap();
            assert_eq!(dk.decapsulate(&theirs).as_ref(), ss, "{set:?}");
            let bad = tamper(&ct);
            assert_eq!(
                dk.decapsulate(&Ciphertext::try_from(&bad).unwrap())
                    .as_ref(),
                params.decap(&sk, &bad),
                "{set:?}"
            );
        }
    }
    check::<sntrup_kem::Sntrup653Params>(ParameterSet::Sntrup653);
    check::<sntrup_kem::Sntrup761Params>(ParameterSet::Sntrup761);
    check::<sntrup_kem::Sntrup857Params>(ParameterSet::Sntrup857);
    check::<sntrup_kem::Sntrup953Params>(ParameterSet::Sntrup953);
    check::<sntrup_kem::Sntrup1013Params>(ParameterSet::Sntrup1013);
    // Not sntrup1277: 0.1.0-rc.0 leaves a product coefficient at q12 + 1
    // for -q12 there, which rounds to q12 where the reference gets -q12, so
    // about one in six of its ciphertexts is not the reference's.
}
