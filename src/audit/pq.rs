//! ML-KEM, NTRU Prime, HQC, `FrodoKEM`, ML-DSA, SLH-DSA, FN-DSA and UOV.

use super::{cycled, fold};
use crate::curve25519::ed25519::halves;
use crate::encoding::AsRawBytes;
use crate::platform::ct::declassify;
use crate::platform::dit;
use crate::signature::{
    FN_DSA_512_SIGNING, FN_DSA_1024_SIGNING, FnDsaKeyPair, KeyPair, UOV_IP_SIGNING, UOV_IS_SIGNING,
    UovKeyPair,
};
use crate::{frodo, hqc, mldsa, mlkem, ntruprime, slhdsa, uov};

/// ML-KEM key generation from secret seeds, encapsulation of a secret
/// message, and decapsulation of that ciphertext and of a forged one
/// (implicit rejection), on every parameter set. Ciphertexts are public.
#[inline(never)]
pub(super) fn op_ml_kem(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use mlkem::ParameterSet::{MlKem512, MlKem768, MlKem1024};
    let [d, z] = halves(secret);
    let m = cycled::<32>(&secret[5..]);
    let mut out = [0; 32];
    for set in [MlKem512, MlKem768, MlKem1024] {
        let mut dk = [0; mlkem::MAX_DK_LEN];
        let dk = dk.get_mut(..set.dk_len()).unwrap_or_default();
        let mut ek = mlkem::PublicKey::new();
        set.keygen(&d, &z, dk, &mut ek, &dit::enable());
        let mut c = [0; mlkem::MAX_CT_LEN];
        let c = c.get_mut(..set.ct_len()).unwrap_or_default();
        fold(&mut out, &set.encaps(&ek, &m, c, &dit::enable()));
        declassify(c);
        let secret = set.decaps(dk, &ek, c, &dit::enable());
        fold(&mut out, &secret.unwrap_or_default());
        if let Some(first) = c.first_mut() {
            *first ^= public[0] | 1;
        }
        let secret = set.decaps(dk, &ek, c, &dit::enable());
        fold(&mut out, &secret.unwrap_or_default());
    }
    out
}

/// NTRU Prime key generation and encapsulation on secret randomness (SHAKE256
/// of a seed), and decapsulation of that ciphertext and of a forged one
/// (implicit rejection), on every parameter set. Keys and ciphertexts are
/// public.
#[inline(never)]
pub(super) fn op_ntru_prime(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    struct Shake(crate::keccak::sponge::Squeeze<{ crate::keccak::sponge::RATE_256 }>);
    impl ntruprime::Randomness for Shake {
        fn fill(&mut self, out: &mut [u8]) {
            self.0.squeeze(out);
        }
    }
    let [seed, encapsulation_seed] = halves(secret);
    let mut out = [0; 32];
    for set in ntruprime::ParameterSet::ALL {
        let params = set.params();
        let mut sk = [0; ntruprime::MAX_SK_LEN];
        let sk = sk.get_mut(..params.sk_len()).unwrap_or_default();
        params.keygen(&mut Shake(crate::keccak::sponge::shake256(&[&seed])), sk);
        let (mut pk, mut cache) = ([0; ntruprime::MAX_PK_LEN], [0; 32]);
        if let Some((key, hash)) = params.public_parts(sk) {
            crate::platform::array::copy(&mut pk, key);
            cache = *hash;
        }
        let pk = pk.get_mut(..params.pk_len()).unwrap_or_default();
        declassify(pk);
        declassify(&mut cache);
        let mut c = [0; ntruprime::MAX_CT_LEN];
        let c = c.get_mut(..params.ct_len()).unwrap_or_default();
        let mut rng = Shake(crate::keccak::sponge::shake256(&[&encapsulation_seed]));
        fold(&mut out, &params.encap(&mut rng, pk, &cache, c));
        declassify(c);
        fold(&mut out, &params.decap(sk, c));
        if let Some(first) = c.first_mut() {
            *first ^= public[0] | 1;
        }
        fold(&mut out, &params.decap(sk, c));
    }
    out
}

/// HQC key generation from a secret seed, encapsulation of secret `m` and
/// salt, and decapsulation of that ciphertext and of a forged one (implicit
/// rejection), on every parameter set. Keys and ciphertexts are public.
#[inline(never)]
pub(super) fn op_hqc(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let [seed, _] = halves(secret);
    let randomness = cycled::<{ hqc::MAX_K + hqc::SALT_LEN }>(&secret[32..]);
    let mut out = [0; 32];
    for set in hqc::ParameterSet::ALL {
        let params = set.params();
        let mut ek = [0; hqc::MAX_EK_LEN];
        let ek = ek.get_mut(..params.ek_len()).unwrap_or_default();
        let mut key = hqc::Secret::EMPTY;
        params.keygen(&seed, ek, &mut key);
        declassify(ek);
        let ek_hash = hqc::hash_ek(ek);
        let (m, salt) = randomness.split_at(params.k());
        let salt = salt.get(..hqc::SALT_LEN).unwrap_or_default();
        let mut c = [0; hqc::MAX_CT_LEN];
        let c = c.get_mut(..params.ct_len()).unwrap_or_default();
        fold(&mut out, &params.encaps(ek, &ek_hash, m, salt, c));
        declassify(c);
        fold(&mut out, &params.decaps(ek, &ek_hash, &key, c));
        if let Some(first) = c.first_mut() {
            *first ^= public[0] | 1;
        }
        fold(&mut out, &params.decaps(ek, &ek_hash, &key, c));
    }
    out
}

/// `FrodoKEM` key generation from secret randomness, encapsulation of secret
/// `mu` and salt, and decapsulation of that ciphertext and of a forged one
/// (implicit rejection), on every parameter set. Keys and ciphertexts are
/// public.
#[inline(never)]
#[expect(
    clippy::large_stack_arrays,
    reason = "FrodoKEM-1344's public key and ciphertext"
)]
pub(super) fn op_frodo(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let randomness = cycled::<{ frodo::MAX_KEYGEN_LEN }>(secret);
    let mu_salt = cycled::<96>(&secret[7..]);
    let mut out = [0; 32];
    for set in frodo::ParameterSet::ALL {
        let params = set.params();
        let randomness = randomness.get(..params.keygen_len()).unwrap_or_default();
        let mut pk = [0; frodo::MAX_PK_LEN];
        let pk = pk.get_mut(..params.pk_len()).unwrap_or_default();
        let mut pkh = params.keygen_into(randomness, pk);
        declassify(pk);
        declassify(&mut pkh);
        let mut c = [0; crate::kem::MAX_CT_LEN];
        let c = c.get_mut(..params.ct_len()).unwrap_or_default();
        let mu_salt = mu_salt
            .get(..params.sec().wrapping_add(params.salt_len()))
            .unwrap_or_default();
        fold(&mut out, &params.encaps(pk, &pkh, mu_salt, c));
        declassify(c);
        fold(&mut out, &params.decaps(randomness, &pkh, c));
        if let Some(first) = c.first_mut() {
            *first ^= public[0] | 1;
        }
        fold(&mut out, &params.decaps(randomness, &pkh, c));
    }
    out
}

/// ML-DSA key generation from a secret seed, hedged signing of a public
/// message, and the private key's consistency check, on every parameter
/// set.
#[inline(never)]
pub(super) fn op_ml_dsa(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    use mldsa::ParameterSet::{MlDsa44, MlDsa65, MlDsa87};
    let [xi, rnd] = halves(secret);
    let mut out = [0; 32];
    for set in [MlDsa44, MlDsa65, MlDsa87] {
        let (mut pk, mut sk) = ([0; mldsa::MAX_PK_LEN], [0; mldsa::MAX_SK_LEN]);
        let pk = pk.get_mut(..set.pk_len()).unwrap_or_default();
        let sk = sk.get_mut(..set.sk_len()).unwrap_or_default();
        set.keygen(&xi, pk, sk, &dit::enable());
        let mu = mldsa::message_representative(mldsa::secret_key_hash(sk), &[], public);
        let mut sig = [0; MlDsa87.sig_len()];
        let sig = sig.get_mut(..set.sig_len()).unwrap_or_default();
        let signed = set.sign(sk, &mu.unwrap_or([0; 64]), &rnd, sig, &dit::enable());
        fold(&mut out, sig);
        fold(
            &mut out,
            &[
                u8::from(signed),
                u8::from(set.public_key(sk, pk, &dit::enable())),
            ],
        );
    }
    out
}

/// SLH-DSA key generation from secret `SK.seed` and `SK.prf` (`PK.seed` is
/// public), and randomized signing of a public message. [`run`] covers the
/// SHA-256, SHA-512 and SHAKE256 instances, on the fast sets, as Valgrind is
/// slow. Signs into `sig`.
#[inline(never)]
pub(super) fn op_slh_dsa(
    set: slhdsa::ParameterSet,
    secret: &[u8; 64],
    public: &[u8; 32],
    sig: &mut [u8],
) -> [u8; 32] {
    let mut out = [0; 32];
    let n = set.n();
    let mut seed = cycled::<{ slhdsa::MAX_SEED_LEN }>(secret);
    if let Some(pk_seed) = seed.get_mut(n.wrapping_mul(2)..) {
        pk_seed.iter_mut().zip(public).for_each(|(s, &p)| *s = p);
    }
    let mut sk = [0; 128];
    let sk = sk.get_mut(..set.sk_len()).unwrap_or_default();
    set.keygen(
        seed.get(..set.seed_len()).unwrap_or_default(),
        sk,
        &dit::enable(),
    );
    let sig = sig.get_mut(..set.sig_len()).unwrap_or_default();
    let addrnd = secret.get(32..32usize.wrapping_add(n)).unwrap_or_default();
    set.sign(sk, &[&[0, 0], public], addrnd, sig, &dit::enable());
    fold(&mut out, sig);
    out
}

/// FN-DSA key generation from a secret seed, hedged signing of a public
/// message, and loading of the private key, through [`FnDsaKeyPair`], on
/// both parameter sets.
#[inline(never)]
pub(super) fn op_fn_dsa(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let (seed, rnd) = (&secret[..32], cycled::<40>(&secret[32..]));
    let mut out = [0; 32];
    for alg in [&FN_DSA_512_SIGNING, &FN_DSA_1024_SIGNING] {
        let Ok(key) = FnDsaKeyPair::from_seed(alg, seed) else {
            continue;
        };
        fold(&mut out, key.public_key().as_ref());
        let mut sig = [0; FN_DSA_1024_SIGNING.signature_len()];
        let signed = key.sign_with(public, &[], &rnd, &mut sig).is_ok();
        fold(&mut out, &sig);
        let loaded = key
            .private_key()
            .as_raw_bytes()
            .is_ok_and(|raw| FnDsaKeyPair::from_private_key(alg, raw.as_ref()).is_ok());
        fold(&mut out, &[u8::from(signed), u8::from(loaded)]);
    }
    out
}

/// UOV key generation from secret `seed_sk` and signing of a public message
/// with a public salt, through [`UovKeyPair`], on uov-Ip (GF(256)) and
/// uov-Is (GF(16)): uov-III and uov-V run the same code, slower under
/// Valgrind. Keys and signatures are public.
#[inline(never)]
#[expect(clippy::large_stack_arrays, reason = "uov-Is's public key")]
pub(super) fn op_uov(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let [seed, _] = halves(secret);
    let salt = cycled::<{ uov::SALT_LEN }>(public);
    let mut out = [0; 32];
    for alg in [&UOV_IP_SIGNING, &UOV_IS_SIGNING] {
        let Ok(key) = UovKeyPair::from_seed(alg, &seed) else {
            continue;
        };
        let mut pk = [0; UOV_IS_SIGNING.public_key_len()];
        let pk = pk.get_mut(..alg.public_key_len()).unwrap_or_default();
        let generated = key.public_key(pk).is_ok();
        declassify(pk);
        fold(&mut out, pk);
        let mut sig = [0; UOV_IP_SIGNING.signature_len()];
        let signed = key.sign_with(public, &salt, &mut sig).is_ok();
        fold(&mut out, &sig);
        fold(&mut out, &[u8::from(generated), u8::from(signed)]);
    }
    out
}
