//! Composite ML-DSA keys (draft-ietf-sshm-composite-sigs-01, mapping
//! RFC 10073's `COMPSIG-MLDSA44-Ed25519-SHA512` and
//! `COMPSIG-MLDSA87-ECDSA-P384-SHA512`): `ssh-mldsa44-ed25519` and
//! `ssh-mldsa87-p384`. A signature is valid only if both halves are.

use glomar::encoding::AsBigEndian as _;
use glomar::rand::SystemRandom;
use glomar::signature::{
    self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, PqdsaSigningAlgorithm,
    PqdsaVerificationAlgorithm, UnparsedPublicKey,
};
use glomar::zeroize::Zeroizing;

use super::{Algorithm, EcdsaCurve, Error};
use crate::wire::{Reader, Writer as _};

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const SEED_LEN: usize = 32;
const P384_SCALAR_LEN: usize = 48;
const P384_POINT_LEN: usize = 1 + 2 * P384_SCALAR_LEN;
/// `mldsa_seed || mpint d`, the longer private key: a sign byte at most.
const MAX_PRIVATE_LEN: usize = SEED_LEN + 4 + 1 + P384_SCALAR_LEN;

/// Which composite.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    MlDsa44Ed25519,
    MlDsa87P384,
}

impl Kind {
    pub(crate) const fn from_algorithm(alg: Algorithm) -> Option<Self> {
        match alg {
            Algorithm::MlDsa44Ed25519 => Some(Self::MlDsa44Ed25519),
            Algorithm::MlDsa87P384 => Some(Self::MlDsa87P384),
            _ => None,
        }
    }

    pub(crate) const fn algorithm(self) -> Algorithm {
        match self {
            Self::MlDsa44Ed25519 => Algorithm::MlDsa44Ed25519,
            Self::MlDsa87P384 => Algorithm::MlDsa87P384,
        }
    }

    /// RFC 10073 §7's label: `M'`'s domain separator and ML-DSA's context.
    const fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa44Ed25519 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
            Self::MlDsa87P384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        }
    }

    const fn mldsa(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa44Ed25519 => &signature::ML_DSA_44_SIGNING,
            Self::MlDsa87P384 => &signature::ML_DSA_87_SIGNING,
        }
    }

    const fn mldsa_verification(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa44Ed25519 => &signature::ML_DSA_44,
            Self::MlDsa87P384 => &signature::ML_DSA_87,
        }
    }

    /// `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)`, `ctx` empty
    /// in SSH (§4.2.1).
    fn message_representative(self, msg: &[u8]) -> Vec<u8> {
        let digest = glomar::digest::digest(&glomar::digest::SHA512, msg);
        [PREFIX, self.label(), &[0], digest.as_ref()].concat()
    }
}

/// The ML-DSA public key, and Ed25519's (32 bytes) or P-384's uncompressed
/// point (97 bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct PublicKey {
    pub(crate) kind: Kind,
    mldsa: Vec<u8>,
    classical: Vec<u8>,
}

impl PublicKey {
    /// Parses the `composite_public_key` string: `byte[1312] mldsa_pk ||
    /// byte[32] ed25519_pk`, or `byte[2592] mldsa_pk || string Q`.
    pub(crate) fn read(kind: Kind, bytes: &[u8]) -> Result<Self, Error> {
        let (mldsa, classical) = bytes
            .split_at_checked(kind.mldsa().public_key_len())
            .ok_or(Error::KeyIsCorrupt)?;
        let classical = match kind {
            Kind::MlDsa44Ed25519 if classical.len() == 32 => classical,
            Kind::MlDsa44Ed25519 => return Err(Error::KeyIsCorrupt),
            Kind::MlDsa87P384 => {
                let mut r = Reader::new(classical);
                let point = r.string()?;
                r.finish()?;
                if point.len() != P384_POINT_LEN || point.first() != Some(&4) {
                    return Err(Error::KeyIsCorrupt);
                }
                point
            }
        };
        Ok(Self {
            kind,
            mldsa: mldsa.to_vec(),
            classical: classical.to_vec(),
        })
    }

    /// What [`Self::read`] reads.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = self.mldsa.clone();
        match self.kind {
            Kind::MlDsa44Ed25519 => out.extend_from_slice(&self.classical),
            Kind::MlDsa87P384 => out.put_string(&self.classical),
        }
        out
    }

    /// Verifies a `composite_signature`: `byte[2420] mldsa_sig || byte[64]
    /// ed25519_sig`, or `byte[4627] mldsa_sig || mpint r || mpint s`.
    pub(crate) fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let kind = self.kind;
        let (mldsa_sig, classical_sig) = sig
            .split_at_checked(kind.mldsa().signature_len())
            .ok_or(Error::InvalidSignature)?;
        let m_prime = kind.message_representative(msg);
        let classical = match kind {
            Kind::MlDsa44Ed25519 => UnparsedPublicKey::new(&signature::ED25519, &self.classical)
                .verify(&m_prime, classical_sig),
            Kind::MlDsa87P384 => {
                let fixed = super::public::ecdsa_fixed(EcdsaCurve::NistP384, classical_sig)?;
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, &self.classical)
                    .verify(&m_prime, &fixed)
            }
        };
        let mldsa = kind.mldsa_verification().verify_with_context(
            &self.mldsa,
            &m_prime,
            kind.label(),
            mldsa_sig,
        );
        match (mldsa, classical) {
            (Ok(()), Ok(())) => Ok(()),
            _ => Err(Error::InvalidSignature),
        }
    }
}

enum Classical {
    Ed25519 {
        pair: Ed25519KeyPair,
        seed: Zeroizing<[u8; SEED_LEN]>,
    },
    P384 {
        pair: EcdsaKeyPair,
        d: Zeroizing<[u8; P384_SCALAR_LEN]>,
    },
}

/// Both key pairs, with the seeds and scalar the private key format stores.
pub(crate) struct SecretKey {
    kind: Kind,
    mldsa: PqdsaKeyPair,
    mldsa_seed: Zeroizing<[u8; SEED_LEN]>,
    classical: Classical,
}

impl SecretKey {
    /// A fresh key from glomar's system RNG.
    pub(crate) fn generate(kind: Kind) -> Result<(Self, PublicKey), Error> {
        let rng_failed = |_| Error::CouldNotReadKey;
        let mut mldsa_seed = Zeroizing::new([0; SEED_LEN]);
        glomar::rand::fill(mldsa_seed.as_mut_slice()).map_err(rng_failed)?;
        let classical = match kind {
            Kind::MlDsa44Ed25519 => {
                let mut seed = Zeroizing::new([0; SEED_LEN]);
                glomar::rand::fill(seed.as_mut_slice()).map_err(rng_failed)?;
                ed25519(seed)?
            }
            Kind::MlDsa87P384 => {
                let pair = EcdsaKeyPair::generate(&signature::ECDSA_P384_SHA384_FIXED_SIGNING)
                    .map_err(rng_failed)?;
                let scalar = pair
                    .private_key()
                    .as_be_bytes()
                    .map_err(|_| Error::KeyIsCorrupt)?;
                let mut d = Zeroizing::new([0; P384_SCALAR_LEN]);
                copy_right_aligned(d.as_mut_slice(), scalar.as_ref())?;
                Classical::P384 { pair, d }
            }
        };
        Self::new(kind, mldsa_seed, classical)
    }

    /// Parses the `composite_private_key` string: `byte[32] mldsa_seed ||
    /// byte[32] ed25519_seed`, or `byte[32] mldsa_seed || mpint d`.
    pub(crate) fn read(kind: Kind, bytes: &[u8]) -> Result<(Self, PublicKey), Error> {
        let mut r = Reader::new(bytes);
        let mut mldsa_seed = Zeroizing::new([0; SEED_LEN]);
        mldsa_seed.copy_from_slice(r.bytes(SEED_LEN)?);
        let classical = match kind {
            Kind::MlDsa44Ed25519 => {
                let mut seed = Zeroizing::new([0; SEED_LEN]);
                seed.copy_from_slice(r.bytes(SEED_LEN)?);
                ed25519(seed)?
            }
            Kind::MlDsa87P384 => {
                let mut d = Zeroizing::new([0; P384_SCALAR_LEN]);
                copy_right_aligned(d.as_mut_slice(), r.mpint()?)?;
                let pair = EcdsaKeyPair::from_private_key(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    d.as_slice(),
                )
                .map_err(|_| Error::KeyIsCorrupt)?;
                Classical::P384 { pair, d }
            }
        };
        r.finish()?;
        Self::new(kind, mldsa_seed, classical)
    }

    fn new(
        kind: Kind,
        mldsa_seed: Zeroizing<[u8; SEED_LEN]>,
        classical: Classical,
    ) -> Result<(Self, PublicKey), Error> {
        let mldsa = PqdsaKeyPair::from_seed(kind.mldsa(), mldsa_seed.as_slice())
            .map_err(|_| Error::KeyIsCorrupt)?;
        let classical_public = match &classical {
            Classical::Ed25519 { pair, .. } => pair.public_key().as_ref().to_vec(),
            Classical::P384 { pair, .. } => pair.public_key().as_ref().to_vec(),
        };
        let public = PublicKey {
            kind,
            mldsa: mldsa.public_key().as_ref().to_vec(),
            classical: classical_public,
        };
        let secret = Self {
            kind,
            mldsa,
            mldsa_seed,
            classical,
        };
        Ok((secret, public))
    }

    /// Writes what [`Self::read`] reads, as a `string`.
    pub(crate) fn put(&self, out: &mut Vec<u8>) {
        let mut private = Zeroizing::new(Vec::with_capacity(MAX_PRIVATE_LEN));
        private.extend_from_slice(self.mldsa_seed.as_slice());
        match &self.classical {
            Classical::Ed25519 { seed, .. } => private.extend_from_slice(seed.as_slice()),
            Classical::P384 { d, .. } => private.put_mpint(d.as_slice()),
        }
        out.put_string(&*private);
    }

    /// The `composite_signature` over `msg`. ML-DSA signs hedged.
    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let kind = self.kind;
        let failed = |_| Error::InvalidSignature;
        let m_prime = kind.message_representative(msg);
        let mut sig = vec![0; kind.mldsa().signature_len()];
        self.mldsa
            .sign_with_context(&m_prime, kind.label(), &mut sig)
            .map_err(failed)?;
        match &self.classical {
            Classical::Ed25519 { pair, .. } => {
                sig.extend_from_slice(pair.sign(&m_prime).as_ref());
            }
            Classical::P384 { pair, .. } => {
                let fixed = pair.sign(&SystemRandom::new(), &m_prime).map_err(failed)?;
                let (r, s) = fixed.as_ref().split_at(P384_SCALAR_LEN);
                sig.put_mpint(r);
                sig.put_mpint(s);
            }
        }
        Ok(sig)
    }
}

fn ed25519(seed: Zeroizing<[u8; SEED_LEN]>) -> Result<Classical, Error> {
    let pair =
        Ed25519KeyPair::from_seed_unchecked(seed.as_slice()).map_err(|_| Error::KeyIsCorrupt)?;
    Ok(Classical::Ed25519 { pair, seed })
}

/// A big-endian integer of at most `out.len()` bytes, left-padded.
fn copy_right_aligned(out: &mut [u8], value: &[u8]) -> Result<(), Error> {
    let start = out
        .len()
        .checked_sub(value.len())
        .ok_or(Error::KeyIsCorrupt)?;
    out.get_mut(start..)
        .ok_or(Error::KeyIsCorrupt)?
        .copy_from_slice(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::PrivateKey;
    use crate::keys::ssh_key::rand_core::OsRng;

    /// `vectors/composite-sigs/vectors.txt`'s `<name> <field>` value.
    fn vector(name: &str, field: &str) -> Vec<u8> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vectors/composite-sigs/vectors.txt"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name} {field} ")))
            .unwrap();
        line.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn flip_bit(bytes: &mut [u8], range: core::ops::Range<usize>) {
        bytes[rand::random_range(range)] ^= 1 << rand::random_range(0..8);
    }

    /// The draft's example keys: made from their seeds, their public and
    /// agent blobs are the draft's byte for byte, and they sign.
    #[test]
    fn draft_example_keys() {
        for kind in [Kind::MlDsa44Ed25519, Kind::MlDsa87P384] {
            let name = kind.algorithm().as_str();
            let (seed, public, private) = (
                vector(name, "seed"),
                vector(name, "public"),
                vector(name, "private"),
            );
            let (mldsa_seed, classical_seed) = seed.split_at(SEED_LEN);
            let mut composite_private = mldsa_seed.to_vec();
            match kind {
                Kind::MlDsa44Ed25519 => composite_private.extend_from_slice(classical_seed),
                Kind::MlDsa87P384 => composite_private.put_mpint(classical_seed),
            }
            let (secret, derived) = SecretKey::read(kind, &composite_private).unwrap();
            let mut blob = Vec::new();
            blob.put_string(name);
            blob.put_string(derived.encode());
            assert_eq!(blob, public, "{name}");

            let mut r = Reader::new(&private);
            let key = PrivateKey::read_private(&mut r).unwrap();
            r.finish().unwrap();
            assert_eq!(key.public_key().blob(), public);
            let mut again = Vec::new();
            key.put_private(&mut again).unwrap();
            assert_eq!(again, private, "{name}");

            let msg: [u8; 48] = rand::random();
            derived.verify(&msg, &secret.sign(&msg).unwrap()).unwrap();
        }
    }

    /// RFC 10073 Appendix E's signatures, empty context as in SSH, verify
    /// from the SSH encodings: P-384's point as a `string`, its `r` and `s`
    /// as `mpint`s. A changed message, or either half changed, does not.
    #[test]
    fn rfc10073_signatures_verify() {
        let m = vector("rfc10073", "m");
        for (kind, tc) in [
            (Kind::MlDsa44Ed25519, "id-MLDSA44-Ed25519-SHA512"),
            (Kind::MlDsa87P384, "id-MLDSA87-ECDSA-P384-SHA512"),
        ] {
            let (pk, s) = (vector(tc, "pk"), vector(tc, "s"));
            let split = kind.mldsa().public_key_len();
            let mldsa_len = kind.mldsa().signature_len();
            let (public, mut sig) = match kind {
                Kind::MlDsa44Ed25519 => (pk, s),
                Kind::MlDsa87P384 => {
                    let mut public = pk[..split].to_vec();
                    public.put_string(&pk[split..]);
                    // ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER },
                    // short lengths at P-384's size.
                    let mut sig = s[..mldsa_len].to_vec();
                    let mut der = &s[mldsa_len + 2..];
                    while let [0x02, len, rest @ ..] = der {
                        let (value, next) = rest.split_at(usize::from(*len));
                        sig.put_mpint(value);
                        der = next;
                    }
                    (public, sig)
                }
            };
            let key = PublicKey::read(kind, &public).unwrap();
            key.verify(&m, &sig).unwrap();
            assert!(key.verify(&m[1..], &sig).is_err(), "{tc}");
            let classical = mldsa_len..sig.len();
            for half in [0..mldsa_len, classical] {
                let mut bad = sig.clone();
                flip_bit(&mut bad, half);
                assert!(key.verify(&m, &bad).is_err(), "{tc}");
            }
            sig.push(0);
            assert!(key.verify(&m, &sig).is_err(), "{tc}");
        }
    }

    /// Generated keys sign SSH blobs that verify, and the OpenSSH file
    /// round trip keeps them.
    #[test]
    fn generated_keys_round_trip() {
        for alg in [Algorithm::MlDsa44Ed25519, Algorithm::MlDsa87P384] {
            let key = PrivateKey::random(&mut OsRng, alg).unwrap();
            let msg: Vec<u8> = (0..rand::random_range(0..200))
                .map(|_| rand::random())
                .collect();
            let sig = key.sign(None, &msg).unwrap();
            key.public_key().verify_as(alg, &msg, &sig).unwrap();
            let pem = key.to_openssh(crate::keys::LineEnding::LF).unwrap();
            let read = PrivateKey::from_openssh(&*pem).unwrap();
            assert_eq!(read.public_key(), key.public_key());
            read.public_key()
                .verify(&msg, &read.sign(None, &msg).unwrap())
                .unwrap();
        }
    }
}
