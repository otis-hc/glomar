//! Key exchange: the post-quantum hybrids, pure ML-KEM, X25519, X448 and
//! NIST ECDH.
//!
//! Finite-field Diffie-Hellman (`diffie-hellman-group*`) and its group
//! exchange aren't supported, and neither are their names.

use glomar::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use glomar::digest;
use glomar::kem::{
    self, Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_512, ML_KEM_768, ML_KEM_1024,
    SNTRUP_761,
};
use glomar::rand::SystemRandom;
use glomar::zeroize::Zeroizing;

use crate::Error;
use crate::wire::Writer as _;

crate::names::algorithm_names!(ALL_KEX_ALGORITHMS: "a key exchange method");

/// X25519 with SHA-256 (RFC 8731).
pub const CURVE25519: Name = Name("curve25519-sha256");
/// [`CURVE25519`] under its name before RFC 8731.
pub const CURVE25519_PRE_RFC_8731: Name = Name("curve25519-sha256@libssh.org");
/// X448 with SHA-512 (RFC 8731). Not in russh.
pub const CURVE448_SHA512: Name = Name("curve448-sha512");
/// ML-KEM-768 and X25519 with SHA-256 (RFC 10042), OpenSSH's default since
/// 10.0.
pub const MLKEM768X25519_SHA256: Name = Name("mlkem768x25519-sha256");
/// ML-KEM-768 and P-256 with SHA-256 (RFC 10042). Not in russh.
pub const MLKEM768NISTP256_SHA256: Name = Name("mlkem768nistp256-sha256");
/// ML-KEM-1024 and P-384 with SHA-384 (RFC 10042). Not in russh.
pub const MLKEM1024NISTP384_SHA384: Name = Name("mlkem1024nistp384-sha384");
/// ML-KEM-512 alone with SHA-256 (draft-harrison-sshm-mlkem-02). Not in
/// russh or OpenSSH, and not in [`crate::Preferred::DEFAULT`]: prefer a
/// hybrid, which stays safe if ML-KEM falls.
pub const MLKEM512_SHA256: Name = Name("mlkem512-sha256");
/// ML-KEM-768 alone with SHA-256 (draft-harrison-sshm-mlkem-02). As
/// [`MLKEM512_SHA256`].
pub const MLKEM768_SHA256: Name = Name("mlkem768-sha256");
/// ML-KEM-1024 alone with SHA-384 (draft-harrison-sshm-mlkem-02), CNSA
/// 2.0's choice. As [`MLKEM512_SHA256`].
pub const MLKEM1024_SHA384: Name = Name("mlkem1024-sha384");
/// Streamlined NTRU Prime sntrup761 and X25519 with SHA-512
/// (draft-ietf-sshm-ntruprime-ssh). Not in russh.
pub const SNTRUP761X25519_SHA512: Name = Name("sntrup761x25519-sha512");
/// [`SNTRUP761X25519_SHA512`] under OpenSSH's earlier name. Not in russh.
pub const SNTRUP761X25519_SHA512_OPENSSH: Name = Name("sntrup761x25519-sha512@openssh.com");
/// ECDH on P-256 with SHA-256 (RFC 5656).
pub const ECDH_SHA2_NISTP256: Name = Name("ecdh-sha2-nistp256");
/// ECDH on P-384 with SHA-384 (RFC 5656).
pub const ECDH_SHA2_NISTP384: Name = Name("ecdh-sha2-nistp384");
/// ECDH on P-521 with SHA-512 (RFC 5656).
pub const ECDH_SHA2_NISTP521: Name = Name("ecdh-sha2-nistp521");
/// No key exchange. Never negotiated.
pub const NONE: Name = Name("none");
/// The client supports `SSH_MSG_EXT_INFO` (RFC 8308).
pub const EXTENSION_SUPPORT_AS_CLIENT: Name = Name("ext-info-c");
/// The server supports `SSH_MSG_EXT_INFO` (RFC 8308).
pub const EXTENSION_SUPPORT_AS_SERVER: Name = Name("ext-info-s");
/// The client supports strict key exchange (OpenSSH's `PROTOCOL` §1.10).
pub const EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT: Name = Name("kex-strict-c-v00@openssh.com");
/// The server supports strict key exchange.
pub const EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER: Name = Name("kex-strict-s-v00@openssh.com");

/// Every key exchange method that negotiates, in preference order.
pub static ALL_KEX_ALGORITHMS: &[&Name] = &[
    &MLKEM768X25519_SHA256,
    &MLKEM1024NISTP384_SHA384,
    &MLKEM768NISTP256_SHA256,
    &SNTRUP761X25519_SHA512,
    &SNTRUP761X25519_SHA512_OPENSSH,
    &CURVE25519,
    &CURVE25519_PRE_RFC_8731,
    &CURVE448_SHA512,
    &ECDH_SHA2_NISTP256,
    &ECDH_SHA2_NISTP384,
    &ECDH_SHA2_NISTP521,
    &MLKEM1024_SHA384,
    &MLKEM768_SHA256,
    &MLKEM512_SHA256,
];

#[derive(Clone, Copy)]
enum Method {
    Ecdh(&'static agreement::Algorithm),
    Hybrid(&'static Hybrid),
    Kem(&'static Kem),
}

/// A KEM alone: `C_INIT` is its encapsulation key, `S_REPLY` its
/// ciphertext, and `K` its shared secret as an `mpint`
/// (draft-harrison-sshm-mlkem-02 §3.1).
struct Kem {
    algorithm: &'static kem::Algorithm,
    ek_len: usize,
    ct_len: usize,
}

static MLKEM512: Kem = Kem {
    algorithm: &ML_KEM_512,
    ek_len: 800,
    ct_len: 768,
};

static MLKEM768: Kem = Kem {
    algorithm: &ML_KEM_768,
    ek_len: 1184,
    ct_len: 1088,
};

static MLKEM1024: Kem = Kem {
    algorithm: &ML_KEM_1024,
    ek_len: 1568,
    ct_len: 1568,
};

/// A KEM and an ECDH, sent as `PQ || CL`, with `K = HASH(K_PQ || K_CL)`
/// (RFC 10042 §2).
struct Hybrid {
    kem: &'static kem::Algorithm,
    ek_len: usize,
    ct_len: usize,
    ecdh: &'static agreement::Algorithm,
}

static MLKEM768_X25519: Hybrid = Hybrid {
    kem: &ML_KEM_768,
    ek_len: 1184,
    ct_len: 1088,
    ecdh: &agreement::X25519,
};

static MLKEM768_P256: Hybrid = Hybrid {
    kem: &ML_KEM_768,
    ek_len: 1184,
    ct_len: 1088,
    ecdh: &agreement::ECDH_P256,
};

static MLKEM1024_P384: Hybrid = Hybrid {
    kem: &ML_KEM_1024,
    ek_len: 1568,
    ct_len: 1568,
    ecdh: &agreement::ECDH_P384,
};

static SNTRUP761_X25519: Hybrid = Hybrid {
    kem: &SNTRUP_761,
    ek_len: 1158,
    ct_len: 1039,
    ecdh: &agreement::X25519,
};

impl Name {
    fn method(self) -> Option<(Method, &'static digest::Algorithm)> {
        Some(match self.0 {
            "mlkem768x25519-sha256" => (Method::Hybrid(&MLKEM768_X25519), &digest::SHA256),
            "mlkem768nistp256-sha256" => (Method::Hybrid(&MLKEM768_P256), &digest::SHA256),
            "mlkem1024nistp384-sha384" => (Method::Hybrid(&MLKEM1024_P384), &digest::SHA384),
            "mlkem512-sha256" => (Method::Kem(&MLKEM512), &digest::SHA256),
            "mlkem768-sha256" => (Method::Kem(&MLKEM768), &digest::SHA256),
            "mlkem1024-sha384" => (Method::Kem(&MLKEM1024), &digest::SHA384),
            "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => {
                (Method::Hybrid(&SNTRUP761_X25519), &digest::SHA512)
            }
            "curve25519-sha256" | "curve25519-sha256@libssh.org" => {
                (Method::Ecdh(&agreement::X25519), &digest::SHA256)
            }
            "curve448-sha512" => (Method::Ecdh(&agreement::X448), &digest::SHA512),
            "ecdh-sha2-nistp256" => (Method::Ecdh(&agreement::ECDH_P256), &digest::SHA256),
            "ecdh-sha2-nistp384" => (Method::Ecdh(&agreement::ECDH_P384), &digest::SHA384),
            "ecdh-sha2-nistp521" => (Method::Ecdh(&agreement::ECDH_P521), &digest::SHA512),
            _ => return None,
        })
    }

    pub(crate) fn is_supported(self) -> bool {
        self.method().is_some()
    }
}

/// The shared secret `K`, already encoded as the exchange hash takes it.
pub(crate) type SharedSecret = Zeroizing<Vec<u8>>;

/// A client's key exchange, between its `Q_C` and the server's reply.
pub(crate) struct ClientKex {
    hash: &'static digest::Algorithm,
    state: ClientState,
}

enum ClientState {
    Agreement(EphemeralPrivateKey),
    Hybrid {
        hybrid: &'static Hybrid,
        pq: Box<DecapsulationKey>,
        classical: EphemeralPrivateKey,
    },
    Kem {
        kem: &'static Kem,
        dk: Box<DecapsulationKey>,
    },
}

fn ephemeral(alg: &'static agreement::Algorithm) -> Result<(EphemeralPrivateKey, Vec<u8>), Error> {
    let private = EphemeralPrivateKey::generate(alg, &SystemRandom::new())?;
    let public = private.compute_public_key()?.as_ref().to_vec();
    Ok((private, public))
}

fn agree(private: EphemeralPrivateKey, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let alg = private.algorithm();
    agreement::agree_ephemeral(private, &UnparsedPublicKey::new(alg, peer), |k| {
        Zeroizing::new(k.to_vec())
    })
    .map_err(|_| Error::Kex)
}

/// `K` as an `mpint` (RFC 5656 §4, RFC 8731 §3.1).
fn mpint_secret(raw: &[u8]) -> SharedSecret {
    let mut out = Zeroizing::new(Vec::with_capacity(raw.len().saturating_add(5)));
    out.put_mpint(raw);
    out
}

/// The hybrid `K = HASH(K_PQ || K_CL)` as a `string`.
fn hybrid_secret(hash: &'static digest::Algorithm, pq: &[u8], classical: &[u8]) -> SharedSecret {
    let mut ctx = digest::Context::new(hash);
    ctx.update(pq);
    ctx.update(classical);
    let mut out = Zeroizing::new(Vec::with_capacity(68));
    out.put_string(ctx.finish());
    out
}

impl ClientKex {
    /// Starts `name`, returning the state and `Q_C`.
    pub(crate) fn start(name: Name) -> Result<(Self, Vec<u8>), Error> {
        let (method, hash) = name.method().ok_or(Error::UnknownAlgo)?;
        let (state, q_c) = match method {
            Method::Ecdh(alg) => {
                let (private, public) = ephemeral(alg)?;
                (ClientState::Agreement(private), public)
            }
            Method::Hybrid(hybrid) => {
                let pq = Box::new(DecapsulationKey::generate(hybrid.kem)?);
                let mut q_c = pq.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
                let (classical, public) = ephemeral(hybrid.ecdh)?;
                q_c.extend_from_slice(&public);
                let state = ClientState::Hybrid {
                    hybrid,
                    pq,
                    classical,
                };
                (state, q_c)
            }
            Method::Kem(kem) => {
                let dk = Box::new(DecapsulationKey::generate(kem.algorithm)?);
                let q_c = dk.encapsulation_key()?.key_bytes()?.as_ref().to_vec();
                (ClientState::Kem { kem, dk }, q_c)
            }
        };
        Ok((Self { hash, state }, q_c))
    }

    pub(crate) const fn hash(&self) -> &'static digest::Algorithm {
        self.hash
    }

    /// `K` from the server's `Q_S`.
    pub(crate) fn finish(self, q_s: &[u8]) -> Result<SharedSecret, Error> {
        match self.state {
            ClientState::Agreement(private) => Ok(mpint_secret(&agree(private, q_s)?)),
            ClientState::Hybrid {
                hybrid,
                pq,
                classical,
            } => {
                if q_s.len() != hybrid.ct_len.saturating_add(hybrid.ecdh.public_key_len()) {
                    return Err(Error::Kex);
                }
                let (ct, peer) = q_s.split_at(hybrid.ct_len);
                let k_pq = pq
                    .decapsulate(Ciphertext::from(ct))
                    .map_err(|_| Error::Kex)?;
                Ok(hybrid_secret(
                    self.hash,
                    k_pq.as_ref(),
                    &agree(classical, peer)?,
                ))
            }
            ClientState::Kem { kem, dk } => {
                if q_s.len() != kem.ct_len {
                    return Err(Error::Kex);
                }
                let k = dk
                    .decapsulate(Ciphertext::from(q_s))
                    .map_err(|_| Error::Kex)?;
                Ok(mpint_secret(k.as_ref()))
            }
        }
    }
}

/// The server's side: `Q_S`, `K` and the hash, from the client's `Q_C`.
pub(crate) fn server_reply(
    name: Name,
    q_c: &[u8],
) -> Result<(Vec<u8>, SharedSecret, &'static digest::Algorithm), Error> {
    let (method, hash) = name.method().ok_or(Error::UnknownAlgo)?;
    let (q_s, k) = match method {
        Method::Ecdh(alg) => {
            let (private, public) = ephemeral(alg)?;
            (public, mpint_secret(&agree(private, q_c)?))
        }
        Method::Hybrid(hybrid) => {
            if q_c.len() != hybrid.ek_len.saturating_add(hybrid.ecdh.public_key_len()) {
                return Err(Error::Kex);
            }
            let (ek, peer) = q_c.split_at(hybrid.ek_len);
            let ek = EncapsulationKey::new(hybrid.kem, ek).map_err(|_| Error::Kex)?;
            let (ct, k_pq) = ek.encapsulate()?;
            let (private, public) = ephemeral(hybrid.ecdh)?;
            let mut q_s = ct.as_ref().to_vec();
            q_s.extend_from_slice(&public);
            let k = hybrid_secret(hash, k_pq.as_ref(), &agree(private, peer)?);
            (q_s, k)
        }
        Method::Kem(kem) => {
            if q_c.len() != kem.ek_len {
                return Err(Error::Kex);
            }
            let ek = EncapsulationKey::new(kem.algorithm, q_c).map_err(|_| Error::Kex)?;
            let (ct, k) = ek.encapsulate()?;
            (ct.as_ref().to_vec(), mpint_secret(k.as_ref()))
        }
    };
    Ok((q_s, k, hash))
}

/// The inputs of the exchange hash `H` (RFC 4253 §8, RFC 5656 §4).
pub(crate) struct Exchange<'a> {
    pub(crate) client_id: &'a [u8],
    pub(crate) server_id: &'a [u8],
    pub(crate) client_kexinit: &'a [u8],
    pub(crate) server_kexinit: &'a [u8],
    pub(crate) host_key: &'a [u8],
    pub(crate) q_c: &'a [u8],
    pub(crate) q_s: &'a [u8],
}

impl Exchange<'_> {
    pub(crate) fn hash(&self, alg: &'static digest::Algorithm, k: &[u8]) -> Vec<u8> {
        let mut ctx = digest::Context::new(alg);
        for field in [
            self.client_id,
            self.server_id,
            self.client_kexinit,
            self.server_kexinit,
            self.host_key,
            self.q_c,
            self.q_s,
        ] {
            ctx.update(&crate::wire::len_u32(field.len()).to_be_bytes());
            ctx.update(field);
        }
        ctx.update(k);
        ctx.finish().as_ref().to_vec()
    }
}

/// RFC 4253 §7.2: `HASH(K || H || letter || session_id)`, extended with
/// `HASH(K || H || K1 || ...)` to `len` bytes.
pub(crate) fn derive(
    alg: &'static digest::Algorithm,
    k: &[u8],
    h: &[u8],
    letter: u8,
    session_id: &[u8],
    len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut ctx = digest::Context::new(alg);
    ctx.update(k);
    ctx.update(h);
    ctx.update(&[letter]);
    ctx.update(session_id);
    let mut out = Zeroizing::new(Vec::with_capacity(len.saturating_add(alg.output_len())));
    out.extend_from_slice(ctx.finish().as_ref());
    while out.len() < len {
        let mut ctx = digest::Context::new(alg);
        ctx.update(k);
        ctx.update(h);
        ctx.update(&out);
        out.extend_from_slice(ctx.finish().as_ref());
    }
    out.truncate(len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_and_server_agree() {
        for name in ALL_KEX_ALGORITHMS {
            let (client, q_c) = ClientKex::start(**name).unwrap();
            let (q_s, k_server, hash) = server_reply(**name, &q_c).unwrap();
            assert_eq!(hash.output_len(), client.hash().output_len());
            assert_eq!(*client.finish(&q_s).unwrap(), *k_server, "{name}");

            // A corrupted reply must not yield the same secret.
            let (client, q_c) = ClientKex::start(**name).unwrap();
            let (mut q_s, k_server, _) = server_reply(**name, &q_c).unwrap();
            let i = rand::random_range(0..q_s.len());
            // X25519 ignores the top bit of its last byte.
            q_s[i] ^= 1 << rand::random_range(0..7);
            assert!(
                client.finish(&q_s).map_or(true, |k| *k != *k_server),
                "{name}"
            );

            // Shares of the wrong length, cut short or overlong.
            let resize = |mut share: Vec<u8>| {
                if rand::random() {
                    share.truncate(rand::random_range(0..share.len()));
                } else {
                    share.extend((0..rand::random_range(1..64)).map(|_| rand::random::<u8>()));
                }
                share
            };
            let (client, q_c) = ClientKex::start(**name).unwrap();
            assert!(
                server_reply(**name, &resize(q_c.clone())).is_err(),
                "{name}"
            );
            let (q_s, ..) = server_reply(**name, &q_c).unwrap();
            assert!(client.finish(&resize(q_s)).is_err(), "{name}");
        }
    }
}
