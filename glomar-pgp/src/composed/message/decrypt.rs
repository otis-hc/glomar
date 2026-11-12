//! Decrypting session keys with a passphrase.

use crate::composed::PlainSessionKey;
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::errors::Result;
use crate::packet::SymKeyEncryptedSessionKey;
use crate::types::{Password, SkeskVersion};

/// The session key of `packet`, with `msg_pw`.
///
/// # Errors
///
/// For an unknown version, a plaintext cipher, a weak v6 S2K hash, or a
/// wrong passphrase.
pub fn decrypt_session_key_with_password(
    packet: &SymKeyEncryptedSessionKey,
    msg_pw: &Password,
) -> Result<PlainSessionKey> {
    let (Some(alg), Some(s2k)) = (packet.sym_algorithm(), packet.s2k()) else {
        return Err(unsupported_err!("SKESK version {:?}", packet.version()));
    };
    ensure!(
        alg != SymmetricKeyAlgorithm::Plaintext,
        "SKESK packet encryption algorithm cannot be plaintext"
    );
    if packet.version() == SkeskVersion::V6 {
        ensure!(
            !s2k.known_weak_hash_algo(),
            "Weak hash algorithm in S2K not allowed for v6 {s2k:?}"
        );
    }
    let key = s2k.derive_key(&msg_pw.read(), alg.key_size())?;
    packet.decrypt(&key)
}
