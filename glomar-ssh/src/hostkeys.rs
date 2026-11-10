//! Host key rotation: OpenSSH's `hostkeys-00@openssh.com` and
//! `hostkeys-prove-00@openssh.com` (`PROTOCOL` §2.5).

use crate::Error;
use crate::keys::{Algorithm, PrivateKey, PublicKey};
use crate::wire::{Reader, Writer as _};

pub(crate) const ANNOUNCE: &str = "hostkeys-00@openssh.com";
pub(crate) const PROVE: &str = "hostkeys-prove-00@openssh.com";

/// One `string` key blob per key: the body of both requests.
pub(crate) fn blobs<'a>(keys: impl IntoIterator<Item = &'a PublicKey>) -> Vec<u8> {
    let mut body = Vec::new();
    for key in keys {
        body.put_string(key.blob());
    }
    body
}

fn signed_data(session_id: &[u8], blob: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.put_string(PROVE);
    data.put_string(session_id);
    data.put_string(blob);
    data
}

/// The server's proof: a signature by each requested key, in order.
/// `None` if a key isn't ours. RSA signs with `rsa_hash`, the exchange's
/// when it used RSA, else SHA-512; never SHA-1.
pub(crate) fn prove(
    session_id: &[u8],
    ours: &[PrivateKey],
    request: &[u8],
    rsa_hash: Option<crate::keys::HashAlg>,
) -> Result<Option<Vec<u8>>, Error> {
    let mut r = Reader::new(request);
    let mut proof = Vec::new();
    let mut count = 0usize;
    while !r.rest().is_empty() {
        let blob = r.string()?;
        count = count.saturating_add(1);
        // Each signature costs; no more than one per key we hold.
        let Some(key) = ours
            .iter()
            .find(|k| count <= ours.len() && k.public_key().blob() == blob)
        else {
            return Ok(None);
        };
        let hash = match key.algorithm() {
            Algorithm::Rsa { .. } => Some(rsa_hash.unwrap_or(crate::keys::HashAlg::Sha512)),
            _ => None,
        };
        proof.put_string(key.sign(hash, &signed_data(session_id, blob))?);
    }
    Ok(Some(proof))
}

/// Checks the server's proof for `keys`.
pub(crate) fn verify(session_id: &[u8], keys: &[PublicKey], proof: &[u8]) -> Result<(), Error> {
    let mut r = Reader::new(proof);
    for key in keys {
        let signature = r.string()?;
        key.verify(&signed_data(session_id, &key.blob()), signature)
            .map_err(|_| Error::WrongServerSig)?;
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::EcdsaCurve;
    use crate::keys::ssh_key::rand_core::OsRng;

    #[test]
    fn prove_and_verify() {
        let ours: Vec<PrivateKey> = [
            Algorithm::Ed25519,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        ]
        .map(|alg| PrivateKey::random(&mut OsRng, alg).unwrap())
        .into();
        let public: Vec<PublicKey> = ours.iter().map(|k| k.public_key().clone()).collect();
        let session_id: Vec<u8> = (0..32).map(|_| rand::random()).collect();

        let proof = prove(&session_id, &ours, &blobs(&public), None)
            .unwrap()
            .unwrap();
        verify(&session_id, &public, &proof).unwrap();
        // Bound to the session, and to the order of the keys.
        assert!(verify(&[0; 32], &public, &proof).is_err());
        let reversed: Vec<PublicKey> = public.iter().rev().cloned().collect();
        assert!(verify(&session_id, &reversed, &proof).is_err());

        // A key we don't hold, or more keys than we hold, gets no proof.
        let stranger = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let request = blobs([stranger.public_key()]);
        assert!(prove(&session_id, &ours, &request, None).unwrap().is_none());
        let request = blobs(public.iter().chain(&public));
        assert!(prove(&session_id, &ours, &request, None).unwrap().is_none());
    }
}
