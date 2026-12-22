//! GOST R 34.10-2012 keys and signatures, VKO, and the key derivation,
//! wrapping and meshing of [`crate::gost`].

use super::{cycled, fold};
use crate::agreement::{self, PrivateKey, UnparsedPublicKey};
use crate::digest;
use crate::gost::{self, BlockCipher, CtrAcpkm, TlsTree, TlsTreeParameters};
use crate::platform::dit;
use crate::signature::{self, GostKeyPair};
use crate::weierstrass::gost::CurveId;

/// A little-endian private key: a zero last byte keeps it below the order.
fn private_key(bytes: &[u8], len: usize) -> [u8; 64] {
    let mut key = cycled::<64>(bytes);
    if let Some(last) = len.checked_sub(1).and_then(|last| key.get_mut(last)) {
        *last = 0;
    }
    key
}

/// Key import, raw and PKCS#8, on every curve, then a hedged signature of a
/// public hash.
#[inline(never)]
pub(super) fn op_gost_sign(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let dit = dit::enable();
    for (alg, curve) in [
        (&signature::GOST_GC256A, CurveId::Gc256A),
        (&signature::GOST_GC256B, CurveId::Gc256B),
        (&signature::GOST_GC256C, CurveId::Gc256C),
        (&signature::GOST_GC256D, CurveId::Gc256D),
        (&signature::GOST_GC512A, CurveId::Gc512A),
        (&signature::GOST_GC512B, CurveId::Gc512B),
        (&signature::GOST_GC512C, CurveId::Gc512C),
    ] {
        let key = private_key(secret, curve.len());
        let key = key.get(..curve.len()).unwrap_or_default();
        if let Ok(pair) = GostKeyPair::from_private_key(alg, key)
            && let Ok(document) = pair.to_pkcs8()
            && let Ok((d, _)) = curve.pkcs8_key(document.as_ref(), &dit)
        {
            fold(&mut out, d.as_ref());
        }
        let hash = digest::digest(curve.digest(), public);
        let mut signature = [0; 128];
        let hedge = secret.get(..curve.len());
        let signed = curve.sign(key, &hash, hedge, &mut signature, &dit);
        fold(&mut out, &signature);
        fold(&mut out, &[u8::from(signed.is_some())]);
    }
    out
}

/// KEG on a curve of each length, so VKO with either hash, and `KExp15` and
/// `KImp15` under its keys, the latter also of a forgery.
#[inline(never)]
pub(super) fn op_gost_keg(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    for (alg, len) in [(&agreement::ECDH_GC256B, 32), (&agreement::ECDH_GC512C, 64)] {
        let key =
            |bytes| PrivateKey::from_private_key(alg, private_key(bytes, len).get(..len)?).ok();
        let mut keys = [0; 64];
        if let Some(mine) = key(secret)
            && let Some(peer) = key(public).and_then(|key| key.compute_public_key().ok())
        {
            let peer = UnparsedPublicKey::new(alg, peer);
            let _ = gost::keg(&mine, &peer, public, &mut keys);
        }
        for cipher in [BlockCipher::Kuznyechik, BlockCipher::Magma] {
            let iv = public.get(..cipher.block_len() >> 1).unwrap_or_default();
            let (mut wrapped, mut unwrapped) = ([0; 64], [0; 64]);
            let Ok(wrapped) = gost::kexp15(cipher, &keys, iv, &secret[..37], &mut wrapped) else {
                continue;
            };
            fold(&mut out, wrapped);
            for forge in [0, 1] {
                if let Some(first) = wrapped.first_mut() {
                    *first ^= forge;
                }
                let valid = gost::kimp15(cipher, &keys, iv, wrapped, &mut unwrapped).is_ok();
                fold(&mut out, &unwrapped);
                fold(&mut out, &[u8::from(valid)]);
            }
        }
    }
    out
}

/// The KDF tree, `TLSTREE` across key changes, and CTR-ACPKM across
/// sections, in pieces that split a block.
#[inline(never)]
pub(super) fn op_gost_rekeying(secret: &[u8; 64], public: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let [root, message] = crate::curve25519::ed25519::halves(secret);
    let mut keys = [0; 80];
    let _ = gost::kdf_tree_256(&root, b"audit", public, 1, &mut keys);
    fold(&mut out, &keys);
    let mut key = [0; 32];
    gost::kdf_256(&root, b"audit", public, &mut key);
    fold(&mut out, &key);
    let mut tree = TlsTree::new(TlsTreeParameters::KUZNYECHIK_MGM_S, &root);
    for sequence in [0, 7, 8, 1 << 30] {
        if let Ok(key) = tree.key(sequence) {
            fold(&mut out, key);
        }
    }
    let mut data = cycled::<600>(&message);
    for cipher in [BlockCipher::Kuznyechik, BlockCipher::Magma] {
        let iv = public.get(..cipher.block_len() >> 1).unwrap_or_default();
        if let Ok(mut stream) = CtrAcpkm::new(cipher, &root, iv, 256) {
            let (first, rest) = data.split_at_mut(17);
            let _ = stream.apply(first);
            let _ = stream.apply(rest);
        }
    }
    fold(&mut out, &data);
    out
}
