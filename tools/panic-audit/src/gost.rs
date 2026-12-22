//! GOST signatures and key agreement, and `glomar::gost`.

use super::{debug, junk_digest, opaque_len, opaque_slice};
use core::hint::black_box;
use glomar::agreement::{self, PrivateKey, UnparsedPublicKey};
use glomar::gost::{self, BlockCipher, CtrAcpkm, TlsTree, TlsTreeParameters};
use glomar::signature::{self, GostKeyPair, KeyPair};

const JUNK: [u8; 300] = [0x5a; 300];

pub(super) fn exercise_signature() {
    for alg in [
        &signature::GOST_GC256A,
        &signature::GOST_GC256B,
        &signature::GOST_GC256C,
        &signature::GOST_GC256D,
        &signature::GOST_GC512A,
        &signature::GOST_GC512B,
        &signature::GOST_GC512C,
    ] {
        let alg = black_box(alg);
        debug(alg);
        // Any length and contents: malformed keys must fail, not panic.
        for len in [32, 64, 74, 137] {
            let bytes = opaque_len(&JUNK, len);
            let _ = black_box(GostKeyPair::from_private_key(alg, bytes).is_ok());
            let _ = black_box(GostKeyPair::from_pkcs8(alg, bytes).is_ok());
        }
        let Ok(pair) = GostKeyPair::generate(alg) else {
            return;
        };
        debug(&pair);
        let _ = black_box(pair.to_pkcs8().map(|doc| doc.as_ref().len()));
        let _ = black_box(pair.sign_digest(&junk_digest(&JUNK)).is_ok());
        let Ok(sig) = pair.sign(opaque_slice(&JUNK)) else {
            return;
        };
        let own = signature::UnparsedPublicKey::new(alg, pair.public_key().as_ref());
        let _ = black_box(own.verify(opaque_slice(&JUNK), sig.as_ref()).is_ok());
        let junk = signature::UnparsedPublicKey::new(alg, opaque_len(&JUNK, 100));
        let _ = black_box(junk.verify(&JUNK, opaque_len(&JUNK, 64)).is_ok());
    }
}

pub(super) fn exercise_key_derivation() {
    let Ok(key) = PrivateKey::generate(black_box(&agreement::ECDH_GC512C)) else {
        return;
    };
    let mut out = [0; 300];
    let peer = UnparsedPublicKey::new(&agreement::ECDH_GC512C, opaque_len(&JUNK, 128));
    let ukm = opaque_len(&JUNK, 16);
    if let Some(out) = out.first_chunk_mut() {
        let _ = black_box(gost::vko_256(&key, &peer, ukm, out));
    }
    if let Some(out) = out.first_chunk_mut() {
        let _ = black_box(gost::vko_512(&key, &peer, ukm, out));
        let _ = black_box(gost::keg(&key, &peer, black_box(&[7; 32]), out));
    }
    if let Some(out) = out.first_chunk_mut() {
        gost::kdf_256(opaque_slice(&JUNK), opaque_slice(&JUNK), ukm, out);
    }
    let len = black_box(200);
    let _ = black_box(gost::kdf_tree_256(
        opaque_slice(&JUNK),
        opaque_slice(&JUNK),
        ukm,
        black_box(2),
        out.get_mut(..len).unwrap_or_default(),
    ));

    for parameters in [
        TlsTreeParameters::KUZNYECHIK_CTR_OMAC,
        TlsTreeParameters::MAGMA_CTR_OMAC,
        TlsTreeParameters::KUZNYECHIK_MGM_L,
        TlsTreeParameters::MAGMA_MGM_L,
        TlsTreeParameters::KUZNYECHIK_MGM_S,
        TlsTreeParameters::MAGMA_MGM_S,
    ] {
        debug(&parameters);
        let mut tree = TlsTree::new(black_box(parameters), black_box(&[7; 32]));
        debug(&tree);
        let _ = black_box(tree.same_key(black_box(3), black_box(9)));
        let _ = black_box(tree.key(black_box(3)).is_ok());
    }

    for cipher in [BlockCipher::Kuznyechik, BlockCipher::Magma] {
        let cipher = black_box(cipher);
        debug(&cipher);
        let _ = black_box(cipher.block_len());
        // Any lengths: short buffers and other IVs must fail.
        let (keys, iv) = (black_box([7; 64]), opaque_len(&JUNK, 8));
        let _ = black_box(gost::kexp15(cipher, &keys, iv, opaque_slice(&JUNK), &mut out).is_ok());
        let _ = black_box(gost::kimp15(cipher, &keys, iv, opaque_slice(&JUNK), &mut out).is_ok());
        if let Ok(mut stream) = CtrAcpkm::new(cipher, black_box(&[7; 32]), iv, black_box(256)) {
            debug(&stream);
            let _ = black_box(stream.apply(out.get_mut(..black_box(201)).unwrap_or_default()));
            let _ = black_box(stream.apply(&mut out));
        }
    }
}
