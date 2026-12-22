//! GOST's keys, signatures and agreement, and what [`crate::gost`] adds to
//! them.

use super::{Scan, random_bytes};
use crate::agreement::{self, PrivateKey, UnparsedPublicKey};
use crate::encoding::{AsDer, Pkcs8V1Der};
use crate::error::Unspecified;
use crate::gost::{
    BlockCipher, CtrAcpkm, TlsTree, TlsTreeParameters, kdf_256, kdf_tree_256, keg, kexp15, kimp15,
};
use crate::signature::{self, GostKeyPair};
use std::boxed::Box;
use std::hint::black_box;
use std::{format, vec};

pub(super) fn key_cases(scan: &mut Scan) {
    for (alg, ecdh, len) in [
        (&signature::GOST_GC256A, &agreement::ECDH_GC256A, 32),
        (&signature::GOST_GC256B, &agreement::ECDH_GC256B, 32),
        (&signature::GOST_GC256C, &agreement::ECDH_GC256C, 32),
        (&signature::GOST_GC256D, &agreement::ECDH_GC256D, 32),
        (&signature::GOST_GC512A, &agreement::ECDH_GC512A, 64),
        (&signature::GOST_GC512B, &agreement::ECDH_GC512B, 64),
        (&signature::GOST_GC512C, &agreement::ECDH_GC512C, 64),
    ] {
        scan.check(&format!("{alg:?} generate"), &[], || {
            black_box(&GostKeyPair::generate(alg));
        });
        let mut d = random_bytes(len);
        d[len - 1] = 0;
        let secrets = [("d", &d[..])];
        scan.check(&format!("{alg:?} from_private_key"), &secrets, || {
            black_box(&GostKeyPair::from_private_key(alg, &d));
        });
        let key = Box::new(GostKeyPair::from_private_key(alg, &d).unwrap());
        let pkcs8 = key.to_pkcs8().unwrap();
        scan.check(&format!("{alg:?} export"), &secrets, || {
            black_box(&key.to_pkcs8());
        });
        scan.check(&format!("{alg:?} from_pkcs8"), &secrets, || {
            black_box(&GostKeyPair::from_pkcs8(alg, pkcs8.as_ref()));
        });
        scan.check(&format!("{alg:?} sign"), &secrets, || {
            black_box(&key.sign(b"message"));
        });

        let peer = PrivateKey::generate(ecdh).unwrap();
        let peer = UnparsedPublicKey::new(ecdh, peer.compute_public_key().unwrap());
        scan.check(&format!("{ecdh:?} import"), &secrets, || {
            black_box(&PrivateKey::from_private_key(ecdh, &d));
            black_box(&PrivateKey::from_private_key_der(ecdh, pkcs8.as_ref()));
        });
        let key = Box::new(PrivateKey::from_private_key(ecdh, &d).unwrap());
        scan.check(&format!("{ecdh:?} export"), &secrets, || {
            black_box(&AsDer::<Pkcs8V1Der<'_>>::as_der(&*key));
        });
        let kdf = |secret: &[u8]| Ok::<_, Unspecified>(secret.to_vec());
        let shared = agreement::agree(&key, &peer, Unspecified, kdf).unwrap();
        let mut keys = vec![0; 64];
        let keys = keys.first_chunk_mut().unwrap();
        keg(&key, &peer, &[7; 32], keys).unwrap();
        let derived = *keys;
        let secrets = [
            ("d", &d[..]),
            ("shared secret", &shared[..]),
            ("KEG's keys", &derived[..]),
        ];
        scan.check(&format!("{ecdh:?} agree"), &secrets, || {
            black_box(&agreement::agree(&key, &peer, Unspecified, |_| Ok(())));
        });
        scan.check(&format!("{ecdh:?} KEG"), &secrets, || {
            black_box(&keg(&key, &peer, &[7; 32], keys));
        });
    }
}

pub(super) fn symmetric_cases(scan: &mut Scan) {
    let (key, secret) = (random_bytes(64), random_bytes(48));
    let root: &[u8; 32] = key.first_chunk().unwrap();
    let mut derived = Box::new([0; 32]);
    kdf_256(root, b"label", b"seed", &mut derived);
    let first = *derived;
    let secrets = [("key", &key[..]), ("derived", &first[..])];
    scan.check("GOST KDF", &secrets, || {
        kdf_256(root, b"label", b"seed", &mut derived);
    });
    scan.check("GOST KDF tree", &secrets, || {
        black_box(&kdf_tree_256(root, b"label", b"seed", 1, &mut derived[..]));
    });
    let mut tree = Box::new(TlsTree::new(TlsTreeParameters::MAGMA_MGM_S, root));
    let record_key = *tree.key(9).unwrap();
    let secrets = [("root", &root[..]), ("record key", &record_key[..])];
    let mut sequence = 10;
    scan.check("TLSTREE", &secrets, || {
        // Another record's key, then this one's.
        black_box(&tree.key(sequence));
        black_box(&tree.key(9));
        sequence += 1;
    });

    let keys = key.first_chunk().unwrap();
    let secrets = [("keys", &key[..]), ("secret", &secret[..])];
    for cipher in [BlockCipher::Kuznyechik, BlockCipher::Magma] {
        let iv = vec![7; cipher.block_len() >> 1];
        let (mut wrapped, mut out) = (vec![0; 64], vec![0; 64]);
        scan.check(&format!("{cipher:?} KExp15"), &secrets, || {
            black_box(&kexp15(cipher, keys, &iv, &secret, &mut wrapped));
        });
        let wrapped = kexp15(cipher, keys, &iv, &secret, &mut wrapped).unwrap();
        scan.check(&format!("{cipher:?} KImp15"), &secrets, || {
            black_box(&kimp15(cipher, keys, &iv, wrapped, &mut out));
        });

        scan.check(&format!("{cipher:?} CTR-ACPKM key"), &secrets, || {
            crate::with_scrubbed_stack(|| black_box(&CtrAcpkm::new(cipher, root, &iv, 64)).is_ok());
        });
        let mut stream = Box::new(CtrAcpkm::new(cipher, root, &iv, 64).unwrap());
        let mut data = [&secret[..], &secret[..], &secret[..5]].concat();
        scan.check(&format!("{cipher:?} CTR-ACPKM"), &secrets, || {
            data[..48].copy_from_slice(&secret);
            black_box(&stream.apply(&mut data));
        });
    }
}
