use super::*;
use crate::test_vectors::{
    Acvp, AriaReference128, AriaReference256, SeedReference, hex, wycheproof,
};
use std::boxed::Box;
use std::vec::Vec;

#[derive(Clone, Copy, Debug)]
enum Mode {
    Gcm,
    GcmSiv,
    Ccm,
    Siv,
    Eax,
    ChaCha,
    XChaCha,
}

/// A mode key with any nonce and tag length the mode allows, or `None`.
enum Key {
    Gcm(Box<gcm::Key<Aes>>),
    GcmSiv(gcm_siv::Key),
    Ccm(ccm::Key<Aes>),
    Siv(Box<siv::Key<Aes>>),
    Eax(eax::Key<Aes>),
    ChaCha(chacha20_poly1305::Key<12>),
    XChaCha(chacha20_poly1305::Key<24>),
}

impl Key {
    fn new(mode: Mode, key: &[u8], nonce_len: usize, tag_len: usize) -> Option<Self> {
        let ok = match mode {
            Mode::Gcm => nonce_len == 12 && (4..=16).contains(&tag_len),
            Mode::GcmSiv | Mode::ChaCha => nonce_len == 12 && tag_len == 16,
            Mode::Ccm => {
                (7..=13).contains(&nonce_len) && (4..=16).contains(&tag_len) && tag_len & 1 == 0
            }
            Mode::Siv => nonce_len >= 1 && tag_len == 16,
            Mode::Eax => tag_len == 16,
            Mode::XChaCha => nonce_len == 24 && tag_len == 16,
        };
        if !ok {
            return None;
        }
        match mode {
            Mode::Gcm => Aead::new(key, tag_len).map(|k| Self::Gcm(Box::new(k))),
            Mode::GcmSiv => Aead::new(key, tag_len).map(Self::GcmSiv),
            Mode::Ccm => Aead::new(key, tag_len).map(Self::Ccm),
            Mode::Siv => Aead::new(key, tag_len).map(|k| Self::Siv(Box::new(k))),
            Mode::Eax => Aead::new(key, tag_len).map(Self::Eax),
            Mode::ChaCha => Aead::new(key, tag_len).map(Self::ChaCha),
            Mode::XChaCha => Aead::new(key, tag_len).map(Self::XChaCha),
        }
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], msg: &[u8], tag_len: usize) -> (Vec<u8>, Vec<u8>) {
        let mut ct = msg.to_vec();
        let tag = match self {
            Self::Gcm(k) => k.seal(nonce, aad, &mut ct),
            Self::GcmSiv(k) => k.seal(nonce, aad, &mut ct),
            Self::Ccm(k) => k.seal(nonce, aad, &mut ct),
            Self::Siv(k) => k.seal(nonce, aad, &mut ct),
            Self::Eax(k) => k.seal(nonce, aad, &mut ct),
            Self::ChaCha(k) => k.seal(nonce, aad, &mut ct),
            Self::XChaCha(k) => k.seal(nonce, aad, &mut ct),
        }
        .unwrap();
        (ct, tag[..tag_len].to_vec())
    }

    /// The plaintext, or `None`, after checking a failure zeroes the buffer.
    fn open(&self, nonce: &[u8], aad: &[u8], ct: &[u8], tag: &[u8]) -> Option<Vec<u8>> {
        let mut pt = ct.to_vec();
        let ok = match self {
            Self::Gcm(k) => k.open(nonce, aad, &mut pt, tag),
            Self::GcmSiv(k) => k.open(nonce, aad, &mut pt, tag),
            Self::Ccm(k) => k.open(nonce, aad, &mut pt, tag),
            Self::Siv(k) => k.open(nonce, aad, &mut pt, tag),
            Self::Eax(k) => k.open(nonce, aad, &mut pt, tag),
            Self::ChaCha(k) => k.open(nonce, aad, &mut pt, tag),
            Self::XChaCha(k) => k.open(nonce, aad, &mut pt, tag),
        };
        if ok.bit() == 1 {
            Some(pt)
        } else {
            assert!(
                pt.iter().all(|&b| b == 0),
                "unauthenticated plaintext released"
            );
            None
        }
    }
}

fn bytes(bits: &serde_json::Value) -> Option<usize> {
    let bits = usize::try_from(bits.as_u64()?).ok()?;
    (bits.trailing_zeros() >= 3).then_some(bits >> 3)
}

/// NIST ACVP GCM, GCM-SIV and CCM: every byte-aligned AFT case whose nonce
/// and tag lengths the mode supports.
#[test]
fn acvp() {
    for (dir, mode) in [
        ("ACVP-AES-GCM-1.0", Mode::Gcm),
        ("ACVP-AES-GCM-SIV-1.0", Mode::GcmSiv),
        ("ACVP-AES-CCM-1.0", Mode::Ccm),
    ] {
        let set = Acvp::load(dir);
        let mut checked = 0;
        for case in set.cases() {
            let (g, t, e) = (case.group, case.test, case.expected);
            let field = |name: &str| hex(t[name].as_str().unwrap_or(""));
            let (Some(_), Some(_)) = (bytes(&g["payloadLen"]), bytes(&g["aadLen"])) else {
                continue;
            };
            let tag_len = bytes(&g["tagLen"]).unwrap_or(16);
            let (key, nonce, aad) = (field("key"), field("iv"), field("aad"));
            let Some(k) = Key::new(mode, &key, nonce.len(), tag_len) else {
                continue;
            };
            // GCM has a separate tag; the others append it to `ct`.
            let split = |ct: Vec<u8>, tag: &serde_json::Value| {
                if let Some(tag) = tag.as_str() {
                    (ct, hex(tag))
                } else {
                    let at = ct.len() - tag_len;
                    (ct[..at].to_vec(), ct[at..].to_vec())
                }
            };
            let id = &t["tcId"];
            if g["direction"] == "encrypt" {
                let (ct, tag) = k.seal(&nonce, &aad, &field("pt"), tag_len);
                let expected = split(hex(e["ct"].as_str().unwrap()), &e["tag"]);
                assert_eq!((ct, tag), expected, "{dir} tcId {id}");
            } else {
                let (ct, tag) = split(field("ct"), &t["tag"]);
                let pt = k.open(&nonce, &aad, &ct, &tag);
                match e["testPassed"].as_bool() {
                    Some(false) => assert_eq!(pt, None, "{dir} tcId {id}"),
                    _ => assert_eq!(pt, Some(hex(e["pt"].as_str().unwrap())), "{dir} tcId {id}"),
                }
            }
            checked += 1;
        }
        assert!(checked >= 30, "{dir}: only {checked} cases checked");
    }
}

/// Wycheproof GCM, GCM-SIV, CCM, SIV, EAX and (X)ChaCha20-Poly1305: valid cases seal and open, invalid
/// ones fail to open. Parameter sets the modes do not support are skipped.
#[test]
fn wycheproof_aeads() {
    for (name, mode) in [
        ("aes_gcm_test", Mode::Gcm),
        ("aes_gcm_siv_test", Mode::GcmSiv),
        ("aes_ccm_test", Mode::Ccm),
        ("aead_aes_siv_cmac_test", Mode::Siv),
        ("aes_eax_test", Mode::Eax),
        ("chacha20_poly1305_test", Mode::ChaCha),
        ("xchacha20_poly1305_test", Mode::XChaCha),
    ] {
        let mut checked = 0;
        for group in wycheproof(name)["testGroups"].as_array().unwrap() {
            let tag_len = bytes(&group["tagSize"]).unwrap();
            for t in group["tests"].as_array().unwrap() {
                let field = |name: &str| hex(t[name].as_str().unwrap());
                let (key, nonce, aad, msg) =
                    (field("key"), field("iv"), field("aad"), field("msg"));
                let Some(k) = Key::new(mode, &key, nonce.len(), tag_len) else {
                    continue;
                };
                let (ct, tag) = (field("ct"), field("tag"));
                let id = &t["tcId"];
                if t["result"] == "valid" {
                    assert_eq!(
                        k.seal(&nonce, &aad, &msg, tag_len),
                        (ct.clone(), tag.clone()),
                        "{name} tcId {id}"
                    );
                    assert_eq!(
                        k.open(&nonce, &aad, &ct, &tag),
                        Some(msg),
                        "{name} tcId {id}"
                    );
                } else {
                    assert_eq!(k.open(&nonce, &aad, &ct, &tag), None, "{name} tcId {id}");
                }
                checked += 1;
            }
        }
        assert!(checked > 100, "{name}: only {checked} cases checked");
    }
}

/// RFC 7253 Appendix A: the iterated test over many lengths, for all nine
/// OCB parameter sets, through the public API.
#[test]
fn rfc7253_ocb() {
    let outputs: [(&'static Algorithm, &str); 9] = [
        (&AES_128_OCB, "67E944D23256C5E0B6C61FA22FDF1EA2"),
        (&AES_192_OCB, "F673F2C3E7174AAE7BAE986CA9F29E17"),
        (&AES_256_OCB, "D90EB8E9C977C88B79DD793D7FFA161C"),
        (&AES_128_OCB_TAGLEN96, "77A3D8E73589158D25D01209"),
        (&AES_192_OCB_TAGLEN96, "05D56EAD2752C86BE6932C5E"),
        (&AES_256_OCB_TAGLEN96, "5458359AC23B0CBA9E6330DD"),
        (&AES_128_OCB_TAGLEN64, "192C9B7BD90BA06A"),
        (&AES_192_OCB_TAGLEN64, "0066BC6E0EF34E24"),
        (&AES_256_OCB_TAGLEN64, "7D4EA5D445501CBE"),
    ];
    for (algorithm, output) in outputs {
        // K = zeros(KEYLEN - 8) || num2str(TAGLEN, 8); `zeros(n)` is n bits.
        let mut key_bytes = std::vec![0u8; algorithm.key_len()];
        *key_bytes.last_mut().unwrap() = u8::try_from(algorithm.tag_len() * 8).unwrap();
        let key = LessSafeKey::new(UnboundKey::new(algorithm, &key_bytes).unwrap());
        let encrypt = |n: u32, a: &[u8], p: &[u8]| {
            let mut nonce = [0; 12];
            nonce[8..].copy_from_slice(&n.to_be_bytes());
            let mut c = p.to_vec();
            key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(a), &mut c)
                .unwrap();
            c
        };
        let mut c = Vec::new();
        for i in 0..128u32 {
            let s = std::vec![0; usize::try_from(i).unwrap()];
            c.extend(encrypt(3 * i + 1, &s, &s));
            c.extend(encrypt(3 * i + 2, &[], &s));
            c.extend(encrypt(3 * i + 3, &s, &[]));
        }
        assert_eq!(encrypt(385, &c, &[]), hex(output), "{algorithm:?}");
    }
}

/// RFC 8998 Appendix A: `AEAD_SM4_GCM` and `AEAD_SM4_CCM`.
#[test]
fn rfc8998() {
    let msg = hex(concat!(
        "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD",
        "EEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFFEEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA",
    ));
    for (algorithm, ct, tag) in [
        (
            &SM4_GCM,
            concat!(
                "17F399F08C67D5EE19D0DC9969C4BB7D5FD46FD3756489069157B282BB200735",
                "D82710CA5C22F0CCFA7CBF93D496AC15A56834CBCF98C397B4024A2691233B8D",
            ),
            "83DE3541E4C2B58177E065A9BF7B62EC",
        ),
        (
            &SM4_CCM,
            concat!(
                "48AF93501FA62ADBCD414CCE6034D895DDA1BF8F132F042098661572E7483094",
                "FD12E518CE062C98ACEE28D95DF4416BED31A2F04476C18BB40C84A74B97DC5B",
            ),
            "16842D4FA186F56AB33256971FA110F4",
        ),
    ] {
        let key = UnboundKey::new(algorithm, &hex("0123456789ABCDEFFEDCBA9876543210")).unwrap();
        let key = LessSafeKey::new(key);
        let nonce = || Nonce::try_assume_unique_for_key(&hex("00001234567800000000ABCD")).unwrap();
        let aad = hex("FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2");
        let mut in_out = msg.clone();
        let got = key
            .seal_in_place_separate_tag(nonce(), Aad::from(&aad), &mut in_out)
            .unwrap();
        assert_eq!(
            (in_out, got.as_ref().to_vec()),
            (hex(ct), hex(tag)),
            "{algorithm:?}"
        );
    }
}

/// The RTP payload of RFC 8269 Appendix A.2 and RFC 5669 Appendix A.
const SRTP_PAYLOAD: &str = concat!(
    "f57af5fd4ae19562976ec57a5a7ad55a5af5c5e5c5fdf5c55ad57a4a7272d572",
    "62e9729566ed66e97ac54a4a5a7ad5e15ae5fdd5fd5ac5d56ae56ad5c572d54a",
    "e54ac55a956afd6aed5a4ac562957a9516991691d572fd14e97ae962ed7a9f4a",
    "955af572e162f57a956666e17ae1f54a95f566d54a66e16e4afd6a9f7ae1c5c5",
    "5ae5d56afde916c5e94a6ec56695e14afde1148416e94ad57ac5146ed59d1cc5",
);

/// RFC 8269 Appendix A.2: `SRTP_AEAD_ARIA_128_GCM` and `_256_GCM`.
#[test]
fn rfc8269_aria_gcm() {
    for (algorithm, key, sealed) in [
        (
            &ARIA_128_GCM,
            "e91e5e75da65554a48181f3846349562",
            concat!(
                "4d8a9a0675550c704b17d8c9ddc81a5cd6f7da34f2fe1b3db7cb3dfb9697102e",
                "a0f3c1fc2dbc873d44bceeae8e4442974ba21ff6789d3272613fb9631a7cf3f1",
                "4bacbeb421633a90ffbe58c2fa6bdca534f10d0de0502ce1d531b6336e588782",
                "78531e5c22bc6c85bbd784d78d9e680aa19031aaf89101d669d7a3965c1f7e16",
                "229d7463e0535f4e253f5d18187d40b8ae0f564bd970b5e7e2adfb211e89a953",
                "5abace3f37f5a736f4be984bbffbedc1",
            ),
        ),
        (
            &ARIA_256_GCM,
            "0c5ffd37a11edc42c325287fc0604f2e3e8cd5671a00fe3216aa5eb105783b54",
            concat!(
                "6f9e4bcbc8c85fc0128fb1e4a0a20cb9932ff74581f54fc013dd054b19f99371",
                "425b352d97d3f337b90b63d1b082adeeea9d2d7391897d591b985e55fb50cb53",
                "50cf7d38dc27dda127c078a149c8eb98083d66363a46e3726af217d3a00275ad",
                "5bf772c7610ea4c23006878f0ee69a8397703169a419303f40b72e4573714d19",
                "e2697df61e7c7252e5abc6bade876ac4961bfac4d5e867afca351a48aed52822",
                "e210d6ced2cf430ff841472915e7ef48",
            ),
        ),
    ] {
        let key = LessSafeKey::new(UnboundKey::new(algorithm, &hex(key)).unwrap());
        let nonce = || Nonce::try_assume_unique_for_key(&hex("000020e8f5eb00000000315e")).unwrap();
        let aad = hex("8008315ebf2e6fe020e8f5eb");
        let mut in_out = hex(SRTP_PAYLOAD);
        key.seal_in_place_append_tag(nonce(), Aad::from(&aad), &mut in_out)
            .unwrap();
        assert_eq!(in_out, hex(sealed), "{algorithm:?}");
        let opened = key
            .open_in_place(nonce(), Aad::from(&aad), &mut in_out)
            .unwrap();
        assert_eq!(opened, hex(SRTP_PAYLOAD));
    }
}

/// RFC 5669 Appendix A: SEED-GCM with its 12-byte tag, the prefix of
/// [`SEED_GCM`]'s, and SEED-CCM with a 10-byte tag through the mode.
#[test]
fn rfc5669_seed() {
    let nonce = hex("000020e8f5eb00000000315e");
    let aad = hex("8008315ebf2e6fe020e8f5eb");
    let key = LessSafeKey::new(
        UnboundKey::new(&SEED_GCM, &hex("e91e5e75da65554a48181f3846349562")).unwrap(),
    );
    let mut in_out = hex(SRTP_PAYLOAD);
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::try_assume_unique_for_key(&nonce).unwrap(),
            Aad::from(&aad),
            &mut in_out,
        )
        .unwrap();
    assert_eq!(
        (in_out, tag.as_ref()[..12].to_vec()),
        (
            hex(concat!(
                "8a5363682c6b1bbf13c0b09cf747a5512543cb2f129b8bd0e92dfadf735cda8f",
                "88c4bbf90288f5e58d20c4f1bb0d58446ea009103ee57ba99cdeabaaa18d4a9a",
                "05ddb46e7e5290a5a2284fe50b1f6fe9ad3f1348c354181e85b24f1a552a1193",
                "cf0e13eed5ab95ae854fb4f5b0edb2d3ee5eb238c8f4bfb136b2eb6cd7876042",
                "0680ce1879100014f140a15e07e70133ed9cbb6d57b75d574acb0087eefbac99",
            )),
            hex("36cd9ae602be3ee2cd8d5d9d"),
        )
    );

    let ccm = <ccm::Key<Seed> as Aead>::new(&hex("974bee725d44fc3992267b284c3c6750"), 10).unwrap();
    let mut in_out = hex(SRTP_PAYLOAD);
    let tag = ccm.seal(&nonce, &aad, &mut in_out).unwrap();
    assert_eq!(
        (in_out.clone(), tag[..10].to_vec()),
        (
            hex(concat!(
                "486843a881df215a8574650ddabf5dbb2650f06f51252bccaeb4012899d6d71e",
                "30c64dad5ead5d8ba65ffe9d79aaf30dc9e6334490c07e7533d704114a9006ec",
                "b3b3bff59ecf585485bc0bd286ed434cfd684d19a1ad514ca5f37b71d93288c0",
                "7cf4d5e9b83db8becc8c692a7279b6a9ac62ba970fc54f46dcc926d434c0b5ad",
                "8678fbf0e7a03037924dae342ef64fa65b8eaea260fecb477a57e3919c5dab82",
            )),
            hex("b0a8274cf6a8bb6cc466"),
        )
    );
    assert_eq!(ccm.open(&nonce, &aad, &mut in_out, &tag[..10]).bit(), 1);
    assert_eq!(in_out, hex(SRTP_PAYLOAD));
}

/// RFC 5528 §5 Packet Vectors #1 (8-byte tag, through
/// [`CAMELLIA_128_CCM_8`] with a 13-byte nonce) and #24 (10-byte tag,
/// through the mode); then the 13-byte nonce's `2^16 - 1`-byte bound.
#[test]
fn rfc5528_camellia_ccm() {
    let key = LessSafeKey::new(
        UnboundKey::new(
            &CAMELLIA_128_CCM_8,
            &hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"),
        )
        .unwrap(),
    );
    let nonce = || Nonce::try_assume_unique_for_key(&hex("00000003020100a0a1a2a3a4a5")).unwrap();
    let aad = hex("0001020304050607");
    let plaintext = hex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
    let mut in_out = plaintext.clone();
    key.seal_in_place_append_tag(nonce(), Aad::from(&aad), &mut in_out)
        .unwrap();
    assert_eq!(
        in_out,
        hex("ba737185e719310492f38a5f1251da55fafbc949848a0dfcaece746b3db9ad")
    );
    let opened = key
        .open_in_place(nonce(), Aad::from(&aad), &mut in_out)
        .unwrap();
    assert_eq!(opened, plaintext);

    let ccm =
        <ccm::Key<Camellia> as Aead>::new(&hex("d75c2778078ca93d971f96fde720f4cd"), 10).unwrap();
    let nonce = hex("003b8fd8d3a937b160b6a31c1c");
    let aad = hex("a4d499f78419728c19178b0c");
    let plaintext = hex("9dc9edae2ff5df8636e8c6de0eed55f7867e33337d");
    let mut in_out = plaintext.clone();
    let tag = ccm.seal(&nonce, &aad, &mut in_out).unwrap();
    assert_eq!(
        (in_out.clone(), tag[..10].to_vec()),
        (
            hex("4b198156393b0f7796086aafb454f8c3f034cca966"),
            hex("945f1fcea7e11bee6a2f")
        )
    );
    assert_eq!(ccm.open(&nonce, &aad, &mut in_out, &tag[..10]).bit(), 1);
    assert_eq!(in_out, plaintext);

    let nonce = || Nonce::try_assume_unique_for_key(&[7; 13]).unwrap();
    let mut longest = std::vec![0; 0xffff];
    let mut too_long = std::vec![0; 0x10000];
    assert!(
        key.seal_in_place_separate_tag(nonce(), Aad::empty(), &mut longest)
            .is_ok()
    );
    assert!(
        key.seal_in_place_separate_tag(nonce(), Aad::empty(), &mut too_long)
            .is_err()
    );
}

/// `sm4` re-exports the `cipher` version `aes-gcm` and `ccm` take.
use ::sm4::cipher as rc;

/// Seals with `RustCrypto`'s implementation.
fn rustcrypto<C: ::aes_gcm::aead::AeadInOut + ::aes_gcm::aead::KeyInit>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let cipher = C::new_from_slice(key).unwrap();
    let mut ct = msg.to_vec();
    let tag = cipher
        .encrypt_inout_detached(nonce.try_into().unwrap(), aad, ct.as_mut_slice().into())
        .unwrap();
    (ct, tag.to_vec())
}

type Oracle = fn(&[u8], &[u8], &[u8], &[u8]) -> (Vec<u8>, Vec<u8>);

/// EAX (FSE 2004, Figure 3) from `RustCrypto`'s CMAC and CTR, as no
/// hyper-popular crate implements it: `N = OMAC^0(nonce)`, CTR from `N`,
/// and the tag `N ^ OMAC^1(aad) ^ OMAC^2(ct)`.
fn eax_reference<C>(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> (Vec<u8>, Vec<u8>)
where
    C: rc::BlockCipherEncrypt
        + rc::BlockSizeUser<BlockSize = rc::consts::U16>
        + rc::KeyInit
        + Clone,
{
    use ::cmac::{KeyInit, Mac};
    use ::ctr::cipher::{KeyIvInit, StreamCipher};
    let omac = |t: u8, data: &[u8]| {
        let mut mac = <::cmac::Cmac<C> as KeyInit>::new_from_slice(key).unwrap();
        mac.update(&[[0; 15].as_slice(), &[t]].concat());
        mac.update(data);
        mac.finalize().into_bytes()
    };
    let n = omac(0, nonce);
    let mut ct = msg.to_vec();
    ::ctr::Ctr128BE::<C>::new_from_slices(key, &n)
        .unwrap()
        .apply_keystream(&mut ct);
    let tag = n
        .iter()
        .zip(omac(1, aad))
        .zip(omac(2, &ct))
        .map(|((n, h), c)| n ^ h ^ c)
        .collect();
    (ct, tag)
}

/// AEGIS has no audited pure-Rust oracle, so its mode, which the draft's
/// vectors check, stands in.
fn aegis_mode<const K: usize, const D: usize>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    use crate::modes::Aead as _;
    let mut ct = msg.to_vec();
    let tag = aegis::Key::<K, D>::new(key, 16)
        .unwrap()
        .seal(nonce, aad, &mut ct)
        .unwrap();
    (ct, tag.to_vec())
}

/// XAES-256-GCM as C2SP composes it: `RustCrypto`'s AES-256 for the KDF,
/// then its AES-256-GCM.
fn xaes_256_gcm(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use ::aes::cipher::{BlockCipherEncrypt, KeyInit};
    let aes = ::aes::Aes256::new_from_slice(key).unwrap();
    let encrypt = |block: u128| {
        let mut block = block.to_be_bytes().into();
        aes.encrypt_block(&mut block);
        u128::from_be_bytes(block.into())
    };
    let l = encrypt(0);
    let k1 = (l << 1) ^ if l >> 127 == 1 { 0x87 } else { 0 };
    let context = u128::from_be_bytes([&[0; 4], &nonce[..12]].concat().try_into().unwrap());
    let kx = [1u128, 2]
        .map(|i| encrypt((i << 112 | 0x58 << 104 | context) ^ k1).to_be_bytes())
        .concat();
    rustcrypto::<::aes_gcm::Aes256Gcm>(&kx, &nonce[12..], aad, msg)
}

/// `ascon-aead` has no nonce masking, which is (52): Ascon-AEAD128 under
/// `K1` with nonce `N ⊕ K2`, its tag cut to `T` bytes.
fn ascon_masked<const T: usize>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (k1, k2) = key.split_at(16);
    let masked: Vec<u8> = nonce.iter().zip(k2).map(|(n, k)| n ^ k).collect();
    let (ct, mut tag) = rustcrypto::<::ascon_aead::AsconAead128>(k1, &masked, aad, msg);
    tag.truncate(T);
    (ct, tag)
}

/// `NaCl`'s `crypto_secretbox` from `RustCrypto`'s `salsa20` and `poly1305`:
/// the first 32 keystream bytes key Poly1305, the message takes the rest.
fn secretbox<C: ::salsa20::cipher::KeyIvInit + ::salsa20::cipher::StreamCipher>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    use ::poly1305::universal_hash::KeyInit;
    assert_eq!(aad, b"");
    let mut buffer = [&[0; 32], msg].concat();
    C::new_from_slices(key, nonce)
        .unwrap()
        .apply_keystream(&mut buffer);
    let (mac_key, ct) = buffer.split_at(32);
    let tag = ::poly1305::Poly1305::new_from_slice(mac_key)
        .unwrap()
        .compute_unpadded(ct);
    (ct.to_vec(), tag.to_vec())
}

fn kuznyechik_mgm<const T: usize>(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    msg: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (ct, mut tag) = mgm::tests::reference::<Kuznyechik, 16>(0x87, [key, nonce, aad, msg]);
    tag.truncate(T);
    (ct, tag)
}

fn magma_mgm(key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    mgm::tests::reference::<Magma, 8>(0x1b, [key, nonce, aad, msg])
}

/// Every public algorithm with its nonce length and `RustCrypto` oracle.
fn oracles() -> [(&'static Algorithm, usize, Oracle); 76] {
    use ::aes::{Aes128 as A128, Aes192 as A192, Aes256 as A256};
    use ::aes_gcm::aead::consts::{U4, U8, U12, U13, U16};
    use ::camellia::{Camellia128 as C128, Camellia192 as C192, Camellia256 as C256};
    type Gcm<C> = ::aes_gcm::AesGcm<C, U12>;
    type GcmSiv<C> = ::aes_gcm_siv::AesGcmSiv<C>;
    type Ccm<C, T, N> = ::ccm::Ccm<C, T, N>;
    type Ocb<C, T> = ::ocb3::Ocb3<C, U12, T>;
    use ::aes_siv::{Aes128SivAead, Aes256SivAead};
    use ::chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
    type Ascon<T> = ::ascon_aead::TruncatedAsconAead128<T>;

    [
        (&AES_128_GCM, 12, rustcrypto::<Gcm<A128>>),
        (&AES_192_GCM, 12, rustcrypto::<Gcm<A192>>),
        (&AES_256_GCM, 12, rustcrypto::<Gcm<A256>>),
        (&XAES_256_GCM, 24, xaes_256_gcm),
        (&CAMELLIA_128_GCM, 12, rustcrypto::<Gcm<C128>>),
        (&CAMELLIA_192_GCM, 12, rustcrypto::<Gcm<C192>>),
        (&CAMELLIA_256_GCM, 12, rustcrypto::<Gcm<C256>>),
        (&CAMELLIA_128_CCM, 12, rustcrypto::<Ccm<C128, U16, U12>>),
        (&CAMELLIA_128_CCM_12, 12, rustcrypto::<Ccm<C128, U12, U12>>),
        (&CAMELLIA_128_CCM_8, 12, rustcrypto::<Ccm<C128, U8, U12>>),
        (&CAMELLIA_192_CCM, 12, rustcrypto::<Ccm<C192, U16, U12>>),
        (&CAMELLIA_192_CCM_12, 12, rustcrypto::<Ccm<C192, U12, U12>>),
        (&CAMELLIA_192_CCM_8, 12, rustcrypto::<Ccm<C192, U8, U12>>),
        (&CAMELLIA_256_CCM, 12, rustcrypto::<Ccm<C256, U16, U12>>),
        (&CAMELLIA_256_CCM_12, 12, rustcrypto::<Ccm<C256, U12, U12>>),
        (&CAMELLIA_256_CCM_8, 12, rustcrypto::<Ccm<C256, U8, U12>>),
        (&CAMELLIA_128_OCB, 12, rustcrypto::<Ocb<C128, U16>>),
        (&CAMELLIA_192_OCB, 12, rustcrypto::<Ocb<C192, U16>>),
        (&CAMELLIA_256_OCB, 12, rustcrypto::<Ocb<C256, U16>>),
        (&CAMELLIA_128_EAX, 16, eax_reference::<C128>),
        (&CAMELLIA_192_EAX, 16, eax_reference::<C192>),
        (&CAMELLIA_256_EAX, 16, eax_reference::<C256>),
        (&TWOFISH_256_GCM, 12, rustcrypto::<Gcm<::twofish::Twofish>>),
        (
            &TWOFISH_256_OCB,
            12,
            rustcrypto::<Ocb<::twofish::Twofish, U16>>,
        ),
        (&TWOFISH_256_EAX, 16, eax_reference::<::twofish::Twofish>),
        (&SM4_GCM, 12, rustcrypto::<Gcm<::sm4::Sm4>>),
        (&SM4_CCM, 12, rustcrypto::<Ccm<::sm4::Sm4, U16, U12>>),
        (&ARIA_128_GCM, 12, rustcrypto::<Gcm<AriaReference128>>),
        (&ARIA_256_GCM, 12, rustcrypto::<Gcm<AriaReference256>>),
        (&SEED_GCM, 12, rustcrypto::<Gcm<SeedReference>>),
        (&SEED_CCM, 12, rustcrypto::<Ccm<SeedReference, U16, U12>>),
        (&KUZNYECHIK_MGM, 16, kuznyechik_mgm::<16>),
        (&KUZNYECHIK_MGM_TAGLEN96, 16, kuznyechik_mgm::<12>),
        (&MAGMA_MGM, 8, magma_mgm),
        (&AES_128_GCM_SIV, 12, rustcrypto::<GcmSiv<A128>>),
        (&AES_256_GCM_SIV, 12, rustcrypto::<GcmSiv<A256>>),
        (&AES_128_CCM, 12, rustcrypto::<Ccm<A128, U16, U12>>),
        (&AES_192_CCM, 12, rustcrypto::<Ccm<A192, U16, U12>>),
        (&AES_256_CCM, 12, rustcrypto::<Ccm<A256, U16, U12>>),
        (&AES_128_CCM_8, 12, rustcrypto::<Ccm<A128, U8, U12>>),
        (&AES_256_CCM_8, 12, rustcrypto::<Ccm<A256, U8, U12>>),
        (&AES_128_CCM_13_16, 13, rustcrypto::<Ccm<A128, U16, U13>>),
        (&AES_128_CCM_13_8, 13, rustcrypto::<Ccm<A128, U8, U13>>),
        (&AES_128_CCM_13_4, 13, rustcrypto::<Ccm<A128, U4, U13>>),
        (&AES_128_OCB, 12, rustcrypto::<Ocb<A128, U16>>),
        (&AES_192_OCB, 12, rustcrypto::<Ocb<A192, U16>>),
        (&AES_256_OCB, 12, rustcrypto::<Ocb<A256, U16>>),
        (&AES_128_OCB_TAGLEN96, 12, rustcrypto::<Ocb<A128, U12>>),
        (&AES_192_OCB_TAGLEN96, 12, rustcrypto::<Ocb<A192, U12>>),
        (&AES_256_OCB_TAGLEN96, 12, rustcrypto::<Ocb<A256, U12>>),
        (&AES_128_OCB_TAGLEN64, 12, rustcrypto::<Ocb<A128, U8>>),
        (&AES_192_OCB_TAGLEN64, 12, rustcrypto::<Ocb<A192, U8>>),
        (&AES_256_OCB_TAGLEN64, 12, rustcrypto::<Ocb<A256, U8>>),
        (&AES_SIV_CMAC_256, 16, rustcrypto::<Aes128SivAead>),
        (&AES_SIV_CMAC_512, 16, rustcrypto::<Aes256SivAead>),
        (&AES_128_EAX, 16, eax_reference::<A128>),
        (&AES_192_EAX, 16, eax_reference::<A192>),
        (&AES_256_EAX, 16, eax_reference::<A256>),
        (&CHACHA20_POLY1305, 12, rustcrypto::<ChaCha20Poly1305>),
        (&XCHACHA20_POLY1305, 24, rustcrypto::<XChaCha20Poly1305>),
        (&XSALSA20_POLY1305, 24, secretbox::<::salsa20::XSalsa20>),
        (&SALSA20_POLY1305, 8, secretbox::<::salsa20::Salsa20>),
        (&AEGIS_128L, 16, aegis_mode::<16, 1>),
        (&AEGIS_128X2, 16, aegis_mode::<16, 2>),
        (&AEGIS_128X4, 16, aegis_mode::<16, 4>),
        (&AEGIS_256, 32, aegis_mode::<32, 1>),
        (&AEGIS_256X2, 32, aegis_mode::<32, 2>),
        (&AEGIS_256X4, 32, aegis_mode::<32, 4>),
        (&ASCON_AEAD128, 16, rustcrypto::<::ascon_aead::AsconAead128>),
        (&ASCON_AEAD128_TAGLEN96, 16, rustcrypto::<Ascon<U12>>),
        (&ASCON_AEAD128_TAGLEN64, 16, rustcrypto::<Ascon<U8>>),
        (&ASCON_AEAD128_TAGLEN32, 16, rustcrypto::<Ascon<U4>>),
        (&ASCON_AEAD128_NONCE_MASKING, 16, ascon_masked::<16>),
        (
            &ASCON_AEAD128_NONCE_MASKING_TAGLEN96,
            16,
            ascon_masked::<12>,
        ),
        (&ASCON_AEAD128_NONCE_MASKING_TAGLEN64, 16, ascon_masked::<8>),
        (&ASCON_AEAD128_NONCE_MASKING_TAGLEN32, 16, ascon_masked::<4>),
    ]
}

/// Every algorithm agrees with `RustCrypto` on random inputs, opens its own
/// output (also from a random offset), and rejects and zeroes a tampered one.
#[test]
fn matches_rustcrypto() {
    let algorithms = oracles();
    // `aes-siv` has no AES-192; Wycheproof's 384-bit keys cover it.
    for algorithm in ALL_ALGORITHMS.iter().filter(|&&a| *a != AES_SIV_CMAC_384) {
        assert!(
            algorithms.iter().any(|(a, ..)| a == algorithm),
            "{algorithm:?} has no oracle"
        );
    }
    let random = |len: usize| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for (algorithm, nonce_len, oracle) in algorithms {
        let (key_bytes, mut nonce) = (random(algorithm.key_len()), random(nonce_len));
        // MGM's nonces are a bit short, and it takes no empty message without
        // associated data.
        let mgm = matches!(algorithm.id, Id::KuznyechikMgm | Id::MagmaMgm);
        nonce[0] &= if mgm { 0x7f } else { 0xff };
        let max = 700;
        let aad_len = if algorithm.max_aad_len() == 0 {
            0
        } else {
            rand::random_range(0..40)
        };
        let (aad, msg) = (
            random(aad_len),
            random(rand::random_range(usize::from(mgm)..max)),
        );
        let key = LessSafeKey::new(UnboundKey::new(algorithm, &key_bytes).unwrap());
        let nonce_for = || Nonce::try_assume_unique_for_key(&nonce).unwrap();

        let mut ct = msg.clone();
        let tag = key
            .seal_in_place_separate_tag(nonce_for(), Aad::from(&aad), &mut ct)
            .unwrap();
        assert_eq!(
            (ct.clone(), tag.as_ref().to_vec()),
            oracle(&key_bytes, &nonce, &aad, &msg),
            "{algorithm:?}"
        );

        let prefix = rand::random_range(0..40);
        let mut in_out = [random(prefix), ct, tag.as_ref().to_vec()].concat();
        let opened = key
            .open_within(nonce_for(), Aad::from(&aad), &mut in_out, prefix..)
            .unwrap();
        assert_eq!(opened, msg, "{algorithm:?}");

        let mut sealed = msg;
        key.seal_in_place_append_tag(nonce_for(), Aad::from(&aad), &mut sealed)
            .unwrap();
        let bit = rand::random_range(0..sealed.len() * 8);
        sealed[bit >> 3] ^= 1 << (bit & 7);
        assert!(
            key.open_in_place(nonce_for(), Aad::from(&aad), &mut sealed)
                .is_err(),
            "{algorithm:?}"
        );
        let tag_start = sealed.len() - algorithm.tag_len();
        assert!(
            sealed[..tag_start].iter().all(|&b| b == 0),
            "{algorithm:?}: plaintext released"
        );
    }
}

/// `SealingKey` and `OpeningKey` take the nonces of their `Counter32`
/// sequences (identifier, then a wrapping counter) in step, directly or
/// through `prepare_nonce`, agree with `LessSafeKey` under the same nonce,
/// and fail once the limit is reached, without touching the buffer.
#[test]
fn bound_keys_follow_their_nonce_sequences() {
    use nonce_sequence::Counter32Builder;
    let key_bytes: [u8; 32] = rand::random();
    let unbound = || UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).unwrap();
    let (identifier, start): ([u8; 8], u32) = (rand::random(), u32::MAX - rand::random_range(0..4));
    let limit = rand::random_range(1..8);
    let counter = || {
        Counter32Builder::new()
            .identifier(identifier)
            .counter(start)
            .limit(limit)
            .build()
    };
    let mut sealing = SealingKey::new(unbound(), counter());
    let mut opening = OpeningKey::new(unbound(), counter());
    let less_safe = LessSafeKey::new(unbound());
    for i in 0..limit {
        let msg: Vec<u8> = (0..rand::random_range(0..100))
            .map(|_| rand::random())
            .collect();
        let mut nonce = [0; NONCE_LEN];
        nonce[..8].copy_from_slice(&identifier);
        nonce[8..].copy_from_slice(&start.wrapping_add(i).to_be_bytes());
        let prepared = rand::random();
        let mut sealed = msg.clone();
        if prepared {
            let seal = sealing.prepare_nonce().unwrap();
            assert_eq!(seal.nonce().as_ref(), nonce);
            seal.seal_in_place_append_tag(Aad::empty(), &mut sealed)
                .unwrap();
        } else {
            sealing
                .seal_in_place_append_tag(Aad::empty(), &mut sealed)
                .unwrap();
        }
        let mut expected = msg.clone();
        less_safe
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut expected,
            )
            .unwrap();
        assert_eq!(sealed, expected);
        let opened = if prepared {
            let open = opening.prepare_nonce().unwrap();
            assert_eq!(open.nonce().as_ref(), nonce);
            open.open_in_place(Aad::empty(), &mut sealed)
        } else {
            opening.open_in_place(Aad::empty(), &mut sealed)
        };
        assert_eq!(opened.unwrap(), msg);
    }
    let mut buffer = std::vec![7; 40];
    assert!(
        sealing
            .seal_in_place_separate_tag(Aad::empty(), &mut buffer)
            .is_err()
    );
    assert!(opening.open_within(Aad::empty(), &mut buffer, 0..).is_err());
    assert_eq!(buffer, [7; 40]);
}

/// Scatter seals equal sealing `in_out || extra_in` contiguously, for any
/// split, where the mode can split; GCM-SIV refuses `extra_in`, zeroing the
/// output, and a mislengthed output fails untouched. Gather opens it, and
/// zeroes a forgery.
#[test]
fn scatter_and_gather() {
    let random = |len| -> Vec<u8> { (0..len).map(|_| rand::random()).collect() };
    for algorithm in [
        &AES_256_GCM,
        &CHACHA20_POLY1305,
        &XCHACHA20_POLY1305,
        &XAES_256_GCM,
        &XSALSA20_POLY1305,
        &AES_256_GCM_SIV,
    ] {
        let key = LessSafeKey::new(UnboundKey::new(algorithm, &random(32)).unwrap());
        let nonce_bytes = random(algorithm.nonce_len());
        let nonce = || Nonce::try_assume_unique_for_key(&nonce_bytes).unwrap();
        let aad_len = if algorithm.max_aad_len() == 0 {
            0
        } else {
            rand::random_range(0..40)
        };
        let aad = random(aad_len);
        let aad = || Aad::from(aad.as_slice());
        let msg = random(rand::random_range(0..400));
        let extra = random(rand::random_range(1..100));

        let mut expected = [msg.as_slice(), &extra].concat();
        let tag = key
            .seal_in_place_separate_tag(nonce(), aad(), &mut expected)
            .unwrap();
        let mut in_place = msg.clone();
        let mut extra_out = random(extra.len() + 16);
        let sealed =
            key.seal_in_place_scatter(nonce(), aad(), &mut in_place, &extra, &mut extra_out);
        if algorithm == &AES_256_GCM_SIV {
            assert!(sealed.is_err() && extra_out.iter().all(|&b| b == 0));
            continue;
        }
        sealed.unwrap();
        let mut out = std::vec![0; msg.len()];
        let mut out_extra = std::vec![0; extra.len() + 16];
        key.seal_out_of_place_scatter(nonce(), aad(), &msg, &mut out, &extra, &mut out_extra)
            .unwrap();
        let joined = [in_place.as_slice(), &extra_out].concat();
        let out_joined = [out.as_slice(), &out_extra].concat();
        let expected_joined = [expected.as_slice(), tag.as_ref()].concat();
        assert_eq!(
            (&joined, &out_joined),
            (&expected_joined, &expected_joined),
            "{algorithm:?}"
        );
        let before = extra_out.clone();
        assert!(
            key.seal_in_place_scatter(nonce(), aad(), &mut in_place, &extra, &mut extra_out[1..])
                .is_err()
        );
        assert_eq!(extra_out, before, "{algorithm:?}");

        let mut plaintext = std::vec![0; expected.len()];
        key.open_separate_gather(nonce(), aad(), &expected, tag.as_ref(), &mut plaintext)
            .unwrap();
        assert_eq!(plaintext, [msg.as_slice(), &extra].concat());
        let mut forged = tag.as_ref().to_vec();
        forged[0] ^= 1;
        assert!(
            key.open_separate_gather(nonce(), aad(), &expected, &forged, &mut plaintext)
                .is_err()
        );
        assert!(plaintext.iter().all(|&b| b == 0));
    }
}

/// `open_within` refuses a range that starts past the end or leaves no
/// room for the tag, before decrypting anything.
#[test]
fn open_within_rejects_impossible_ranges() {
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &rand::random::<[u8; 16]>()).unwrap());
    let len = rand::random_range(0..64);
    let mut in_out = std::vec![9; len];
    let nonce = || Nonce::assume_unique_for_key(rand::random());
    // Past the end, or leaving fewer than 16 bytes for the tag.
    for start in [len + 1 + rand::random_range(0..8), len.saturating_sub(15)] {
        assert!(
            key.open_within(nonce(), Aad::empty(), &mut in_out, start..)
                .is_err()
        );
        assert_eq!(in_out, std::vec![9; len], "start {start}");
    }
}

/// `open_in_place_separate_tag` leaves the buffer as `ring`'s does: the
/// ciphertext at `in_out[prefix..]` opens to the start of `in_out`. A
/// tampered one fails, with the plaintext area wiped.
#[test]
fn open_in_place_separate_tag_matches_ring() {
    use ring::aead as theirs;
    let raw: [u8; 32] = rand::random();
    let nonce: [u8; 12] = rand::random();
    let msg: Vec<u8> = (0..rand::random_range(1..100))
        .map(|_| rand::random())
        .collect();
    let ring_key =
        theirs::LessSafeKey::new(theirs::UnboundKey::new(&theirs::AES_256_GCM, &raw).unwrap());
    let ring_nonce = || theirs::Nonce::assume_unique_for_key(nonce);
    let mut sealed = msg.clone();
    let tag = ring_key
        .seal_in_place_separate_tag(ring_nonce(), theirs::Aad::empty(), &mut sealed)
        .unwrap();
    let prefix = rand::random_range(0..20);
    let original: Vec<u8> = (0..prefix).map(|_| rand::random()).chain(sealed).collect();
    let (mut in_out, mut ring_in_out) = (original.clone(), original.clone());

    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &raw).unwrap());
    let open = |in_out: &mut [u8]| {
        key.open_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            Tag::try_from(tag.as_ref()).unwrap(),
            in_out,
            prefix..,
        )
        .map(|plaintext| plaintext.to_vec())
    };
    assert_eq!(open(&mut in_out).unwrap(), msg);
    ring_key
        .open_in_place_separate_tag(
            ring_nonce(),
            theirs::Aad::empty(),
            tag,
            &mut ring_in_out,
            prefix..,
        )
        .unwrap();
    assert_eq!(in_out, ring_in_out);

    let mut tampered = original;
    tampered[rand::random_range(prefix..prefix + msg.len())] ^= 1 << rand::random_range(0..8);
    assert!(open(&mut tampered).is_err());
    assert!(tampered[..msg.len()].iter().all(|&b| b == 0));
}

/// AES-GCM takes 96-bit nonces only: any other length fails to seal, and
/// fails to open with the plaintext area wiped.
#[test]
fn gcm_refuses_other_nonce_lengths() {
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &rand::random::<[u8; 32]>()).unwrap());
    assert_eq!(AES_256_GCM.nonce_lens(), 12..=12);
    let len = loop {
        let len = rand::random_range(1..=MAX_NONCE_LEN);
        if len != NONCE_LEN {
            break len;
        }
    };
    let nonce = || Nonce::try_assume_unique_for_key(&std::vec![1; len]).unwrap();
    let mut in_out = std::vec![7; 48];
    assert!(
        key.seal_in_place_separate_tag(nonce(), Aad::empty(), &mut in_out)
            .is_err()
    );
    assert!(
        key.open_in_place(nonce(), Aad::empty(), &mut in_out)
            .is_err()
    );
    assert_eq!(in_out, [7; 48], "nonce length {len}: refused, so untouched");
}

/// A randomized-nonce key draws a fresh nonce of the algorithm's length
/// per seal, and opens what it sealed.
/// A 16-byte IV becomes a 16-byte nonce, as `aws-lc-rs` does not: GCM,
/// which takes 12, refuses it rather than dropping a counter in the last 4.
#[test]
fn sixteen_byte_nonces_keep_every_byte() {
    let iv: [u8; 16] = rand::random();
    assert_eq!(Nonce::from(&iv).as_ref(), iv);
    let gcm = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &rand::random::<[u8; 16]>()).unwrap());
    let mut in_out = std::vec![7; 32];
    assert!(
        gcm.seal_in_place_separate_tag(Nonce::from(&iv), Aad::empty(), &mut in_out)
            .is_err()
    );
}

#[test]
fn randomized_nonce_keys_round_trip() {
    for algorithm in [
        &AES_128_GCM,
        &AES_256_GCM_SIV,
        &CHACHA20_POLY1305,
        &XCHACHA20_POLY1305,
    ] {
        let key_bytes: Vec<u8> = (0..algorithm.key_len()).map(|_| rand::random()).collect();
        let key = RandomizedNonceKey::new(algorithm, &key_bytes).unwrap();
        let msg: Vec<u8> = (0..rand::random_range(0..100))
            .map(|_| rand::random())
            .collect();
        let mut sealed = msg.clone();
        let nonce = key
            .seal_in_place_append_tag(Aad::from(b"ad"), &mut sealed)
            .unwrap();
        let (other, _) = key
            .seal_in_place_separate_tag(Aad::empty(), &mut [])
            .unwrap();
        assert_eq!(nonce.as_ref().len(), algorithm.nonce_len());
        assert_ne!(nonce.as_ref(), other.as_ref());
        assert_eq!(
            key.open_in_place(nonce, Aad::from(b"ad"), &mut sealed)
                .unwrap(),
            msg
        );
    }
    assert!(RandomizedNonceKey::new(&SALSA20_POLY1305, &[0; 32]).is_err());
}

/// `CCM_8`'s integrity limit (draft-irtf-cfrg-aead-limits §6.5): 64
/// forgery attempts, the last of which could succeed. After 63 rejected
/// forgeries the key still opens genuine messages; after the 64th it opens
/// nothing, yet still seals, so its owner can send a rekey or a close.
#[test]
fn ccm_8_key_stops_opening_after_its_forgery_budget() {
    let key =
        LessSafeKey::new(UnboundKey::new(&AES_128_CCM_8, &rand::random::<[u8; 16]>()).unwrap());
    let nonce = rand::random::<[u8; 12]>();
    let mut genuine = rand::random::<[u8; 24]>().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::empty(),
        &mut genuine,
    )
    .unwrap();
    let open = |data: &[u8]| {
        let mut data = data.to_vec();
        key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut data)
            .is_ok()
    };
    let mut forged = genuine.clone();
    let flip = rand::random_range(0..forged.len());
    forged[flip] ^= 1;
    for _ in 0..63 {
        assert!(!open(&forged));
    }
    assert!(open(&genuine));
    assert!(!open(&forged));
    assert!(!open(&genuine));
    let mut more = std::vec![0; 8];
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(rand::random()),
        Aad::empty(),
        &mut more,
    )
    .unwrap();
}

/// TLS record keys seal as `aws-lc-rs`'s do and refuse the same nonces:
/// sequence numbers rising with gaps, then a repeat and a step back, under
/// TLS 1.2's explicit nonces and TLS 1.3's masked IV. Only AES-GCM is
/// accepted.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn tls_record_keys_match_aws_lc_rs() {
    use aws_lc_rs::aead as theirs;
    for (protocol, aws_protocol) in [
        (TlsProtocolId::TLS12, theirs::TlsProtocolId::TLS12),
        (TlsProtocolId::TLS13, theirs::TlsProtocolId::TLS13),
    ] {
        for (algorithm, aws_algorithm) in [
            (&AES_128_GCM, &theirs::AES_128_GCM),
            (&AES_256_GCM, &theirs::AES_256_GCM),
        ] {
            let key: Vec<u8> = (0..algorithm.key_len()).map(|_| rand::random()).collect();
            let iv: [u8; NONCE_LEN] = rand::random();
            let mut ours = TlsRecordSealingKey::new(algorithm, protocol, &key).unwrap();
            let mut aws =
                theirs::TlsRecordSealingKey::new(aws_algorithm, aws_protocol, &key).unwrap();
            let opening = TlsRecordOpeningKey::new(algorithm, protocol, &key).unwrap();
            assert_eq!(
                (ours.algorithm(), ours.tls_protocol_id()),
                (algorithm, protocol)
            );
            let nonce = |sequence: u64| {
                let mut nonce = iv;
                let low: &mut [u8; 8] = nonce.last_chunk_mut().unwrap();
                *low = match protocol {
                    TlsProtocolId::TLS12 => sequence,
                    _ => u64::from_be_bytes(*low) ^ sequence,
                }
                .to_be_bytes();
                nonce
            };
            let (a, b) = (rand::random_range(1..50), rand::random_range(50..100));
            for (sequence, accepted) in [
                (0, true),
                (a, true),
                (b, true),
                (b, false),
                (a, false),
                (b + 1, true),
            ] {
                let msg: Vec<u8> = (0..rand::random_range(0..80))
                    .map(|_| rand::random())
                    .collect();
                let (mut sealed, mut aws_sealed) = (msg.clone(), msg.clone());
                let n = nonce(sequence);
                let result = ours.seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(n),
                    Aad::empty(),
                    &mut sealed,
                );
                let aws_result = aws.seal_in_place_append_tag(
                    theirs::Nonce::assume_unique_for_key(n),
                    theirs::Aad::empty(),
                    &mut aws_sealed,
                );
                assert_eq!(
                    (result.is_ok(), aws_result.is_ok()),
                    (accepted, accepted),
                    "{protocol:?} {sequence}"
                );
                if accepted {
                    assert_eq!(sealed, aws_sealed);
                    let opened = opening.open_in_place(
                        Nonce::assume_unique_for_key(n),
                        Aad::empty(),
                        &mut sealed,
                    );
                    assert_eq!(opened.unwrap(), msg);
                }
            }
        }
    }
    assert!(TlsRecordSealingKey::new(&AES_256_GCM_SIV, TlsProtocolId::TLS13, &[0; 32]).is_err());
    assert!(TlsRecordOpeningKey::new(&CHACHA20_POLY1305, TlsProtocolId::TLS12, &[0; 32]).is_err());
}

/// A key whose conversion failed seals nothing and opens nothing, zeroing
/// the input.
#[test]
fn unusable_key_fails_closed() {
    let key = UnboundKey {
        algorithm: &AES_128_GCM,
        inner: Inner::Unusable,
        usage: Usage::new(),
    };
    let mut in_out: Vec<u8> = (0..rand::random_range(1..64))
        .map(|_| rand::random())
        .collect();
    let nonce = || Nonce::assume_unique_for_key(rand::random());
    assert!(
        key.seal(nonce().as_ref(), &[], &mut in_out.clone())
            .is_err()
    );
    let tag = Tag::from(rand::random::<[u8; MAX_TAG_LEN]>());
    assert!(key.open(nonce().as_ref(), &[], &mut in_out, &tag).is_err());
    assert!(in_out.iter().all(|&b| b == 0));
}

/// libsodium's `secretbox` test ("Cryptography in `NaCl`" §9): the tag, then
/// the ciphertext. Associated data is refused, unread.
#[test]
fn xsalsa20_poly1305_nacl_vector() {
    let key = hex("1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389");
    let nonce = hex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37");
    let msg = hex(concat!(
        "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc",
        "e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31",
        "0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde",
        "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864",
        "5e0705",
    ));
    let boxed = hex(concat!(
        "f3ffc7703f9400e52a7dfb4b3d3305d9",
        "8e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186a",
        "c0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738",
        "b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da",
        "99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74",
        "e355a5",
    ));
    let key = LessSafeKey::new(UnboundKey::new(&XSALSA20_POLY1305, &key).unwrap());
    let nonce = || Nonce::try_assume_unique_for_key(&nonce).unwrap();
    let mut ct = msg.clone();
    let tag = key
        .seal_in_place_separate_tag(nonce(), Aad::empty(), &mut ct)
        .unwrap();
    assert_eq!([tag.as_ref(), &ct].concat(), boxed);

    let mut refused = msg.clone();
    assert!(
        key.seal_in_place_separate_tag(nonce(), Aad::from([0]), &mut refused)
            .is_err()
    );
    assert_eq!(refused, msg);
}

/// C2SP's two vectors (`MSB(L)` clear, then set) and its accumulated test:
/// 10,000 random messages from a SHAKE-128 stream, their sealed outputs
/// hashed with another.
#[test]
fn xaes_256_gcm_c2sp() {
    let seal = |key: &[u8], nonce: &[u8], aad: &[u8], msg: &[u8]| {
        let key = LessSafeKey::new(UnboundKey::new(&XAES_256_GCM, key).unwrap());
        let nonce = Nonce::try_assume_unique_for_key(nonce).unwrap();
        let mut sealed = msg.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut sealed)
            .unwrap();
        sealed
    };
    let nonce = b"ABCDEFGHIJKLMNOPQRSTUVWX";
    assert_eq!(
        seal(&[1; 32], nonce, b"", b"XAES-256-GCM"),
        hex("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271")
    );
    assert_eq!(
        seal(&[3; 32], nonce, b"c2sp.org/XAES-256-GCM", b"XAES-256-GCM"),
        hex("986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d")
    );

    let mut rng = crate::keccak::sponge::shake128(&[]);
    let mut read = |len: usize| {
        let mut out = std::vec![0; len];
        rng.squeeze(&mut out);
        out
    };
    let mut sealed = Vec::new();
    for _ in 0..10_000 {
        let (key, nonce) = (read(32), read(24));
        let len = read(1)[0];
        let msg = read(len.into());
        let len = read(1)[0];
        let aad = read(len.into());
        sealed.extend(seal(&key, &nonce, &aad, &msg));
    }
    let mut hash = [0; 32];
    crate::keccak::sponge::shake128(&[&sealed]).squeeze(&mut hash);
    assert_eq!(
        hash.to_vec(),
        hex("e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939")
    );
}
