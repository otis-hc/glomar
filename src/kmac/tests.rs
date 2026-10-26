use super::*;
use crate::test_vectors::{Acvp, hex, wycheproof};
use std::vec::Vec;

fn kmac(algorithm: &'static Algorithm, key: &[u8], s: &[u8], msg: &[u8], len: usize) -> Vec<u8> {
    let mut tag = std::vec![0; len];
    sign(&Key::new(algorithm, key, s), msg, &mut tag).unwrap();
    tag
}

fn kmac_xof(
    algorithm: &'static Algorithm,
    key: &[u8],
    s: &[u8],
    msg: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut ctx = Context::with_key(&Key::new(algorithm, key, s));
    ctx.update(msg);
    let mut out = std::vec![0; len];
    ctx.finish_xof().squeeze(&mut out);
    out
}

/// Algorithm, data, customization, KMAC and KMACXOF outputs.
type Sample<'a> = (&'static Algorithm, &'a [u8], &'a [u8], &'a str, &'a str);

/// SP 800-185's KMAC and KMACXOF samples (NIST CSRC, `KMAC_samples.pdf`,
/// `KMACXOF_samples.pdf`): key `0x40..=0x5f`, data `00 01 02 03` or
/// `0x00..=0xc7`.
#[test]
fn nist_samples() {
    let key: Vec<u8> = (0x40..=0x5f).collect();
    let (short, long): (Vec<u8>, Vec<u8>) = ((0..4).collect(), (0..200).collect());
    let tagged = b"My Tagged Application".as_slice();
    let cases: [Sample<'_>; 6] = [
        (
            &KMAC128,
            &short,
            b"",
            "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e",
            "cd83740bbd92ccc8cf032b1481a0f4460e7ca9dd12b08a0c4031178bacd6ec35",
        ),
        (
            &KMAC128,
            &short,
            tagged,
            "3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5",
            "31a44527b4ed9f5c6101d11de6d26f0620aa5c341def41299657fe9df1a3b16c",
        ),
        (
            &KMAC128,
            &long,
            tagged,
            "1f5b4e6cca02209e0dcb5ca635b89a15e271ecc760071dfd805faa38f9729230",
            "47026c7cd793084aa0283c253ef658490c0db61438b8326fe9bddf281b83ae0f",
        ),
        (
            &KMAC256,
            &short,
            tagged,
            "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd",
            "1755133f1534752aad0748f2c706fb5c784512cab835cd15676b16c0c6647fa96faa7af634a0bf8ff6df39374fa00fad9a39e322a7c92065a64eb1fb0801eb2b",
        ),
        (
            &KMAC256,
            &long,
            b"",
            "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69",
            "ff7b171f1e8a2b24683eed37830ee797538ba8dc563f6da1e667391a75edc02ca633079f81ce12a25f45615ec89972031d18337331d24ceb8f8ca8e6a19fd98b",
        ),
        (
            &KMAC256,
            &long,
            tagged,
            "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d970fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965",
            "d5be731c954ed7732846bb59dbe3a8e30f83e77a4bff4459f2f1c2b4ecebb8ce67ba01c62e8ab8578d2d499bd1bb276768781190020a306a97de281dcc30305d",
        ),
    ];
    for (algorithm, msg, s, mac, xof) in cases {
        let len = mac.len() >> 1;
        assert_eq!(
            kmac(algorithm, &key, s, msg, len),
            hex(mac),
            "{algorithm:?}"
        );
        assert_eq!(
            kmac_xof(algorithm, &key, s, msg, len),
            hex(xof),
            "{algorithm:?} XOF"
        );
    }
}

/// Wycheproof (no customization), and NIST ACVP's byte-aligned cases.
#[test]
fn vectors() {
    let mut checked = 0;
    for (name, algorithm) in [
        ("kmac128_no_customization_test", &KMAC128),
        ("kmac256_no_customization_test", &KMAC256),
    ] {
        for group in wycheproof(name)["testGroups"].as_array().unwrap() {
            for t in group["tests"].as_array().unwrap() {
                let field = |n: &str| hex(t[n].as_str().unwrap());
                let ok = verify(
                    &Key::new(algorithm, &field("key"), b""),
                    &field("msg"),
                    &field("tag"),
                )
                .is_ok();
                assert_eq!(ok, t["result"] == "valid", "{name} tcId {}", t["tcId"]);
                checked += 1;
            }
        }
    }
    for (dir, algorithm) in [("KMAC-128-1.0", &KMAC128), ("KMAC-256-1.0", &KMAC256)] {
        for case in Acvp::load(dir).cases() {
            let (g, t, e) = (case.group, case.test, case.expected);
            let bits = |n: &str| t[n].as_u64().unwrap();
            if [bits("keyLen"), bits("msgLen"), bits("macLen")]
                .iter()
                .any(|b| b & 7 != 0)
            {
                continue;
            }
            let field = |n: &str| hex(t[n].as_str().unwrap());
            let s = t["customizationHex"].as_str().map_or_else(
                || t["customization"].as_str().unwrap().as_bytes().to_vec(),
                hex,
            );
            let len = usize::try_from(bits("macLen") >> 3).unwrap();
            let (key, msg) = (field("key"), field("msg"));
            let mac = if g["xof"] == true {
                kmac_xof(algorithm, &key, &s, &msg, len)
            } else {
                kmac(algorithm, &key, &s, &msg, len)
            };
            if g["testType"] == "MVT" {
                assert_eq!(
                    mac == field("mac"),
                    e["testPassed"] == true,
                    "{dir} tcId {}",
                    t["tcId"]
                );
            } else {
                assert_eq!(
                    mac,
                    hex(e["mac"].as_str().unwrap()),
                    "{dir} tcId {}",
                    t["tcId"]
                );
            }
            checked += 1;
        }
    }
    assert!(checked > 300, "only {checked} cases checked");
}

/// Tags under 32 bits are refused (§8.4.2); the length is bound into the
/// tag, so a shorter tag is not a prefix of a longer one.
#[test]
fn tag_length_is_bound_and_bounded() {
    let key = Key::new(&KMAC128, &rand::random::<[u8; 32]>(), b"");
    let msg: [u8; 20] = rand::random();
    assert!(sign(&key, &msg, &mut [0; 3]).is_err());
    assert!(verify(&key, &msg, &[0; 3]).is_err());
    let (mut short, mut long) = ([0; 16], [0; 32]);
    sign(&key, &msg, &mut short).unwrap();
    sign(&key, &msg, &mut long).unwrap();
    assert_ne!(short, long[..16]);
    assert!(verify(&key, &msg, &long).is_ok());
}
