use super::*;
use crate::rand::SystemRandom;
use crate::test_vectors::hex;
use std::vec::Vec;

const GROUPS: [&Group; 10] = [
    &FFDHE2048, &FFDHE3072, &FFDHE4096, &FFDHE6144, &FFDHE8192, &MODP2048, &MODP3072, &MODP4096,
    &MODP6144, &MODP8192,
];

/// Computed with Python's `pow`: group, `x`, `g^x`, a peer key, and the
/// shared secret with it.
const KATS: [(&Group, &str, &str, &str, &str); 2] = [
    (
        &FFDHE2048,
        "01746de220587b4f82e4d2a8e32ed1076df51223167e8fe6d1a3a6ae52",
        concat!(
            "f810cdca51d22d231ab9907a78f18c5421000a2ccdf9e3223b693964889434b4",
            "1ba6c0b233b01d8a544dbd306811d5a0a135d223098e43607e86b38e82a95cf8",
            "99022a6ca2d5aca4163f85a5288acc3f7cb469c0985bc8583b0b12bb84f536b3",
            "69a25cd6ae0989c09d00b851fff09f05fa84a5a36911ee719d03e236f4091a17",
            "6afe4948b6d8884045b75f58b0359e72efbe82282ebd17f5ebc3300fc4225169",
            "a688cadda7a359f9ee567ee8817c61f3ab26b46e8b1086117448e95e7a70e11b",
            "f2379cca676e6f8b99e7e568612ac1c7a0febe041cb6082bc65519cf61706f4d",
            "b6af61791d3d043985ea116829d5d37b3d47d5803e4da2961485e7e1d05a4f61"
        ),
        concat!(
            "012f99957739a0137a3bb516328fa2339faa0f8cb45fba14b42162659b1117b7",
            "0bef2fe5d759e1bbcd340d72ec6360a6722969b71cfb9b02934048659bcdd3fa",
            "023685e377b01791cbf2a46f4f1879f5843cad3fee7e8bcb297e6c95f858da42",
            "5db16a4a222b1d24690281bea6fa54f2f4e765934ab7f899b96b395ee20b63d9",
            "4144694e311509225ade5f7ae1a0320a5832a83f864d507e4a7abbce22132064",
            "fffec8e8c182ad318939ecd1471b159cc0b49c78a5174e611f8888c15118bb6b",
            "b1b30f48417d6056c782bd90ac34c0391d4238eda2303ef5b4f7babd4c0e21f5",
            "591c98ad009e1013cbb002e3b188ef9711f507995b42c10947fec772f8008bea"
        ),
        concat!(
            "f1368f89d9db86e899381e4e2f370a82f91ad08c5aeb0b17474a9f67ad40a283",
            "d4385fd00d2d6f493cb59e1ea5041210720ce9607d8592ab22330e7140b27555",
            "a06c787abb12c917ce88595c95345fd2eeddd88c97ad98281d004c2d94a4f905",
            "1d44d6b79da3378ee273590f4cb87a2c6a5bf92c84324531c9b9b718ac0bb1a1",
            "f608042410f13fd764b94a889fa6dd272dec5343138cf11d111f4977f1cbe8f0",
            "52837ecef8e550696550282f0150f313a066c05b44219a34d01b80f06d228c44",
            "b0a4e94868d1c8b92c69097a43251b5eb09b1bac45e5aeff013d8df800db3083",
            "a5504041253892e594ca531ba6cdb536b8a2fa9e9c40e18c9b08b1ea31bc6065"
        ),
    ),
    (
        &MODP2048,
        "01cefcb8f23c87354e9d164617bc04caf48925d7f0c7060d488e6e6937",
        concat!(
            "b6d8c5d9f7490d98f37d9575b45ed2be90a882c2205316af6cf85271fee93854",
            "e8529f814bf473ffea9b2eb09a28a726d523cc63d828791ef2a6755dac76991b",
            "c4898f02f5c74a2784fa6c03bfe3a9970c6c2be0968737df78241ab86e1b7068",
            "c657edc0ace63ec28a89eff85bc2a2797494c1137371ffc9a6fab564cc87222c",
            "624451791aab7df6f6f9ad341fd1bc0415dae067f2ae664c6fa6137ddea04ad9",
            "ba674bd9d18d0be57878d6136db3342d9ea3c1f79f0d021e9ec183d1bbc23e23",
            "79827cad9417fe534079d5f406d161ad8b3b93ed0f2e6f3f5ff9bf7189495da8",
            "f2daa94e0a7fb3aff0b590953474df82e30761df2d6e65416b7158eafa3bf20f"
        ),
        concat!(
            "dd85eedc334c01784d45bec8f6d0fc9087272435992a12814828134b98266fdc",
            "6ed9356649bc3dfd927824cee0621d7821e03e096039010f0476edca5ab5a42e",
            "f7910b0405fed00c6ff4d97eda94c76c6eb09598663a8be795c4941734b94ab4",
            "aaa3e18859aa9777dd4f885ae8a9b5eee7d3e1358900fd007bb9f65c5529d37a",
            "8a6ee21a0470aef2463c20281c1078084f2f90d670bbb66e5ef5cb0316952daf",
            "f31e859dad96b13bd5b080634e14af886c1af119b0951163f7f681ace5331a00",
            "7a393b964143d5d398008b3483535876595eefbcbd69c786c545e4952ea9f70a",
            "73b53de17273d4cb6afe3295a5e44c704453f622df210129259cd1fcca72a405"
        ),
        concat!(
            "838ab95b99a86f2f1dafc36b84d9daea0225e99babba9a5decddab66e8d63c31",
            "922a3317d74b77bcc28bee7daa86be3aa51e063b25cc9117b65333d838a40494",
            "04e6cb40ba61b992f28dcf9d63cf9d624c662a2101124bdbd01a8f57c84797ab",
            "f7f4453120a92ba020cf36927019f20aa09791347469bd411b1a801f2a0a0977",
            "ce449314229b031d11c2160f7dc12251c0a38b012657fa540510c602e1afaf69",
            "4871c395f4b5171e46de11e96bcca1ca50e0aeefefd523b6aeeae9e7f841c64a",
            "83f30a9916c5129d25242a2836da1dfb8d8c1703689dc3965c18ebc906bd901d",
            "4870c8234271938dbbafd0d160fa82315e506785d295e18cbae22416d40143c0"
        ),
    ),
];

#[test]
fn known_answers() {
    for (group, x, public, peer, z) in KATS {
        let key = PrivateKey::from_private_key(group, &hex(x)).unwrap();
        assert_eq!(key.compute_public_key().unwrap().as_ref(), hex(public));
        assert_eq!(key.agree(&hex(peer), <[u8]>::to_vec).unwrap(), hex(z));
    }
}

/// Random keys agree in every group, on secrets `p`'s length.
#[test]
fn random_keys_agree() {
    let rng = SystemRandom::new();
    for group in GROUPS {
        let (a, b) = (
            PrivateKey::generate(group, &rng).unwrap(),
            PrivateKey::generate(group, &rng).unwrap(),
        );
        let (public_a, public_b) = (
            a.compute_public_key().unwrap(),
            b.compute_public_key().unwrap(),
        );
        assert_eq!(public_a.as_ref().len(), group.len());
        let z = a.agree(public_b.as_ref(), <[u8]>::to_vec).unwrap();
        assert_eq!(
            z,
            b.agree(public_a.as_ref(), <[u8]>::to_vec).unwrap(),
            "{group:?}"
        );
        assert_eq!(z.len(), group.len());
    }
}

/// Peer keys outside `[2, p - 2]` and private keys outside `[1, q - 1]`
/// are refused.
#[test]
fn range_checks() {
    let group = GROUPS[rand::random_range(0..GROUPS.len())];
    let key = PrivateKey::generate(group, &SystemRandom::new()).unwrap();
    let p = group.prime();
    let minus = |n: u8| -> Vec<u8> {
        let mut v = p.to_vec();
        *v.last_mut().unwrap() -= n;
        v
    };
    for bad in [
        &[][..],
        &[0],
        &[1],
        &[0, 0, 1],
        &minus(1),
        p,
        &[p, &[0]].concat(),
    ] {
        assert!(key.agree(bad, |_| ()).is_err(), "{group:?} peer {bad:02x?}");
    }
    for good in [&[2][..], &[0, 2], &minus(2)] {
        assert!(
            key.agree(good, |_| ()).is_ok(),
            "{group:?} peer {good:02x?}"
        );
    }
    let q: Vec<u8> = (0..p.len())
        .map(|i| p[i] >> 1 | if i == 0 { 0 } else { p[i - 1] << 7 })
        .collect();
    let mut q_minus_1 = q.clone();
    *q_minus_1.last_mut().unwrap() -= 1;
    for bad in [&[][..], &[0, 0], &q, &[&[0][..], p].concat()] {
        assert!(
            PrivateKey::from_private_key(group, bad).is_err(),
            "{group:?} x {bad:02x?}"
        );
    }
    for good in [&[1][..], &q_minus_1] {
        assert!(
            PrivateKey::from_private_key(group, good).is_ok(),
            "{group:?} x {good:02x?}"
        );
    }
}
