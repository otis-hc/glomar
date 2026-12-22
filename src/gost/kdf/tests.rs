use super::*;
use crate::test_vectors::{hex, hex_array};

/// RFC 7836 Appendix B, examples 9 and 10, and the limits of the counter.
#[test]
fn rfc7836() {
    let key: [u8; 32] = core::array::from_fn(|i| i.to_le_bytes()[0]);
    let (label, seed) = (hex("26bdb878"), hex("af21434145656378"));
    let mut derived = [0; KEY_LEN];
    kdf_256(&key, &label, &seed, &mut derived);
    let expected = "a1aa5f7de402d7b3d323f2991c8d4534013137010a83754fd0af6d7cd4922ed9";
    assert_eq!(derived, hex_array(expected));
    kdf_tree_256(&key, &label, &seed, 1, &mut derived).unwrap();
    assert_eq!(derived, hex_array(expected));

    let mut pair = [0; 2 * KEY_LEN];
    kdf_tree_256(&key, &label, &seed, 1, &mut pair).unwrap();
    let expected = "22b6837845c6bef65ea71672b265831086d3c76aebe6dae91cad51d83f79d16b074c9330599d7f8d712fca54392f4ddde93751206b3584c8f43f9e6dc51531f9";
    assert_eq!(pair, hex_array(expected));

    let mut long = [0; 256 * KEY_LEN];
    let (most, _) = long.split_at_mut(255 * KEY_LEN);
    assert!(kdf_tree_256(&key, &label, &seed, 1, most).is_ok());
    assert!(kdf_tree_256(&key, &label, &seed, 1, &mut long).is_err());
    assert!(kdf_tree_256(&key, &label, &seed, 2, &mut long).is_ok());
    for (counter_len, len) in [(0, 32), (5, 32), (1, 0)] {
        assert!(kdf_tree_256(&key, &label, &seed, counter_len, &mut long[..len]).is_err());
    }
}

type Keys = &'static [(u64, &'static str)];

static TLS_TREE: [(TlsTreeParameters, &str, Keys); 7] = [
    (
        TlsTreeParameters::KUZNYECHIK_MGM_S,
        "e13764b54b9e1b47d43398d6d216df24c289a396ab6c5b524bbb9c06f39fef01",
        &[
            (
                0,
                "56ee1813727249c9dcdf3513787edb93df62c61ee7b126c50f26c0aaafae00e1",
            ),
            (
                3,
                "56ee1813727249c9dcdf3513787edb93df62c61ee7b126c50f26c0aaafae00e1",
            ),
        ],
    ),
    (
        TlsTreeParameters::KUZNYECHIK_MGM_S,
        "475e4c514cc6318c3a5f000f1265bd1ab5f0de1af357ed0079ec5ff0afbd030c",
        &[
            (
                3,
                "c8fc93d7c586f2b0a3101baa6a979e4e3886706551e81187e97880409c7e8ee9",
            ),
            (
                8,
                "d3cd87d5687407823978344c06b928a85898b739a31d3de5ff2b788ef39196ed",
            ),
        ],
    ),
    (
        TlsTreeParameters::KUZNYECHIK_MGM_S,
        "7be64e2c12787b5b8c8756c43d92faef64f15a3a3c1081ad34bca506f0322415",
        &[(
            8,
            "b82d7825d15fae18a7013228b31cb0c59752c6409c5f7899ecc6950f7463c090",
        )],
    ),
    (
        TlsTreeParameters::MAGMA_MGM_L,
        "db619b58f4411e334f07eac77cefefca7841f54088b8d0d5ce6a62c98285c681",
        &[(
            0,
            "3c7df35eacf4fe71ea6adce0dc445dd3a929efcd083f182fbd5142ba686d3884",
        )],
    ),
    (
        TlsTreeParameters::MAGMA_MGM_L,
        "15d92c5147b21310ededf55b3d7ab776817d6fe2fcf230d7e3f29275f6e241ec",
        &[
            (
                1,
                "7bb881553598def534fcaf9b77a3355bc3bca3874d6740f6cbf5c1b6d35c65ed",
            ),
            (
                128,
                "93d5d6e1036fdfb3efbf31e6da5eece685171c977ff9cd6c3a3f67c0224ab6eb",
            ),
            (
                130,
                "93d5d6e1036fdfb3efbf31e6da5eece685171c977ff9cd6c3a3f67c0224ab6eb",
            ),
        ],
    ),
    (
        TlsTreeParameters::MAGMA_CTR_OMAC,
        "00112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a00",
        &[
            (
                0,
                "19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d",
            ),
            (
                4_095,
                "19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d",
            ),
            (
                4_096,
                "fb30ee53cfcf89d748fc0c72ef160b8b53cbbbfd031282b026214ab2e07758ff",
            ),
            (
                33_554_431,
                "b85b36dc2282326bc035c572dc93f18d83aa0174f394209a513bb374dc0935ae",
            ),
            (
                33_554_432,
                "0fd7c09efdf8e81573eeccf86e4b95e3af7f34dab1177cfd7db97b6da906408a",
            ),
            (
                274_877_906_943,
                "480f9972baf25d4c369a96af91bca4553f79d8f0c5618b19fd44cfdc57fa3733",
            ),
            (
                274_877_906_944,
                "2528c1c6a8f0927bf2be27bb78d27f2146d65593b0c7173a06cb9d88df923265",
            ),
        ],
    ),
    (
        TlsTreeParameters::KUZNYECHIK_CTR_OMAC,
        "00112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a00",
        &[
            (
                0,
                "19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d",
            ),
            (
                63,
                "19a76ed30f4d6d1f5b7263ec491ad83817c0b57d8a0356127140fb4f7425494d",
            ),
            (
                64,
                "aebe1ef418713bf044b9fcd9e572d437fb38b5d829567a6f7918396d9f4e096b",
            ),
            (
                524_287,
                "6f18d4003ea2cb30f5fec193a234f07d7c4394987f50758de22b220d8a105106",
            ),
            (
                524_288,
                "e54b16415b3b663e780b062d24f736c4495463c3a891e1fa46f7ae99fff9f378",
            ),
            (
                4_294_967_295,
                "cf600904c71e7b88a49ac8e245774b3dbeedfb81de9a0e2f4e46c35607bc2f04",
            ),
            (
                4_294_967_296,
                "16180b24645400b836143837d86aac93952ae3eb8244d5ec2ab02cff30781138",
            ),
        ],
    ),
];

/// RFC 9189 Appendix A.1.1 and the record keys of RFC 9367 Appendix A, in
/// order and in any other, and the last sequence number.
#[test]
fn tls_tree() {
    for (parameters, root, keys) in &TLS_TREE {
        let new = |parameters| TlsTree::new(parameters, &hex_array(root));
        // RFC 9189 has examples past Magma's last record.
        let unlimited = TlsTreeParameters {
            last: u64::MAX,
            ..*parameters
        };
        let mut tree = new(unlimited);
        for (sequence, key) in *keys {
            assert_eq!(tree.key(*sequence).unwrap(), &hex_array(key));
        }
        for _ in 0..32 {
            let (i, j) = (
                rand::random_range(0..keys.len()),
                rand::random_range(0..keys.len()),
            );
            let ((i, key), (j, other)) = (keys[i], keys[j]);
            assert_eq!(tree.key(i).unwrap(), &hex_array(key));
            assert_eq!(tree.same_key(i, j), key == other);
        }
        let mut tree = new(*parameters);
        assert!(tree.key(parameters.last).is_ok());
        if let Some(past) = parameters.last.checked_add(1) {
            assert!(tree.key(past).is_err());
        }
    }
}
