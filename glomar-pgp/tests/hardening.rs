//! Hostile input: malformed, smuggled, amplifying or resource-exhausting
//! messages that must be refused cheaply and without a panic.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "tests report failure by panicking"
)]

mod common;

use std::io::{BufReader, Read};

use common::{TestRng, random_bytes};
use glomar_pgp::composed::{
    DecryptionOptions, EncryptionCaps, InnerRingResult, KeyType, Message, MessageBuilder,
    RawSessionKey, SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder, TheRing,
};
use glomar_pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use glomar_pgp::crypto::ecc_curve::ECCCurve;
use glomar_pgp::crypto::hash::HashAlgorithm;
use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm;
use glomar_pgp::packet::{CompressedData, PacketParser, PacketTrait, SymKeyEncryptedSessionKey};
use glomar_pgp::types::{
    CompressionAlgorithm, KeyDetails, KeyVersion, Password, PlainSecretParams, SecretParams,
    Seipdv1ReadMode, StringToKey,
};

const CODECS: [CompressionAlgorithm; 3] = [
    CompressionAlgorithm::ZIP,
    CompressionAlgorithm::ZLIB,
    CompressionAlgorithm::BZip2,
];

fn pick<T: Clone>(items: &[T]) -> T {
    items[rand::random_range(0..items.len())].clone()
}

/// A packet with a five-octet length.
fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("fits");
    let mut out = vec![0xc0 | tag, 0xff];
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn literal(data: &[u8]) -> Vec<u8> {
    let mut body = vec![b'b', 0, 0, 0, 0, 0];
    body.extend_from_slice(data);
    packet(11, &body)
}

/// A Compressed Data packet of `alg` over `body`'s raw stream.
fn compressed(alg: CompressionAlgorithm, stream: &[u8]) -> Vec<u8> {
    let mut body = vec![u8::from(alg)];
    body.extend_from_slice(stream);
    packet(8, &body)
}

/// The raw `alg` stream of a literal packet of `data`, from our encoder.
fn stream(alg: CompressionAlgorithm, data: &[u8]) -> Vec<u8> {
    let mut builder = MessageBuilder::from_bytes("", data.to_vec());
    builder.compression(alg);
    let bytes = builder.to_vec(TestRng).expect("compresses");
    let packet = PacketParser::new(bytes.as_slice())
        .next()
        .expect("a packet")
        .expect("parses");
    CompressedData::try_from(packet)
        .expect("compressed")
        .compressed_data()
        .to_vec()
}

fn generate(primary: KeyType, subkey: KeyType, version: KeyVersion) -> SignedSecretKey {
    let subkey = SubkeyParamsBuilder::default()
        .key_type(subkey)
        .version(version)
        .can_encrypt(EncryptionCaps::All)
        .build()
        .expect("subkey params");
    SecretKeyParamsBuilder::default()
        .key_type(primary)
        .version(version)
        .can_sign(true)
        .primary_user_id("Alice <alice@example.org>".into())
        .subkeys(vec![subkey])
        .build()
        .expect("params")
        .generate(TestRng)
        .expect("generates")
}

fn x25519_key() -> SignedSecretKey {
    generate(KeyType::Ed25519, KeyType::X25519, KeyVersion::V4)
}

fn read_all(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut msg = Message::from_bytes(bytes)?;
    while msg.is_compressed() {
        msg = msg.decompress()?;
    }
    Ok(msg.as_data_vec()?)
}

/// Zeros up to `limit`, counting what the parser pulled.
struct Endless {
    limit: usize,
    read: usize,
}

impl Read for Endless {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.limit - self.read);
        buf[..n].fill(0);
        self.read += n;
        Ok(n)
    }
}

/// Whether the first packet of `header` and endless zeros is refused
/// before more than 64 KiB of its body is read.
fn refused_early(header: &[u8]) -> bool {
    let mut source = Endless {
        limit: 16 << 20,
        read: 0,
    };
    let refused = {
        let mut input = BufReader::new(header.chain(&mut source));
        let first = PacketParser::new(&mut input).next();
        matches!(first, Some(Err(_)))
    };
    refused && source.read < 64 << 10
}

/// Whether `secret`'s material reads back against `public`'s key.
fn loads_against(
    secret: &(impl KeyDetails + ?Sized),
    params: &SecretParams,
    public: &impl KeyDetails,
) -> bool {
    let SecretParams::Plain(plain) = params else {
        panic!("unprotected key");
    };
    let mut material = Vec::new();
    plain
        .to_writer(&mut material, secret.version())
        .expect("serializes");
    PlainSecretParams::try_from_reader(
        material.as_slice(),
        secret.version(),
        secret.algorithm(),
        public.public_params(),
    )
    .is_ok()
}

#[test]
fn secret_must_match_public() {
    let cases = [
        (KeyType::Ed25519, KeyType::X25519, KeyVersion::V6),
        (
            KeyType::ECDSA(ECCCurve::P256),
            KeyType::ECDH(ECCCurve::P256),
            KeyVersion::V4,
        ),
        (
            KeyType::Ed25519Legacy,
            KeyType::ECDH(ECCCurve::Curve25519Legacy),
            KeyVersion::V4,
        ),
    ];
    let (primary, subkey, version) = pick(&cases);
    let a = generate(primary.clone(), subkey.clone(), version);
    let b = generate(primary, subkey, version);

    let (a_key, b_key) = (&a.primary_key, &b.primary_key);
    assert!(loads_against(a_key, a_key.secret_params(), a_key));
    assert!(!loads_against(a_key, a_key.secret_params(), b_key));

    let (a_sub, b_sub) = (&a.secret_subkeys[0].key, &b.secret_subkeys[0].key);
    assert!(loads_against(a_sub, a_sub.secret_params(), a_sub));
    assert!(!loads_against(a_sub, a_sub.secret_params(), b_sub));
}

/// Eight layers, a real codec innermost, read; a ninth is refused.
#[test]
fn nesting_is_capped() {
    let data = random_bytes(rand::random_range(0..4096));
    let alg = pick(&CODECS);
    let nested = |depth: usize| {
        (1..depth).fold(compressed(alg, &stream(alg, &data)), |inner, _| {
            compressed(CompressionAlgorithm::Uncompressed, &inner)
        })
    };
    assert_eq!(read_all(&nested(8)).expect("reads"), data);
    assert!(read_all(&nested(rand::random_range(9..2000))).is_err());
}

/// Packets or bytes hidden after the data, outside or inside a compressed
/// layer, where a signature over the data would not cover them.
#[test]
fn smuggled_data_is_refused() {
    let data = random_bytes(rand::random_range(1..4096));
    let extra = literal(&random_bytes(rand::random_range(0..64)));
    let alg = pick(&CODECS);
    let real = stream(alg, &data);
    assert_eq!(read_all(&compressed(alg, &real)).expect("reads"), data);

    let stored =
        |packets: &[&[u8]]| compressed(CompressionAlgorithm::Uncompressed, &packets.concat());
    let attacks = [
        [literal(&data), extra.clone()].concat(),
        stored(&[&literal(&data), &extra]),
        compressed(
            alg,
            &[&real[..], &random_bytes(rand::random_range(1..64))].concat(),
        ),
        compressed(alg, &[&real[..], &stream(alg, &extra)].concat()),
        compressed(
            alg,
            &real[..real.len() - rand::random_range(1..real.len().min(16))],
        ),
    ];
    for (i, attack) in attacks.iter().enumerate() {
        assert!(read_all(attack).is_err(), "attack {i} with {alg:?} read");
    }
}

/// One-pass signatures, session keys and subpackets past their caps are
/// refused while parsing, before any is hashed or tried.
#[test]
fn floods_are_refused() {
    let ops = |nested: u8| {
        let mut body = vec![3, 0, 8, 22];
        body.extend_from_slice(&random_bytes(8));
        body.push(nested);
        packet(4, &body)
    };
    let signed = |n: usize| {
        let mut out: Vec<u8> = (1..n).flat_map(|_| ops(0)).collect();
        out.extend(ops(1));
        out.extend(literal(&random_bytes(16)));
        Message::from_bytes(out.as_slice()).is_ok()
    };
    assert!(signed(16));
    assert!(!signed(rand::random_range(17..4096)));

    let skesk = || {
        let mut body = vec![4, 9, 3, 8];
        body.extend_from_slice(&random_bytes(8));
        body.push(96);
        packet(3, &body)
    };
    let encrypted = |n: usize| {
        let mut out: Vec<u8> = (0..n).flat_map(|_| skesk()).collect();
        out.extend(packet(18, &[&[1][..], &random_bytes(64)].concat()));
        Message::from_bytes(out.as_slice()).is_ok()
    };
    assert!(encrypted(1024));
    assert!(!encrypted(rand::random_range(1025..8192)));

    let signature = |n: usize| {
        let area: Vec<u8> = (0..n)
            .flat_map(|_| [&[5, 2][..], &random_bytes(4)].concat())
            .collect();
        let mut body = vec![4, 0, 22, 8];
        body.extend_from_slice(&u16::try_from(area.len()).expect("fits").to_be_bytes());
        body.extend_from_slice(&area);
        body.extend_from_slice(&[0, 0, 0, 0, 0, 8, 0xff, 0, 8, 0xff]);
        let bytes = packet(2, &body);
        PacketParser::new(bytes.as_slice())
            .next()
            .expect("a packet")
            .is_ok()
    };
    assert!(signature(1024));
    assert!(!signature(rand::random_range(1025..10_000)));
}

/// Lengths a parser would buffer or skip: an oversized key or signature,
/// and a signature or key of indeterminate or partial length.
#[test]
fn oversized_packets_are_refused_unread() {
    let (tag, cap) = pick(&[
        (2_u8, 256_u32 << 10),
        (5, 256 << 10),
        (6, 256 << 10),
        (13, 64 << 10),
        (1, 16 << 10),
        (3, 16 << 10),
    ]);
    let len = rand::random_range(cap + 1..=u32::MAX);
    let mut fixed = vec![0xc0 | tag, 0xff];
    fixed.extend_from_slice(&len.to_be_bytes());
    assert!(refused_early(&fixed), "{len}-octet tag {tag}");

    let tag = pick(&[2_u8, 5, 6, 13]);
    assert!(
        refused_early(&[0x80 | tag << 2 | 3]),
        "indeterminate tag {tag}"
    );
    assert!(
        refused_early(&[0xc0 | tag, 0xe0 | rand::random_range(9..31)]),
        "partial tag {tag}"
    );
}

/// The real SKESK after four decoys is not tried: each runs the sender's
/// S2K, which may be a 2 GiB Argon2.
#[test]
fn skesk_tries_are_capped() {
    let password = Password::from(format!("pw {:x}", rand::random::<u128>()).as_str());
    let message = |decoys: usize| {
        let mut builder = MessageBuilder::from_bytes("", random_bytes(64)).seipd_v2(
            TestRng,
            SymmetricKeyAlgorithm::AES128,
            AeadAlgorithm::Ocb,
            ChunkSize::default(),
        );
        for _ in 0..decoys {
            let decoy = Password::from(format!("pw {:x}", rand::random::<u128>()).as_str());
            builder
                .encrypt_with_password(TestRng, StringToKey::new_default(TestRng), &decoy)
                .expect("decoy");
        }
        builder
            .encrypt_with_password(TestRng, StringToKey::new_default(TestRng), &password)
            .expect("real");
        builder.to_vec(TestRng).expect("encrypts")
    };
    let opens = |bytes: &[u8]| {
        Message::from_bytes(bytes)
            .and_then(|m| m.decrypt_with_password(&password))
            .is_ok()
    };
    assert!(opens(&message(3)));
    assert!(!opens(&message(4)));
}

/// Injected SKESKs that open to wrong session keys, tried first: one for
/// the real passphrase, the rest for another. The data picks the real
/// key, replaying what the wrong ones read; streaming SEIPDv1 cannot tell
/// them apart.
#[test]
fn wrong_session_keys_are_told_apart() {
    let password = Password::from(format!("pw {:x}", rand::random::<u128>()).as_str());
    let other = Password::from(format!("pw {:x}", rand::random::<u128>()).as_str());
    let data = random_bytes(rand::random_range(0..200_000));
    let sym = pick(&[
        SymmetricKeyAlgorithm::AES128,
        SymmetricKeyAlgorithm::AES192,
        SymmetricKeyAlgorithm::AES256,
    ]);
    let s2k = || StringToKey::new_default(TestRng);
    let v2 = rand::random::<bool>();
    let builder = MessageBuilder::from_bytes("", data.clone());
    let real = if v2 {
        let chunk = pick(&[ChunkSize::C64B, ChunkSize::C1KiB, ChunkSize::C64KiB]);
        let mut b = builder.seipd_v2(TestRng, sym, AeadAlgorithm::Ocb, chunk);
        b.encrypt_with_password(TestRng, s2k(), &password)
            .expect("real");
        b.to_vec(TestRng)
    } else {
        let mut b = builder.seipd_v1(TestRng, sym);
        b.encrypt_with_password(s2k(), &password).expect("real");
        b.to_vec(TestRng)
    }
    .expect("encrypts");

    let mut bytes = Vec::new();
    for pw in [&password, &other, &other]
        .into_iter()
        .take(rand::random_range(2..=3))
    {
        let wrong = RawSessionKey::from(random_bytes(sym.key_size()));
        let decoy = if v2 {
            SymKeyEncryptedSessionKey::encrypt_v6(
                TestRng,
                pw,
                &wrong,
                s2k(),
                sym,
                AeadAlgorithm::Ocb,
            )
        } else {
            SymKeyEncryptedSessionKey::encrypt_v4(pw, &wrong, s2k(), sym)
        };
        decoy
            .expect("decoy")
            .to_writer_with_header(&mut bytes)
            .expect("writes");
    }
    bytes.extend_from_slice(&real);

    let open = |mode| {
        let ring = TheRing {
            message_password: vec![&other, &password],
            decrypt_options: DecryptionOptions::new().set_seipdv1_read_mode(mode),
            ..TheRing::default()
        };
        let (mut msg, result) =
            Message::from_bytes(bytes.as_slice())?.decrypt_the_ring(ring, false)?;
        Ok::<_, glomar_pgp::errors::Error>((msg.as_data_vec()?, result))
    };
    let (plain, result) = open(Seipdv1ReadMode::default()).expect("opens");
    assert_eq!(plain, data);
    assert_eq!(
        result.message_password,
        [InnerRingResult::InconsistentSessionKey, InnerRingResult::Ok]
    );
    assert_eq!(open(Seipdv1ReadMode::Streaming).is_ok(), v2);
}

/// Anonymous PKESKs match every key, so the real one after 32 decoys is
/// not tried; nor are the decoys tried more than 32 times.
#[test]
fn pkesk_tries_are_capped() {
    let (key, decoy) = (x25519_key(), x25519_key());
    let message = |decoys: usize| {
        let mut builder = MessageBuilder::from_bytes("", random_bytes(64))
            .seipd_v1(TestRng, SymmetricKeyAlgorithm::AES128);
        for _ in 0..decoys {
            builder
                .encrypt_to_key_anonymous(TestRng, &decoy.secret_subkeys[0].public_key())
                .expect("decoy");
        }
        builder
            .encrypt_to_key_anonymous(TestRng, &key.secret_subkeys[0].public_key())
            .expect("real");
        builder.to_vec(TestRng).expect("encrypts")
    };
    let opens = |bytes: &[u8]| {
        Message::from_bytes(bytes)
            .and_then(|m| m.decrypt(&Password::empty(), &key))
            .is_ok()
    };
    assert!(opens(&message(31)));
    assert!(!opens(&message(32)));
}

/// Random mutations of valid messages, signed, compressed with any codec
/// and maybe encrypted, never panic.
#[test]
fn mutations_never_panic() {
    let key = x25519_key();
    let encrypt_to = key.secret_subkeys[0].public_key();
    for _ in 0..64 {
        let data = random_bytes(rand::random_range(0..2048));
        let alg = pick(&CODECS);
        let sym = SymmetricKeyAlgorithm::AES128;
        let bytes = match rand::random_range(0..3) {
            0 => {
                let mut b = MessageBuilder::from_bytes("", data);
                b.sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha256)
                    .compression(alg);
                b.to_vec(TestRng)
            }
            1 => {
                let mut b = MessageBuilder::from_bytes("", data).seipd_v1(TestRng, sym);
                b.sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha256)
                    .compression(alg);
                b.encrypt_to_key(TestRng, &encrypt_to).expect("pkesk");
                b.to_vec(TestRng)
            }
            _ => {
                let mut b = MessageBuilder::from_bytes("", data).seipd_v2(
                    TestRng,
                    sym,
                    AeadAlgorithm::Ocb,
                    ChunkSize::default(),
                );
                b.sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha256)
                    .compression(alg);
                b.encrypt_to_key(TestRng, &encrypt_to).expect("pkesk");
                b.to_vec(TestRng)
            }
        }
        .expect("builds");
        for _ in 0..32 {
            let mut bytes = bytes.clone();
            match rand::random_range(0..4) {
                0 => bytes.truncate(rand::random_range(0..bytes.len())),
                1 => bytes.insert(rand::random_range(0..=bytes.len()), rand::random()),
                2 => drop(bytes.remove(rand::random_range(0..bytes.len()))),
                _ => {
                    for _ in 0..rand::random_range(1..8) {
                        let i = rand::random_range(0..bytes.len());
                        bytes[i] ^= 1 << rand::random_range(0..8);
                    }
                }
            }
            drop(open(&bytes, &key));
        }
    }
}

fn open(bytes: &[u8], key: &SignedSecretKey) -> Result<(), Box<dyn std::error::Error>> {
    let mut msg = Message::from_bytes(bytes)?;
    if msg.is_encrypted() {
        msg = msg.decrypt(&Password::empty(), key)?;
    }
    while msg.is_compressed() {
        msg = msg.decompress()?;
    }
    msg.as_data_vec()?;
    msg.verify(key.primary_key.public_key())?;
    Ok(())
}

#[test]
fn truncated_header_is_an_error() {
    let mut bytes = literal(&random_bytes(rand::random_range(0..256)));
    bytes.push(0xcb);
    let packets: Vec<_> = PacketParser::new(bytes.as_slice()).collect();
    assert_eq!(packets.len(), 2);
    assert!(packets[0].is_ok());
    assert!(packets[1].is_err());
}

#[test]
fn mpi_requires_the_exact_bit_count() {
    use glomar_pgp::types::Mpi;

    assert!(Mpi::try_from_reader(&[0, 0][..]).expect("zero").is_empty());
    assert!(Mpi::try_from_reader(&[0, 1, 1][..]).is_ok());
    for bytes in [&[0, 2, 1][..], &[0, 1, 3], &[0, 8, 0], &[0, 9, 0, 1]] {
        assert!(Mpi::try_from_reader(bytes).is_err());
    }
}

#[test]
fn v6_one_pass_fingerprint_must_match_the_verifying_key() {
    let key = generate(KeyType::Ed25519, KeyType::X25519, KeyVersion::V6);
    let mut builder = MessageBuilder::from_bytes("", random_bytes(64));
    builder.sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha256);
    let mut bytes = builder.to_vec(TestRng).expect("signed");
    let cert = key.to_public_key();
    let verifies = |input: &[u8]| {
        Message::from_bytes(input)
            .expect("message")
            .verify_read(&cert)
            .is_ok()
    };
    assert!(verifies(&bytes));
    let fingerprint = cert.fingerprint();
    let offset = bytes
        .windows(32)
        .position(|w| w == fingerprint.as_ref())
        .expect("OPS fingerprint");
    bytes[offset] ^= 1;
    assert!(!verifies(&bytes));
}

#[test]
fn secret_key_protection_rejects_weak_or_incompatible_s2ks() {
    use glomar_pgp::types::S2kParams;

    let mut key = x25519_key();
    for s2k in [
        StringToKey::Simple {
            hash_alg: HashAlgorithm::Sha256,
        },
        StringToKey::new_iterated(TestRng, HashAlgorithm::Sha1, 1),
        StringToKey::new_argon2(TestRng, 1, 1, 10),
    ] {
        let params = S2kParams::Cfb {
            sym_alg: SymmetricKeyAlgorithm::AES256,
            s2k,
            iv: random_bytes(16).into(),
        };
        assert!(
            key.primary_key
                .set_password_with_s2k(&Password::from("test"), params)
                .is_err()
        );
    }
}

#[test]
fn experimental_signature_fields_must_be_noncritical() {
    use glomar_pgp::crypto::public_key::PublicKeyAlgorithm;
    use glomar_pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};

    let hash = HashAlgorithm::Sha256;
    let mut config = SignatureConfig::v4(SignatureType::Binary, PublicKeyAlgorithm::Ed25519, hash);
    let field = SubpacketData::Experimental(100, random_bytes(8).into());
    config
        .hashed_subpackets
        .push(Subpacket::regular(field).expect("field"));
    let digest = |config: &SignatureConfig| {
        config.hash_signature_data(&mut hash.new_hasher().expect("SHA256"))
    };
    assert!(digest(&config).is_ok());
    config.hashed_subpackets[0].is_critical = true;
    assert!(digest(&config).is_err());
}

#[test]
fn v6_s2k_must_fill_its_declared_length() {
    use glomar_pgp::packet::PacketHeader;
    use glomar_pgp::types::Tag;

    // AES-128, GCM, salted SHA-256, 12-byte nonce.
    let mut body = vec![6, 25, 7, 3, 10, 1, 8];
    body.extend(random_bytes(8 + 12 + 16 + 16));
    let parses = |data: &[u8]| {
        let len = u32::try_from(data.len()).expect("small packet");
        let header = PacketHeader::new_fixed(Tag::SymKeyEncryptedSessionKey, len);
        SymKeyEncryptedSessionKey::try_from_reader(header, data).is_ok()
    };
    assert!(parses(&body));
    body.insert(15, 0);
    body[1] += 1;
    body[4] += 1;
    assert!(!parses(&body));
}
