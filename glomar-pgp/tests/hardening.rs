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

use std::io::{self, BufReader, Read};

use common::{TestRng, random_bytes};
use glomar_pgp::composed::{
    DecryptionOptions, EncryptionCaps, InnerRingResult, KeyType, Message, MessageBuilder,
    RawSessionKey, SecretKeyParamsBuilder, SignedSecretKey, SubkeyParamsBuilder, TheRing,
};
use glomar_pgp::crypto::aead::{self, AeadAlgorithm, ChunkSize};
use glomar_pgp::crypto::ecc_curve::ECCCurve;
use glomar_pgp::crypto::hash::HashAlgorithm;
use glomar_pgp::crypto::sym::SymmetricKeyAlgorithm;
use glomar_pgp::packet::{
    CompressedData, DataMode, PacketParser, PacketTrait, StreamDecryptor,
    SymEncryptedProtectedData, SymKeyEncryptedSessionKey,
};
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
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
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

#[test]
fn compressed_reader_commits_to_raw_reads() {
    let alg = CompressionAlgorithm::ZIP;
    let data = random_bytes(1024);
    let bytes = compressed(alg, &stream(alg, &data));
    let mut msg = Message::from_bytes(bytes.as_slice()).expect("parses");
    assert_eq!(msg.read(&mut []).expect("empty read"), 0);
    let mut plain = msg.decompress().expect("still unread");
    assert_eq!(plain.as_data_vec().expect("decompresses"), data);

    let msg = Message::from_bytes(bytes.as_slice()).expect("parses");
    let Message::Compressed { mut reader, .. } = msg else {
        panic!("expected compressed data");
    };
    reader.read_exact(&mut [0]).expect("reads the algorithm");
    assert!(reader.decompress().is_err());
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

/// A refused body is never read as packets of its own.
#[test]
fn refused_bodies_are_not_parsed() {
    let mut bytes = vec![0xc0 | 2, 0xff];
    bytes.extend_from_slice(&u32::MAX.to_be_bytes());
    bytes.extend(literal(&random_bytes(64)));

    let mut parser = PacketParser::new(bytes.as_slice());
    assert!(matches!(parser.next(), Some(Err(_))));
    assert!(parser.next().is_none());

    let mut parser = PacketParser::new(bytes.as_slice());
    assert!(matches!(parser.next_ref(), Some(Err(_))));
    assert!(parser.next_ref().is_none());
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
    assert!(PacketParser::new(&[][..]).next_owned().is_none());
    assert!(
        PacketParser::new(&[0xcb][..])
            .next_owned()
            .expect("header")
            .is_err()
    );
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

#[test]
fn cleartext_requires_signatures_and_bounds_unterminated_lines() {
    use glomar_pgp::armor::{DearmorOptions, Headers};
    use glomar_pgp::composed::CleartextSignedMessage;

    let empty = concat!(
        "-----BEGIN PGP SIGNED MESSAGE-----\n\ntext\n",
        "-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n",
    );
    assert!(CleartextSignedMessage::from_string(empty).is_err());
    assert!(CleartextSignedMessage::new_many("text", |_| Ok(Vec::new())).is_err());

    let input = [b'x'; 1024];
    let mut reader = input.as_slice();
    assert!(
        CleartextSignedMessage::from_armor_after_header(
            &mut reader,
            Headers::new(),
            DearmorOptions::new().set_limit(64)
        )
        .is_err()
    );
    assert_eq!(reader.len(), input.len() - 65);
}

#[test]
fn base64_tails_require_zero_pad_bits_and_complete_padding() {
    use glomar_pgp::base64::Base64Decoder;

    for (encoded, expected) in [("Zg", "f"), ("Zg==", "f"), ("Zm8", "fo"), ("Zm8=", "fo")] {
        let mut out = Vec::new();
        Base64Decoder::new(encoded.as_bytes())
            .read_to_end(&mut out)
            .expect("valid tail");
        assert_eq!(out, expected.as_bytes());
    }
    for encoded in ["Zg=", "Zh", "Zm9", "Zh==", "Zm9=", "Zm9v!"] {
        let mut reader = Base64Decoder::new(encoded.as_bytes());
        assert_eq!(reader.read(&mut []).expect("empty read"), 0);
        assert!(reader.read_to_end(&mut Vec::new()).is_err());
        assert_eq!(reader.into_inner_with_buffer().1, Vec::<u8>::new());
    }
}

#[test]
fn base64_streams_across_whitespace_and_reports_source_offsets() {
    use glomar_pgp::base64::{Base64Decoder, DecodeError};

    let mut data = Vec::new();
    let mut decoder = Base64Decoder::new((&b"Z m"[..]).chain(&b"9v\r\nYg== "[..]));
    decoder.read_to_end(&mut data).expect("split groups");
    assert_eq!(data, b"foob");

    let mut decoder = Base64Decoder::new((&b"Zm9v"[..]).chain(&b" Y!g"[..]));
    let err = decoder
        .read_to_end(&mut Vec::new())
        .expect_err("invalid byte");
    assert_eq!(
        err.get_ref().and_then(|e| e.downcast_ref::<DecodeError>()),
        Some(&DecodeError::InvalidByte(6, b'!'))
    );

    let mut decoder = Base64Decoder::new((&b"Zg=="[..]).chain(&b"Zg=="[..]));
    assert!(decoder.read_to_end(&mut Vec::new()).is_err());
}

#[test]
fn armor_roundtrips_across_batches_and_rejects_multiline_headers() {
    use glomar_pgp::armor::{self, BlockType, Dearmor, DearmorOptions, Headers};
    use glomar_pgp::packet::LiteralData;
    use glomar_pgp::ser::Serialize;

    let body = LiteralData::from_bytes("file", random_bytes(4096).into()).expect("literal");
    let typ = BlockType::MultiPartMessage(2, 0);
    let mut out = Vec::new();
    for (key, value) in [("Bad:Key", "x"), ("Comment", "x\n\nbody"), ("A\rB", "x")] {
        let headers = Headers::from([(key.to_owned(), vec![value.to_owned()])]);
        assert!(armor::write(&body, typ, &mut out, Some(&headers), false).is_err());
        assert_eq!(out, Vec::<u8>::new());
    }
    armor::write(&body, typ, &mut out, None, true).expect("armor");
    assert!(out.starts_with(b"-----BEGIN PGP MESSAGE, PART 2-----\n"));
    let mut reader = Dearmor::with_options(
        BufReader::with_capacity(3, out.as_slice()),
        DearmorOptions::new().enable_crc24_check(),
    );
    let mut decoded = Vec::new();
    reader.read_to_end(&mut decoded).expect("dearmor");
    assert_eq!(reader.typ, Some(typ));
    assert_eq!(decoded, body.to_bytes().expect("literal body"));
}

#[test]
fn zero_width_writer_refuses_input() {
    use glomar_pgp::line_writer::{LineBreak, LineWriter};
    use std::io::Write;

    let mut out = Vec::new();
    assert!(
        LineWriter::<_, 0>::new(&mut out, LineBreak::Lf)
            .write_all(b"x")
            .is_err()
    );
    assert_eq!(out, Vec::<u8>::new());
}

#[test]
fn partial_packets_end_at_and_around_chunk_boundaries() {
    // The literal header occupies six bytes of the first chunk.
    for len in [505, 506, 507, 1018] {
        let data = random_bytes(len);
        let mut builder = MessageBuilder::from_reader("", data.as_slice());
        builder.partial_chunk_size(512).expect("valid size");
        let bytes = builder.to_vec(TestRng).expect("frame");
        assert_eq!(read_all(&bytes).expect("read"), data);
    }

    let mut builder = MessageBuilder::from_reader("", &b"short"[..]);
    assert!(builder.partial_chunk_size(1 << 31).is_err());
    builder.partial_chunk_size(1 << 30).expect("maximum size");
    let bytes = builder.to_vec(TestRng).expect("short stream");
    assert_eq!(read_all(&bytes).expect("read"), b"short");
}

/// Reads until an error: what came before it, and whether reading on
/// fails too.
fn read_past_error(mut reader: impl Read) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    reader.read_to_end(&mut out).expect_err("must fail");
    (out, reader.read(&mut [0; 64]).is_err())
}

#[test]
fn failed_decryption_releases_nothing_more() {
    let alg = SymmetricKeyAlgorithm::AES128;
    let (key, data) = (random_bytes(16), random_bytes(200_000));
    let body = alg
        .encrypt_protected(TestRng, &key, &data)
        .expect("encrypts");
    let mut tampered = body.clone();
    *tampered.last_mut().expect("not empty") ^= 1;
    let v1 = |max_message_size: Option<usize>, body: &[u8]| {
        let mode = max_message_size.map_or(Seipdv1ReadMode::Streaming, |max_message_size| {
            Seipdv1ReadMode::CheckFirst { max_message_size }
        });
        let reader = alg.stream_decryptor_protected(mode, &key, body);
        read_past_error(reader.expect("starts"))
    };
    for (limit, body) in [
        (data.len() - 1, body.as_slice()),
        (data.len(), &tampered),
        (data.len(), &body[..body.len() - 1]),
        (data.len(), &body[..7]),
    ] {
        assert_eq!(v1(Some(limit), body), (Vec::new(), true));
        if limit == data.len() {
            assert!(v1(None, body).1);
        }
    }

    let (aead, chunk) = (AeadAlgorithm::Gcm, ChunkSize::C4KiB);
    let salt = rand::random();
    let mut body = Vec::new();
    SymEncryptedProtectedData::encrypt_seipdv2_stream(alg, aead, chunk, &key, salt, &data[..])
        .expect("starts")
        .read_to_end(&mut body)
        .expect("encrypts");
    let v2 = |body: &[u8]| {
        let reader = StreamDecryptor::v2(alg, aead, chunk, &salt, &key, body);
        read_past_error(reader.expect("starts"))
    };
    let bad = rand::random_range(0..body.len());
    body[bad] ^= 1;
    let (out, failed) = v2(&body);
    assert!(failed && data.starts_with(&out) && out.len() <= bad);
    body[bad] ^= 1;
    body.truncate(rand::random_range(0..body.len()));
    let (out, failed) = v2(&body);
    assert!(failed && data.starts_with(&out));
}

/// Hands out `data` a few octets at a time, interrupted in between.
#[derive(Debug)]
struct Interrupted<'a> {
    data: &'a [u8],
    ready: bool,
}

impl Read for Interrupted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.ready = !self.ready;
        if self.ready {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(rand::random_range(1..100));
        self.data.read(&mut buf[..n])
    }
}

#[test]
fn interrupted_signed_message() {
    let key = x25519_key();
    let data = b"hello\r\nworld\n".repeat(1500);
    let mut builder = MessageBuilder::from_reader("", data.as_slice());
    builder
        .sign_text()
        .sign(&key.primary_key, Password::empty(), HashAlgorithm::Sha512);
    let bytes = builder.to_vec(TestRng).expect("signs");
    let input = Interrupted {
        data: &bytes,
        ready: false,
    };
    let (mut msg, _) = Message::from_reader(BufReader::new(input)).expect("parses");
    let out = msg.as_data_vec_with_limit(data.len()).expect("reads");
    assert_eq!(out, data);
    msg.verify(key.primary_key.public_key()).expect("verifies");
}

#[test]
fn interrupted_sources_lose_nothing() {
    let (alg, aead) = (SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb);
    let key = random_bytes(32);
    for chunk in [ChunkSize::C64B, ChunkSize::C16KiB] {
        let size = usize::try_from(chunk.as_byte_size()).expect("fits");
        for len in [0, 1, size, size * 2 + 1] {
            let (data, salt) = (random_bytes(len), rand::random());
            let source = Interrupted {
                data: &data,
                ready: false,
            };
            let mut body = Vec::new();
            SymEncryptedProtectedData::encrypt_seipdv2_stream(alg, aead, chunk, &key, salt, source)
                .expect("starts")
                .read_to_end(&mut body)
                .expect("encrypts");
            let mut reader =
                aead::StreamDecryptor::new_rfc9580(alg, aead, chunk, &salt, &key, body.as_slice())
                    .expect("starts");
            let mut head = vec![0; len.min(10)];
            reader.read_exact(&mut head).expect("decrypts");
            reader.decrypt_last().expect("authentic");
            reader.read_to_end(&mut head).expect("decrypted");
            assert_eq!(head, data);
        }
    }

    let data = random_bytes(5000);
    let body = alg
        .encrypt_protected(TestRng, &key, &data)
        .expect("encrypts");
    let source = BufReader::new(Interrupted {
        data: &body,
        ready: false,
    });
    let mut out = Vec::new();
    alg.stream_decryptor_protected(Seipdv1ReadMode::Streaming, &key, source)
        .expect("starts")
        .read_to_end(&mut out)
        .expect("decrypts");
    assert_eq!(out, data);
}

#[test]
fn utf8_is_checked_across_reads() {
    let text: String = (0..3000)
        .map(|_| pick(&["a", "é", "€", "😀", "\r", "\r\n"]))
        .collect();
    let build = |data: &[u8]| {
        let source = Interrupted { data, ready: false };
        let mut builder = MessageBuilder::from_reader("", source);
        builder.data_mode(DataMode::Utf8).expect("supported");
        builder.partial_chunk_size(512).expect("valid");
        builder.to_vec(TestRng)
    };
    let message = build(text.as_bytes()).expect("valid text");
    assert_eq!(read_all(&message).expect("reads"), text.as_bytes());
    let at = rand::random_range(0..=text.chars().count());
    let (head, tail): (String, String) = (
        text.chars().take(at).collect(),
        text.chars().skip(at).collect(),
    );
    for bad in [&b"a\n"[..], b"\xff", b"\xe2\x82"] {
        let data = [head.as_bytes(), bad, b"a", tail.as_bytes()].concat();
        assert!(build(&data).is_err(), "{bad:?}");
    }
    assert!(build(&[text.as_bytes(), b"\xe2\x82"].concat()).is_err());
}

/// RFC 9580 §5.1 and §5.3 and §4.3: session key packets of unknown versions,
/// algorithms or modes, and marker, padding and private packets, do not hide
/// the one that opens the message.
#[test]
fn unusable_session_key_packets_are_skipped() {
    let key = x25519_key();
    let data = random_bytes(rand::random_range(1..500));
    let mut builder = MessageBuilder::from_bytes("", data.clone())
        .seipd_v1(TestRng, SymmetricKeyAlgorithm::AES256);
    builder
        .encrypt_to_key(TestRng, &key.secret_subkeys[0].public_key())
        .expect("encrypts");
    let message = builder.to_vec(TestRng).expect("builds");
    let eax_skesk = [&[5, 9, 1, 0, 8][..], &random_bytes(64)].concat();
    let unusable = [
        packet(3, &eax_skesk),
        packet(3, &[9; 40]),
        packet(1, &[9; 40]),
        packet(10, b"PGP"),
        packet(21, &random_bytes(30)),
        packet(60, &random_bytes(30)),
    ];
    for extra in &unusable {
        for before in [true, false] {
            // The PKESK is the first packet: a two-octet header at most.
            let first = PacketParser::new(&message[..])
                .next()
                .expect("PKESK")
                .expect("parses");
            let end = usize::try_from(
                first
                    .packet_header()
                    .packet_length()
                    .maybe_len()
                    .expect("fixed"),
            )
            .expect("fits")
                + 2;
            let (esk, rest) = message.split_at(end);
            let forged = if before {
                [extra, esk, rest].concat()
            } else {
                [esk, extra, rest].concat()
            };
            let mut msg = Message::from_bytes(&forged[..])
                .and_then(|msg| msg.decrypt(&Password::empty(), &key))
                .unwrap_or_else(|e| panic!("tag {}, first: {before}: {e}", extra[0] & 0x3f));
            assert_eq!(msg.as_data_vec().expect("reads"), data);
        }
    }
}

/// The iterated S2K hashes the salt and passphrase repeated to its count,
/// the last time in part (RFC 9580 §3.7.1.3), for keys longer than a digest
/// behind a zero octet.
#[test]
fn iterated_s2k_hashes_exactly_its_count() {
    for _ in 0..64 {
        let hash_alg = pick(&[HashAlgorithm::Sha256, HashAlgorithm::Sha512]);
        let count = rand::random_range(0..=96u8);
        let passphrase = random_bytes(pick(&[0, 1, 11, 100, 1500, 9000, 20000]));
        let s2k = StringToKey::new_iterated(TestRng, hash_alg, count);
        let StringToKey::IteratedAndSalted { salt, .. } = &s2k else {
            panic!("iterated");
        };
        let unit = [&salt[..], &passphrase].concat();
        let octets = (16 + usize::from(count & 15)) << ((count >> 4) + 6);
        let mut input: Vec<u8> = unit
            .iter()
            .copied()
            .cycle()
            .take(octets.max(unit.len()))
            .collect();
        let mut expected = hash_alg.digest(&input).expect("hashes");
        input.insert(0, 0);
        expected.extend(hash_alg.digest(&input).expect("hashes"));
        let size = pick(&[16, 24, 32]);
        for size in [size, size + 32] {
            let key = s2k.derive_key(&passphrase, size).expect("derives");
            assert_eq!(
                key.as_ref(),
                &expected[..size],
                "{hash_alg} {count} {}",
                passphrase.len()
            );
        }
    }
}

/// Padding hides the length inside the encryption, and is ignored.
#[test]
fn padding_is_encrypted_and_ignored() {
    let key = x25519_key();
    let data = random_bytes(rand::random_range(0..500));
    let sealed = |padding| {
        let mut builder = MessageBuilder::from_bytes("", data.clone()).seipd_v2(
            TestRng,
            SymmetricKeyAlgorithm::AES256,
            AeadAlgorithm::Ocb,
            ChunkSize::C4KiB,
        );
        builder.padding(padding);
        builder
            .encrypt_to_key(TestRng, &key.secret_subkeys[0].public_key())
            .expect("encrypts");
        builder.to_vec(TestRng).expect("builds")
    };
    let padding = rand::random_range(1..20_000);
    let (short, long) = (sealed(0), sealed(padding));
    assert!(long.len() >= short.len() + padding);
    for sealed in [short, long] {
        let msg = Message::from_bytes(&sealed[..]).expect("parses");
        let mut msg = msg.decrypt(&Password::empty(), &key).expect("decrypts");
        assert_eq!(msg.as_data_vec().expect("reads"), data);
    }
}
