//! In-memory TLS 1.3, TLS 1.2 and QUIC handshakes. Most certificates are
//! minted and signed by `rcgen` on AWS-LC, so chain verification is checked
//! against an independent signer, and rustls's own AWS-LC provider is the
//! peer in the interop tests.
#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use std::error::Error;
use std::io::{Read as _, Write as _};
use std::ops::DerefMut;
use std::sync::Arc;

use glomar::rand::SystemRandom;
use glomar::signature::{self, EcdsaKeyPair, Ed448KeyPair, GostKeyPair, PqdsaKeyPair};
use glomar_rustls::kx_group;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ECDSA_P521_SHA512, PKCS_ED25519,
    PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87, PKCS_RSA_SHA256, SignatureAlgorithm,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier as _;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::quic::{self, KeyChange};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{
    CertificateError, CipherSuite, ClientConfig, ClientConnection, ConnectionCommon, HandshakeKind,
    RootCertStore, ServerConfig, ServerConnection, Side, SignatureScheme, SupportedCipherSuite,
    SupportedProtocolVersion,
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

/// A trusted root, the server's certificate and its key.
type Identity = (
    CertificateDer<'static>,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
);

#[test]
fn every_suite_and_group_round_trips() -> Result {
    let identities = Identities::new()?;
    for &suite in glomar_rustls::ALL_CIPHER_SUITES {
        let (root, leaf, key) = identities.for_suite(suite);
        for &group in glomar_rustls::ALL_KX_GROUPS {
            let kx_matches = match suite {
                SupportedCipherSuite::Tls12(tls12) => {
                    tls12.kx == group.name().key_exchange_algorithm()
                }
                SupportedCipherSuite::Tls13(_) => true,
            };
            if !kx_matches || !group.usable_for_version(suite.version().version) {
                continue;
            }
            // Each takes seconds unoptimized, so one suite per version.
            let large_ffdhe = group.ffdhe_group().is_some_and(|g| g.p.len() > 256);
            let first = matches!(
                suite.suite(),
                CipherSuite::TLS13_AES_128_GCM_SHA256
                    | CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
            );
            if large_ffdhe && !first {
                continue;
            }
            let provider = Arc::new(CryptoProvider {
                cipher_suites: vec![suite],
                kx_groups: vec![group],
                ..all()
            });
            let (mut client, mut server) = connect(
                &provider,
                &provider,
                (root.clone(), leaf.clone(), key.clone_key()),
            )?;
            assert_eq!(client.negotiated_cipher_suite(), Some(suite));
            assert_eq!(negotiated_group(&server), Some(group.name()));
            round_trip(&mut client, &mut server)?;
            round_trip(&mut server, &mut client)?;
            if let SupportedCipherSuite::Tls13(_) = suite {
                // Both sides rederive their keys (RFC 8446 section 4.6.3).
                client.refresh_traffic_keys()?;
                round_trip(&mut client, &mut server)?;
                round_trip(&mut server, &mut client)?;
            }
        }
    }
    Ok(())
}

#[test]
fn every_signature_scheme_round_trips() -> Result {
    let provider = Arc::new(all());
    let mut identities = Vec::new();
    for alg in [
        &PKCS_ECDSA_P256_SHA256,
        &PKCS_ECDSA_P384_SHA384,
        &PKCS_ECDSA_P521_SHA512,
        &PKCS_ED25519,
        &PKCS_RSA_SHA256,
        &PKCS_ML_DSA_44,
        &PKCS_ML_DSA_65,
        &PKCS_ML_DSA_87,
    ] {
        identities.push(rcgen_chain(alg)?);
    }
    // rcgen has no Ed448, SLH-DSA, Brainpool or GOST, so these sign themselves.
    let rng = SystemRandom::new();
    identities.push(self_signed(
        Ed448KeyPair::generate_pkcs8(&rng)?.as_ref(),
        None,
    )?);
    // The smallest SLH-DSA flight; every set is in `every_slh_dsa_certificate_verifies`.
    identities.push(self_signed(
        PqdsaKeyPair::generate(&signature::SLH_DSA_SHA2_128F_SIGNING)?
            .to_pkcs8v1()?
            .as_ref(),
        None,
    )?);
    // ecdsa-with-SHA256, -SHA384, -SHA512: 1.2.840.10045.4.3.{2,3,4}.
    for (alg, hash) in [
        (&signature::ECDSA_BRAINPOOLP256R1_SHA256_ASN1_SIGNING, 2),
        (&signature::ECDSA_BRAINPOOLP384R1_SHA384_ASN1_SIGNING, 3),
        (&signature::ECDSA_BRAINPOOLP512R1_SHA512_ASN1_SIGNING, 4),
    ] {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng)?;
        let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, hash];
        identities.push(self_signed(pkcs8.as_ref(), Some(&oid))?);
    }
    for (alg, hash) in [
        (&signature::GOST_GC256A, 2),
        (&signature::GOST_GC256B, 2),
        (&signature::GOST_GC256C, 2),
        (&signature::GOST_GC256D, 2),
        (&signature::GOST_GC512A, 3),
        (&signature::GOST_GC512B, 3),
        (&signature::GOST_GC512C, 3),
    ] {
        let pkcs8 = GostKeyPair::generate(alg)?.to_pkcs8()?;
        let oid = [GOST_WITH_STREEBOG, &[hash]].concat();
        identities.push(self_signed(pkcs8.as_ref(), Some(&oid))?);
    }

    for identity in identities {
        let (mut client, mut server) = connect(&provider, &provider, identity)?;
        round_trip(&mut client, &mut server)?;
    }
    Ok(())
}

/// Every SLH-DSA parameter set, signed through the provider and checked by
/// its certificate verifier. Not by handshake: rustls buffers at most 64 KiB
/// of a flight, and the 192f and 256f certificate and `CertificateVerify`
/// together exceed that.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "the small-signature sets take minutes to sign unoptimized"
)]
fn every_slh_dsa_certificate_verifies() -> Result {
    let provider = Arc::new(all());
    for alg in [
        &signature::SLH_DSA_SHA2_128S_SIGNING,
        &signature::SLH_DSA_SHA2_128F_SIGNING,
        &signature::SLH_DSA_SHA2_192S_SIGNING,
        &signature::SLH_DSA_SHA2_192F_SIGNING,
        &signature::SLH_DSA_SHA2_256S_SIGNING,
        &signature::SLH_DSA_SHA2_256F_SIGNING,
        &signature::SLH_DSA_SHAKE_128S_SIGNING,
        &signature::SLH_DSA_SHAKE_128F_SIGNING,
        &signature::SLH_DSA_SHAKE_192S_SIGNING,
        &signature::SLH_DSA_SHAKE_192F_SIGNING,
        &signature::SLH_DSA_SHAKE_256S_SIGNING,
        &signature::SLH_DSA_SHAKE_256F_SIGNING,
    ] {
        let (root, leaf, _) =
            self_signed(PqdsaKeyPair::generate(alg)?.to_pkcs8v1()?.as_ref(), None)?;
        let mut roots = RootCertStore::empty();
        roots.add(root)?;
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()?
            .verify_server_cert(&leaf, &[], &"localhost".try_into()?, &[], UnixTime::now())?;
    }
    Ok(())
}

#[test]
fn interoperates_with_aws_lc_rs() -> Result {
    // The DHE suites would need an FFDHE group, which AWS-LC's provider lacks.
    let ours = CryptoProvider {
        cipher_suites: glomar_rustls::DEFAULT_CIPHER_SUITES.to_vec(),
        ..all()
    };
    let theirs = CryptoProvider {
        kx_groups: aws_lc_rs::ALL_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    for alg in [&PKCS_ECDSA_P256_SHA256, &PKCS_ML_DSA_65] {
        let (root, leaf, key) = rcgen_chain(alg)?;
        for &group in aws_lc_rs::ALL_KX_GROUPS {
            let only = |provider: &CryptoProvider| -> Result<Arc<CryptoProvider>> {
                let kx_groups = provider
                    .kx_groups
                    .iter()
                    .copied()
                    .filter(|ours| ours.name() == group.name())
                    .collect::<Vec<_>>();
                if kx_groups.is_empty() {
                    return Err(format!("{:?} missing", group.name()).into());
                }
                Ok(Arc::new(CryptoProvider {
                    kx_groups,
                    ..provider.clone()
                }))
            };
            for (client, server) in [
                (only(&ours)?, only(&theirs)?),
                (only(&theirs)?, only(&ours)?),
            ] {
                let (mut client, mut server) = connect(
                    &client,
                    &server,
                    (root.clone(), leaf.clone(), key.clone_key()),
                )?;
                assert_eq!(negotiated_group(&server), Some(group.name()));
                round_trip(&mut client, &mut server)?;
                round_trip(&mut server, &mut client)?;
            }
        }

        // Our hybrid's X25519 half answers a server that wants only X25519.
        let server = Arc::new(CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519],
            ..theirs.clone()
        });
        let client = Arc::new(CryptoProvider {
            kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
            ..ours.clone()
        });
        let (mut client, mut server) = connect(&client, &server, (root, leaf, key))?;
        assert_eq!(negotiated_group(&server), Some(kx_group::X25519.name()));
        round_trip(&mut client, &mut server)?;
    }
    Ok(())
}

/// Every TLS 1.2 suite both providers have; AWS-LC's has no CCM.
#[test]
fn interoperates_with_aws_lc_rs_over_tls12() -> Result {
    let identities = Identities::new()?;
    let tls12 = aws_lc_rs::ALL_CIPHER_SUITES
        .iter()
        .filter(|suite| suite.version() == &rustls::version::TLS12);
    for &suite in tls12 {
        let ours = glomar_rustls::ALL_CIPHER_SUITES
            .iter()
            .copied()
            .find(|ours| ours.suite() == suite.suite())
            .ok_or_else(|| format!("{:?} missing", suite.suite()))?;
        let ours = Arc::new(CryptoProvider {
            cipher_suites: vec![ours],
            ..all()
        });
        let theirs = Arc::new(CryptoProvider {
            cipher_suites: vec![suite],
            ..aws_lc_rs::default_provider()
        });
        let (root, leaf, key) = identities.for_suite(suite);
        for (client, server) in [(&ours, &theirs), (&theirs, &ours)] {
            let (mut client, mut server) = connect(
                client,
                server,
                (root.clone(), leaf.clone(), key.clone_key()),
            )?;
            assert_eq!(
                client.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_2)
            );
            round_trip(&mut client, &mut server)?;
            round_trip(&mut server, &mut client)?;
        }
    }
    Ok(())
}

#[test]
fn resumes_from_tickets() -> Result {
    let provider = Arc::new(glomar_rustls::default_provider());
    let (root, leaf, key) = rcgen_chain(&PKCS_ECDSA_P256_SHA256)?;
    for &version in rustls::ALL_VERSIONS {
        let (client, mut server) = configs(
            &provider,
            &provider,
            (root.clone(), leaf.clone(), key.clone_key()),
            &[version],
        )?;
        server.ticketer = Arc::new(glomar_rustls::Ticketer::new()?);
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let (client, server) = (Arc::new(client), Arc::new(server));

        let (mut first, mut server_side) = handshake(&client, &server)?;
        // Delivers TLS 1.3's post-handshake tickets.
        round_trip(&mut server_side, &mut first)?;
        let (second, _) = handshake(&client, &server)?;
        assert_eq!(second.handshake_kind(), Some(HandshakeKind::Resumed));
    }
    Ok(())
}

/// Each QUIC suite, with AWS-LC's provider as the peer where it has the
/// suite: packets in every key space, sealed by one side and opened by the
/// other.
#[test]
fn quic_interoperates_with_aws_lc_rs() -> Result {
    let (root, leaf, key) = rcgen_chain(&PKCS_ECDSA_P256_SHA256)?;
    let quic_suites = glomar_rustls::ALL_CIPHER_SUITES
        .iter()
        .copied()
        .filter(|suite| suite.tls13().is_some_and(|suite| suite.quic.is_some()));
    // rustls needs AES-128-GCM for Initial packets (RFC 9001 §5.2);
    // `suite` stays first so it's negotiated.
    let with_initial = |all: &[SupportedCipherSuite], suite: SupportedCipherSuite| {
        let initial = CipherSuite::TLS13_AES_128_GCM_SHA256;
        let fallback = all
            .iter()
            .copied()
            .filter(|s| s.suite() == initial && suite.suite() != initial);
        std::iter::once(suite).chain(fallback).collect()
    };
    for suite in quic_suites {
        let ours = Arc::new(CryptoProvider {
            cipher_suites: with_initial(glomar_rustls::ALL_CIPHER_SUITES, suite),
            ..all()
        });
        // AWS-LC has no CCM; there, both sides are ours.
        let theirs = aws_lc_rs::ALL_CIPHER_SUITES
            .iter()
            .find(|theirs| theirs.suite() == suite.suite())
            .map_or_else(
                || Arc::clone(&ours),
                |&theirs| {
                    Arc::new(CryptoProvider {
                        cipher_suites: with_initial(aws_lc_rs::ALL_CIPHER_SUITES, theirs),
                        ..aws_lc_rs::default_provider()
                    })
                },
            );
        for (client, server) in [(&ours, &theirs), (&theirs, &ours)] {
            let (mut client, mut server) = configs(
                client,
                server,
                (root.clone(), leaf.clone(), key.clone_key()),
                &[&rustls::version::TLS13],
            )?;
            client.alpn_protocols = vec![b"glomar".to_vec()];
            server.alpn_protocols = vec![b"glomar".to_vec()];

            let connection_id = random_bytes(8..21);
            let initial = |config: &CryptoProvider, side| -> Result<quic::Keys> {
                let suite = config
                    .cipher_suites
                    .iter()
                    .find_map(SupportedCipherSuite::tls13)
                    .ok_or("no TLS 1.3 suite")?;
                let algorithm = suite.quic.ok_or("no QUIC")?;
                Ok(quic::Keys::initial(
                    quic::Version::V1,
                    suite,
                    algorithm,
                    &connection_id,
                    side,
                ))
            };
            quic_keys(
                &initial(client.crypto_provider(), Side::Client)?,
                &initial(server.crypto_provider(), Side::Server)?,
            )?;

            let mut client = quic::Connection::Client(quic::ClientConnection::new(
                Arc::new(client),
                quic::Version::V1,
                "localhost".try_into()?,
                b"client parameters".to_vec(),
            )?);
            let mut server = quic::Connection::Server(quic::ServerConnection::new(
                Arc::new(server),
                quic::Version::V1,
                b"server parameters".to_vec(),
            )?);
            let (mut client_keys, mut server_keys) = (Vec::new(), Vec::new());
            while client.is_handshaking() || server.is_handshaking() {
                let sent = quic_transfer(&mut client, &mut server, &mut client_keys)?;
                if !(quic_transfer(&mut server, &mut client, &mut server_keys)? || sent) {
                    return Err("handshake stalled".into());
                }
            }
            assert_eq!(
                server.quic_transport_parameters(),
                Some(&b"client parameters"[..])
            );
            assert_eq!(
                server.negotiated_cipher_suite().map(|s| s.suite()),
                Some(suite.suite())
            );

            quic_key_changes(client_keys, server_keys)?;
        }
    }
    Ok(())
}

#[test]
fn rejects_chain_signed_by_another_key() -> Result {
    // Same subject name as the trusted root, so webpki reaches the signature check.
    let (trusted, ..) = rcgen_chain(&PKCS_ECDSA_P256_SHA256)?;
    let (_, leaf, key) = rcgen_chain(&PKCS_ECDSA_P256_SHA256)?;

    let provider = Arc::new(all());
    let err = connect(&provider, &provider, (trusted, leaf, key))
        .err()
        .ok_or("handshake succeeded")?;
    assert_eq!(
        err.downcast_ref::<rustls::Error>(),
        Some(&rustls::Error::InvalidCertificate(
            CertificateError::BadSignature
        ))
    );
    Ok(())
}

/// RFC 9963: a TLS 1.3 client whose RSA key signs only PKCS #1 v1.5
/// authenticates to a server verifying with `CLIENT_AUTH_SIG_ALGS`, which
/// offers the legacy schemes, and to no other.
#[test]
fn legacy_rsa_client_certificates() -> Result {
    let (root, leaf, key) = rcgen_chain(&PKCS_RSA_SHA256)?;
    let mut roots = RootCertStore::empty();
    roots.add(root)?;
    let roots = Arc::new(roots);
    let client_key = Arc::new(LegacyRsa(Arc::new(signature::RsaKeyPair::from_pkcs8(
        key.secret_der(),
    )?)));
    let client = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(all()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(Arc::clone(&roots))
            .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
                vec![leaf.clone()],
                client_key,
            )))),
    );

    for (algs, accepted) in [
        (glomar_rustls::CLIENT_AUTH_SIG_ALGS, true),
        (glomar_rustls::SUPPORTED_SIG_ALGS, false),
    ] {
        let provider = Arc::new(CryptoProvider {
            signature_verification_algorithms: algs,
            ..all()
        });
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
                .build()?;
        let server = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![leaf.clone()], key.clone_key())?;
        let result = handshake(&client, &Arc::new(server));
        assert_eq!(result.is_ok(), accepted, "{:?}", result.err());
    }
    Ok(())
}

/// An RSA key that signs only `rsa_pkcs1_sha256_legacy`.
#[derive(Debug)]
struct LegacyRsa(Arc<signature::RsaKeyPair>);

const RSA_PKCS1_SHA256_LEGACY: SignatureScheme = SignatureScheme::Unknown(0x0420);

impl SigningKey for LegacyRsa {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&RSA_PKCS1_SHA256_LEGACY)
            .then(|| -> Box<dyn Signer> { Box::new(Self(Arc::clone(&self.0))) })
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::RSA
    }
}

impl Signer for LegacyRsa {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        let mut sig = vec![0; self.0.public_modulus_len()];
        self.0
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message,
                &mut sig,
            )
            .map_err(|_| rustls::Error::General("RSA signing failed".into()))?;
        Ok(sig)
    }

    fn scheme(&self) -> SignatureScheme {
        RSA_PKCS1_SHA256_LEGACY
    }
}

/// Every suite, group and signature algorithm.
fn all() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: glomar_rustls::ALL_CIPHER_SUITES.to_vec(),
        kx_groups: glomar_rustls::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: glomar_rustls::SUPPORTED_SIG_ALGS,
        ..glomar_rustls::default_provider()
    }
}

/// An ECDSA and an RSA identity, for TLS 1.2 suites that fix the server's key type.
struct Identities {
    ecdsa: Identity,
    rsa: Identity,
}

impl Identities {
    fn new() -> Result<Self> {
        Ok(Self {
            ecdsa: rcgen_chain(&PKCS_ECDSA_P256_SHA256)?,
            rsa: rcgen_chain(&PKCS_RSA_SHA256)?,
        })
    }

    fn for_suite(&self, suite: SupportedCipherSuite) -> &Identity {
        if suite.usable_for_signature_algorithm(rustls::SignatureAlgorithm::ECDSA) {
            &self.ecdsa
        } else {
            &self.rsa
        }
    }
}

/// A CA and a leaf for "localhost" it signed, both keyed for `alg`.
fn rcgen_chain(alg: &'static SignatureAlgorithm) -> Result<Identity> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "glomar test CA");
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate_for(alg)?)?;

    let key = KeyPair::generate_for(alg)?;
    let leaf = CertificateParams::new(vec!["localhost".to_owned()])?.signed_by(&key, &ca)?;
    Ok((
        ca.der().clone(),
        leaf.der().clone(),
        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    ))
}

/// 1.2.643.7.1.1.3, whose arcs 2 and 3 are GOST R 34.10-2012 with
/// Streebog-256 and -512.
const GOST_WITH_STREEBOG: &[u8] = &[0x2a, 0x85, 0x03, 0x07, 0x01, 0x01, 0x03];

/// A self-signed certificate for "localhost", its own root. Signed through
/// the provider, with the signature algorithm `sig_oid`, or else the key's
/// algorithm identifier, as `EdDSA` and SLH-DSA have one for both.
fn self_signed(pkcs8: &[u8], sig_oid: Option<&[u8]>) -> Result<Identity> {
    let key = PrivateKeyDer::Pkcs8(pkcs8.to_vec().into());
    let signing_key = all().key_provider.load_private_key(key.clone_key())?;
    let spki = signing_key.public_key().ok_or("no public key")?;
    let alg = match sig_oid {
        Some(oid) => der(0x30, &der(0x06, oid)),
        // The keys here have short SPKIs: `30 len (30 len' oid) ...`.
        None => spki
            .get(3)
            .and_then(|&len| usize::from(len).checked_add(4))
            .and_then(|end| spki.get(2..end))
            .ok_or("long SPKI")?
            .to_vec(),
    };

    let name = der(
        0x30,
        &der(
            0x31,
            &der(
                0x30,
                &[der(0x06, &[0x55, 0x04, 0x03]), der(0x0c, b"glomar test")].concat(),
            ),
        ),
    );
    let validity = [der(0x17, b"250101000000Z"), der(0x18, b"99991231235959Z")].concat();
    let subject_alt_name = [
        der(0x06, &[0x55, 0x1d, 0x11]),
        der(0x04, &der(0x30, &der(0x82, b"localhost"))),
    ]
    .concat();
    let tbs = der(
        0x30,
        &[
            der(0xa0, &der(0x02, &[2])),
            der(0x02, &[rand::random_range(1..0x80)]),
            alg.clone(),
            name.clone(),
            der(0x30, &validity),
            name,
            spki.to_vec(),
            der(0xa3, &der(0x30, &der(0x30, &subject_alt_name))),
        ]
        .concat(),
    );

    let schemes = glomar_rustls::SUPPORTED_SIG_ALGS.supported_schemes();
    let mut signature = signing_key
        .choose_scheme(&schemes)
        .ok_or("no scheme")?
        .sign(&tbs)?;
    // TLS 1.3 has GOST signatures in the other byte order (RFC 9367 section 5.3).
    if sig_oid.is_some_and(|oid| oid.starts_with(GOST_WITH_STREEBOG)) {
        signature.reverse();
    }
    let cert = CertificateDer::from(der(
        0x30,
        &[tbs, alg, der(0x03, &[&[0], &signature[..]].concat())].concat(),
    ));
    Ok((cert.clone(), cert, key))
}

/// A DER element, with a definite length.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = if let Ok(short @ ..0x80) = u8::try_from(content.len()) {
        vec![short]
    } else {
        let bytes: Vec<u8> = content
            .len()
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        let count = u8::try_from(bytes.len()).unwrap_or_default();
        [vec![0x80 | count], bytes].concat()
    };
    [&[tag][..], &len, content].concat()
}

fn connect(
    client: &Arc<CryptoProvider>,
    server: &Arc<CryptoProvider>,
    identity: Identity,
) -> Result<(ClientConnection, ServerConnection)> {
    let (client, server) = configs(client, server, identity, rustls::ALL_VERSIONS)?;
    handshake(&Arc::new(client), &Arc::new(server))
}

fn configs(
    client: &Arc<CryptoProvider>,
    server: &Arc<CryptoProvider>,
    (root, leaf, key): Identity,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<(ClientConfig, ServerConfig)> {
    let mut roots = RootCertStore::empty();
    roots.add(root)?;
    let client = ClientConfig::builder_with_provider(Arc::clone(client))
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(Arc::clone(server))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key)?;
    Ok((client, server))
}

fn handshake(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
) -> Result<(ClientConnection, ServerConnection)> {
    let mut client = ClientConnection::new(Arc::clone(client), "localhost".try_into()?)?;
    let mut server = ServerConnection::new(Arc::clone(server))?;
    while client.is_handshaking() || server.is_handshaking() {
        let sent = transfer(&mut client, &mut server)?;
        if !(transfer(&mut server, &mut client)? || sent) {
            return Err("handshake stalled".into());
        }
    }
    Ok((client, server))
}

fn negotiated_group(server: &ServerConnection) -> Option<rustls::NamedGroup> {
    server
        .negotiated_key_exchange_group()
        .map(SupportedKxGroup::name)
}

fn random_bytes(len: std::ops::Range<usize>) -> Vec<u8> {
    (0..rand::random_range(len))
        .map(|_| rand::random())
        .collect()
}

/// Random application data, up to rustls's default receive buffer.
fn round_trip<A, B, DA, DB>(from: &mut A, to: &mut B) -> Result
where
    A: DerefMut<Target = ConnectionCommon<DA>>,
    B: DerefMut<Target = ConnectionCommon<DB>>,
{
    let sent = random_bytes(1..16 * 1024 + 1);
    from.writer().write_all(&sent)?;
    transfer(from, to)?;
    let mut received = vec![0; sent.len()];
    to.reader().read_exact(&mut received)?;
    assert_eq!(sent, received);
    Ok(())
}

/// Moves every pending TLS record from `from` to `to`; false if there were none.
fn transfer<A, B, DA, DB>(from: &mut A, to: &mut B) -> Result<bool>
where
    A: DerefMut<Target = ConnectionCommon<DA>>,
    B: DerefMut<Target = ConnectionCommon<DB>>,
{
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire)?;
    }
    let mut pending = wire.as_slice();
    while !pending.is_empty() {
        to.read_tls(&mut pending)?;
        to.process_new_packets()?;
    }
    Ok(!wire.is_empty())
}

/// Moves `from`'s pending QUIC handshake data to `to`, recording the key
/// changes `from` makes along the way; false if there was none.
fn quic_transfer(
    from: &mut quic::Connection,
    to: &mut quic::Connection,
    keys: &mut Vec<KeyChange>,
) -> Result<bool> {
    let mut sent = false;
    loop {
        let space = match keys.len() {
            0 => quic::Space::Initial,
            1 => quic::Space::Handshake,
            _ => quic::Space::ApplicationData,
        };
        let mut data = Vec::new();
        let change = from.write_hs(&mut data);
        if !data.is_empty() {
            to.read_hs_in_space(&data, space)?;
            sent = true;
        }
        match change {
            Some(change) => keys.push(change),
            None => return Ok(sent),
        }
    }
}

/// The handshake and 1-RTT keys each side switched to, a packet each way in
/// each space, and a packet each way after a 1-RTT key update.
fn quic_key_changes(client: Vec<KeyChange>, server: Vec<KeyChange>) -> Result {
    assert_eq!((client.len(), server.len()), (2, 2));
    for pair in client.into_iter().zip(server) {
        match pair {
            (KeyChange::Handshake { keys: client }, KeyChange::Handshake { keys: server }) => {
                quic_keys(&client, &server)?;
            }
            (
                KeyChange::OneRtt {
                    keys: client,
                    next: mut client_next,
                },
                KeyChange::OneRtt {
                    keys: server,
                    next: mut server_next,
                },
            ) => {
                quic_keys(&client, &server)?;
                let (client, server) = (
                    client_next.next_packet_keys(),
                    server_next.next_packet_keys(),
                );
                quic_payload(&*client.local, &*server.remote)?;
                quic_payload(&*server.local, &*client.remote)?;
            }
            _ => return Err("key changes differ".into()),
        }
    }
    Ok(())
}

/// A packet each way between a client's and a server's keys for one space.
fn quic_keys(client: &quic::Keys, server: &quic::Keys) -> Result {
    quic_packet(&client.local, &server.remote)?;
    quic_packet(&server.local, &client.remote)
}

/// A random packet under `from`, opened by `to` (RFC 9001 section 5).
fn quic_packet(from: &quic::DirectionalKeys, to: &quic::DirectionalKeys) -> Result {
    let ciphertext = quic_payload(&*from.packet, &*to.packet)?;
    // With a 4-byte packet number, the sample starts the ciphertext.
    let sample = ciphertext
        .get(..from.header.sample_len())
        .ok_or("short packet")?;
    let first = rand::random::<u8>() | 0x03;
    let packet_number: [u8; 4] = rand::random();
    let (mut masked_first, mut masked_number) = (first, packet_number);
    from.header
        .encrypt_in_place(sample, &mut masked_first, &mut masked_number)?;
    to.header
        .decrypt_in_place(sample, &mut masked_first, &mut masked_number)?;
    assert_eq!((masked_first, masked_number), (first, packet_number));
    Ok(())
}

/// Seals a random payload under `from` and opens it with `to`, on the main
/// path and on a multipath one; returns the main path's ciphertext.
fn quic_payload(from: &dyn quic::PacketKey, to: &dyn quic::PacketKey) -> Result<Vec<u8>> {
    let (packet_number, path_id) = (rand::random(), rand::random());
    let header = random_bytes(1..64);
    let plaintext = random_bytes(16..1200);

    let mut sealed = plaintext.clone();
    let tag = from.encrypt_in_place(packet_number, &header, &mut sealed)?;
    sealed.extend_from_slice(tag.as_ref());
    let ciphertext = sealed.clone();
    assert_eq!(
        to.decrypt_in_place(packet_number, &header, &mut sealed)?,
        plaintext
    );

    let mut sealed = plaintext.clone();
    let tag = from.encrypt_in_place_for_path(path_id, packet_number, &header, &mut sealed)?;
    sealed.extend_from_slice(tag.as_ref());
    assert_eq!(
        to.decrypt_in_place_for_path(path_id, packet_number, &header, &mut sealed)?,
        plaintext
    );
    Ok(ciphertext)
}
