//! In-memory TLS 1.3 and 1.2 handshakes. Most certificates are minted and signed by
//! `rcgen` on AWS-LC, so chain verification is checked against an
//! independent signer, and rustls's own AWS-LC provider is the peer in the
//! interop test.
#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use std::error::Error;
use std::io::{Read as _, Write as _};
use std::ops::DerefMut;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ECDSA_P521_SHA512, PKCS_ED25519,
    PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87, PKCS_RSA_SHA256, SignatureAlgorithm,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier as _;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, ConnectionCommon, RootCertStore,
    ServerConfig, ServerConnection, SupportedCipherSuite,
};
use tachyon_crypto::rand::SystemRandom;
use tachyon_crypto::signature::{self, Ed448KeyPair, PqdsaKeyPair};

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
    for &suite in tachyon_rustls::ALL_CIPHER_SUITES {
        let (root, leaf, key) = identities.for_suite(suite);
        for &group in tachyon_rustls::ALL_KX_GROUPS {
            if !group.usable_for_version(suite.version().version) {
                continue;
            }
            let provider = Arc::new(CryptoProvider {
                cipher_suites: vec![suite],
                kx_groups: vec![group],
                ..tachyon_rustls::provider()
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
        }
    }
    Ok(())
}

#[test]
fn every_signature_scheme_round_trips() -> Result {
    let provider = Arc::new(tachyon_rustls::provider());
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
    // rcgen has neither Ed448 nor SLH-DSA, so these sign themselves.
    let rng = SystemRandom::new();
    identities.push(self_signed(Ed448KeyPair::generate_pkcs8(&rng)?.as_ref())?);
    // The smallest SLH-DSA flight; every set is in `every_slh_dsa_certificate_verifies`.
    identities.push(self_signed(
        PqdsaKeyPair::generate(&signature::SLH_DSA_SHA2_128F_SIGNING)?
            .to_pkcs8v1()?
            .as_ref(),
    )?);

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
    let provider = Arc::new(tachyon_rustls::provider());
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
        let (root, leaf, _) = self_signed(PqdsaKeyPair::generate(alg)?.to_pkcs8v1()?.as_ref())?;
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
    let ours = tachyon_rustls::provider();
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
            kx_groups: vec![tachyon_rustls::X25519MLKEM768, tachyon_rustls::X25519],
            ..ours.clone()
        });
        let (mut client, mut server) = connect(&client, &server, (root, leaf, key))?;
        assert_eq!(
            negotiated_group(&server),
            Some(tachyon_rustls::X25519.name())
        );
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
        let ours = tachyon_rustls::ALL_CIPHER_SUITES
            .iter()
            .copied()
            .find(|ours| ours.suite() == suite.suite())
            .ok_or_else(|| format!("{:?} missing", suite.suite()))?;
        let ours = Arc::new(CryptoProvider {
            cipher_suites: vec![ours],
            ..tachyon_rustls::provider()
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
fn rejects_chain_signed_by_another_key() -> Result {
    // Same subject name as the trusted root, so webpki reaches the signature check.
    let (trusted, ..) = rcgen_chain(&PKCS_ECDSA_P256_SHA256)?;
    let (_, leaf, key) = rcgen_chain(&PKCS_ECDSA_P256_SHA256)?;

    let provider = Arc::new(tachyon_rustls::provider());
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
        .push(DnType::CommonName, "tachyon test CA");
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate_for(alg)?)?;

    let key = KeyPair::generate_for(alg)?;
    let leaf = CertificateParams::new(vec!["localhost".to_owned()])?.signed_by(&key, &ca)?;
    Ok((
        ca.der().clone(),
        leaf.der().clone(),
        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    ))
}

/// A self-signed certificate for "localhost", its own root. Signed through
/// the provider, with the key's algorithm identifier, as `EdDSA` and SLH-DSA
/// have one for both.
fn self_signed(pkcs8: &[u8]) -> Result<Identity> {
    let key = PrivateKeyDer::Pkcs8(pkcs8.to_vec().into());
    let signing_key = tachyon_rustls::provider()
        .key_provider
        .load_private_key(key.clone_key())?;
    let spki = signing_key.public_key().ok_or("no public key")?;
    // The keys here have short SPKIs: `30 len (30 len' oid) ...`.
    let alg = spki
        .get(3)
        .and_then(|&len| usize::from(len).checked_add(4))
        .and_then(|end| spki.get(2..end))
        .ok_or("long SPKI")?;

    let name = der(
        0x30,
        &der(
            0x31,
            &der(
                0x30,
                &[der(0x06, &[0x55, 0x04, 0x03]), der(0x0c, b"tachyon test")].concat(),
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
            alg.to_vec(),
            name.clone(),
            der(0x30, &validity),
            name,
            spki.to_vec(),
            der(0xa3, &der(0x30, &der(0x30, &subject_alt_name))),
        ]
        .concat(),
    );

    let schemes = tachyon_rustls::SUPPORTED_SIG_ALGS.supported_schemes();
    let signature = signing_key
        .choose_scheme(&schemes)
        .ok_or("no scheme")?
        .sign(&tbs)?;
    let cert = CertificateDer::from(der(
        0x30,
        &[
            tbs,
            alg.to_vec(),
            der(0x03, &[&[0], &signature[..]].concat()),
        ]
        .concat(),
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
    (root, leaf, key): Identity,
) -> Result<(ClientConnection, ServerConnection)> {
    let mut roots = RootCertStore::empty();
    roots.add(root)?;
    let client = ClientConfig::builder_with_provider(Arc::clone(client))
        .with_protocol_versions(rustls::ALL_VERSIONS)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(Arc::clone(server))
        .with_protocol_versions(rustls::ALL_VERSIONS)?
        .with_no_client_auth()
        .with_single_cert(vec![leaf], key)?;

    let mut client = ClientConnection::new(Arc::new(client), "localhost".try_into()?)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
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

/// Random application data, up to rustls's default receive buffer.
fn round_trip<A, B, DA, DB>(from: &mut A, to: &mut B) -> Result
where
    A: DerefMut<Target = ConnectionCommon<DA>>,
    B: DerefMut<Target = ConnectionCommon<DB>>,
{
    let sent: Vec<u8> = (0..rand::random_range(1..=16 * 1024))
        .map(|_| rand::random())
        .collect();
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
