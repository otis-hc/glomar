//! LibrePGP's ML-KEM + ECDH composite (draft-koch-librepgp-05 §14.1), as
//! GnuPG 2.5 encrypts to its v5 "Kyber" subkeys.

use std::io::Write;

use glomar::digest;
use glomar::kem::{Ciphertext, DecapsulationKey, EncapsulationKey};
use glomar::zeroize::Zeroizing;

use crate::crypto::ecc_curve::ECCCurve;
use crate::crypto::kem::{Ecdh, kem_err};
use crate::crypto::sym::SymmetricKeyAlgorithm;
use crate::crypto::{Decryptor, aes_kw, ecdh};
use crate::errors::Result;
use crate::parsing::Reader;
use crate::secret::Secret;
use crate::ser::Serialize;
use crate::types::{KyberPublicParams, Mpi, PkeskBytes};
use crate::util::write_be_u32;

/// The two ML-KEM parameter sets LibrePGP uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// ML-KEM-768.
    MlKem768,
    /// ML-KEM-1024.
    MlKem1024,
}

impl ParameterSet {
    pub(crate) const fn from_public_len(len: usize) -> Option<Self> {
        match len {
            1184 => Some(Self::MlKem768),
            1568 => Some(Self::MlKem1024),
            _ => None,
        }
    }

    const fn glomar(self) -> &'static glomar::kem::Algorithm {
        match self {
            Self::MlKem768 => &glomar::kem::ML_KEM_768,
            Self::MlKem1024 => &glomar::kem::ML_KEM_1024,
        }
    }
}

/// The ECDH secret and the ML-KEM decapsulation key, in FIPS 203's
/// expanded form: LibrePGP does not store the seed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey {
    ecdh: ecdh::SecretKey,
    ml_kem: Secret<Vec<u8>>,
    public: KyberPublicParams,
}

// Every secret field is `Zeroizing`.
impl zeroize::ZeroizeOnDrop for SecretKey {}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("kyber::SecretKey(***)")
    }
}

impl SecretKey {
    /// A fresh key from `rng`.
    ///
    /// # Errors
    ///
    /// For a curve LibrePGP does not pair with ML-KEM.
    pub fn generate<R: rand_core::CryptoRng + rand_core::RngCore>(
        mut rng: R,
        curve: &ECCCurve,
        parameters: ParameterSet,
    ) -> Result<Self> {
        KyberPublicParams::ecdh_of(curve)?;
        let ecdh = ecdh::SecretKey::generate(&mut rng, curve)?;
        let mut seed = Zeroizing::new([0; 64]);
        rng.fill_bytes(seed.as_mut());
        let key =
            DecapsulationKey::from_seed(parameters.glomar(), seed.as_slice()).map_err(kem_err)?;
        let expanded = key.key_bytes().map_err(kem_err)?;
        Self::new(ecdh, expanded.as_ref(), parameters)
    }

    fn new(ecdh: ecdh::SecretKey, ml_kem: &[u8], parameters: ParameterSet) -> Result<Self> {
        let key = DecapsulationKey::new(parameters.glomar(), ml_kem).map_err(kem_err)?;
        let ml_kem_key = key
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(kem_err)?;
        let public = KyberPublicParams::new(&ecdh, parameters, ml_kem_key.as_ref())?;
        Ok(Self {
            ecdh,
            ml_kem: Secret::new(ml_kem.to_vec()),
            public,
        })
    }

    pub(crate) fn parse(r: &mut Reader, public: &KyberPublicParams) -> Result<Self> {
        let ecdh = Mpi::parse_with_sos(r, true)?;
        let ecdh = ecdh::SecretKey::from_native_or_mpi(public.curve(), ecdh.as_bytes())?;
        let len = usize::try_from(r.be_u32("ML-KEM secret length")?)?;
        let mut key = Self::new(ecdh, &r.take(len, "ML-KEM secret")?, public.parameter_set())?;
        // The 0x40 prefix of a Curve25519 key is optional: keep `public`'s.
        if key.public.native_key()? == public.native_key()?
            && key.public.ml_kem_key() == public.ml_kem_key()
        {
            key.public = public.clone();
        }
        Ok(key)
    }
}

impl From<&SecretKey> for KyberPublicParams {
    fn from(key: &SecretKey) -> Self {
        key.public.clone()
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: Write>(&self, w: &mut W) -> Result<()> {
        self.ecdh.to_writer(w)?;
        write_be_u32(w, u32::try_from(self.ml_kem.len())?)?;
        Ok(w.write_all(&self.ml_kem)?)
    }

    fn write_len(&self) -> usize {
        self.ecdh
            .write_len()
            .saturating_add(self.ml_kem.len())
            .saturating_add(4)
    }
}

/// The PKESK fields of an encryption, and the recipient they are bound to.
#[derive(Debug)]
pub struct EncryptionFields<'a> {
    /// The ephemeral point.
    pub ecdh_ciphertext: &'a Mpi,
    /// The ML-KEM ciphertext.
    pub ml_kem_ciphertext: &'a [u8],
    /// The wrapped session key.
    pub encrypted_session_key: &'a [u8],
    /// The session key's cipher.
    pub sym_alg: SymmetricKeyAlgorithm,
    /// The recipient's v5 fingerprint.
    pub fingerprint: &'a [u8],
}

impl Decryptor for SecretKey {
    type EncryptionFields<'a> = EncryptionFields<'a>;

    fn decrypt(&self, data: EncryptionFields<'_>) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let ecdh_ct = self.public.native_point(data.ecdh_ciphertext)?;
        let ecdh_share = match self.ecdh.scalar() {
            Some((prime, scalar)) => prime.agree_point(scalar, &ecdh_ct),
            None => self.ecdh.agree(&ecdh_ct),
        }?;
        let key = DecapsulationKey::new(self.public.parameter_set().glomar(), &self.ml_kem)
            .map_err(kem_err)?;
        let ml_kem_share = key
            .decapsulate(Ciphertext::from(data.ml_kem_ciphertext))
            .map_err(kem_err)?;
        let kek = combine(
            &self.public,
            &ecdh_share,
            &ecdh_ct,
            ml_kem_share.as_ref(),
            data.ml_kem_ciphertext,
            data.sym_alg,
            data.fingerprint,
        )?;
        Ok(aes_kw::unwrap(kek.as_slice(), data.encrypted_session_key)?)
    }
}

/// §14.1.4's `multiKeyCombine`. `ecdh_share` is, on the Weierstrass curves,
/// the whole shared point: GnuPG hashes that, not the x-coordinate the
/// draft's §14.1.2 names.
fn combine(
    public: &KyberPublicParams,
    ecdh_share: &[u8],
    ecdh_ct: &[u8],
    ml_kem_share: &[u8],
    ml_kem_ct: &[u8],
    sym_alg: SymmetricKeyAlgorithm,
    fingerprint: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    use glomar::kmac;

    // Table 17: SHA3-256 for the 256-bit curves.
    let hash = match public.curve() {
        ECCCurve::Curve25519Legacy | ECCCurve::P256 | ECCCurve::BrainpoolP256r1 => {
            &digest::SHA3_256
        }
        _ => &digest::SHA3_512,
    };
    let mut ecc = digest::Context::new(hash);
    for part in [ecdh_share, ecdh_ct, &public.native_key()?] {
        ecc.update(part);
    }
    let ecc = Zeroizing::new(ecc.finish());
    let key = kmac::Key::new(
        &kmac::KMAC256,
        b"OpenPGPCompositeKeyDerivationFunction",
        b"KDF",
    );
    let mut mac = kmac::Context::with_key(&key);
    for part in [
        &1u32.to_be_bytes(),
        (*ecc).as_ref(),
        ecdh_ct,
        ml_kem_share,
        ml_kem_ct,
        &[sym_alg.into()],
        fingerprint,
    ] {
        mac.update(part);
    }
    let mut kek = Zeroizing::new([0; 32]);
    mac.sign(kek.as_mut())
        .map_err(|_| format_err!("KMAC256 failed"))?;
    Ok(kek)
}

/// Wraps `session_key`, for the cipher `sym_alg`, to `public`, the key with
/// the v5 fingerprint `fingerprint`. Ephemeral keys come from glomar's
/// generator.
///
/// # Errors
///
/// For an invalid public key or a session key of the wrong length.
pub fn encrypt(
    public: &KyberPublicParams,
    fingerprint: &[u8],
    sym_alg: SymmetricKeyAlgorithm,
    session_key: &[u8],
) -> Result<PkeskBytes> {
    let ecdh_key = public.native_key()?;
    let (ecdh_ct, ecdh_share) = match KyberPublicParams::ecdh_of(public.curve())? {
        Ecdh::Montgomery(curve) => curve.encapsulate(&ecdh_key),
        Ecdh::Prime(curve) => curve.encapsulate_point(&ecdh_key),
    }?;
    let key = EncapsulationKey::new(public.parameter_set().glomar(), public.ml_kem_key())
        .map_err(kem_err)?;
    let (ml_kem_ct, ml_kem_share) = key.encapsulate().map_err(kem_err)?;
    let kek = combine(
        public,
        &ecdh_share,
        &ecdh_ct,
        ml_kem_share.as_ref(),
        ml_kem_ct.as_ref(),
        sym_alg,
        fingerprint,
    )?;
    Ok(PkeskBytes::Kyber {
        ecdh_ciphertext: public.encode_point(&ecdh_ct),
        ml_kem_ciphertext: ml_kem_ct.as_ref().to_vec().into(),
        sym_alg,
        session_key: aes_kw::wrap(kek.as_slice(), session_key)?.into(),
    })
}
