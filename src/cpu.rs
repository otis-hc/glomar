//! Which implementation each primitive runs on this machine.
//!
//! The answers come from the same detection tachyon dispatches on (see the
//! README's "Hardware acceleration"), so they are what the next call
//! will actually use. A software backend is slower, not weaker: it keeps
//! the same constant-time design.
//!
//! # Example
//!
//! Prefer ChaCha20-Poly1305 where AES-GCM would run in software:
//!
//! ```
//! use tachyon_crypto::{aead, cpu};
//!
//! let alg = if cpu::has_aes_gcm_hardware() {
//!     &aead::AES_256_GCM
//! } else {
//!     &aead::CHACHA20_POLY1305
//! };
//!
//! for (primitive, backend) in cpu::backends() {
//!     println!("{primitive}: {backend} ({:?})", backend.accel());
//! }
//! # let _ = alg;
//! ```

#![allow(
    clippy::missing_const_for_fn,
    reason = "const only where detection is compiled out; the API must not depend on it"
)]

use crate::platform::cpu::{
    AesTier, ChaChaTier, ClmulTier, KeccakScalarTier, MlKemTier, Sha1Tier, Sha256Tier, Sha512Tier,
};
use core::fmt;

/// What a [`Backend`] runs on.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Accel {
    /// Dedicated cryptographic instructions: AES-NI, VAES, PCLMULQDQ,
    /// SHA-NI, or the Armv8 Cryptographic Extension.
    Hardware,
    /// Other instruction-set extensions: SIMD (SSSE3, AVX2, AVX-512,
    /// Advanced SIMD) or bit manipulation (BMI1, BMI2, ADX).
    Extension,
    /// The target's baseline instructions only.
    Software,
}

/// The implementation a primitive runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Backend {
    name: &'static str,
    accel: Accel,
}

impl Backend {
    const fn new(name: &'static str, accel: Accel) -> Self {
        Self { name, accel }
    }

    /// A short human-readable name, e.g. `"AES-NI"` or `"bitsliced"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// What the implementation runs on.
    #[must_use]
    pub const fn accel(self) -> Accel {
        self.accel
    }
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

/// AES, for every AES-based algorithm.
#[must_use]
pub fn aes() -> Backend {
    match AesTier::get() {
        AesTier::Vaes512(_) => Backend::new("VAES (512-bit)", Accel::Hardware),
        AesTier::Vaes256(_) => Backend::new("VAES (256-bit)", Accel::Hardware),
        AesTier::AesNiAvx(_) => Backend::new("AES-NI (AVX)", Accel::Hardware),
        AesTier::AesNi(_) => Backend::new("AES-NI", Accel::Hardware),
        AesTier::ArmAes(_) => Backend::new("Armv8 AES", Accel::Hardware),
        AesTier::SoftAes(_) => Backend::new("bitsliced", Accel::Software),
    }
}

/// GHASH and POLYVAL: the authenticators of AES-GCM and AES-GCM-SIV.
#[must_use]
pub fn ghash() -> Backend {
    match ClmulTier::get() {
        ClmulTier::Vpclmul512(_) => Backend::new("VPCLMULQDQ (512-bit)", Accel::Hardware),
        ClmulTier::Vpclmul256(_) => Backend::new("VPCLMULQDQ (256-bit)", Accel::Hardware),
        ClmulTier::Clmul(_) => Backend::new("PCLMULQDQ", Accel::Hardware),
        ClmulTier::Pmull(_) => Backend::new("PMULL", Accel::Hardware),
        ClmulTier::SoftClmul(_) => Backend::new("integer multiply", Accel::Software),
    }
}

/// `ChaCha20` and `XChaCha20`.
#[must_use]
pub fn chacha20() -> Backend {
    match ChaChaTier::get() {
        ChaChaTier::ChaChaAvx512(_) => Backend::new("AVX-512", Accel::Extension),
        ChaChaTier::ChaChaAvx2(_) => Backend::new("AVX2", Accel::Extension),
        ChaChaTier::ChaChaSsse3(_) => Backend::new("SSSE3", Accel::Extension),
        ChaChaTier::ChaChaNeon(_) => Backend::new("Advanced SIMD", Accel::Extension),
        ChaChaTier::SoftChaCha(_) => Backend::new("portable", Accel::Software),
    }
}

/// SHA-1.
#[must_use]
pub fn sha1() -> Backend {
    match Sha1Tier::get() {
        Sha1Tier::Sha1Ni(_) => Backend::new("SHA-NI", Accel::Hardware),
        Sha1Tier::ArmSha1(_) => Backend::new("Armv8 SHA-1", Accel::Hardware),
        Sha1Tier::SoftSha1(_) => Backend::new("portable", Accel::Software),
    }
}

/// SHA-224 and SHA-256.
#[must_use]
pub fn sha256() -> Backend {
    match Sha256Tier::get() {
        Sha256Tier::ShaNi(_) => Backend::new("SHA-NI", Accel::Hardware),
        Sha256Tier::Sha256Avx2(_) => Backend::new("AVX2 + BMI2", Accel::Extension),
        Sha256Tier::ArmSha256(_) => Backend::new("Armv8 SHA-256", Accel::Hardware),
        Sha256Tier::SoftSha256(_) => Backend::new("portable", Accel::Software),
    }
}

/// SHA-384, SHA-512 and SHA-512/256.
#[must_use]
pub fn sha512() -> Backend {
    match Sha512Tier::get() {
        Sha512Tier::Sha512Ni(_) => Backend::new("SHA512 extension", Accel::Hardware),
        Sha512Tier::Sha512Avx2(_) => Backend::new("AVX2 + BMI2", Accel::Extension),
        Sha512Tier::ArmSha512(_) => Backend::new("Armv8 SHA-512", Accel::Hardware),
        Sha512Tier::SoftSha512(_) => Backend::new("portable", Accel::Software),
    }
}

/// Keccak-f\[1600\], one state at a time: SHA-3, SHAKE, cSHAKE and KMAC.
#[must_use]
pub fn sha3() -> Backend {
    match KeccakScalarTier::get() {
        KeccakScalarTier::KeccakBmi1(_) => Backend::new("BMI1", Accel::Extension),
        KeccakScalarTier::SoftKeccakScalar(_) => Backend::new("portable", Accel::Software),
    }
}

/// ML-KEM's polynomial arithmetic.
#[must_use]
pub fn ml_kem() -> Backend {
    match MlKemTier::get() {
        MlKemTier::MlKemAvx2(_) => Backend::new("AVX2", Accel::Extension),
        MlKemTier::SoftMlKem(_) => Backend::new("portable", Accel::Software),
    }
}

/// Field arithmetic of X25519, Ed25519, P-384 and P-521.
#[must_use]
pub fn curves() -> Backend {
    s2n_bignum_or!(
        {
            #[cfg(target_arch = "x86_64")]
            if crate::platform::cpu::Adx::get().is_some() {
                return Backend::new("s2n-bignum (BMI2, ADX)", Accel::Extension);
            }
            Backend::new("s2n-bignum", Accel::Software)
        },
        Backend::new("portable", Accel::Software),
    )
}

/// Whether AES-GCM runs entirely on dedicated instructions: [`aes`] and
/// [`ghash`] are both [`Accel::Hardware`].
#[must_use]
pub fn has_aes_gcm_hardware() -> bool {
    aes().accel() == Accel::Hardware && ghash().accel() == Accel::Hardware
}

/// Every primitive above with its backend, for logs and diagnostics.
#[must_use]
pub fn backends() -> [(&'static str, Backend); 9] {
    [
        ("AES", aes()),
        ("GHASH/POLYVAL", ghash()),
        ("ChaCha20", chacha20()),
        ("SHA-1", sha1()),
        ("SHA-256", sha256()),
        ("SHA-512", sha512()),
        ("SHA-3", sha3()),
        ("ML-KEM", ml_kem()),
        ("Curves", curves()),
    ]
}

#[cfg(all(test, target_arch = "x86_64", not(tachyon_static_dispatch), not(miri)))]
mod tests {
    use super::*;

    #[test]
    fn matches_std_detection() {
        assert_eq!(
            std::is_x86_feature_detected!("aes"),
            aes().accel() == Accel::Hardware
        );
        assert_eq!(
            std::is_x86_feature_detected!("pclmulqdq"),
            ghash().accel() == Accel::Hardware
        );
        assert_eq!(
            std::is_x86_feature_detected!("sha"),
            sha1().accel() == Accel::Hardware
        );
    }
}
