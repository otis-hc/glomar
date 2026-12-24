//! Which implementation each primitive runs on this machine.
//!
//! The answers come from the same detection glomar dispatches on, so they
//! are what the next call will actually use. A software backend is slower
//! but no weaker: it keeps the same constant-time design.
//!
//! # Hardware acceleration
//!
//! | Family | x86 / x86-64 | `AArch64` | Fallback |
//! |---|---|---|---|
//! | AES | VAES-512, VAES-256, AES-NI | AESE, AESD, AESMC, AESIMC | Bitsliced software |
//! | GHASH, POLYVAL | VPCLMULQDQ-512, VPCLMULQDQ-256, PCLMULQDQ | PMULL | Integer multiply (32-bit multiplies on 32-bit targets) |
//! | `ChaCha20`, `XChaCha20`, `XSalsa20` | AVX-512 (16 blocks), AVX2 (8), SSSE3 (4) | Advanced SIMD (4) | Software |
//! | Poly1305 | AVX-512 (8 blocks), AVX2 (4), SSE2 (2) | Advanced SIMD (2) | Software |
//! | SHA-1 | SHA-NI, AVX2 + BMI2, SSSE3 (x86-64) | SHA1C/P/M/H/SU0/SU1 | Software |
//! | SHA-224, SHA-256 | SHA-NI, AVX2 + BMI2, SSSE3 | SHA256H/H2/SU0/SU1 | Software |
//! | SHA-384, SHA-512 | AVX2 + BMI2, SSSE3 | `FEAT_SHA512` | Software |
//! | `BLAKE2b`, `BLAKE2s`, Argon2 | AVX2, SSSE3, SSE2 | | Software |
//! | Twofish | AVX2 (4 blocks), SSSE3 (2) | Advanced SIMD (2) | Software |
//! | ARIA | GFNI AVX-512 (64 blocks), GFNI AVX2 (32), VAES (32), AES-NI + AVX2 (32), AES-NI (16) | AES + NEON (16) | Bitsliced software |
//! | SEED | GFNI AVX-512 (16 blocks), GFNI AVX2 (8), VAES (8), AES-NI + AVX2 (8), AES-NI (4) | AES + NEON (4) | Bitsliced software |
//! | Threefish-1024 | BMI2 (RORX) | | Software |
//! | RSA, DSA, DH (Montgomery multiplication) | BMI2 (MULX; x86-64) | | Software |
//! | Keccak-f\[1600\] | BMI1 + BMI2 (ANDN, RORX) | | Software |
//! | Keccak-f\[1600\], 4 or 8 lanes | AVX-512 (8), AVX2 (4) | `FEAT_SHA3` (2 lanes: EOR3, RAX1, XAR, BCAX) | Software |
//! | P-256, P-384, P-521 `[k]P`, `[k]G`, `[a]G + [b]Q` and inversion; X25519; Ed25519 | s2n-bignum (BMI2 + ADX; x86-64 Unix, not Apple) | s2n-bignum (Unix, not Apple; P-521 `[k]G` and `[a]G + [b]Q` on fiat-crypto) | fiat-crypto |
//!
//! Other architectures use the software implementations. Each family picks
//! its tier like this:
//!
//! 1. A feature the target enables (`-C target-cpu`, `-C target-feature`) is
//!    used unconditionally, and lower tiers are never chosen.
//! 2. Otherwise features are detected once at runtime, without `std`: CPUID
//!    on x86, `AT_HWCAP` on `AArch64` Linux and Android. Elsewhere (macOS,
//!    Windows, the BSDs) only target features count; Apple's `AArch64` targets
//!    enable all of the above.
//! 3. `--cfg glomar_static_dispatch` selects algorithm backends at compile time.
//!    Use it when the build targets exactly the machine it runs on.
//!
//! On `AArch64` (Linux, Android, Apple platforms), every operation on secrets
//! runs with `PSTATE.DIT` set where the CPU has `FEAT_DIT`, and restores the
//! caller's value afterwards. DIT support is still detected at runtime with
//! `glomar_static_dispatch`.
//!
//! # Example
//!
//! Prefer ChaCha20-Poly1305 where AES-GCM would run in software:
//!
//! ```
//! use glomar::{aead, cpu};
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

pub use crate::platform::cpu::report::*;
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
    pub(crate) const fn new(name: &'static str, accel: Accel) -> Self {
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

/// Whether AES-GCM runs entirely on dedicated instructions: [`aes`] and
/// [`ghash`] are both [`Accel::Hardware`].
#[must_use]
pub fn has_aes_gcm_hardware() -> bool {
    aes().accel() == Accel::Hardware && ghash().accel() == Accel::Hardware
}

#[cfg(all(test, target_arch = "x86_64", not(glomar_static_dispatch)))]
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
