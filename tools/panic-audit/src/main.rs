//! Link-time panic audit.
//!
//! Calls every public API with opaque inputs. The panic handler calls a
//! symbol that is never defined, so linking succeeds only if the optimiser
//! removed every panic path. Build with `--profile audit`.

#![no_std]
#![no_main]

mod aead_keys;
mod asymmetric;
mod symmetric;

use core::hint::black_box;
use tachyon_crypto::aead::{self, Nonce};
use tachyon_crypto::cipher::{self};
use tachyon_crypto::digest::{self};
use tachyon_crypto::key_wrap::{self, AesKek};
use tachyon_crypto::rand::{self, Drbg, SecureRandom, SystemRandom};
use tachyon_crypto::{cmac, rsa};
use tachyon_crypto::{hkdf, hmac};

#[allow(unsafe_code, reason = "declares the undefined sentinel symbol")]
unsafe extern "C" {
    fn tachyon_panic_path_reachable() -> !;
}

#[panic_handler]
fn on_panic(_: &core::panic::PanicInfo<'_>) -> ! {
    #[allow(unsafe_code, reason = "calls the undefined sentinel symbol")]
    // SAFETY: never runs; any surviving call to it fails the link.
    unsafe {
        tachyon_panic_path_reachable()
    }
}

/// Precompiled `core` keeps a DWARF reference to the unwinder's personality
/// routine even under `panic = "abort"`; it is never called.
#[allow(unsafe_code, reason = "exported under its C name for the linker")]
#[unsafe(no_mangle)]
const extern "C" fn rust_eh_personality() {}

#[allow(unsafe_code, reason = "the C entry point is exported unmangled")]
#[unsafe(no_mangle)]
extern "C" fn main() -> i32 {
    exercise_rand();
    asymmetric::exercise_agreement();
    symmetric::exercise_digest();
    asymmetric::exercise_signature();
    asymmetric::exercise_rsa();
    asymmetric::exercise_rsa_encryption();
    aead_keys::exercise_aead();
    aead_keys::exercise_randomized_nonce_key();
    aead_keys::exercise_chacha_poly1305();
    symmetric::exercise_cipher();
    symmetric::exercise_mac_and_wrap();
    symmetric::exercise_hmac_hkdf();
    symmetric::exercise_pbkdf2_openssh_quic();
    symmetric::exercise_parallel_xof();
    aead_keys::exercise_bound_keys();
    exercise_accessors();
    asymmetric::exercise_kem();
    asymmetric::exercise_hpke();
    asymmetric::exercise_pqdsa();
    symmetric::exercise_kdf();
    aead_keys::exercise_tls_records();
    exercise_cpu();
    #[cfg(feature = "probe")]
    probe();
    0
}

fn exercise_rand() {
    let rng = black_box(SystemRandom::new());
    let mut buf = [0u8; 64];
    let _ = black_box(rng.fill(black_box(&mut buf)));
    let _ = black_box(rand::fill(black_box(&mut buf)));
    let dyn_rng: &dyn SecureRandom = black_box(&rng);
    let _ = black_box(rand::generate::<[u8; 32]>(dyn_rng).map(rand::Random::expose));
    if let Ok(drbg) = black_box(Drbg::new()) {
        let _ = black_box(drbg.fill(black_box(&mut buf)));
    }
    if let Ok(drbg) = black_box(Drbg::with_personalization(black_box(&buf))) {
        let _ = black_box(drbg.fill(black_box(&mut buf)));
    }
}

/// Opaque bytes of opaque length, so no length is known at compile time.
fn opaque_slice(buf: &[u8; 300]) -> &[u8] {
    black_box(buf).get(..black_box(137)).unwrap_or_default()
}

/// A digest whose algorithm the optimiser cannot see.
fn junk_digest(junk: &[u8; 300]) -> digest::Digest {
    let algorithm = black_box(&digest::SHA256);
    digest::digest(algorithm, opaque_slice(junk))
}

/// Opaque bytes of an opaque length up to 300.
fn opaque_len(buf: &[u8; 300], len: usize) -> &[u8] {
    black_box(buf).get(..black_box(len)).unwrap_or_default()
}

/// A fixed-capacity buffer for the `Extend`-based APIs.
struct Buffer {
    bytes: [u8; 400],
    len: usize,
}

impl AsMut<[u8]> for Buffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.bytes.get_mut(..self.len).unwrap_or_default()
    }
}

impl<'a> Extend<&'a u8> for Buffer {
    fn extend<I: IntoIterator<Item = &'a u8>>(&mut self, iter: I) {
        for &byte in iter {
            if let Some(slot) = self.bytes.get_mut(self.len) {
                *slot = byte;
                self.len = self.len.wrapping_add(1);
            }
        }
    }
}

#[cfg(feature = "probe")]
fn probe() {
    let mut dst = [0u8; 4];
    dst.copy_from_slice(black_box::<&[u8]>(&[0u8; 5]));
    black_box(dst);
}

/// Lengths, identifiers and other accessors.
fn exercise_accessors() {
    let aead = black_box(&aead::CHACHA20_POLY1305);
    let _ = black_box((
        aead.key_len(),
        aead.nonce_len(),
        aead.tag_len(),
        aead.nonce_lens(),
    ));
    let digest = black_box(&digest::SHA3_256);
    let _ = black_box((digest.block_len(), digest.output_len()));
    let cipher = black_box(&cipher::AES_256);
    let _ = black_box((cipher.id(), cipher.key_len(), cipher.block_len()));
    let cmac = black_box(cmac::AES_192);
    let _ = black_box((cmac.key_len(), cmac.tag_len()));
    let _ = black_box(black_box(hmac::HMAC_SHA384).digest_algorithm());
    let _ = black_box(black_box(hmac::HMAC_SHA384).tag_len());
    tachyon_crypto::init();
    let _ = black_box(tachyon_crypto::try_fips_mode());
    let _ = black_box(black_box(hkdf::HKDF_SHA512).hmac_algorithm());
    let size = black_box(rsa::KeySize::Rsa4096);
    let _ = black_box((size.len(), size.is_empty()));
    if let Ok(kek) = AesKek::new(black_box(&key_wrap::AES_192), &[0x5a; 24]) {
        let _ = black_box(kek.block_cipher_id());
    }
    let data = [0x5au8; 300];
    let nonce = Nonce::assume_unique_for_key(black_box([0; aead::NONCE_LEN]));
    let _ = black_box(Nonce::try_assume_unique_for_key(opaque_slice(&data)).is_ok());
    black_box(nonce);
    black_box(Nonce::from(black_box(&[0x5au8; 16])));
    black_box(Nonce::from(black_box(&[7u32; 3])));
}

fn exercise_cpu() {
    use tachyon_crypto::cpu;
    let _ = black_box(cpu::has_aes_gcm_hardware());
    for (_, backend) in cpu::backends() {
        black_box((backend.name(), backend.accel()));
    }
    for backend in [
        cpu::aes(),
        cpu::ghash(),
        cpu::chacha20(),
        cpu::sha1(),
        cpu::sha256(),
        cpu::sha512(),
        cpu::sha3(),
        cpu::ml_kem(),
    ] {
        black_box(backend);
    }
}
