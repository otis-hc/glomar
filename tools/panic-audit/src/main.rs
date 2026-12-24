//! Link-time panic audit.
//!
//! Calls every public API with opaque inputs. The panic handler calls a
//! symbol that is never defined, so linking succeeds only if the optimiser
//! removed every panic path. Build with `--profile audit`.

#![no_std]
#![no_main]

mod aead_keys;
mod asymmetric;
mod gost;
mod symmetric;

use core::fmt;
use core::hint::black_box;
use core::ops::Deref;
use glomar::aead::{self, Nonce};
use glomar::cipher::{self};
use glomar::digest::{self};
use glomar::error::Unspecified;
use glomar::key_wrap::{self, AesKek, BlockCipher as _};
use glomar::rand::{self, Drbg, SecureRandom, SystemRandom};
use glomar::{cmac, rsa};
use glomar::{hkdf, hmac};

#[allow(unsafe_code, reason = "declares the undefined sentinel symbol")]
unsafe extern "C" {
    fn glomar_panic_path_reachable() -> !;
}

#[panic_handler]
fn on_panic(_: &core::panic::PanicInfo<'_>) -> ! {
    #[allow(unsafe_code, reason = "calls the undefined sentinel symbol")]
    // SAFETY: never runs; any surviving call to it fails the link.
    unsafe {
        glomar_panic_path_reachable()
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
    asymmetric::exercise_ffc();
    asymmetric::exercise_dhe();
    asymmetric::exercise_modular();
    asymmetric::exercise_sm2();
    gost::exercise_signature();
    gost::exercise_key_derivation();
    aead_keys::exercise_aead();
    aead_keys::exercise_randomized_nonce_key();
    aead_keys::exercise_chacha_poly1305();
    aead_keys::exercise_cbc_hmac_secretstream_crypto_box();
    symmetric::exercise_cipher();
    symmetric::exercise_mac_and_wrap();
    symmetric::exercise_umac_tls_cbc();
    symmetric::exercise_threefish();
    symmetric::exercise_key_wrap();
    symmetric::exercise_hmac_hkdf();
    symmetric::exercise_pbkdf2_openssh_quic();
    symmetric::exercise_parallel_xof();
    symmetric::exercise_blake2_argon2_sha1_checked();
    aead_keys::exercise_bound_keys();
    exercise_accessors();
    asymmetric::exercise_kem();
    asymmetric::exercise_hpke();
    asymmetric::exercise_pqdsa();
    asymmetric::exercise_fn_dsa();
    asymmetric::exercise_uov();
    symmetric::exercise_kdf();
    aead_keys::exercise_tls_records();
    exercise_zeroize();
    exercise_cpu();
    #[cfg(feature = "probe")]
    probe();
    0
}

fn exercise_rand() {
    let rng = black_box(SystemRandom::new());
    debug(&rng);
    let mut buf = [0u8; 64];
    let _ = black_box(rng.fill(black_box(&mut buf)));
    let _ = black_box(rand::fill(black_box(&mut buf)));
    let _ = black_box(glomar::with_scrubbed_stack(|| {
        rand::fill(black_box(&mut buf))
    }));
    let dyn_rng: &dyn SecureRandom = black_box(&rng);
    let _ = black_box(rand::generate::<[u8; 32]>(dyn_rng).map(rand::Random::expose));
    if let Ok(random) = rand::generate::<[u8; 32]>(&rng) {
        debug(&random);
    }
    if let Ok(drbg) = black_box(Drbg::new()) {
        debug(&drbg);
        let _ = black_box(drbg.fill(black_box(&mut buf)));
    }
    if let Ok(drbg) = black_box(Drbg::with_personalization(black_box(&buf))) {
        let _ = black_box(drbg.fill(black_box(&mut buf)));
    }
}

/// Opaque bytes of opaque length, so no length is known at compile time.
fn opaque_slice(buf: &[u8; 300]) -> &[u8] {
    black_box(&buf[..])
        .get(..black_box(137))
        .unwrap_or_default()
}

/// A digest whose algorithm the optimiser cannot see.
fn junk_digest(junk: &[u8; 300]) -> digest::Digest {
    let algorithm = black_box(&digest::SHA256);
    digest::digest(algorithm, opaque_slice(junk))
}

/// Opaque bytes of opaque length `len` at most: the optimiser sees neither
/// bound, so a panic only longer inputs reach stays in the proof.
fn opaque_len(buf: &[u8; 300], len: usize) -> &[u8] {
    black_box(&buf[..])
        .get(..black_box(len))
        .unwrap_or_default()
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

impl FromIterator<u8> for Buffer {
    fn from_iter<I: IntoIterator<Item = u8>>(iter: I) -> Self {
        let mut buffer = Self {
            bytes: [0; 400],
            len: 0,
        };
        for byte in iter {
            buffer.extend(&[byte]);
        }
        buffer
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

/// Discards formatted text.
struct Discard;

impl fmt::Write for Discard {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        black_box(s);
        Ok(())
    }
}

fn debug(value: &dyn fmt::Debug) {
    let _ = black_box(fmt::write(&mut Discard, format_args!("{value:?}")));
}

fn display(value: &dyn fmt::Display) {
    let _ = black_box(fmt::write(&mut Discard, format_args!("{value}")));
}

/// An encoding, if any, through every accessor and its drop.
fn encoded<T: AsRef<[u8]> + Deref<Target = [u8]> + fmt::Debug>(value: Result<T, Unspecified>) {
    if let Ok(value) = value {
        debug(&value);
        let _ = black_box((AsRef::<[u8]>::as_ref(&value).len(), value.len()));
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
        aead.max_aad_len(),
    ));
    debug(aead);
    let _ = black_box(*aead == aead::AES_128_GCM);
    let digest = black_box(&digest::SHA3_256);
    let _ = black_box((digest.block_len(), digest.output_len()));
    debug(digest);
    let _ = black_box(*digest == digest::SHA256);
    let xof = black_box(&digest::SHAKE128);
    debug(xof);
    let _ = black_box(*xof == digest::SHAKE256);
    let cipher = black_box(&cipher::AES_256);
    let _ = black_box((cipher.id(), cipher.key_len(), cipher.block_len()));
    let cmac = black_box(cmac::AES_192);
    let _ = black_box((cmac.key_len(), cmac.tag_len()));
    debug(&cmac);
    let _ = black_box(black_box(hmac::HMAC_SHA384).digest_algorithm());
    let _ = black_box(black_box(hmac::HMAC_SHA384).tag_len());
    debug(&hmac::HMAC_SHA384);
    debug(&glomar::gmac::AES_128);
    let kmac = black_box(&glomar::kmac::KMAC128);
    debug(kmac);
    let _ = black_box(*kmac == glomar::kmac::KMAC256);
    debug(&glomar::tls_prf::P_SHA256);
    debug(&rsa::OAEP_SHA256_MGF1SHA256);
    display(&Unspecified);
    let rejected = black_box(glomar::error::KeyRejected::from(Unspecified));
    display(&rejected);
    let _ = black_box(glomar::error::KeyRejected::from(()));
    let _ = black_box(Unspecified::from(()));
    let _ = black_box(Unspecified::from(rejected));
    let () = <()>::from(Unspecified);
    let int_error = u8::try_from(black_box(300u16)).err();
    if let Some(e) = int_error {
        let _ = black_box((glomar::error::KeyRejected::from(e), Unspecified::from(e)));
    }
    if let Err(e) = <[u8; 4]>::try_from(opaque_slice(&[0u8; 300])) {
        let _ = black_box(Unspecified::from(e));
    }
    glomar::init();
    let _ = black_box(glomar::try_fips_mode());
    let _ = black_box(glomar::try_fips_cpu_jitter_entropy());
    let _ = black_box(glomar::try_fips_self_test());
    let _ = black_box(black_box(hkdf::HKDF_SHA512).hmac_algorithm());
    let size = black_box(rsa::KeySize::Rsa4096);
    let _ = black_box((size.len(), size.is_empty()));
    if let Ok(kek) = AesKek::new(black_box(&key_wrap::AES_192), &[0x5a; 24]) {
        let _ = black_box(kek.block_cipher_id());
    }
    let camellia = black_box(&key_wrap::CAMELLIA_256);
    let _ = black_box((camellia.id(), camellia.key_len()));
    debug(camellia);
    let data = [0x5au8; 300];
    let nonce = Nonce::assume_unique_for_key(black_box([0; aead::NONCE_LEN]));
    let _ = black_box(Nonce::try_assume_unique_for_key(opaque_slice(&data)).is_ok());
    debug(&nonce);
    black_box(nonce);
    black_box(Nonce::from(black_box(&[0x5au8; 16])));
    black_box(Nonce::from(black_box(&[7u32; 3])));
}

fn exercise_cpu() {
    use glomar::cpu;
    let _ = black_box(cpu::has_aes_gcm_hardware());
    for (_, backend) in cpu::backends() {
        black_box((backend.name(), backend.accel()));
        display(&backend);
    }
    black_box((
        cpu::aes(),
        cpu::ghash(),
        cpu::chacha20(),
        cpu::sha1(),
        cpu::sha256(),
    ));
    black_box((
        cpu::sha512(),
        cpu::sha3(),
        cpu::keccak_parallel(),
        cpu::ml_kem(),
    ));
    black_box((
        cpu::ml_dsa(),
        cpu::poly1305(),
        cpu::ntru_prime(),
        cpu::blake2(),
    ));
    black_box((cpu::sm3(), cpu::sm4(), cpu::curves(), cpu::twofish()));
    black_box((cpu::threefish_1024(), cpu::hqc(), cpu::frodo()));
    black_box((cpu::aria(), cpu::seed(), cpu::sha2_lanes(), cpu::bignum()));
    black_box((cpu::kuznyechik(), cpu::magma(), cpu::streebog(), cpu::uov()));
}

fn exercise_zeroize() {
    use glomar::zeroize::{Zeroize, Zeroizing, scrub_stack};
    let mut secret = Zeroizing::new(black_box([0x5au8; 32]));
    let copy = secret.clone();
    debug(&copy);
    let _ = black_box((AsRef::<[u8]>::as_ref(&copy).len(), copy.len()));
    if let Some(byte) = AsMut::<[u8]>::as_mut(&mut secret).first_mut() {
        *byte = black_box(1);
    }
    if let Some(byte) = secret.get_mut(black_box(31)) {
        *byte = black_box(2);
    }
    secret.zeroize();
    drop(black_box(Zeroizing::<[u8; 32]>::zeroed()));
    drop(black_box(Zeroizing::<[u8; 32]>::default()));
    drop(black_box(Zeroizing::from(black_box([7u64; 4]))));
    let mut digest = scrub_stack::<{ 8 << 10 }, _>(|| digest::digest(&digest::SHA256, b"msg"));
    digest.zeroize();
    let _ = black_box(digest.as_ref().len());
}
