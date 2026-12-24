//! Wipes the dead stack and the registers a call leaves behind.
//!
//! A Rust move is a `memcpy`, and nothing wipes the place moved from, so a key
//! built in one frame and returned through others leaves whole copies behind.
//! Kernels spill round keys and states to their own frames, and leave them in
//! registers. No `Drop` can reach them, and safe Rust cannot build a value in
//! place. So each public call that handles a secret runs in [`scrubbed`],
//! which clears the frames under it, whatever the compiler did with them, and
//! then the registers.
//!
//! Each depth covers its calls' peak with a quarter and 1 KiB to spare, for
//! other CPUs and compilers: the highest peak of fat LTO, no LTO with 16
//! codegen units (Cargo's default, so most dependents' build), opt-level
//! `s`, and the portable tier, on x86-64 with every hardware tier, AVX-512
//! included (the residue test in `tests.rs` fails without that margin).
//! Opt-levels 1, 2 and `z` and 32-bit x86 keep the margin too.
//! SECURITY.md lists the depths. On x86 and `AArch64` the wipe also covers a
//! signal frame below that ([`signal_frame`]).

/// One step of a context (key setup, update), Poly1305 key setup,
/// `SipHash`, a Threefish block, key wrapping, QUIC header protection,
/// Ascon-AEAD128.
pub(crate) const SMALL_OP: usize = 4 << 10;
/// Random bytes from a [`Drbg`](crate::rand::Drbg) already instantiated.
pub(crate) const RANDOM: usize = 6 << 10;
/// AES modes: AES-GCM, CCM, OCB, SIV and EAX, `cipher` but XTS, CMAC, GMAC;
/// AEGIS-128X4 and AEGIS-256X4, and the X2s on the bitsliced tier.
pub(crate) const AES_OP: usize = 7 << 10;
/// AES-GCM, CCM, OCB, SIV and EAX on AES-NI and PCLMULQDQ, whose 128-bit
/// kernels keep smaller frames than VAES's; AEGIS-128X2 and AEGIS-256X2 on
/// hardware AES; AEGIS-128L and AEGIS-256.
pub(crate) const AES_NI_OP: usize = 6 << 10;
/// Other symmetric operations: Poly1305, HMAC, KMAC, BLAKE2, `ChaCha20`,
/// `XSalsa20`, XTS, the other `cipher` ciphers and CMAC with them; and
/// Elligator 2.
pub(crate) const OP: usize = 9 << 10;
/// `ChaCha20-Poly1305` and AES-GCM-SIV seal and open, and HKDF output.
pub(crate) const LARGE_OP: usize = 9 << 10;
/// AEADs built from others: XAES-256-GCM, which expands an AES-256-GCM key
/// per message, and AES-CBC-HMAC-SHA2. Kuznyechik, 32 blocks at a time,
/// and GOST's KDFs.
pub(crate) const COMPOSED_OP: usize = 14 << 10;
/// Keys that take a hash or a block or two: HMAC, KMAC, BLAKE2, `SipHash`,
/// CMAC, key-wrap and QUIC header-protection keys, HKDF extract, the TLS
/// PRF; Ed25519 expanded and Red25519 keys; key export; and calls that only
/// move a key a deeper scrubbed call built (TLS record, randomized-nonce
/// and OpenSSH keys, `BoundKey`, key generation wrappers).
pub(crate) const SMALL_KEY: usize = 8 << 10;
/// Other key loading, generation and derivation (PBKDF2, Argon2, KBKDF,
/// SSKDF), symmetric and classical; DRBG instantiation; AEAD and AES
/// `cipher` keys.
pub(crate) const KEY: usize = 33 << 10;
/// Classical private-key operations.
pub(crate) const PRIVATE_OP: usize = 32 << 10;
/// Other `cipher` keys: Blowfish's 4 KiB of S-boxes make every key that
/// large, and its schedule moves one a few times.
pub(crate) const CIPHER_KEY: usize = 43 << 10;
/// RSA key loading and generation.
pub(crate) const RSA_KEY: usize = 163 << 10;
/// RSA private-key operations.
pub(crate) const RSA_OP: usize = 53 << 10;
/// ML-KEM, X-Wing and ML-KEM-ECDH encapsulation and decapsulation.
pub(crate) const ML_KEM_OP: usize = 48 << 10;
/// NTRU Prime encapsulation and decapsulation, HPKE setup, and SLH-DSA
/// signing.
pub(crate) const PQ_OP: usize = 70 << 10;
/// HQC key generation, loading, encapsulation and decapsulation.
pub(crate) const HQC: usize = 128 << 10;
/// `FrodoKEM` key generation, loading, encapsulation and decapsulation.
pub(crate) const FRODO: usize = 152 << 10;
/// KEM key generation and loading.
pub(crate) const KEM_KEY: usize = 104 << 10;
/// UOV key generation and signing.
pub(crate) const UOV: usize = 128 << 10;
/// FN-DSA key generation, loading and signing.
pub(crate) const FN_DSA: usize = 128 << 10;
/// ML-DSA and SLH-DSA key generation and loading.
pub(crate) const DSA_KEY: usize = 256 << 10;
/// ML-DSA signing.
pub(crate) const DSA_SIGN: usize = 320 << 10;
/// [`crate::with_scrubbed_stack`]: above every call's peak.
pub(crate) const ALL: usize = 384 << 10;

/// The residue test's hooks, which do nothing elsewhere.
#[cfg(not(all(
    test,
    not(debug_assertions),
    any(
        all(
            target_os = "linux",
            any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(target_family = "wasm", target_os = "wasi")
    )
)))]
mod probe {
    pub(super) const fn enter(_top: usize) {}
    pub(super) const fn exit(_depth: usize, _extent: usize, _top: usize) {}
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    pub(super) const fn zeroed(_from: usize, _to: usize) {}
}

use super::asm::stack_pointer;

#[cfg(all(
    test,
    not(debug_assertions),
    any(
        all(
            target_os = "linux",
            any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(target_family = "wasm", target_os = "wasi")
    )
))]
mod tests;

#[cfg(all(
    test,
    not(debug_assertions),
    any(
        all(
            target_os = "linux",
            any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(target_family = "wasm", target_os = "wasi")
    )
))]
use tests::probe;

/// Scrubs on drop, so a panic scrubs too.
struct Scrub<const DEPTH: usize> {
    /// [`scrubbed`]'s stack pointer: right above [`run`]'s return address.
    top: usize,
}

impl<const DEPTH: usize> Drop for Scrub<DEPTH> {
    fn drop(&mut self) {
        wipe::<DEPTH>(self.top);
    }
}

/// Not inlined: `f`'s frames must sit below [`scrubbed`]'s, where the wipe
/// lands on them.
#[inline(never)]
fn run<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// `f()` under [`dit::enable`](super::dit::enable), then the `DEPTH` bytes
/// of stack below this call wiped. `f`'s result
/// goes straight to the caller's slot: returned from here, not held in a
/// local, as a local would be one more copy above the wipe.
#[cfg_attr(test, track_caller)]
pub(crate) fn scrubbed<const DEPTH: usize, R>(f: impl FnOnce() -> R) -> R {
    const {
        assert!(
            DEPTH.trailing_zeros() >= 10,
            "the depth is a whole number of KiB"
        );
    }
    let top = stack_pointer!();
    probe::enter(top);
    let _scrub = Scrub::<DEPTH> { top };
    let _dit = super::dit::enable();
    run(f)
}

/// [`scrubbed`] `NARROW` deep when `narrow`, else `DEPTH`: for calls whose
/// deepest kernels only some CPUs run.
#[inline]
#[cfg_attr(test, track_caller)]
pub(crate) fn scrubbed_either<const DEPTH: usize, const NARROW: usize, R>(
    narrow: bool,
    f: impl FnOnce() -> R,
) -> R {
    if narrow {
        scrubbed::<NARROW, R>(f)
    } else {
        scrubbed::<DEPTH, R>(f)
    }
}

/// Zeroes the vector registers, the caller-saved general-purpose ones, and
/// the stack from `DEPTH` and a [`signal_frame`] below `top` up to the
/// stack pointer.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
fn wipe<const DEPTH: usize>(top: usize) {
    let extent = DEPTH.saturating_add(signal_frame());
    probe::exit(DEPTH, extent, top);
    super::asm::clear_vector_registers();
    super::asm::wipe_stack(top.wrapping_sub(extent));
}

/// Elsewhere: a local of `DEPTH` bytes, zeroed eight at a time (on
/// WebAssembly, in the shadow stack in linear memory). Registers keep theirs.
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
fn wipe<const DEPTH: usize>(top: usize) {
    probe::exit(DEPTH, DEPTH, top);
    let low = zero_below::<DEPTH>();
    probe::zeroed(low, low.wrapping_add(DEPTH));
}

/// Not inlined, so the local starts below the caller's frame. Uninitialised,
/// so the volatile stores are its only pass. Returns its address.
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(never)]
fn zero_below<const DEPTH: usize>() -> usize {
    use core::mem::MaybeUninit;
    let mut dead = [MaybeUninit::<u8>::uninit(); DEPTH];
    let (words, _) = dead.as_chunks_mut::<8>();
    super::asm::fill(words, [MaybeUninit::new(0); 8]);
    dead.as_ptr().addr()
}

/// Room for a signal frame, which the kernel writes below the stack pointer
/// with every register in it, so one taken at a call's peak lands below
/// that peak: Linux's `AT_MINSIGSTKSZ` and x86-64's 128-byte red zone, else
/// 4 KiB (a frame with AVX-512 state takes about 3 KiB); in whole KiB, at
/// most 64. Read once. `AT_MINSIGSTKSZ` is the frame with every state
/// component the kernel enables, so AMX's tiles count even in a process
/// that never asked for them.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
fn signal_frame() -> usize {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static CACHE: AtomicUsize = AtomicUsize::new(0);

    let mut bytes = CACHE.load(Ordering::Relaxed);
    if bytes == 0 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let reported = super::auxv::get(super::auxv::MINSIGSTKSZ);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let reported: usize = 0;
        bytes = if reported == 0 {
            4 << 10
        } else {
            reported.saturating_add(128)
        };
        bytes = bytes.min(64 << 10).div_ceil(1 << 10) << 10;
        CACHE.store(bytes, Ordering::Relaxed);
    }
    bytes
}
