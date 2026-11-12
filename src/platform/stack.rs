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
//! SECURITY.md lists the depths.

use super::registers;

/// One step of a context (key setup, update), Poly1305, `SipHash`, a
/// Threefish block, key wrapping, QUIC header protection.
pub(crate) const SMALL_OP: usize = 4 << 10;
/// Random bytes from a [`Drbg`](crate::rand::Drbg) already instantiated.
pub(crate) const RANDOM: usize = 6 << 10;
/// AES modes: AES-GCM, CCM, OCB, SIV and EAX, `cipher` but XTS, CMAC, GMAC.
pub(crate) const AES_OP: usize = 7 << 10;
/// Other symmetric operations: HMAC, KMAC, BLAKE2, `ChaCha20`, XTS; and
/// Elligator 2.
pub(crate) const OP: usize = 8 << 10;
/// `ChaCha20-Poly1305` and AES-GCM-SIV seal and open, and HKDF output.
pub(crate) const LARGE_OP: usize = 9 << 10;
/// Key loading, generation, export and derivation (PBKDF2, Argon2, KBKDF,
/// SSKDF), symmetric and classical; DRBG instantiation.
pub(crate) const KEY: usize = 24 << 10;
/// Classical private-key operations.
pub(crate) const PRIVATE_OP: usize = 32 << 10;
/// RSA key loading and generation.
pub(crate) const RSA_KEY: usize = 140 << 10;
/// RSA private-key operations.
pub(crate) const RSA_OP: usize = 52 << 10;
/// ML-KEM, X-Wing and ML-KEM-ECDH encapsulation and decapsulation.
pub(crate) const ML_KEM_OP: usize = 48 << 10;
/// NTRU Prime encapsulation and decapsulation, HPKE setup, and SLH-DSA
/// signing.
pub(crate) const PQ_OP: usize = 64 << 10;
/// KEM key generation and loading.
pub(crate) const KEM_KEY: usize = 96 << 10;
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
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
mod probe {
    pub(super) const fn enter(_top: usize) {}
    pub(super) const fn exit(_depth: usize, _top: usize) {}
}

/// The stack pointer of the function this expands in.
#[cfg(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri)))]
macro_rules! stack_pointer {
    () => {{
        let sp: usize;
        #[allow(unsafe_code, reason = "reads the stack pointer")]
        // SAFETY: copies one register.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        sp
    }};
}

/// Elsewhere the wipe is a local, which needs no address.
#[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri))))]
macro_rules! stack_pointer {
    () => {
        0
    };
}

#[cfg(all(
    test,
    not(debug_assertions),
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests;

#[cfg(all(
    test,
    not(debug_assertions),
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use tests::probe;

/// Scrubs on drop, so a panic scrubs too.
struct Scrub<const DEPTH: usize> {
    /// [`scrubbed`]'s stack pointer: right above [`run`]'s return address.
    top: usize,
}

impl<const DEPTH: usize> Drop for Scrub<DEPTH> {
    fn drop(&mut self) {
        probe::exit(DEPTH, self.top);
        registers::clear();
        wipe::<DEPTH>(self.top);
    }
}

/// Not inlined: `f`'s frames must sit below [`scrubbed`]'s, where the wipe
/// lands on them.
#[inline(never)]
fn run<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// `f()`, then the `DEPTH` bytes of stack below this call wiped. `f`'s result
/// goes straight to the caller's slot: returned from here, not held in a
/// local, as a local would be one more copy above the wipe.
#[cfg_attr(test, track_caller)]
pub(crate) fn scrubbed<const DEPTH: usize, R>(f: impl FnOnce() -> R) -> R {
    let top = stack_pointer!();
    probe::enter(top);
    let _scrub = Scrub::<DEPTH> { top };
    run(f)
}

/// Zeroes the `DEPTH` bytes below `top`, as far up as the stack pointer
/// (all of them once inlined into [`scrubbed`]), then the caller-saved
/// general-purpose registers. `rsp` steps down a page at a time with a store
/// on each, as a stack probe does, so a stack too short faults on its guard
/// page; `rep stosb` then clears upwards.
#[cfg(all(target_arch = "x86_64", not(miri)))]
fn wipe<const DEPTH: usize>(top: usize) {
    const { assert!(DEPTH.trailing_zeros() >= 10) };
    #[allow(unsafe_code, reason = "zeroes the dead stack below the stack pointer")]
    // SAFETY: writes only below `rsp`, which inline asm may use as it is not
    // `nostack`, and restores `rsp`; `DF` stays clear.
    unsafe {
        core::arch::asm!(
            "mov rsi, rsp",
            "2:",
            "sub rsp, 4096",
            "cmp rsp, rdx",
            "jbe 3f",
            "mov byte ptr [rsp], 0",
            "jmp 2b",
            "3:",
            "mov rsp, rdx",
            "mov rdi, rdx",
            "mov rcx, rsi",
            "sub rcx, rdx",
            "xor eax, eax",
            "rep stosb",
            "mov rsp, rsi",
            "xor edx, edx",
            "xor esi, esi",
            "xor edi, edi",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            inout("rdx") top.wrapping_sub(DEPTH) => _,
            out("rax") _, out("rcx") _, out("rsi") _, out("rdi") _,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _,
        );
    }
}

/// As on x86-64: `sp` steps down a page at a time, `stp` clears upwards, then
/// `X0`-`X17` (`X18` is the platform's).
#[cfg(all(target_arch = "aarch64", not(miri)))]
fn wipe<const DEPTH: usize>(top: usize) {
    const { assert!(DEPTH.trailing_zeros() >= 10) };
    #[allow(unsafe_code, reason = "zeroes the dead stack below the stack pointer")]
    // SAFETY: writes only below `sp`, which inline asm may use as it is not
    // `nostack`, and restores `sp`, which stays 16-byte aligned.
    unsafe {
        core::arch::asm!(
            "mov x9, sp",
            "2:",
            "sub sp, sp, #4096",
            "cmp sp, x10",
            "b.ls 3f",
            "str xzr, [sp]",
            "b 2b",
            "3:",
            "mov sp, x10",
            "4:",
            "stp xzr, xzr, [x10], #16",
            "cmp x10, x9",
            "b.lo 4b",
            "mov sp, x9",
            "mov x0, xzr", "mov x1, xzr", "mov x2, xzr", "mov x3, xzr",
            "mov x4, xzr", "mov x5, xzr", "mov x6, xzr", "mov x7, xzr",
            "mov x8, xzr", "mov x9, xzr", "mov x10, xzr", "mov x11, xzr",
            "mov x12, xzr", "mov x13, xzr", "mov x14, xzr", "mov x15, xzr",
            "mov x16, xzr", "mov x17, xzr",
            inout("x10") top.wrapping_sub(DEPTH) => _,
            out("x0") _, out("x1") _, out("x2") _, out("x3") _,
            out("x4") _, out("x5") _, out("x6") _, out("x7") _,
            out("x8") _, out("x9") _, out("x11") _, out("x12") _,
            out("x13") _, out("x14") _, out("x15") _, out("x16") _, out("x17") _,
        );
    }
}

/// Elsewhere, and under Miri: a local of `DEPTH` bytes, zeroed. It starts
/// below this call's own frame, and general-purpose registers keep theirs.
#[cfg(not(all(any(target_arch = "x86_64", target_arch = "aarch64"), not(miri))))]
#[inline(never)]
fn wipe<const DEPTH: usize>(_top: usize) {
    use super::zeroize::Zeroize;
    // Miri has no dead stack to read, and takes seconds over this.
    if cfg!(not(miri)) {
        let mut dead = [0u8; DEPTH];
        dead.zeroize();
    }
}
