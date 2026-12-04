//! x86 and x86-64: vector barriers, the register and stack wipes, RDTSC.
//!
//! The vector parts need SSE2 in the target. Soft-float targets (UEFI,
//! `x86_64-unknown-none`) and i586 have no vector tiers, so glomar leaves
//! their vector registers alone.

#[cfg(target_arch = "x86")]
use core::arch::x86::_rdtsc;
#[cfg(all(target_arch = "x86", target_feature = "sse2"))]
use core::arch::x86::{__m128i, __m256i, __m512i};
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::_rdtsc;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use core::arch::x86_64::{__m128i, __m256i, __m512i};

#[cfg(target_feature = "sse2")]
use crate::platform::cpu::{VectorRegisters, vector_registers};
use core::arch::asm;

/// `$op rN, rN` (or `$op rN, rN, rN` after `3`) for each `N`: the XOR
/// zeroing idiom, one line per register.
#[cfg_attr(
    not(target_feature = "sse2"),
    allow(
        unused_macros,
        unused_macro_rules,
        reason = "without SSE2 only x86-64's stack wipe zeroes registers"
    )
)]
macro_rules! zero {
    (3 $op:literal $r:literal $($n:literal)+) => {
        concat!($($op, " ", $r, $n, ", ", $r, $n, ", ", $r, $n, "\n"),+)
    };
    ($op:literal $r:literal $($n:literal)+) => {
        concat!($($op, " ", $r, $n, ", ", $r, $n, "\n"),+)
    };
}

/// [`opaque256`] on a 128-bit register.
#[cfg(target_feature = "sse2")]
pub(crate) fn opaque128(mut v: __m128i) -> __m128i {
    #[allow(unsafe_code, reason = "an empty asm block")]
    // SAFETY: claims to read and write one register; touches no memory,
    // stack or flags.
    unsafe {
        asm!("/* {0} */", inout(xmm_reg) v, options(pure, nomem, nostack, preserves_flags));
    }
    v
}

/// `v`, opaque to the optimiser, so LLVM cannot fuse the operations on
/// either side into one outside Intel's DOIT list (VNNI's VPDPWSSD from
/// VPMADDWD and VPADDD, or VBLENDVPS from mask arithmetic), nor split one
/// shuffle into two (PSHUFB by a constant into PSHUFLW and PSHUFHW).
#[cfg(target_feature = "sse2")]
#[target_feature(enable = "avx")]
pub(crate) fn opaque256(mut v: __m256i) -> __m256i {
    #[allow(unsafe_code, reason = "an empty asm block")]
    // SAFETY: as `opaque128`.
    unsafe {
        asm!("/* {0} */", inout(ymm_reg) v, options(pure, nomem, nostack, preserves_flags));
    }
    v
}

/// [`opaque256`] on a 512-bit register.
#[cfg(target_feature = "sse2")]
#[target_feature(enable = "avx512f")]
pub(crate) fn opaque512(mut v: __m512i) -> __m512i {
    #[allow(unsafe_code, reason = "an empty asm block")]
    // SAFETY: as `opaque128`.
    unsafe {
        asm!("/* {0} */", inout(zmm_reg) v, options(pure, nomem, nostack, preserves_flags));
    }
    v
}

/// Zeroes every vector register the CPU has, and the AVX-512 masks, which
/// compares can leave secret. Not inlined, so asm-audit finds `VZEROALL`
/// here only.
#[cfg(target_feature = "sse2")]
#[inline(never)]
pub(crate) fn clear_vector_registers() {
    match vector_registers() {
        #[allow(unsafe_code, reason = "enters AVX-512F and VL, which were detected")]
        // SAFETY: `vector_registers` found AVX-512F and AVX-512VL.
        VectorRegisters::Avx512Vl => unsafe { zmm_vl() },
        #[allow(unsafe_code, reason = "enters AVX-512F, which was detected")]
        // SAFETY: `vector_registers` found AVX-512F.
        VectorRegisters::Avx512 => unsafe { zmm() },
        #[allow(unsafe_code, reason = "enters AVX, which was detected")]
        // SAFETY: `vector_registers` found AVX.
        VectorRegisters::Avx => unsafe { ymm() },
        VectorRegisters::Sse => xmm(),
    }
}

/// No vector tiers without SSE2, so nothing to clear.
#[cfg(not(target_feature = "sse2"))]
pub(crate) const fn clear_vector_registers() {}

/// `VZEROALL` zeroes all of `ZMM0`-`ZMM15`, and an EVEX write to `XMMn`
/// zeroes the rest of `ZMMn`, with no 512-bit operation to lower the clock.
/// 32-bit mode has only the first eight.
#[cfg(target_feature = "sse2")]
#[target_feature(enable = "avx512f,avx512vl")]
fn zmm_vl() {
    #[allow(unsafe_code, reason = "zeroes vector and mask registers")]
    // SAFETY: writes only registers `clobber_abi("C")` declares.
    unsafe {
        asm!(
            "vzeroall",
            #[cfg(target_arch = "x86_64")]
            zero!(3 "vpxord" "xmm" 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31),
            zero!(3 "kxorw" "k" 0 1 2 3 4 5 6 7),
            clobber_abi("C"),
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// As [`zmm_vl`], with the 512-bit form, which needs no VL.
#[cfg(target_feature = "sse2")]
#[target_feature(enable = "avx512f")]
fn zmm() {
    #[allow(unsafe_code, reason = "zeroes vector and mask registers")]
    // SAFETY: writes only registers `clobber_abi("C")` declares.
    unsafe {
        asm!(
            "vzeroall",
            #[cfg(target_arch = "x86_64")]
            zero!(3 "vpxord" "zmm" 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31),
            zero!(3 "kxorw" "k" 0 1 2 3 4 5 6 7),
            clobber_abi("C"),
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[cfg(target_feature = "sse2")]
#[target_feature(enable = "avx")]
fn ymm() {
    #[allow(unsafe_code, reason = "zeroes vector registers")]
    // SAFETY: writes only registers `clobber_abi("C")` declares.
    unsafe {
        asm!(
            "vzeroall",
            clobber_abi("C"),
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Without AVX there are no upper halves to clear.
#[cfg(target_feature = "sse2")]
fn xmm() {
    #[cfg(target_arch = "x86_64")]
    #[allow(unsafe_code, reason = "zeroes vector registers")]
    // SAFETY: writes only registers `clobber_abi("C")` declares.
    unsafe {
        asm!(
            zero!("xorps" "xmm" 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15),
            clobber_abi("C"),
            options(nomem, nostack, preserves_flags),
        );
    }
    #[cfg(target_arch = "x86")]
    #[allow(unsafe_code, reason = "zeroes vector registers")]
    // SAFETY: writes only registers `clobber_abi("C")` declares.
    unsafe {
        asm!(
            zero!("xorps" "xmm" 0 1 2 3 4 5 6 7),
            clobber_abi("C"),
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Zeroes the caller-saved general-purpose registers, then the stack from
/// `bottom` up to the stack pointer, if `bottom` is below it. `rsp` first
/// steps down a page at a time with a store on each, as a stack probe does,
/// so a stack too short faults on its guard page; it then stays at `bottom`
/// while `rep stosb` clears upwards, so a signal taken meanwhile lands below
/// the wipe.
#[cfg(target_arch = "x86_64")]
pub(crate) fn wipe_stack(bottom: usize) {
    #[allow(unsafe_code, reason = "zeroes the dead stack below the stack pointer")]
    // SAFETY: writes only below `rsp`, which inline asm may use as it is not
    // `nostack`: a `bottom` at or above `rsp` writes nothing, rather than a
    // wrapped count over the live stack. Restores `rsp` (`rdi` ends where it
    // started); `DF` stays clear.
    unsafe {
        asm!(
            zero!("xor" "r" 8 9 10 11),
            "xor eax, eax",
            "xor esi, esi",
            "xor edi, edi",
            "mov rcx, rsp",
            "cmp rdx, rcx",
            "jae 4f",
            "2:",
            "sub rsp, 4096",
            "cmp rsp, rdx",
            "jbe 3f",
            "mov byte ptr [rsp], 0",
            "jmp 2b",
            "3:",
            "mov rsp, rdx",
            "mov rdi, rdx",
            "sub rcx, rdx",
            "rep stosb",
            "mov rsp, rdi",
            "4:",
            inout("rdx") bottom => _,
            out("rax") _, out("rcx") _, out("rsi") _, out("rdi") _,
            clobber_abi("C"),
        );
    }
}

/// As on x86-64; `eax`, `ecx` and `edx` are the only caller-saved
/// general-purpose registers, and the wipe overwrites all three.
#[cfg(target_arch = "x86")]
pub(crate) fn wipe_stack(bottom: usize) {
    #[allow(unsafe_code, reason = "zeroes the dead stack below the stack pointer")]
    // SAFETY: as on x86-64, with `esp` and `edi`.
    unsafe {
        asm!(
            "xor eax, eax",
            "mov ecx, esp",
            "cmp edx, ecx",
            "jae 4f",
            "2:",
            "sub esp, 4096",
            "cmp esp, edx",
            "jbe 3f",
            "mov byte ptr [esp], 0",
            "jmp 2b",
            "3:",
            "mov esp, edx",
            "mov edi, edx",
            "sub ecx, edx",
            "rep stosb",
            "mov esp, edi",
            "4:",
            inout("edx") bottom => _,
            out("eax") _, out("ecx") _, out("edi") _,
            clobber_abi("C"),
        );
    }
}

/// The time-stamp counter.
pub(crate) fn counter() -> u64 {
    #[allow(unsafe_code, reason = "_rdtsc is an unsafe intrinsic")]
    // SAFETY: RDTSC exists on every x86 CPU Rust targets and touches no memory.
    unsafe {
        _rdtsc()
    }
}
