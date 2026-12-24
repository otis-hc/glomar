//! `AArch64`: the register and stack wipes, `PSTATE.DIT`, the virtual counter,
//! and the SM3 and SM4 instructions.

use core::arch::asm;

/// `$op` on each register `N`, as `$op <prefix>N, <operand>`.
macro_rules! each {
    ($op:literal $r:literal [$($n:literal)+] $operand:literal) => {
        concat!($($op, " ", $r, $n, $operand, "\n"),+)
    };
}

/// Zeroes `V0`-`V31` (and so the SVE `Z` registers, whose upper bits an
/// Advanced SIMD write clears), and on SVE builds the predicates, which
/// compares can leave secret. The low halves of `V8`-`V15` are
/// callee-saved: the compiler restores the caller's values there.
#[cfg(target_feature = "neon")]
#[inline(never)]
pub(crate) fn clear_vector_registers() {
    #[allow(unsafe_code, reason = "zeroes vector and predicate registers")]
    // SAFETY: writes only registers `clobber_abi("C")` declares.
    unsafe {
        asm!(
            each!("movi" "v" [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15
                16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31] ".16b, #0"),
            #[cfg(target_feature = "sve")]
            each!("pfalse" "p" [0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15] ".b"),
            clobber_abi("C"),
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Soft-float targets have no FP or SIMD registers in use.
#[cfg(not(target_feature = "neon"))]
pub(crate) const fn clear_vector_registers() {}

/// Zeroes `X0`-`X17` but the two it works in (`X18` is the platform's),
/// then the stack from `bottom`, rounded down to 16 bytes, up to the stack
/// pointer, if that is below it: `sp` steps down a page at a time with a
/// store on each, as a stack probe does, then stays at `bottom` while `stp`
/// clears upwards, so a signal taken meanwhile lands below the wipe.
pub(crate) fn wipe_stack(bottom: usize) {
    #[allow(unsafe_code, reason = "zeroes the dead stack below the stack pointer")]
    // SAFETY: writes only below `sp`, which inline asm may use as it is not
    // `nostack`: `bottom` at or above `sp` writes nothing, and as `sp` and
    // `bottom` are both 16-byte aligned, the 16-byte `stp`s end exactly at
    // `sp`. Restores `sp`, which stays 16-byte aligned.
    unsafe {
        asm!(
            each!("mov" "x" [0 1 2 3 4 5 6 7 8 11 12 13 14 15 16 17] ", xzr"),
            "mov x9, sp",
            "cmp x10, x9",
            "b.hs 5f",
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
            "5:",
            inout("x10") bottom & !15 => _,
            out("x9") _,
            clobber_abi("C"),
        );
    }
}

/// `PSTATE.DIT`, as `S3_3_C4_C2_5` so the assembler needs no `+dit`; the
/// flag is bit 24. Callers check `FEAT_DIT` first.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) mod dit {
    use core::arch::asm;

    const DIT: u64 = 1 << 24;

    pub(crate) fn read() -> bool {
        let value: u64;
        #[allow(unsafe_code, reason = "reads PSTATE.DIT")]
        // SAFETY: an MRS of DIT, which the caller confirmed exists; it reads
        // one system register into one general register.
        unsafe {
            asm!("mrs {0}, s3_3_c4_c2_5", out(reg) value, options(nostack, preserves_flags));
        }
        value & DIT != 0
    }

    /// Without `nomem`, also a compiler barrier: secret operations are not
    /// moved out from between two writes.
    pub(crate) fn write(on: bool) {
        let value = if on { DIT } else { 0 };
        #[allow(unsafe_code, reason = "writes PSTATE.DIT")]
        // SAFETY: an MSR of DIT, which the caller confirmed exists; it
        // changes only PSTATE.DIT, not the condition flags.
        unsafe {
            asm!("msr s3_3_c4_c2_5, {0}", in(reg) value, options(nostack, preserves_flags));
        }
    }

    /// Holds later instructions until a [`write`] took effect: Apple's
    /// sequence for CPUs that may lack `FEAT_SB`, as `aws-lc` issues it.
    #[cfg(target_vendor = "apple")]
    pub(crate) fn synchronize() {
        #[allow(unsafe_code, reason = "waits for the PSTATE.DIT write")]
        // SAFETY: barriers, which change no register, memory, stack or flags.
        unsafe {
            asm!("dsb nsh", "isb", options(nostack, preserves_flags));
        }
    }
}

/// The virtual counter: readable at EL0 on Linux, Windows and Apple
/// platforms.
pub(crate) fn counter() -> u64 {
    let value: u64;
    #[allow(unsafe_code, reason = "no intrinsic reads CNTVCT_EL0")]
    // SAFETY: reads a system register; no memory or stack access.
    unsafe {
        asm!("mrs {}, cntvct_el0", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// The SM3 and SM4 instructions (Arm ARM, A64, `FEAT_SM3` and `FEAT_SM4`),
/// whose intrinsics are unstable (`stdarch_neon_sm4`). Each is one
/// instruction on vector registers; `d` is read too where the instruction
/// reads its destination.
#[cfg(all(target_endian = "little", target_feature = "neon"))]
pub(crate) mod sm {
    use core::arch::aarch64::uint32x4_t;
    use core::arch::asm;

    macro_rules! ops {
        ($(
            $(#[$doc:meta])*
            fn $name:ident $(<const $i:ident: i32>)? ($($d:ident)? $(, $arg:ident)*);
            $template:literal;
        )+) => {$(
            $(#[$doc])*
            #[inline]
            #[target_feature(enable = "sm4")]
            pub(crate) fn $name $(<const $i: i32>)? ($($d: uint32x4_t,)? $($arg: uint32x4_t),*) -> uint32x4_t {
                ops!(@body $template, [$($d)?], [$($arg),*], [$($i)?])
            }
        )+};
        (@body $template:literal, [$d:ident], [$($arg:ident),*], [$($i:ident)?]) => {{
            let mut $d = $d;
            #[allow(unsafe_code, reason = "an SM3 or SM4 instruction")]
            // SAFETY: one instruction on vector registers, enabled by this
            // function's target feature; no memory, stack or flags.
            unsafe {
                asm!($template, d = inout(vreg) $d, $($arg = in(vreg) $arg,)* $(i = const $i,)?
                    options(pure, nomem, nostack, preserves_flags));
            }
            $d
        }};
        (@body $template:literal, [], [$($arg:ident),*], [$($i:ident)?]) => {{
            let d: uint32x4_t;
            #[allow(unsafe_code, reason = "an SM3 or SM4 instruction")]
            // SAFETY: as above.
            unsafe {
                asm!($template, d = lateout(vreg) d, $($arg = in(vreg) $arg,)* $(i = const $i,)?
                    options(pure, nomem, nostack, preserves_flags));
            }
            d
        }};
    }

    ops! {
        fn sm3partw1(d, n, m);
            "sm3partw1 {d:v}.4s, {n:v}.4s, {m:v}.4s";
        fn sm3partw2(d, n, m);
            "sm3partw2 {d:v}.4s, {n:v}.4s, {m:v}.4s";
        fn sm3ss1(, n, m, a);
            "sm3ss1 {d:v}.4s, {n:v}.4s, {m:v}.4s, {a:v}.4s";
        fn sm3tt1a<const I: i32>(d, n, m);
            "sm3tt1a {d:v}.4s, {n:v}.4s, {m:v}.s[{i}]";
        fn sm3tt1b<const I: i32>(d, n, m);
            "sm3tt1b {d:v}.4s, {n:v}.4s, {m:v}.s[{i}]";
        fn sm3tt2a<const I: i32>(d, n, m);
            "sm3tt2a {d:v}.4s, {n:v}.4s, {m:v}.s[{i}]";
        fn sm3tt2b<const I: i32>(d, n, m);
            "sm3tt2b {d:v}.4s, {n:v}.4s, {m:v}.s[{i}]";
        /// Four SM4 rounds on the block `d` with the round keys in `n`.
        fn sm4e(d, n);
            "sm4e {d:v}.4s, {n:v}.4s";
        /// The next four round keys after `n`, with the constants in `m`.
        fn sm4ekey(, n, m);
            "sm4ekey {d:v}.4s, {n:v}.4s, {m:v}.4s";
    }
}
