//! Clears the vector and mask registers. A kernel's round keys, states and
//! data stay in them after it returns, until a signal frame, a context switch or a
//! later function's callee-saved spill writes them to memory.

pub(crate) use imp::clear;

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(miri)))]
mod imp {
    use crate::platform::cpu::{VectorRegisters, vector_registers};
    use core::arch::asm;

    /// Zeroes every vector register the CPU has. Not inlined, so asm-audit
    /// finds `VZEROALL` and `KXORW` here only.
    #[inline(never)]
    pub(crate) fn clear() {
        match vector_registers() {
            #[allow(unsafe_code, reason = "enters AVX-512F, which was detected")]
            // SAFETY: `vector_registers` found AVX-512F.
            VectorRegisters::Avx512 => unsafe { avx512() },
            #[allow(unsafe_code, reason = "enters AVX, which was detected")]
            // SAFETY: `vector_registers` found AVX.
            VectorRegisters::Avx => unsafe { avx() },
            VectorRegisters::Sse => sse(),
        }
    }

    /// `VZEROALL` zeroes all of `ZMM0`-`ZMM15`, and `VPXORD` the rest: an
    /// EVEX write to `XMMn` zeroes all of `ZMMn`, with no 512-bit operation
    /// to lower the clock. Then the masks, which compares can leave secret.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f")]
    fn avx512() {
        #[allow(unsafe_code, reason = "zeroes vector registers")]
        // SAFETY: writes only the registers it declares.
        unsafe {
            asm!(
                "vzeroall",
                "vpxord xmm16, xmm16, xmm16", "vpxord xmm17, xmm17, xmm17",
                "vpxord xmm18, xmm18, xmm18", "vpxord xmm19, xmm19, xmm19",
                "vpxord xmm20, xmm20, xmm20", "vpxord xmm21, xmm21, xmm21",
                "vpxord xmm22, xmm22, xmm22", "vpxord xmm23, xmm23, xmm23",
                "vpxord xmm24, xmm24, xmm24", "vpxord xmm25, xmm25, xmm25",
                "vpxord xmm26, xmm26, xmm26", "vpxord xmm27, xmm27, xmm27",
                "vpxord xmm28, xmm28, xmm28", "vpxord xmm29, xmm29, xmm29",
                "vpxord xmm30, xmm30, xmm30", "vpxord xmm31, xmm31, xmm31",
                "kxorw k0, k0, k0", "kxorw k1, k1, k1", "kxorw k2, k2, k2", "kxorw k3, k3, k3",
                "kxorw k4, k4, k4", "kxorw k5, k5, k5", "kxorw k6, k6, k6", "kxorw k7, k7, k7",
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                out("zmm16") _, out("zmm17") _, out("zmm18") _, out("zmm19") _,
                out("zmm20") _, out("zmm21") _, out("zmm22") _, out("zmm23") _,
                out("zmm24") _, out("zmm25") _, out("zmm26") _, out("zmm27") _,
                out("zmm28") _, out("zmm29") _, out("zmm30") _, out("zmm31") _,
                out("k0") _, out("k1") _, out("k2") _, out("k3") _,
                out("k4") _, out("k5") _, out("k6") _, out("k7") _,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    /// 32-bit mode has eight registers, which `VZEROALL` clears whole.
    #[cfg(target_arch = "x86")]
    #[target_feature(enable = "avx512f")]
    fn avx512() {
        avx();
        #[allow(unsafe_code, reason = "zeroes mask registers")]
        // SAFETY: writes only the registers it declares.
        unsafe {
            asm!(
                "kxorw k0, k0, k0", "kxorw k1, k1, k1", "kxorw k2, k2, k2", "kxorw k3, k3, k3",
                "kxorw k4, k4, k4", "kxorw k5, k5, k5", "kxorw k6, k6, k6", "kxorw k7, k7, k7",
                out("k0") _, out("k1") _, out("k2") _, out("k3") _,
                out("k4") _, out("k5") _, out("k6") _, out("k7") _,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    #[target_feature(enable = "avx")]
    fn avx() {
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code, reason = "zeroes vector registers")]
        // SAFETY: writes only the registers it declares.
        unsafe {
            asm!(
                "vzeroall",
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nomem, nostack, preserves_flags),
            );
        }
        #[cfg(target_arch = "x86")]
        #[allow(unsafe_code, reason = "zeroes vector registers")]
        // SAFETY: writes only the registers it declares.
        unsafe {
            asm!(
                "vzeroall",
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    /// Without AVX there are no upper halves to clear.
    #[cfg(target_feature = "sse")]
    fn sse() {
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code, reason = "zeroes vector registers")]
        // SAFETY: writes only the registers it declares.
        unsafe {
            asm!(
                "xorps xmm0, xmm0", "xorps xmm1, xmm1", "xorps xmm2, xmm2", "xorps xmm3, xmm3",
                "xorps xmm4, xmm4", "xorps xmm5, xmm5", "xorps xmm6, xmm6", "xorps xmm7, xmm7",
                "xorps xmm8, xmm8", "xorps xmm9, xmm9", "xorps xmm10, xmm10",
                "xorps xmm11, xmm11", "xorps xmm12, xmm12", "xorps xmm13, xmm13",
                "xorps xmm14, xmm14", "xorps xmm15, xmm15",
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nomem, nostack, preserves_flags),
            );
        }
        #[cfg(target_arch = "x86")]
        #[allow(unsafe_code, reason = "zeroes vector registers")]
        // SAFETY: writes only the registers it declares.
        unsafe {
            asm!(
                "xorps xmm0, xmm0", "xorps xmm1, xmm1", "xorps xmm2, xmm2", "xorps xmm3, xmm3",
                "xorps xmm4, xmm4", "xorps xmm5, xmm5", "xorps xmm6, xmm6", "xorps xmm7, xmm7",
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    /// No SSE in this build, so no kernel wrote a vector register.
    #[cfg(not(target_feature = "sse"))]
    const fn sse() {}
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon", not(miri)))]
mod imp {
    /// Zeroes `V0`-`V31`. The compiler saves and restores the low halves of
    /// `V8`-`V15`, which are callee-saved: they hold the caller's values,
    /// not a kernel's.
    pub(crate) fn clear() {
        #[allow(unsafe_code, reason = "zeroes vector registers")]
        // SAFETY: writes only the registers it declares.
        unsafe {
            core::arch::asm!(
                "movi v0.16b, #0", "movi v1.16b, #0", "movi v2.16b, #0", "movi v3.16b, #0",
                "movi v4.16b, #0", "movi v5.16b, #0", "movi v6.16b, #0", "movi v7.16b, #0",
                "movi v8.16b, #0", "movi v9.16b, #0", "movi v10.16b, #0", "movi v11.16b, #0",
                "movi v12.16b, #0", "movi v13.16b, #0", "movi v14.16b, #0", "movi v15.16b, #0",
                "movi v16.16b, #0", "movi v17.16b, #0", "movi v18.16b, #0", "movi v19.16b, #0",
                "movi v20.16b, #0", "movi v21.16b, #0", "movi v22.16b, #0", "movi v23.16b, #0",
                "movi v24.16b, #0", "movi v25.16b, #0", "movi v26.16b, #0", "movi v27.16b, #0",
                "movi v28.16b, #0", "movi v29.16b, #0", "movi v30.16b, #0", "movi v31.16b, #0",
                out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                out("v28") _, out("v29") _, out("v30") _, out("v31") _,
                options(nomem, nostack, preserves_flags),
            );
        }
    }
}

#[cfg(not(any(
    all(any(target_arch = "x86", target_arch = "x86_64"), not(miri)),
    all(target_arch = "aarch64", target_feature = "neon", not(miri)),
)))]
mod imp {
    /// No vector kernels here (or Miri, which has no registers to read).
    pub(crate) const fn clear() {}
}
