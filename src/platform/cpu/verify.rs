//! Kani proofs that dispatch enters a tier only where the CPU and OS
//! support every target feature its kernels enable, rustc's implied ones
//! included, and that it does not miss a tier they do support.
//!
//! [`families!`](super::families)' `proofs` run [`x86`] or [`arm`] once per
//! tier, with that tier's features. The CPU is a [`Cpu`]: any CPUID and XCR0
//! values at all, as a hypervisor or emulator may report, answered as the
//! Intel SDM's CPUID and XGETBV pseudocode does. What each feature needs is
//! [`Cpu::has`], transcribed from the SDM's tables, apart from the
//! detection under proof; `tests` check it and the implied features against
//! `std`'s detection and rustc.

/// The target features rustc enables with each one a tier names, beyond the
/// target's baseline (`rustc --print cfg -C target-feature=+<feature>`).
const X86_IMPLIED: &[(&str, &[&str])] = &[
    ("aes", &[]),
    ("pclmulqdq", &[]),
    ("ssse3", &["sse3"]),
    ("sse4.1", &["sse3", "ssse3"]),
    ("avx", &["sse3", "ssse3", "sse4.1", "sse4.2"]),
    ("avx2", &["sse3", "ssse3", "sse4.1", "sse4.2", "avx"]),
    (
        "avx512f",
        &[
            "sse3", "ssse3", "sse4.1", "sse4.2", "avx", "avx2", "fma", "f16c",
        ],
    ),
    (
        "avx512bw",
        &[
            "sse3", "ssse3", "sse4.1", "sse4.2", "avx", "avx2", "fma", "f16c", "avx512f",
        ],
    ),
    (
        "avx512vl",
        &[
            "sse3", "ssse3", "sse4.1", "sse4.2", "avx", "avx2", "fma", "f16c", "avx512f",
        ],
    ),
    (
        "vaes",
        &["sse3", "ssse3", "sse4.1", "sse4.2", "avx", "avx2", "aes"],
    ),
    (
        "vpclmulqdq",
        &["sse3", "ssse3", "sse4.1", "sse4.2", "avx", "pclmulqdq"],
    ),
    ("sha", &[]),
    ("bmi1", &[]),
    ("bmi2", &[]),
    ("gfni", &[]),
    ("adx", &[]),
];

/// As [`X86_IMPLIED`], on `AArch64`.
const ARM_IMPLIED: &[(&str, &[&str])] = &[
    ("neon", &[]),
    ("aes", &["neon"]),
    ("sha2", &["neon"]),
    ("sha3", &["neon", "sha2"]),
    ("sm4", &["neon"]),
];

#[cfg(kani)]
fn implied(table: &[(&str, &'static [&'static str])], feature: &str) -> &'static [&'static str] {
    table
        .iter()
        .find(|(name, _)| *name == feature)
        .map_or(&[], |(_, implied)| implied)
}

use super::detect::reg::{EBX, ECX, EDX};

const fn bit(reg: u32, n: u32) -> bool {
    (reg >> n) & 1 == 1
}

/// A CPU as CPUID and XGETBV describe it.
#[derive(Clone, Copy)]
pub(super) struct Cpu {
    /// CPUID.0:EAX, the highest basic leaf.
    max: u32,
    /// `[EAX, EBX, ECX, EDX]` of leaves 0, 1 and 7 (subleaf 0), and of any
    /// other leaf or subleaf.
    leaf0: [u32; 4],
    leaf1: [u32; 4],
    leaf7: [u32; 4],
    other: [u32; 4],
    xcr0: u64,
}

impl Cpu {
    #[cfg(kani)]
    fn any() -> Self {
        Self {
            max: kani::any(),
            leaf0: kani::any(),
            leaf1: kani::any(),
            leaf7: kani::any(),
            other: kani::any(),
            xcr0: kani::any(),
        }
    }

    // CPUID
    // REFERENCE: Intel SDM Vol. 2A, CPUID—CPU Identification, "Operation"
    //
    // NOTE: the leaves `features` does not read return any values.
    const fn cpuid(&self, eax: u32, ecx: u32) -> [u32; 4] {
        // (* If a value entered for CPUID.EAX is higher than the maximum input
        // value for basic or extended function for that processor then the
        // data for the highest basic information leaf is returned. *)
        let eax = if eax > self.max && eax < 0x8000_0000 {
            self.max
        } else {
            eax
        };
        // CASE (EAX) OF
        match (eax, ecx) {
            // EAX = 0:
            //     EAX ← Highest basic function input value understood by CPUID;
            //     EBX, EDX, ECX ← Vendor identification string;
            (0, _) => {
                let [_, ebx, ecx, edx] = self.leaf0;
                [self.max, ebx, ecx, edx]
            }
            // EAX = 1H:
            //     ECX ← Feature flags; (* See Figure 3-7. *)
            //     EDX ← Feature flags; (* See Figure 3-8. *)
            (1, _) => self.leaf1,
            // EAX = 7H:
            //     EBX, ECX, EDX ← Structured Extended Feature Flags (ECX = 0)
            (7, 0) => self.leaf7,
            // Any other leaf or subleaf.
            _ => self.other,
        }
        // ESAC;
    }

    // XGETBV
    // REFERENCE: Intel SDM Vol. 2C, XGETBV—Get Value of Extended Control Register
    fn xgetbv(&self, ecx: u32) -> u64 {
        let leaf1 = if self.max >= 1 { self.leaf1 } else { [0; 4] };
        // #UD If CPUID.01H:ECX.XSAVE[bit 26] = 0.
        assert!(bit(leaf1[ECX], 26), "XGETBV: #UD, no XSAVE");
        // #UD If CR4.OSXSAVE[bit 18] = 0.
        // (* CPUID.01H:ECX.OSXSAVE[bit 27] reflects CR4.OSXSAVE. *)
        assert!(bit(leaf1[ECX], 27), "XGETBV: #UD, CR4.OSXSAVE = 0");
        // #GP(0) If an invalid XCR is specified in ECX.
        assert!(ecx == 0, "XGETBV: #GP(0)");
        // EDX:EAX ← XCR[ECX];
        self.xcr0
    }

    /// Whether this CPU and its OS support `feature`. Leaf 1 exists from
    /// CPUID.0:EAX = 1, leaf 7 from 7; XCR0 is readable once XSAVE and
    /// OSXSAVE are reported (XGETBV).
    fn has(&self, feature: &str) -> bool {
        let leaf1 = if self.max >= 1 { self.leaf1 } else { [0; 4] };
        let leaf7 = if self.max >= 7 { self.leaf7 } else { [0; 4] };
        let xcr0 = if bit(leaf1[ECX], 26) && bit(leaf1[ECX], 27) {
            self.xcr0
        } else {
            0
        };
        // Vol. 1 §14.3: XCR0[2:1] (SSE and AVX state) for VEX encodings;
        // §15.2: and XCR0[7:5] (opmask, ZMM_Hi256, Hi16_ZMM) for EVEX.
        let avx_state = xcr0 & 0b110 == 0b110;
        let avx512_state = avx_state && xcr0 & 0b1110_0000 == 0b1110_0000;
        match feature {
            // Vol. 2A, Figure 3-8: CPUID.01H:EDX.
            "sse" => bit(leaf1[EDX], 25),
            "sse2" => bit(leaf1[EDX], 26),
            // Figure 3-7: CPUID.01H:ECX.
            "sse3" => bit(leaf1[ECX], 0),
            "pclmulqdq" => bit(leaf1[ECX], 1),
            "ssse3" => bit(leaf1[ECX], 9),
            "fma" => bit(leaf1[ECX], 12) && avx_state,
            "sse4.1" => bit(leaf1[ECX], 19),
            "sse4.2" => bit(leaf1[ECX], 20),
            "aes" => bit(leaf1[ECX], 25),
            "avx" => bit(leaf1[ECX], 28) && avx_state,
            "f16c" => bit(leaf1[ECX], 29) && avx_state,
            // Table 3-8, leaf 07H, subleaf 0: EBX, then ECX.
            "bmi1" => bit(leaf7[EBX], 3),
            "avx2" => bit(leaf7[EBX], 5) && avx_state,
            "bmi2" => bit(leaf7[EBX], 8),
            "adx" => bit(leaf7[EBX], 19),
            "avx512f" => bit(leaf7[EBX], 16) && avx512_state,
            "sha" => bit(leaf7[EBX], 29),
            "avx512bw" => bit(leaf7[EBX], 30) && avx512_state,
            "avx512vl" => bit(leaf7[EBX], 31) && avx512_state,
            "vaes" => bit(leaf7[ECX], 9) && avx_state,
            "gfni" => bit(leaf7[ECX], 8),
            "vpclmulqdq" => bit(leaf7[ECX], 10) && avx_state,
            _ => false,
        }
    }

    /// [`Self::has`] for `feature` and everything rustc enables with it.
    #[cfg(kani)]
    fn has_all(&self, feature: &str) -> bool {
        self.has(feature) && implied(X86_IMPLIED, feature).iter().all(|f| self.has(f))
    }
}

/// `AT_HWCAP` (Linux `arch/arm64/include/uapi/asm/hwcap.h`) as Rust's
/// `AArch64` target features group it.
#[cfg(kani)]
fn arm_has(hwcap: u64, feature: &str) -> bool {
    let cap = |n: u32| (hwcap >> n) & 1 == 1;
    match feature {
        // HWCAP_FP, HWCAP_ASIMD.
        "neon" => cap(0) && cap(1),
        // HWCAP_AES, HWCAP_PMULL.
        "aes" => cap(3) && cap(4),
        // HWCAP_SHA1, HWCAP_SHA2.
        "sha2" => cap(5) && cap(6),
        // HWCAP_SHA3, HWCAP_SHA512.
        "sha3" => cap(17) && cap(21),
        // HWCAP_SM3, HWCAP_SM4.
        "sm4" => cap(18) && cap(19),
        _ => false,
    }
}

/// An x86 tier with `features`, whose detection bits are `bits`: entered
/// only with all of them, and entered whenever the CPU has them all (and
/// SSE2, which every x86-64 CPU has).
#[cfg(kani)]
pub(super) fn x86(bits: u32, features: &[&str]) {
    let cpu = Cpu::any();
    let found = super::detect::features(|eax, ecx| cpu.cpuid(eax, ecx), || cpu.xgetbv(0));
    let supported = features.iter().all(|f| cpu.has_all(f));
    if found & bits == bits {
        assert!(supported, "a tier without its features");
    }
    if supported && cpu.has("sse") && cpu.has("sse2") {
        assert!(found & bits == bits, "a supported tier missed");
    }
}

/// As [`x86`], from `AT_HWCAP`.
#[cfg(kani)]
pub(super) fn arm(bits: u64, features: &[&str]) {
    let hwcap: u64 = kani::any();
    let supported = features
        .iter()
        .all(|f| arm_has(hwcap, f) && implied(ARM_IMPLIED, f).iter().all(|g| arm_has(hwcap, g)));
    assert_eq!(hwcap & bits == bits, supported);
}

/// [`x86`], for the x86-64 Unix tiers.
#[cfg(kani)]
pub(super) fn x64(bits: u32, features: &[&str]) {
    x86(bits, features);
}

/// [`arm`], for the `AArch64` Unix tiers.
#[cfg(kani)]
pub(super) fn a64(bits: u64, features: &[&str]) {
    arm(bits, features);
}

/// Each way `asm::clear_vector_registers` can go, with the features it
/// enters.
#[cfg(kani)]
#[kani::proof]
fn vector_registers() {
    use super::detect::feature_bit;
    let cpu = Cpu::any();
    let found = super::detect::features(|eax, ecx| cpu.cpuid(eax, ecx), || cpu.xgetbv(0));
    let (f, vl, avx) = (
        feature_bit!(x86 "avx512f"),
        feature_bit!(x86 "avx512vl"),
        feature_bit!(x86 "avx"),
    );
    if found & (f | vl) == f | vl {
        assert!(cpu.has_all("avx512f") && cpu.has_all("avx512vl"));
    }
    if found & f == f {
        assert!(cpu.has_all("avx512f"));
    }
    if found & avx == avx {
        assert!(cpu.has_all("avx"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::process::Command;
    use std::string::String;
    use std::vec::Vec;

    /// The features `rustc` enables beyond `target`'s baseline with `+feature`.
    fn rustc_enables(target: &str, feature: Option<&str>) -> Vec<String> {
        let mut rustc = Command::new("rustc");
        rustc.args(["--print", "cfg", "--target", target]);
        if let Some(feature) = feature {
            rustc.arg(format!("-Ctarget-feature=+{feature}"));
        }
        let out = String::from_utf8(rustc.output().unwrap().stdout).unwrap();
        out.lines()
            .filter_map(|line| line.strip_prefix("target_feature=\""))
            .map(|f| f.trim_end_matches('"').into())
            .collect()
    }

    /// Each table lists every feature rustc adds with a name, and only ones
    /// it enables (the baseline's may be listed, as `neon` is for the
    /// targets without it).
    #[test]
    fn implied_matches_rustc() {
        for (table, target) in [
            (X86_IMPLIED, "x86_64-unknown-linux-gnu"),
            (ARM_IMPLIED, "aarch64-unknown-linux-gnu"),
        ] {
            let baseline = rustc_enables(target, None);
            for (name, implied) in table {
                let enabled = rustc_enables(target, Some(name));
                for f in &enabled {
                    let listed = implied.contains(&f.as_str()) || f == name;
                    assert!(listed || baseline.contains(f), "{target} +{name}: {f}");
                }
                for f in *implied {
                    assert!(enabled.iter().any(|e| e == f), "{target} +{name}: {f}");
                }
            }
        }
    }

    /// The host's CPU as the model: `has` against `std`'s detection, and the
    /// model's answers against the CPU's.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn has_matches_std() {
        use core::arch::x86_64::{__cpuid_count, _xgetbv};
        let leaf = |eax, ecx| {
            let r = __cpuid_count(eax, ecx);
            [r.eax, r.ebx, r.ecx, r.edx]
        };
        let leaf1 = leaf(1, 0);
        let xcr0 = if bit(leaf1[ECX], 26) && bit(leaf1[ECX], 27) {
            #[allow(unsafe_code, reason = "reads XCR0 for the model")]
            // SAFETY: XSAVE and OSXSAVE are set.
            unsafe {
                _xgetbv(0)
            }
        } else {
            0
        };
        let cpu = Cpu {
            max: leaf(0, 0)[0],
            leaf0: leaf(0, 0),
            leaf1,
            leaf7: leaf(7, 0),
            other: [0; 4],
            xcr0,
        };
        macro_rules! check {
            ($($f:tt)+) => {$(
                assert_eq!(cpu.has($f), std::arch::is_x86_feature_detected!($f), $f);
            )+};
        }
        check!("sse" "sse2" "sse3" "pclmulqdq" "ssse3" "fma" "sse4.1" "sse4.2" "aes" "avx" "f16c"
            "bmi1" "avx2" "bmi2" "avx512f" "sha" "avx512bw" "avx512vl" "vaes" "vpclmulqdq" "gfni" "adx");
        let model =
            super::super::detect::features(|eax, ecx| cpu.cpuid(eax, ecx), || cpu.xgetbv(0));
        assert_eq!(model, super::super::detect::features(leaf, || xcr0));
    }
}
