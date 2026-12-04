//! The root of glomar's DRBG tree (SP 800-90C §7.1.2.1): an RBG2(NP)
//! construction (§5) whose `HMAC_DRBG` with SHA-512 is instantiated from
//! both sources at once, concatenated and counted by Method 2 (§2.3), and
//! seeds every [`Drbg`](super::Drbg).
//!
//! Each source alone brings 512 bits, over the 3s/2 = 384 the 256-bit
//! strength needs (§5.2.1, item 3), so the root holds if either does. Every
//! request first reseeds from the operating system (prediction resistance,
//! §2.4.2). With `std` one root serves the process; without, each
//! [`seed`] instantiates its own.

use super::hmac_drbg::HmacDrbg;
use super::{jitter, os_fill, self_test};
use crate::digest;
use crate::error::Unspecified;
use crate::platform::zeroize::Zeroizing;

/// The operating system's entropy input, then the nonce: s/2 bits (SP
/// 800-90A §8.6.7), twice over.
const OS_ENTROPY: usize = 64;
const NONCE: usize = 32;

/// Prediction resistance's reseed: twice the s bits it needs (§5.2.3).
const RESEED: usize = 64;

/// Fills `out` from the root, reseeded first with `additional` as the
/// reseed's additional input.
#[cfg(feature = "std")]
pub(super) fn seed(out: &mut [u8], additional: &[u8]) -> Result<(), Unspecified> {
    static ROOT: std::sync::Mutex<Option<HmacDrbg>> = std::sync::Mutex::new(None);
    let mut root = ROOT.lock().map_err(|_| Unspecified)?;
    if root.is_none() {
        *root = Some(instantiate()?);
    }
    generate(root.as_mut().ok_or(Unspecified)?, out, additional)
}

#[cfg(not(feature = "std"))]
pub(super) fn seed(out: &mut [u8], additional: &[u8]) -> Result<(), Unspecified> {
    generate(&mut instantiate()?, out, additional)
}

/// SP 800-90A §9.1, after the self-tests: entropy input from the operating
/// system and the jitter source where there is one, a nonce from the
/// operating system, and [`machine`] as the personalization string.
fn instantiate() -> Result<HmacDrbg, Unspecified> {
    self_test::run()?;
    let mut jitter = Zeroizing([0; jitter::OUTPUT_LEN]);
    let jitter_len = if jitter::AVAILABLE {
        jitter::entropy(&mut jitter)?;
        jitter::OUTPUT_LEN
    } else {
        0
    };
    let mut os = Zeroizing([0; OS_ENTROPY + NONCE]);
    os_fill(&mut *os)?;
    let machine = Zeroizing(machine(core::ptr::from_ref(&os).addr()));
    let (entropy, nonce) = os.split_at(OS_ENTROPY);
    Ok(HmacDrbg::instantiate(
        &digest::SHA512,
        &[
            entropy,
            jitter.get(..jitter_len).unwrap_or_default(),
            nonce,
            &*machine,
        ],
    ))
}

/// One request with prediction resistance (SP 800-90A §9.3.1 steps 7 and
/// 8): reseed from the operating system, then generate.
fn generate(root: &mut HmacDrbg, out: &mut [u8], additional: &[u8]) -> Result<(), Unspecified> {
    let mut entropy = Zeroizing([0; RESEED]);
    os_fill(&mut *entropy)?;
    root.reseed(&*entropy, additional);
    root.generate(out, &[]);
    Ok(())
}

/// Three 64-bit words, then [`cpu_id`]'s 14 registers.
const MACHINE_LEN: usize = 3 * 8 + 14 * 4;

/// What sets this process and machine apart, without system calls: the
/// cycle counter, the `stack` address and a static's (both moved by ASLR),
/// and the CPU's identity. Zero where unavailable.
fn machine(stack: usize) -> [u8; MACHINE_LEN] {
    let mut out = [0; MACHINE_LEN];
    let static_addr = core::ptr::from_ref(&digest::SHA512).addr();
    let [stack, static_addr] =
        [stack, static_addr].map(|addr| u64::try_from(addr).unwrap_or_default());
    if let Some((head, cpu)) = out.split_first_chunk_mut::<24>() {
        let words = [jitter::counter(), stack, static_addr];
        for (chunk, word) in head.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *chunk = word.to_le_bytes();
        }
        cpu_id(cpu);
    }
    out
}

/// CPUID leaf 1's signature and initial APIC ID (`EAX`, `EBX`), and the
/// brand string (leaves `0x8000_0002` to `0x8000_0004`) where reported.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn cpu_id(out: &mut [u8]) {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::__cpuid;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::__cpuid;

    let leaf1 = __cpuid(1);
    let brand = (__cpuid(0x8000_0000).eax >= 0x8000_0004)
        .then(|| {
            (0x8000_0002..=0x8000_0004).flat_map(|leaf| {
                let r = __cpuid(leaf);
                [r.eax, r.ebx, r.ecx, r.edx]
            })
        })
        .into_iter()
        .flatten();
    let regs = [leaf1.eax, leaf1.ebx].into_iter().chain(brand);
    for (chunk, reg) in out.as_chunks_mut::<4>().0.iter_mut().zip(regs) {
        *chunk = reg.to_le_bytes();
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
const fn cpu_id(_: &mut [u8]) {}
