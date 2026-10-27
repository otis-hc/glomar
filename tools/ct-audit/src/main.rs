//! Constant-time audit binary, built with `--cfg tachyon_audit`.
//!
//! Under Valgrind, it runs every kernel and operation of
//! `tachyon_crypto::audit` with tainted secrets: memcheck then reports any
//! branch, memory address or syscall argument computed from them.
//! `tools/asm-audit.py` inspects the same binary's machine code.
//!
//! With `--features probe` it adds deliberate leaks, which both checks must
//! catch.

use core::hint::black_box;
use std::process::ExitCode;

fn main() -> ExitCode {
    if !tachyon_crypto::audit::running_on_valgrind() {
        return ExitCode::FAILURE;
    }
    let (mut secret, mut public) = ([0u8; 64], [0u8; 32]);
    if tachyon_crypto::rand::fill(&mut secret).is_err()
        || tachyon_crypto::rand::fill(&mut public).is_err()
    {
        return ExitCode::FAILURE;
    }
    tachyon_crypto::audit::poison(&mut secret);
    let mut scratch = vec![0; tachyon_crypto::audit::SCRATCH_LEN];
    let mut outputs = tachyon_crypto::audit::run(&secret, &public, &mut scratch);
    tachyon_crypto::audit::unpoison(&mut outputs);
    black_box(outputs);

    #[cfg(feature = "probe")]
    black_box(probe::run(&secret));
    ExitCode::SUCCESS
}

#[cfg(feature = "probe")]
mod probe {
    use core::hint::black_box;

    pub(crate) fn run(secret: &[u8; 64]) -> u64 {
        let [first, second, ..] = *secret;
        let mut out = kernel_probe_branch(first)
            ^ op_probe_division(u64::from(second))
            ^ op_probe_indirect(u64::from(first), black_box(u64::reverse_bits));
        tachyon_crypto::audit::unpoison(&mut out);
        out
    }

    /// A secret-dependent branch: asm-audit must reject the jump, Valgrind
    /// the use of tainted data.
    #[inline(never)]
    const fn kernel_probe_branch(secret: u8) -> u64 {
        if secret & 1 == 1 {
            black_box(1)
        } else {
            black_box(2)
        }
    }

    /// A secret operand to `div`, variable-latency on x86-64.
    #[inline(never)]
    fn op_probe_division(secret: u64) -> u64 {
        u64::MAX.checked_div(black_box(secret) | 1).unwrap_or(0)
    }

    /// A call through a function pointer from the caller: asm-audit cannot
    /// know the callee, so it must reject the call.
    #[inline(never)]
    fn op_probe_indirect(secret: u64, callee: fn(u64) -> u64) -> u64 {
        callee(secret)
    }
}
