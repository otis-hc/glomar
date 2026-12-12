//! Constant-time audit binary, built with `--cfg glomar_audit`.
//!
//! Under Valgrind, it runs every kernel and operation of `glomar::audit`
//! with tainted secrets, once per tier level: memcheck then reports any
//! branch, memory address or syscall argument computed from them.
//! `tools/gate asm-audit` inspects the same binary's machine code.
//!
//! With `--features probe` it adds deliberate leaks, which both checks must
//! catch.
//!
//! Usage: `ct-audit [DECLASSIFIED [INDEX/COUNT]]`. With INDEX/COUNT it runs
//! only that shard of the operations.

use core::hint::black_box;
use std::process::ExitCode;

fn main() -> ExitCode {
    let shard = std::env::args().nth(2);
    let Some(shard) = shard.map_or(Some((0, 1)), |arg| parse_shard(&arg)) else {
        return ExitCode::FAILURE;
    };
    if !glomar::audit::running_on_valgrind() {
        return ExitCode::FAILURE;
    }
    let (mut secret, mut public) = ([0u8; 64], [0u8; 32]);
    if glomar::rand::fill(&mut secret).is_err() || glomar::rand::fill(&mut public).is_err() {
        return ExitCode::FAILURE;
    }
    glomar::audit::poison(&mut secret);
    let mut scratch = vec![0; glomar::audit::SCRATCH_LEN];
    // The debug build, the longest under Valgrind by far, runs the best
    // tiers only; the optimised builds run every tier.
    let levels = if cfg!(debug_assertions) {
        1
    } else {
        glomar::audit::tier_levels()
    };
    for level in 0..levels {
        glomar::audit::use_tier(level);
        let mut outputs = glomar::audit::run(&secret, &public, &mut scratch, shard);
        glomar::audit::unpoison(&mut outputs);
        black_box(outputs);
    }

    #[cfg(feature = "probe")]
    black_box(probe::run(&secret));
    // Debug builds record the `declassify` sites they ran, for scripts/ct.sh.
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::args_os().nth(1)
        && std::fs::write(path, declassified()).is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn parse_shard(arg: &str) -> Option<(usize, usize)> {
    let (shard, shards) = arg.split_once('/')?;
    let (shard, shards) = (shard.parse().ok()?, shards.parse().ok()?);
    (shard < shards).then_some((shard, shards))
}

#[cfg(feature = "probe")]
mod probe {
    use core::hint::black_box;

    pub(crate) fn run(secret: &[u8; 64]) -> u64 {
        let [first, second, ..] = *secret;
        let mut out = kernel_probe_branch(first)
            ^ op_probe_division(u64::from(second))
            ^ op_probe_indirect(u64::from(first), black_box(u64::reverse_bits))
            ^ op_probe_lookup(second);
        glomar::audit::unpoison(&mut out);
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

    /// A load from a secret index: Valgrind must report the address.
    #[inline(never)]
    fn op_probe_lookup(secret: u8) -> u64 {
        static TABLE: [u8; 256] = [0; 256];
        u64::from(
            black_box(&TABLE)
                .get(usize::from(secret))
                .copied()
                .unwrap_or(0),
        )
    }
}

#[cfg(debug_assertions)]
fn declassified() -> String {
    glomar::audit::declassified()
        .iter()
        .fold(String::new(), |mut out, (file, line)| {
            use std::fmt::Write;
            let _ = writeln!(out, "{file}:{line}");
            out
        })
}
