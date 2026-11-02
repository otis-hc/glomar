//! Raw samples of `Drbg`'s CPU-jitter noise source, for NIST's SP 800-90B
//! entropy assessment tools (`ea_non_iid`, `ea_restart`). Built with
//! `--cfg glomar_audit`; `scripts/jitter.sh` runs both assessments.
//!
//! `jitter-dump [count]` writes `count` (default 1 000 000) 8-bit symbols to
//! stdout, each the low byte of one cycle-counter delta over the deltas'
//! common divisor, as a counter may only move in steps. Every sample is taken
//! before any output is written. It fails where the CPU has no cycle counter.

use std::io::{self, Write};
use std::process::ExitCode;

fn gcd(a: u64, b: u64) -> u64 {
    a.checked_rem(b).map_or(a, |rem| gcd(b, rem))
}

fn main() -> ExitCode {
    let count = match std::env::args().nth(1).map(|arg| arg.parse()) {
        None => 1_000_000,
        Some(Ok(count)) => count,
        Some(Err(_)) => return ExitCode::FAILURE,
    };
    let mut samples = vec![0; count];
    if !glomar::audit::jitter_samples(&mut samples) {
        return ExitCode::FAILURE;
    }
    let step = samples.iter().fold(0, |step, &sample| gcd(step, sample));
    let symbols: Vec<u8> = samples
        .iter()
        .map(|sample| {
            let [low, ..] = sample.checked_div(step).unwrap_or(0).to_le_bytes();
            low
        })
        .collect();
    match io::stdout().lock().write_all(&symbols) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
