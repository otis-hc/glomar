//! Raw samples of `Drbg`'s CPU-jitter noise source, for NIST's SP 800-90B
//! entropy assessment tools (`ea_non_iid`, `ea_restart`). Built with
//! `--cfg tachyon_audit`; `scripts/jitter.sh` runs both assessments.
//!
//! `jitter-dump [count]` writes `count` (default 1 000 000) 8-bit symbols to
//! stdout, each the low byte of one cycle-counter delta. Every sample is
//! taken before any output is written. It fails where the CPU has no cycle
//! counter.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let count = match std::env::args().nth(1).map(|arg| arg.parse()) {
        None => 1_000_000,
        Some(Ok(count)) => count,
        Some(Err(_)) => return ExitCode::FAILURE,
    };
    let mut samples = vec![0; count];
    if !tachyon_crypto::audit::jitter_samples(&mut samples) {
        return ExitCode::FAILURE;
    }
    let symbols: Vec<u8> = samples
        .iter()
        .map(|sample| {
            let [low, ..] = sample.to_le_bytes();
            low
        })
        .collect();
    match io::stdout().lock().write_all(&symbols) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
