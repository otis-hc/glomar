//! Raw samples of glomar's CPU-jitter noise source, for NIST's SP 800-90B
//! entropy assessment tools (`ea_non_iid`, `ea_restart`), and a check of the
//! whole entropy source. Built with `--cfg glomar_audit`; `scripts/jitter.sh`
//! runs both.
//!
//! - `jitter-dump [count] [accesses]` writes `count` (default 1 000 000)
//!   8-bit symbols to stdout, each the low byte of one cycle-counter delta
//!   over the deltas' common divisor, as a counter may only move in steps.
//!   `accesses` (default glomar's) sets the memory updates per sample. Every
//!   sample is taken before any output is written.
//! - `jitter-dump health [runs]` collects `runs` (default 1000) full outputs
//!   and prints how many failed a health test and the time per output.
//! - `jitter-dump samples-per-bit` prints the raw samples per credited bit,
//!   the inverse of the entropy glomar claims per sample.
//!
//! It fails where the CPU has no cycle counter.

use glomar::audit;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

fn gcd(a: u64, b: u64) -> u64 {
    a.checked_rem(b).map_or(a, |rem| gcd(b, rem))
}

fn dump(count: usize, accesses: usize) -> ExitCode {
    let mut samples = vec![0; count];
    if !audit::jitter_samples(&mut samples, accesses) {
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

fn health(runs: usize) -> ExitCode {
    let mut times: Vec<Duration> = Vec::with_capacity(runs);
    let mut failures = 0usize;
    for _ in 0..runs {
        let start = Instant::now();
        failures = failures.wrapping_add(usize::from(!audit::jitter_entropy()));
        times.push(start.elapsed());
    }
    times.sort_unstable();
    let rank = |percent: usize| {
        let i = runs.saturating_mul(percent).checked_div(100).unwrap_or(0);
        times
            .get(i.min(runs.saturating_sub(1)))
            .map_or(0, Duration::as_micros)
    };
    let line = format!(
        "runs {runs} failures {failures} us: min {} median {} p99 {} max {}\n",
        rank(0),
        rank(50),
        rank(99),
        rank(100)
    );
    let written = io::stdout().lock().write_all(line.as_bytes());
    if failures == 0 && written.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |i: usize, default: usize| {
        args.get(i)
            .map_or(Ok(default), |arg| arg.parse::<usize>().map_err(|_| ()))
    };
    let parsed = match args.first().map(String::as_str) {
        Some("health") => number(1, 1000).map(health),
        Some("samples-per-bit") => {
            let line = format!("{}\n", audit::JITTER_SAMPLES_PER_BIT);
            Ok(match io::stdout().lock().write_all(line.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            })
        }
        _ => number(0, 1_000_000)
            .and_then(|count| number(1, audit::JITTER_ACCESSES).map(|acc| dump(count, acc))),
    };
    parsed.unwrap_or(ExitCode::FAILURE)
}
