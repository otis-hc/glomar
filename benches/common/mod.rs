//! Provider selection, Criterion settings and random inputs shared by every bench.

#![allow(dead_code, reason = "each bench uses a subset")]

use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, Throughput};
use rand::RngExt as _;

// Glomar draws from the OS CSPRNG, as the other providers do. Clippy
// builds the benches without running them.
#[cfg(not(any(glomar_rng = "os", clippy)))]
compile_error!("run benches with scripts/bench.sh");

pub(crate) type Group<'a> = BenchmarkGroup<'a, WallTime>;

/// Message lengths for bulk primitives: a small packet, a full MTU, a TLS
/// record and a file.
pub(crate) const SIZES: [usize; 4] = [64, 1024, 16 * 1024, 1024 * 1024];

/// Whether `BENCH_TARGET` (comma-separated, default `glomar`) selects
/// `provider`: `glomar`, `ring`, `aws-lc`, `rustcrypto`, `dalek`, `aegis`,
/// `verified-garbage` or `all`.
/// A provider without the algorithm, or not built for this target, is
/// skipped regardless.
pub(crate) fn should_run(provider: &str) -> bool {
    let var = std::env::var("BENCH_TARGET").unwrap_or_else(|_| "glomar".to_owned());
    var.split(',')
        .map(str::trim)
        .any(|t| t.eq_ignore_ascii_case("all") || t.eq_ignore_ascii_case(provider))
}

pub(crate) fn group<'a>(c: &'a mut Criterion, name: &str) -> Group<'a> {
    let mut group = c.benchmark_group(name);
    group
        .noise_threshold(0.05)
        .confidence_level(0.99)
        .significance_level(0.01);
    group
}

pub(crate) fn bytes(len: usize) -> Throughput {
    Throughput::Bytes(len.try_into().unwrap())
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    rand::random()
}

pub(crate) fn random_vec(len: usize) -> Vec<u8> {
    let mut v = vec![0; len];
    rand::rng().fill(&mut v[..]);
    v
}
