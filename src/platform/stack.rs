//! Wipes the dead stack a call leaves behind.
//!
//! A Rust move is a `memcpy`, and nothing wipes the place moved from, so a key
//! built in one frame and returned through others leaves whole copies behind.
//! No `Drop` can reach them, and safe Rust cannot build a value in place. So
//! each public call that handles a secret runs in [`scrubbed`], which clears
//! the frames under it, whatever the compiler did with them.
//!
//! Each depth covers the moved copies of its calls (measured on x86-64,
//! release build, by `tests/stack_residue.rs`). It may exceed what a smaller
//! parameter set uses; SECURITY.md lists the peaks.

use super::zeroize::Zeroize;

/// Classical key loading and export, and symmetric key setup.
pub(crate) const KEY: usize = 16 << 10;
/// Classical private-key operations.
pub(crate) const PRIVATE_OP: usize = 8 << 10;
/// RSA key loading and generation.
pub(crate) const RSA_KEY: usize = 52 << 10;
/// RSA private-key operations.
pub(crate) const RSA_OP: usize = 16 << 10;
/// ML-KEM encapsulation and decapsulation, and SLH-DSA signing.
pub(crate) const PQ_OP: usize = 24 << 10;
/// ML-KEM key generation and loading.
pub(crate) const KEM_KEY: usize = 112 << 10;
/// ML-DSA and SLH-DSA key generation and loading.
pub(crate) const DSA_KEY: usize = 168 << 10;
/// ML-DSA signing.
pub(crate) const DSA_SIGN: usize = 200 << 10;
/// [`crate::with_scrubbed_stack`]: above every call's peak.
pub(crate) const ALL: usize = 256 << 10;

#[inline(never)]
fn scrub<const DEPTH: usize>() {
    // Miri has no dead stack to read, and takes seconds over this.
    if cfg!(not(miri)) {
        let mut dead = [0u8; DEPTH];
        dead.zeroize();
    }
}

/// Scrubs on drop, so a panic scrubs too.
struct Scrub<const DEPTH: usize>;

impl<const DEPTH: usize> Drop for Scrub<DEPTH> {
    fn drop(&mut self) {
        scrub::<DEPTH>();
    }
}

/// Not inlined: `f`'s frames must sit below [`scrubbed`]'s, where
/// [`scrub`]'s will land on them.
#[inline(never)]
fn run<R>(f: impl FnOnce() -> R) -> R {
    f()
}

/// `f()`, then the `DEPTH` bytes of stack below this call wiped. `f`'s result
/// goes straight to the caller's slot: returned from here, not held in a
/// local, as a local would be one more copy above the wipe.
pub(crate) fn scrubbed<const DEPTH: usize, R>(f: impl FnOnce() -> R) -> R {
    let _scrub = Scrub::<DEPTH>;
    run(f)
}
