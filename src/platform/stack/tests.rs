//! No secret survives a public call. Each case paints the stack, runs one call,
//! and then requires that:
//!
//! - every [`scrubbed`](super::scrubbed) the call ran wiped below its peak,
//!   with a quarter and 1 KiB to spare, whatever the bytes held: [`probe`]
//!   repaints at each entry and finds the deepest byte touched before the
//!   wipe;
//! - no 16-byte window of a known secret is left in the stack below the
//!   caller or in the vector registers, which covers the frames above each
//!   wipe too.
//!
//! Every `scrubbed` and `scrubbed_either` call site in `src/` must run in
//! some case. Results stay
//! in the slot the call wrote, as moving them is a copy no library can wipe
//! (see `with_scrubbed_stack`). Debug builds keep every move, so this only
//! means anything optimised. `GLOMAR_STACK_PEAKS=<file>` writes each call
//! site's peak there.

mod cases;
mod coverage;
mod gost;

use std::collections::{BTreeMap, HashMap};
use std::hint::black_box;
use std::string::{String, ToString};
use std::vec::Vec;
use std::{format, fs};

const REGION: usize = 1 << 20;
/// Holds [`Scan`]'s own frames, clear of the case's.
const GAP: usize = 1 << 13;
const WINDOW: usize = 16;
/// Not zero, so a wiped byte differs from an untouched one.
const PAINT: u8 = 0xa5;

/// A depth's margin over the peak it covers.
const fn covers(depth: usize, peak: usize) -> bool {
    peak + (peak >> 2) + 1024 <= depth
}

fn read(address: usize) -> u8 {
    #[allow(unsafe_code, reason = "reads dead stack")]
    // SAFETY: the address is in the painted region, mapped and below every
    // live frame.
    unsafe {
        core::ptr::with_exposed_provenance::<u8>(address).read_volatile()
    }
}

fn paint(low: usize, high: usize) {
    for address in low..high {
        #[allow(unsafe_code, reason = "paints dead stack")]
        // SAFETY: as in `read`.
        unsafe {
            core::ptr::with_exposed_provenance_mut::<u8>(address).write_volatile(PAINT);
        }
    }
}

/// The hooks [`scrubbed`](super::scrubbed) calls while a case runs on this
/// thread.
pub(super) mod probe {
    use super::{PAINT, paint, read};
    use core::cell::RefCell;
    use core::panic::Location;
    use std::vec::Vec;

    /// Left unpainted under a hook's stack pointer, for its own frames.
    const RESERVE: usize = 256;

    struct Level {
        site: &'static Location<'static>,
        sp: usize,
        /// Painted up to here.
        top: usize,
        /// The deepest byte touched before a nested entry repainted it.
        deepest: usize,
        /// What nested wipes zeroed: their zeros are not this level's.
        wiped: Vec<(usize, usize)>,
    }

    #[derive(Clone, Copy)]
    pub(super) struct Wipe {
        pub(super) site: &'static Location<'static>,
        pub(super) sp: usize,
        pub(super) depth: usize,
        pub(super) peak: usize,
        /// The [`scrubbed`](super::super::scrubbed) this one ran under.
        pub(super) outer: Option<&'static Location<'static>>,
    }

    struct Active {
        low: usize,
        levels: Vec<Level>,
        wipes: Vec<Wipe>,
    }

    std::thread_local! {
        static ACTIVE: RefCell<Option<Active>> = const { RefCell::new(None) };
    }

    /// Records the wipes under `low`, which is painted, until [`stop`].
    pub(super) fn start(low: usize) {
        let (levels, wipes) = (Vec::with_capacity(16), Vec::with_capacity(256));
        ACTIVE.set(Some(Active { low, levels, wipes }));
    }

    pub(super) fn stop() -> Vec<Wipe> {
        ACTIVE.take().map(|active| active.wipes).unwrap_or_default()
    }

    /// The deepest byte under `top` neither painted nor zeroed by a nested
    /// wipe, else `top`.
    fn deepest(low: usize, top: usize, wiped: &[(usize, usize)]) -> usize {
        let touched = |address| match read(address) {
            PAINT => false,
            0 => !wiped
                .iter()
                .any(|&(from, to)| (from..to).contains(&address)),
            _ => true,
        };
        (low..top).find(|&address| touched(address)).unwrap_or(top)
    }

    /// Paints from `low` to just under this frame, and returns the top.
    #[inline(never)]
    fn paint_under_here(low: usize) -> usize {
        let top = crate::platform::asm::stack_pointer!() - RESERVE;
        paint(low, top);
        top
    }

    /// `top` is `scrubbed`'s stack pointer.
    #[track_caller]
    pub(in crate::platform::stack) fn enter(top: usize) {
        enter_at(Location::caller(), top);
    }

    #[inline(never)]
    fn enter_at(site: &'static Location<'static>, sp: usize) {
        ACTIVE.with_borrow_mut(|active| {
            let Some(active) = active else { return };
            if let Some(outer) = active.levels.last_mut() {
                outer.deepest = outer
                    .deepest
                    .min(deepest(active.low, outer.top, &outer.wiped));
            }
            let top = paint_under_here(active.low);
            let wiped = Vec::new();
            active.levels.push(Level {
                site,
                sp,
                top,
                deepest: top,
                wiped,
            });
        });
    }

    /// `depth` is the wipe's nominal depth, `extent` what it zeroes.
    pub(in crate::platform::stack) fn exit(depth: usize, extent: usize, top: usize) {
        exit_at(depth, extent, top);
    }

    /// Where a wipe without `asm!` zeroed, known only once it has: a local
    /// that starts a little below `sp - depth`.
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    pub(in crate::platform::stack) fn zeroed(from: usize, to: usize) {
        ACTIVE.with_borrow_mut(|active| {
            if let Some(outer) = active.as_mut().and_then(|active| active.levels.last_mut()) {
                outer.wiped.push((from, to));
            }
        });
    }

    #[inline(never)]
    fn exit_at(depth: usize, extent: usize, sp: usize) {
        ACTIVE.with_borrow_mut(|active| {
            let Some(active) = active else { return };
            let level = active.levels.pop().unwrap();
            assert_eq!(level.sp, sp, "{}: exits out of order", level.site);
            let deepest = level
                .deepest
                .min(deepest(active.low, level.top, &level.wiped));
            let (site, peak) = (level.site, sp - deepest);
            let outer = active.levels.last().map(|outer| outer.site);
            active.wipes.push(Wipe {
                site,
                sp,
                depth,
                peak,
                outer,
            });
            if let Some(outer) = active.levels.last_mut() {
                outer.wiped.push((sp - extent, sp));
                outer.wiped.extend(level.wiped);
            }
        });
    }
}

#[inline(never)]
fn dump(low: usize) -> Vec<u8> {
    (low..low + REGION).map(read).collect()
}

#[inline(never)]
fn below_gap(call: impl FnOnce()) {
    let mut gap = [0u8; GAP];
    black_box(&mut gap);
    call();
    black_box(&gap);
}

/// The vector registers as they are: ZMM0-31 with AVX-512, else YMM0-15;
/// V0-V31 on AArch64. Nothing runs before the stores, so nothing
/// overwrites them first.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn vector_registers() -> Vec<u8> {
    let mut out = core::mem::MaybeUninit::<[u8; 16 * 32]>::uninit();
    let p = out.as_mut_ptr().cast::<u8>();
    macro_rules! store {
        ($($i:literal)+) => {
            #[allow(unsafe_code, reason = "reads the vector registers")]
            // SAFETY: stores into `p`, which holds every register.
            unsafe {
                core::arch::asm!(
                    $(concat!("str q", $i, ", [{p}, #", $i, " * 16]"),)+
                    p = in(reg) p,
                    options(nostack, preserves_flags),
                );
            }
        };
    }
    store!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
    #[allow(unsafe_code, reason = "reads what the stores wrote")]
    // SAFETY: every byte was written.
    unsafe { out.assume_init() }.to_vec()
}

/// WebAssembly has no registers the module can read: the engine's are out of
/// reach, and only the shadow stack in linear memory is scanned.
#[cfg(target_family = "wasm")]
const fn vector_registers() -> Vec<u8> {
    Vec::new()
}

/// On 32-bit x86, ZMM0-7 or YMM0-7.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline(never)]
fn vector_registers() -> Vec<u8> {
    macro_rules! store {
        ($p:ident, $op:literal, $reg:literal, $len:literal; $($i:literal)+) => {
            #[allow(unsafe_code, reason = "reads the vector registers")]
            // SAFETY: stores into `$p`, which holds every register.
            unsafe {
                core::arch::asm!(
                    $(concat!($op, " [{p} + ", $i, " * ", $len, "], ", $reg, $i),)+
                    p = in(reg) $p,
                    options(nostack, preserves_flags),
                );
            }
        };
    }
    let mut out = core::mem::MaybeUninit::<[u8; 64 * 32]>::uninit();
    let p = out.as_mut_ptr().cast::<u8>();
    #[cfg(target_arch = "x86_64")]
    let len = if std::arch::is_x86_feature_detected!("avx512f") {
        store!(p, "vmovdqu64", "zmm", 64; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15
            16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
        64 * 32
    } else {
        store!(p, "vmovdqu", "ymm", 32; 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
        32 * 16
    };
    #[cfg(target_arch = "x86")]
    let len = if std::arch::is_x86_feature_detected!("avx512f") {
        store!(p, "vmovdqu64", "zmm", 64; 0 1 2 3 4 5 6 7);
        64 * 8
    } else {
        store!(p, "vmovdqu", "ymm", 32; 0 1 2 3 4 5 6 7);
        32 * 8
    };
    #[allow(unsafe_code, reason = "reads what the stores wrote")]
    // SAFETY: the first `len` bytes were written.
    unsafe { std::slice::from_raw_parts(p, len) }.to_vec()
}

#[derive(Default)]
pub(super) struct Scan {
    failures: Vec<String>,
    /// The wipes of the last [`Self::left_behind`], and the top of its dump.
    wipes: Vec<probe::Wipe>,
    top: usize,
    /// Each call site's depth, peak and enclosing site, by case.
    sites: BTreeMap<String, Vec<(usize, usize, String, String)>>,
}

impl Scan {
    pub(super) fn check(
        &mut self,
        case: &str,
        secrets: &[(&'static str, &[u8])],
        call: impl FnOnce(),
    ) {
        let memory = self.left_behind(call);
        self.report(case, &memory, secrets);
    }

    /// The dead stack below the caller, then the vector registers.
    pub(super) fn left_behind(&mut self, call: impl FnOnce()) -> Vec<u8> {
        let low = crate::platform::asm::stack_pointer!() - GAP - REGION;
        paint(low, low + REGION);
        probe::start(low);
        below_gap(call);
        let registers = vector_registers();
        self.wipes = probe::stop();
        self.top = low + REGION;
        let mut memory = dump(low);
        memory.extend(registers);
        memory
    }

    pub(super) fn report(&mut self, case: &str, memory: &[u8], secrets: &[(&'static str, &[u8])]) {
        if self.wipes.is_empty() {
            self.failures.push(format!("{case}: nothing wiped"));
        }
        // Depths below the dump's top, to tell a copy in a frame above the
        // wipes from one under them.
        let wiped_from: Vec<usize> = self.wipes.iter().map(|w| self.top - w.sp).collect();
        for wipe in core::mem::take(&mut self.wipes) {
            let site = format!("{}:{}", wipe.site.file(), wipe.site.line());
            if !covers(wipe.depth, wipe.peak) {
                let (peak, depth) = (wipe.peak, wipe.depth);
                self.failures.push(format!(
                    "{case}: {site} peaks at {peak} B, under a {depth} B wipe"
                ));
            }
            let outer = wipe
                .outer
                .map_or_else(String::new, |o| format!(" in {}:{}", o.file(), o.line()));
            let entry = self.sites.entry(site).or_default();
            entry.push((wipe.depth, wipe.peak, outer, case.to_string()));
        }

        let mut needles = HashMap::new();
        for &(name, secret) in secrets {
            let reversed: Vec<u8> = secret.iter().rev().copied().collect();
            for window in secret.windows(WINDOW).chain(reversed.windows(WINDOW)) {
                needles.insert(<[u8; WINDOW]>::try_from(window).unwrap(), name);
            }
        }
        let mut hits: HashMap<String, usize> = HashMap::new();
        let mut depths = (usize::MAX, 0);
        for (i, window) in memory.windows(WINDOW).enumerate() {
            if let Some(name) = needles.get(window) {
                let place = if i < REGION { "" } else { " in registers" };
                *hits.entry(format!("{name}{place}")).or_default() += 1;
                if i < REGION {
                    depths = (depths.0.min(REGION - i), depths.1.max(REGION - i));
                }
            }
        }
        if !hits.is_empty() {
            let (from, to) = depths;
            self.failures.push(format!(
                "{case}: {hits:?}, {from}..{to} B deep; wipes from {wiped_from:?} B"
            ));
        }
    }

    /// Fails on any call site in `src/` no case ran, and writes the peaks.
    fn finish(mut self) {
        let mut sources = std::vec![std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src"
        ))];
        let mut sites = Vec::new();
        while let Some(path) = sources.pop() {
            if path.is_dir() {
                sources.extend(
                    fs::read_dir(&path)
                        .unwrap()
                        .map(|entry| entry.unwrap().path()),
                );
                continue;
            }
            let source = fs::read_to_string(&path).unwrap();
            let file = path.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap();
            // `scrubbed_either`'s calls report its caller's site.
            if file.starts_with("src/platform/stack") || file.ends_with("src/platform/stack.rs") {
                continue;
            }
            // A macro's call sites report where it is invoked: `coverage`
            // calls each function it defines.
            let mut macro_depth = 0usize;
            for (i, line) in source.lines().enumerate() {
                if macro_depth > 0 || line.contains("macro_rules!") {
                    macro_depth += line.matches('{').count();
                    macro_depth = macro_depth.saturating_sub(line.matches('}').count());
                } else if (line.contains("scrubbed::<") || line.contains("scrubbed_either::<"))
                    && !line.trim_start().starts_with("//")
                {
                    sites.push(format!("{}:{}", file.display(), i + 1));
                }
            }
        }
        sites.sort();
        for site in sites {
            let site = site.trim_start_matches('/').to_string();
            if !self.sites.contains_key(&site) {
                self.failures.push(format!("{site}: no case runs it"));
            }
        }
        if let Some(path) = std::env::var_os("GLOMAR_STACK_PEAKS") {
            let lines: Vec<String> = self
                .sites
                .iter()
                .flat_map(|(site, wipes)| {
                    wipes.iter().map(move |(depth, peak, outer, case)| {
                        format!("{site} depth {depth} peak {peak}{outer} {case}")
                    })
                })
                .collect();
            fs::write(path, lines.join("\n") + "\n").unwrap();
        }
        assert!(self.failures.is_empty(), "\n{}", self.failures.join("\n"));
    }
}

/// Copies `secret` a byte at a time through general registers: a vector
/// copy by the test itself would leave it where the scan looks.
fn copy_out(secret: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(secret.len());
    for byte in secret {
        #[allow(unsafe_code, reason = "a byte load the compiler cannot vectorise")]
        // SAFETY: `byte` is a valid reference.
        out.push(unsafe { core::ptr::read_volatile(byte) });
    }
    out
}

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

#[cfg(not(target_family = "wasm"))]
fn on_big_stack(run: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new().stack_size(16 << 20);
    thread.spawn(run).unwrap().join().unwrap();
}

/// WASI has no threads: the module is linked with a big main stack
/// (`scripts/wasm.sh`).
#[cfg(target_family = "wasm")]
fn on_big_stack(run: impl FnOnce() + Send + 'static) {
    run();
}

#[test]
fn no_secret_survives_a_call() {
    on_big_stack(|| {
        let mut scan = Scan::default();
        for alg in [
            &crate::kem::ML_KEM_512,
            &crate::kem::ML_KEM_768,
            &crate::kem::ML_KEM_1024,
            &crate::kem::X_WING,
            &crate::kem::ML_KEM_768_P256,
            &crate::kem::ML_KEM_1024_P384,
            &crate::kem::SNTRUP_653,
            &crate::kem::SNTRUP_761,
            &crate::kem::SNTRUP_857,
            &crate::kem::SNTRUP_953,
            &crate::kem::SNTRUP_1013,
            &crate::kem::SNTRUP_1277,
            &crate::kem::NTRULPR_653,
            &crate::kem::NTRULPR_761,
            &crate::kem::NTRULPR_857,
            &crate::kem::NTRULPR_953,
            &crate::kem::NTRULPR_1013,
            &crate::kem::NTRULPR_1277,
            &crate::kem::HQC_1,
            &crate::kem::HQC_3,
            &crate::kem::HQC_5,
            &crate::kem::FRODOKEM_640_AES,
            &crate::kem::FRODOKEM_640_SHAKE,
            &crate::kem::FRODOKEM_976_AES,
            &crate::kem::FRODOKEM_976_SHAKE,
            &crate::kem::FRODOKEM_1344_AES,
            &crate::kem::FRODOKEM_1344_SHAKE,
            &crate::kem::EFRODOKEM_640_SHAKE,
            &crate::kem::EFRODOKEM_1344_AES,
        ] {
            cases::kem_cases(&mut scan, alg);
        }
        cases::eddsa_cases(&mut scan);
        cases::ecdsa_cases(&mut scan);
        cases::pq_signature_cases(&mut scan);
        cases::rsa_cases(&mut scan);
        cases::ffc_cases(&mut scan);
        cases::sm2_cases(&mut scan);
        cases::agreement_cases(&mut scan);
        gost::key_cases(&mut scan);
        gost::symmetric_cases(&mut scan);
        cases::symmetric_cases(&mut scan);
        cases::aead_op_cases(&mut scan);
        cases::cipher_op_cases(&mut scan);
        cases::mac_op_cases(&mut scan);
        cases::hpke_cases(&mut scan);
        cases::scrubbed_load_case(&mut scan);
        cases::scrub_stack_case(&mut scan);
        coverage::aead_doors(&mut scan);
        coverage::cipher_doors(&mut scan);
        coverage::mac_doors(&mut scan);
        coverage::keyed_hash_doors(&mut scan);
        coverage::kdf_doors(&mut scan);
        coverage::key_wrap_doors(&mut scan);
        coverage::rand_doors(&mut scan);
        coverage::agreement_doors(&mut scan);
        coverage::signature_doors(&mut scan);
        coverage::rsa_doors(&mut scan);
        coverage::hpke_doors(&mut scan);
        coverage::i2p_doors(&mut scan);
        scan.finish();
    });
}
