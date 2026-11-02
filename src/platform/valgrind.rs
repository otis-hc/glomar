//! Valgrind memcheck client requests for constant-time testing (the
//! "ctgrind" technique), in `--cfg glomar_audit` builds on x86-64 and `AArch64`.
//!
//! [`poison`] marks secret bytes as undefined. Memcheck then reports every
//! branch, memory address or syscall argument computed from them;
//! [`unpoison`] marks a value public again, e.g. one the algorithm reveals.
//! Outside Valgrind every request is a no-op.
//!
//! Request encoding follows `valgrind.h` and `memcheck.h` for amd64 and arm64.

const RUNNING_ON_VALGRIND: usize = 0x1001;
/// `VG_USERREQ_TOOL_BASE('M', 'C')`.
const MEMCHECK_BASE: usize = 0x4d43_0000;
const MAKE_MEM_UNDEFINED: usize = MEMCHECK_BASE | 1;
const MAKE_MEM_DEFINED: usize = MEMCHECK_BASE | 2;

/// Marks `value` as secret: memcheck reports any use that leaks it.
pub fn poison<T: ?Sized>(value: &mut T) {
    client_request(MAKE_MEM_UNDEFINED, value);
}

/// Marks `value` as public again.
pub fn unpoison<T: ?Sized>(value: &mut T) {
    client_request(MAKE_MEM_DEFINED, value);
}

/// Whether the process runs under Valgrind.
#[must_use]
pub fn running_on_valgrind() -> bool {
    request([RUNNING_ON_VALGRIND, 0, 0, 0, 0, 0]) != 0
}

/// `value` is a `&mut` with its provenance exposed, so LLVM assumes the
/// asm may rewrite it and reloads it afterwards, instead of reusing a
/// register copy that Valgrind still sees as tainted.
fn client_request<T: ?Sized>(code: usize, value: &mut T) {
    let len = size_of_val(value);
    let addr = core::ptr::from_mut(value).expose_provenance();
    request([code, addr, len, 0, 0, 0]);
}

#[cfg(target_arch = "aarch64")]
fn request(args: [usize; 6]) -> usize {
    let result: usize;
    #[allow(unsafe_code, reason = "Valgrind client requests are inline asm")]
    // SAFETY: valgrind.h's arm64 preamble: rotations summing to 128 leave x12
    // unchanged and `orr x10, x10, x10` is a no-op.
    unsafe {
        core::arch::asm!(
            "ror x12, x12, #3",
            "ror x12, x12, #13",
            "ror x12, x12, #51",
            "ror x12, x12, #61",
            "orr x10, x10, x10",
            in("x4") args.as_ptr(),
            inout("x3") 0usize => result,
            out("x12") _,
            options(nostack),
        );
    }
    result
}

#[cfg(target_arch = "x86_64")]
fn request(args: [usize; 6]) -> usize {
    let result: usize;
    #[allow(unsafe_code, reason = "Valgrind client requests are inline asm")]
    // SAFETY: the rotations sum to 128 bits, so `rdi` is unchanged, and
    // `xchg rbx, rbx` is a no-op; natively this only copies 0 into `rdx`.
    // Valgrind recognises the sequence and reads the 6 words at `rax`, which
    // `args` keeps alive for the duration of the asm. The implicit memory
    // clobber stops the compiler from caching secrets in registers across it.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") 0usize => result,
            options(nostack),
        );
    }
    result
}
