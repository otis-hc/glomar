//! Constant-time testing with Valgrind memcheck (the "ctgrind" technique).
//!
//! [`poison`] marks secret bytes as undefined. Memcheck then reports every
//! branch, memory address or syscall argument computed from them. Run the
//! harness with `valgrind --error-exitcode=1`; zero errors means no
//! secret-dependent control flow or memory access on the executed path.
//! Outside Valgrind every request is a no-op.
//!
//! Request encoding follows `valgrind.h` and `memcheck.h` for amd64.

#![no_std]
#![cfg(target_arch = "x86_64")]

const RUNNING_ON_VALGRIND: usize = 0x1001;
/// `VG_USERREQ_TOOL_BASE('M', 'C')`.
const MEMCHECK_BASE: usize = 0x4d43_0000;
const MAKE_MEM_UNDEFINED: usize = MEMCHECK_BASE | 1;
const MAKE_MEM_DEFINED: usize = MEMCHECK_BASE | 2;

/// Marks `value` as secret: memcheck reports any use that leaks it.
pub fn poison<T: ?Sized>(value: &T) {
    client_request(MAKE_MEM_UNDEFINED, value);
}

/// Marks `value` as public again, e.g. a result that is meant to be revealed.
pub fn unpoison<T: ?Sized>(value: &T) {
    client_request(MAKE_MEM_DEFINED, value);
}

/// Whether the process runs under Valgrind.
#[must_use]
pub fn running_on_valgrind() -> bool {
    request([RUNNING_ON_VALGRIND, 0, 0, 0, 0, 0]) != 0
}

fn client_request<T: ?Sized>(code: usize, value: &T) {
    let addr = core::ptr::from_ref(value).addr();
    request([code, addr, size_of_val(value), 0, 0, 0]);
}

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
