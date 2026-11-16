//! The Linux and Android auxiliary vector (`getauxval(3)`).

/// `AT_HWCAP`: the CPU features the kernel reports.
#[cfg(target_arch = "aarch64")]
pub(crate) const HWCAP: usize = 16;
/// `AT_MINSIGSTKSZ`: the most a signal frame takes, with the vector state
/// this CPU and kernel save in it (Linux 4.18 on `AArch64`, 5.14 on x86).
pub(crate) const MINSIGSTKSZ: usize = 51;

#[allow(unsafe_code, reason = "declares libc's getauxval")]
unsafe extern "C" {
    /// Any argument is valid; unknown ones return 0. `unsigned long` is
    /// pointer-sized on every Linux ABI.
    safe fn getauxval(kind: usize) -> usize;
}

/// The entry `kind`, or 0 if the kernel does not report it.
pub(crate) fn get(kind: usize) -> usize {
    getauxval(kind)
}
