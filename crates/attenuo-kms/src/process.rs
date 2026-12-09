//! Keeping unwrapped keys out of core dumps.
//!
//! On Linux, a process marked not dumpable (`prctl(PR_SET_DUMPABLE, 0)`) writes no core
//! dump, and another process of the same account cannot attach a debugger to it or read its
//! memory through `/proc`. [`crate::KeyCache::new`] and [`crate::FileWrapper::open`] mark
//! the process so, since both hold keys in memory. Swap, hibernation images and memory
//! snapshots of a virtual machine are not covered (ADR-0040 section 3).

/// What [`mark_not_dumpable`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dumpable {
    /// The process is now marked not dumpable.
    Marked,
    /// This system has no such mark (anything but Linux and Android).
    Unsupported,
}

/// Mark this process not dumpable. Doing it again does nothing more.
///
/// # Errors
///
/// The system's error, if the kernel refused.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn mark_not_dumpable() -> std::io::Result<Dumpable> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    Ok(Dumpable::Marked)
}

/// Mark this process not dumpable. Doing it again does nothing more.
///
/// # Errors
///
/// None on this system, which has no such mark.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[allow(clippy::unnecessary_wraps)]
pub fn mark_not_dumpable() -> std::io::Result<Dumpable> {
    Ok(Dumpable::Unsupported)
}

/// Whether this process may be dumped: `Some(false)` once it is marked, `None` where the
/// system has no such mark or the kernel would not say.
pub fn is_dumpable() -> Option<bool> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use rustix::process::DumpableBehavior;
        match rustix::process::dumpable_behavior() {
            Ok(DumpableBehavior::NotDumpable) => Some(false),
            Ok(_) => Some(true),
            Err(_) => None,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

/// Mark the process, and log a warning if the kernel refused.
pub(crate) fn protect() {
    if let Err(e) = mark_not_dumpable() {
        tracing::warn!(
            error = %e,
            "could not mark the process not dumpable; unwrapped keys may appear in a core dump"
        );
    }
}
