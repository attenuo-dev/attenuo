//! Takes the default bounds off the waits of a test binary: the time a caller waits for the
//! checkpoint signer, and the time an append waits for the writer. A disk or a machine that stops
//! for some seconds then fails no test, and a run that hangs is ended by the hang watchdog, which
//! every store that opens puts back to its start.
//!
//! It is enough that a test binary has this module: what it does, it does before `main`, so that
//! no test can open a store too early or leave the call out. A binary that a test starts is a
//! process of its own, does not have this module, and keeps its bounds. A test about a bound
//! sets a short one itself (`with_signer_wait`, `with_append_limits`).

#[allow(dead_code)]
#[path = "hang_watchdog.rs"]
pub mod hang_watchdog;

extern "C" fn begin() {
    attenuo_audit::without_bounds_for_tests(hang_watchdog::hang_watchdog);
}

/// Run before `main`, as constructors are. It only sets a value: no thread, no output.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unsafe_code)]
#[used]
#[cfg_attr(target_os = "linux", link_section = ".init_array")]
#[cfg_attr(target_os = "macos", link_section = "__DATA,__mod_init_func")]
static BEGIN: extern "C" fn() = begin;
