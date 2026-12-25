//! What a test that captures log lines needs of the whole test process. Shared by this crate's
//! tests and the library tests of `attenuo-server`.

use tracing::subscriber::NoSubscriber;
use tracing::Dispatch;

/// Two dispatchers that are never dropped, so that at least two are registered from before the
/// first log line of the process on. With one or none registered, `tracing-core` (0.1.36,
/// `Dispatchers::rebuilder`) judges a callsite registered for the first time by the registering
/// thread's own default, with no lock, and may store `Interest::never` for it after a capture on
/// another thread began: an event of that callsite on the thread that captures is then dropped.
/// With two, every registration asks every live dispatcher, under the lock a new dispatcher's
/// registration takes. Made by the first capture they came too late for a thread that was
/// registering a callsite at that moment, so they are made before `main` ([`BEFORE_MAIN`]).
static KEPT: std::sync::OnceLock<[Dispatch; 2]> = std::sync::OnceLock::new();

pub fn keep_two() {
    KEPT.get_or_init(|| [(); 2].map(|()| Dispatch::new(NoSubscriber::default())));
}

/// Runs [`keep_two`] as the process starts, before `main` and so before any thread of a test: the
/// loader calls the functions this section lists. On a system not named here the first call of
/// [`keep_two`] makes them.
#[cfg(any(target_os = "linux", target_vendor = "apple"))]
#[used]
#[cfg_attr(target_os = "linux", link_section = ".init_array")]
#[cfg_attr(target_vendor = "apple", link_section = "__DATA,__mod_init_func")]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn before_main() {
        keep_two();
    }
    before_main
};
