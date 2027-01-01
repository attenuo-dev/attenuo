//! Whether the system lets an account give another account's file a second name (a hard link).
//!
//! A tenant's directory may be writable by the tenant's own people. A second name there of a file
//! of the platform's looks like a file of the tenant. The server refuses a file with more than
//! one name ([`crate::tenancy::paths::its_own`]), but names can change between two looks. On Linux
//! the kernel closes this: with `fs.protected_hardlinks` at 1, an account other than root can
//! link only a file that it owns, or may both read and write. So with tenancy on, a start and a
//! tenants reload need that setting, unless `[tenancy] allow_unprotected_hardlinks` says that the
//! operator has seen to it: the setting was checked as root (before Linux 5.19 only root can read
//! it), or nobody but the platform can write in the tenants' directories.
//!
//! macOS has no such setting: there the looks at the names are all the server has, and the
//! reference says what the operator must see to.

/// Where Linux shows `fs.protected_hardlinks`.
const SETTING: &str = "/proc/sys/fs/protected_hardlinks";

/// The key that lets the server run without the setting.
const KEY: &str = "[tenancy] allow_unprotected_hardlinks";

/// What the server runs on when the setting is not known to be on and [`KEY`] allows that.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Ground {
    /// The setting is off: a warning.
    Off(String),
    /// The setting cannot be read: a note.
    Unread(String),
}

impl Ground {
    /// Log it, at a start and at each tenants reload.
    pub(crate) fn log(&self) {
        match self {
            Self::Off(ground) => tracing::warn!("{ground}"),
            Self::Unread(ground) => tracing::info!("{ground}"),
        }
    }
}

/// The setting as `path` shows it.
fn setting(path: &std::path::Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

/// Whether files are safe from a second name that another account gives them, or `allowed`
/// (`[tenancy] allow_unprotected_hardlinks`) says that it does not matter here. Gives the ground
/// to run on when the setting is not known to be on; nothing where there is no such setting.
///
/// # Errors
///
/// When the setting is off or cannot be read, and it is not `allowed`.
pub(crate) fn check(allowed: bool) -> Result<Option<Ground>, String> {
    #[cfg(test)]
    return fake::said().map_or(Ok(None), |said| judge(said, allowed));
    #[cfg(not(test))]
    if cfg!(target_os = "linux") {
        judge(setting(SETTING.as_ref()), allowed)
    } else {
        Ok(None)
    }
}

fn judge(setting: std::io::Result<String>, allowed: bool) -> Result<Option<Ground>, String> {
    const NOBODY: &str = "nobody but the platform can write in the tenants' directories";
    let guide = "see the reference of [tenancy], and the guide \"Turning tenancy on\"";
    match setting {
        Ok(value) if value.trim() == "1" => Ok(None),
        Ok(value) => {
            let risk = format!(
                "the kernel setting fs.protected_hardlinks is {:?}, not 1, so an account that can \
                 write in a tenant's directory may be able to give a file of another account a \
                 name there",
                value.trim()
            );
            if allowed {
                Ok(Some(Ground::Off(format!(
                    "{risk}, and the server may then read that file as the tenant's; it goes on \
                     because {KEY} is true, which says that {NOBODY}"
                ))))
            } else {
                Err(format!(
                    "{risk}. Set it on the host: sysctl -w fs.protected_hardlinks=1, and in a \
                     file in /etc/sysctl.d to keep it. Set {KEY} = true only if {NOBODY} ({guide})"
                ))
            }
        }
        Err(e) => {
            let risk = format!(
                "the kernel setting fs.protected_hardlinks could not be read ({SETTING}: {e}), so \
                 the server does not know whether an account that can write in a tenant's \
                 directory can give a file of another account a name there"
            );
            if allowed {
                Ok(Some(Ground::Unread(format!(
                    "{risk}; the server goes on because {KEY} is true, which says that the \
                     setting is 1 on this host, or that {NOBODY}"
                ))))
            } else {
                Err(format!(
                    "{risk}. Before Linux 5.19 only root can read it. Run sysctl \
                     fs.protected_hardlinks as root on the host: when it shows 1, set {KEY} = \
                     true. When it does not, set it to 1 first: sysctl -w \
                     fs.protected_hardlinks=1, and in a file in /etc/sysctl.d to keep it ({guide})"
                ))
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! What the tests have the system say.

    use std::cell::RefCell;

    /// What the system says, for the tests: `None` where there is no such setting.
    pub(crate) type Said = Option<Result<String, std::io::ErrorKind>>;

    thread_local! {
        static SAID: RefCell<Option<Said>> = const { RefCell::new(None) };
    }

    /// What [`super::check`] is told in place of the system's setting: 1, or what [`system_says`] set.
    pub(super) fn said() -> Option<std::io::Result<String>> {
        let said = SAID.with_borrow(Clone::clone);
        let said = said.unwrap_or_else(|| Some(Ok("1\n".to_owned())));
        said.map(|s| s.map_err(std::io::Error::from))
    }

    /// While this is held, the system says `said` on this thread.
    #[must_use]
    pub(crate) fn system_says(said: Said) -> impl Drop {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                SAID.set(None);
            }
        }
        SAID.set(Some(said));
        Reset
    }

    /// The setting is off.
    pub(crate) fn off() -> Said {
        Some(Ok("0\n".to_owned()))
    }

    /// The setting cannot be read, as by an account that is not root before Linux 5.19.
    pub(crate) fn unread() -> Said {
        Some(Err(std::io::ErrorKind::PermissionDenied))
    }
}

#[cfg(test)]
mod tests {
    use super::fake::system_says;
    use super::*;

    /// The file `path` as the setting: what a start says without the key and with it.
    fn judged(path: &std::path::Path) -> [Result<Option<Ground>, String>; 2] {
        [false, true].map(|allowed| judge(setting(path), allowed))
    }

    /// Only a 1 that was read is safe. What is not is refused, or is the ground the key allows.
    /// `reason` is the system's, for one that is not read.
    fn refused_or_ground(
        [refused, allowed]: [Result<Option<Ground>, String>; 2],
        reason: Option<&str>,
    ) {
        let off = reason.is_none();
        let why = refused.unwrap_err();
        assert!(why.contains("sysctl -w fs.protected_hardlinks=1"), "{why}");
        assert!(
            why.contains("[tenancy] allow_unprotected_hardlinks = true"),
            "{why}"
        );
        assert!(why.contains("Turning tenancy on"), "{why}");
        assert_eq!(why.contains("is \"0\", not 1"), off, "{why}");
        assert_eq!(why.contains("could not be read"), !off, "{why}");
        assert_eq!(
            why.contains("as root on the host: when it shows 1"),
            !off,
            "{why}"
        );
        assert!(why.contains(reason.unwrap_or_default()), "{why}");
        let ground = match allowed.unwrap().unwrap() {
            Ground::Off(ground) if off => ground,
            Ground::Unread(ground) if !off => ground,
            other => panic!("{other:?}"),
        };
        assert!(
            ground.contains("[tenancy] allow_unprotected_hardlinks is true"),
            "{ground}"
        );
        assert_eq!(
            ground.contains("the setting is 1 on this host"),
            !off,
            "{ground}"
        );
    }

    #[test]
    fn a_setting_of_1_needs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("setting");
        std::fs::write(&path, "1\n").unwrap();
        assert_eq!(judged(&path), [Ok(None), Ok(None)]);
    }

    #[test]
    fn a_setting_of_0_is_refused_or_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("setting");
        std::fs::write(&path, "0\n").unwrap();
        refused_or_ground(judged(&path), None);
    }

    #[test]
    fn a_missing_setting_is_refused_or_allowed() {
        let dir = tempfile::tempdir().unwrap();
        refused_or_ground(judged(&dir.path().join("setting")), Some("No such file"));
    }

    /// Permission denied, as the system says it: root reads any file, so it is not told by one.
    #[test]
    fn a_setting_that_may_not_be_read_is_refused_or_allowed() {
        let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let reason = Some("/proc/sys/fs/protected_hardlinks: permission denied");
        refused_or_ground([false, true].map(|a| judge(Err(denied()), a)), reason);
    }

    /// Where there is no such setting, nothing is needed and nothing is said.
    #[test]
    fn a_system_without_the_setting_needs_nothing() {
        let _said = system_says(None);
        assert_eq!([check(false), check(true)], [Ok(None), Ok(None)]);
    }

    /// The setting is where the server looks for it, which only root may be allowed to read.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_setting_is_read_from_the_system() {
        match setting(SETTING.as_ref()) {
            Ok(value) => assert!(["0", "1"].contains(&value.trim()), "{value:?}"),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}"),
        }
    }
}
