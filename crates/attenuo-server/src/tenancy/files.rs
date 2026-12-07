//! The files a tenant's state is built from, as the tenants reload checked them (plan PR 8).
//!
//! A tenants reload checks a tenant's files and records their digest (`TenantSpec::digest`);
//! its state is built later, at the first request that names it. So that the build cannot
//! serve a file overwritten in between, unchecked and unrecorded, the build reads every file
//! once ([`crate::tenancy::spec::read_checked`]), hashes those very bytes, refuses when the
//! digest is not the spec's, and then builds from those bytes only: [`with_checked`] puts them
//! in place for the build's thread, and each place the build reads a tenant file (the policy,
//! schema and catalog files, CA and CRL files, secret files, a SPIFFE bootstrap bundle) takes
//! them through [`checked`] instead of the disk. A file the build asks for that is not among
//! them is refused, so a read this list misses fails the build closed. Secret bytes are held in
//! zeroed buffers for the build only.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zeroize::Zeroizing;

/// A tenant's files by canonical path, as read once for a build.
#[derive(Default)]
pub(crate) struct CheckedFiles {
    files: BTreeMap<PathBuf, Zeroizing<Vec<u8>>>,
}

impl CheckedFiles {
    /// Keep `bytes` as the file at `canonical`.
    pub(crate) fn insert(&mut self, canonical: PathBuf, bytes: Vec<u8>) {
        self.files.insert(canonical, Zeroizing::new(bytes));
    }
}

thread_local! {
    /// The files of the tenant whose state is being built on this thread ([`with_checked`]).
    static CHECKED: RefCell<Option<Arc<CheckedFiles>>> = const { RefCell::new(None) };
}

/// Run `f` with `files` as the only files a read on this thread may see ([`checked`]); the
/// thread goes back to reading the disk after it, also when `f` panics.
pub(crate) fn with_checked<R>(files: Arc<CheckedFiles>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Arc<CheckedFiles>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            CHECKED.with(|c| *c.borrow_mut() = previous);
        }
    }
    let previous = CHECKED.with(|c| c.borrow_mut().replace(files));
    let _restore = Restore(previous);
    f()
}

/// While a tenant's state is built on this thread: the bytes of `path` as they were checked,
/// or why it may not be read (not among the tenant's checked files, or larger than `max`).
/// `None` otherwise: the caller reads the disk as before.
pub(crate) fn checked(path: &Path, max: u64) -> Option<Result<Vec<u8>, String>> {
    CHECKED.with(|c| {
        let c = c.borrow();
        let files = c.as_ref()?;
        Some(match files.files.get(path) {
            None => Err("not among the tenant's checked files".to_owned()),
            Some(b) if b.len() as u64 > max => {
                Err(format!("the file is larger than {} KiB", max / 1024))
            }
            Some(b) => Ok(b.to_vec()),
        })
    })
}

/// [`std::fs::read_to_string`], or the checked bytes of `path` while a tenant's state is built
/// on this thread ([`checked`]).
///
/// # Errors
///
/// As `read_to_string`, or why the checked file may not be read or is not UTF-8.
pub(crate) fn read_to_string(path: &Path) -> std::io::Result<String> {
    match checked(path, u64::MAX) {
        None => std::fs::read_to_string(path),
        Some(Ok(bytes)) => String::from_utf8(bytes)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8 text")),
        Some(Err(why)) => Err(std::io::Error::other(why)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_reads_only_the_checked_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, "on disk").unwrap();
        let mut files = CheckedFiles::default();
        files.insert(path.clone(), b"checked".to_vec());
        let files = Arc::new(files);
        with_checked(Arc::clone(&files), || {
            assert_eq!(read_to_string(&path).unwrap(), "checked");
            assert!(read_to_string(&dir.path().join("other")).is_err());
            assert!(checked(&path, 3).unwrap().is_err());
        });
        assert_eq!(read_to_string(&path).unwrap(), "on disk");
        assert!(checked(&path, 100).is_none());
    }
}
