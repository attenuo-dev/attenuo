//! The files a tenant's state is built from, as the tenants reload checked them (plan PR 8).
//!
//! A tenants reload checks a tenant's files and records their digests (`TenantSpec::files`);
//! its state is built later, at the first request that names it. So that the build cannot
//! serve a file overwritten in between, unchecked and unrecorded, the build reads every file
//! once ([`crate::tenancy::spec::read_checked`]), hashes those very bytes, refuses when the
//! digest is not the spec's, and then builds from those bytes only: [`with_checked`] puts them
//! in place for the build's thread, and each place the build reads a tenant file (the policy,
//! schema and catalog files, CA and CRL files, secret files, a SPIFFE bootstrap bundle) takes
//! them through [`checked`] (or [`checked_file`], [`read_to_string`]) instead of the disk. The
//! tenants reload checks its sections the same way, from the bytes it digests.
//!
//! So the reads of a tenant's files are one step and what is made of them another: the first
//! has a time limit ([`crate::tenancy::reads`]), the second reads no disk at all. The files the
//! server writes in a tenant's directory are read in the first too, for the checks that ask
//! for them ([`written`]); no digest covers them.
//!
//! A reader that asks here for a file that is not among them is refused. A reader that read
//! the disk without asking here would read it unchecked: nothing at run time stops that, so a
//! test guard (`tests::every_read_reachable_from_a_tenant_build_goes_through_the_checked_readers`)
//! lists every direct file read in the modules a build reaches and fails on a new one.
//!
//! Each file's bytes are held zeroed-on-drop from the first read (`TenantDir::read_file` sizes
//! its buffer from the open handle, so it never grows and leaves no copy behind), with the
//! owner and mode of the handle they came from, which the secret-file check uses. What a
//! reader takes from [`checked`] is a plain copy, as a read of the disk gave it before.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::tenancy::paths::{ReadFile, WrittenPlace};

/// A tenant's files by canonical path, as read once for a build.
#[derive(Default)]
pub(crate) struct CheckedFiles {
    files: BTreeMap<PathBuf, Arc<ReadFile>>,
    written: BTreeMap<PathBuf, Arc<WrittenFile>>,
}

/// A file the server writes itself in a tenant's directory (the state file of a SPIFFE bundle),
/// as it was when the tenant's files were read. No digest covers it.
pub(crate) struct WrittenFile {
    /// Where it is written later.
    pub(crate) place: WrittenPlace,
    /// The file, `None` when there is none yet, or why it cannot be read.
    pub(crate) file: Result<Option<ReadFile>, String>,
    /// Its directory, or why it cannot be read.
    pub(crate) dir: Result<DirState, String>,
}

/// What the checks ask of a directory.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DirState {
    /// Whether it is one.
    pub(crate) is_dir: bool,
    /// Its owner and mode; both 0 where there are none.
    pub(crate) uid: u32,
    pub(crate) mode: u32,
}

impl CheckedFiles {
    /// Keep `file` as the file at `canonical`.
    pub(crate) fn insert(&mut self, canonical: PathBuf, file: ReadFile) {
        self.files.insert(canonical, Arc::new(file));
    }

    /// Whether the file at `canonical` may be read as a secret file, by the owner and mode of the
    /// handle its bytes came from ([`crate::tls::check_key_mode_of`]).
    ///
    /// # Errors
    ///
    /// Why not.
    pub(crate) fn may_be_secret(&self, canonical: &Path) -> Result<(), String> {
        let file = self.files.get(canonical).ok_or("the file was not read")?;
        crate::tls::check_key_mode_of(file.uid, file.mode)
    }

    /// These files under other places: of each pair of `places`, the file at the first is kept as
    /// the one at the second. The files the server writes stay as they are. `None` when a file is
    /// not among these, or two would be at one place: they could differ in owner and mode, and one
    /// of the two would then stand for both.
    pub(crate) fn placed<'a>(
        self,
        places: impl Iterator<Item = (&'a Path, &'a Path)>,
    ) -> Option<Self> {
        let mut files: BTreeMap<PathBuf, Arc<ReadFile>> = BTreeMap::new();
        for (at, place) in places {
            let file = self.files.get(at)?;
            let before = files.insert(place.to_owned(), Arc::clone(file));
            if before.is_some_and(|before| !Arc::ptr_eq(&before, file)) {
                return None;
            }
        }
        Some(Self {
            files,
            written: self.written,
        })
    }

    /// Keep `file` as the file at `canonical` that the server writes.
    pub(crate) fn insert_written(&mut self, canonical: PathBuf, file: WrittenFile) {
        self.written.insert(canonical, Arc::new(file));
    }

    /// Tests: keep `bytes`, owned by `uid` with `mode`, as the file at `canonical`.
    #[cfg(test)]
    pub(crate) fn insert_bytes(&mut self, canonical: PathBuf, bytes: &[u8], uid: u32, mode: u32) {
        self.insert(
            canonical,
            ReadFile {
                bytes: zeroize::Zeroizing::new(bytes.to_vec()),
                uid,
                mode,
            },
        );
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
    checked_file(path, max).map(|r| r.map(|(bytes, _, _)| bytes))
}

/// A checked file's bytes, with the owner and mode of the handle they were read from.
pub(crate) type CheckedBytes = (Vec<u8>, u32, u32);

/// [`checked`], with the owner and mode of the open handle the bytes were read from (for the
/// secret-file check, which must judge the file that was read, not whatever is at the path
/// now).
pub(crate) fn checked_file(path: &Path, max: u64) -> Option<Result<CheckedBytes, String>> {
    CHECKED.with(|c| {
        let c = c.borrow();
        let files = c.as_ref()?;
        Some(match files.files.get(path) {
            None => Err("not among the tenant's checked files".to_owned()),
            Some(f) if f.bytes.len() as u64 > max => {
                Err(format!("the file is larger than {} KiB", max / 1024))
            }
            Some(f) => Ok((f.bytes.to_vec(), f.uid, f.mode)),
        })
    })
}

/// While a tenant's files are checked or its state is built on this thread: the file at `path`
/// that the server writes, as it was read with the others, or why it may not be read.
/// `None` otherwise: the caller reads the disk.
pub(crate) fn written(path: &Path) -> Option<Result<Arc<WrittenFile>, String>> {
    CHECKED.with(|c| {
        let c = c.borrow();
        let found = c.as_ref()?.written.get(path).cloned();
        Some(found.ok_or_else(|| "not among the tenant's checked files".to_owned()))
    })
}

/// Whether `path` is one of the files in place on this thread: it is canonical then, and
/// nothing has to be resolved.
pub(crate) fn holds(path: &Path) -> bool {
    CHECKED.with(|c| {
        let c = c.borrow();
        c.as_ref()
            .is_some_and(|c| c.files.contains_key(path) || c.written.contains_key(path))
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
        files.insert_bytes(path.clone(), b"checked", 0, 0o100_644);
        let files = Arc::new(files);
        with_checked(Arc::clone(&files), || {
            assert_eq!(read_to_string(&path).unwrap(), "checked");
            assert!(read_to_string(&dir.path().join("other")).is_err());
            assert!(checked(&path, 3).unwrap().is_err());
        });
        assert_eq!(read_to_string(&path).unwrap(), "on disk");
        assert!(checked(&path, 100).is_none());
    }

    /// A secret file is judged by the owner and mode of the handle its checked bytes came from,
    /// not by whatever is at its path when the build reads it: a file readable by others when
    /// it was read stays refused after a chmod, and after its path is made a link to a file
    /// of a strict mode.
    #[cfg(unix)]
    #[test]
    fn a_secret_is_judged_by_the_file_that_was_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let parent = tempfile::tempdir().unwrap();
        let parent = std::fs::canonicalize(parent.path()).unwrap();
        let root = parent.join("acme");
        std::fs::create_dir(&root).unwrap();
        let key = root.join("upstream.secret");
        std::fs::write(&key, "a secret value").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut dir = crate::tenancy::paths::TenantDir::open(
            &parent,
            attenuo_core::TenantId::parse("acme").unwrap(),
        )
        .unwrap();
        let canonical = dir
            .file("secret_path", Path::new("upstream.secret"))
            .unwrap();
        let read = dir.read_file(&canonical).unwrap();
        // Read into room sized from the handle: the buffer was never grown.
        assert_eq!(read.bytes.capacity(), "a secret value".len() + 1);
        let mut files = CheckedFiles::default();
        files.insert(canonical.clone(), read);
        let files = Arc::new(files);
        let secret = || crate::tls::read_file(&canonical, 4096, true);
        // Read at 0644: refused.
        with_checked(Arc::clone(&files), || assert!(secret().is_err()));
        // Made 0600 since: still refused, the bytes are those of the 0644 file.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        with_checked(Arc::clone(&files), || {
            let e = secret().unwrap_err();
            assert!(
                e.contains("mode") || e.contains("group") || e.contains("others"),
                "{e}"
            );
        });
        // Its path now a link to a strict file: still refused.
        let strict = root.join("strict.secret");
        std::fs::write(&strict, "another value").unwrap();
        std::fs::set_permissions(&strict, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&key).unwrap();
        std::os::unix::fs::symlink(&strict, &key).unwrap();
        with_checked(Arc::clone(&files), || assert!(secret().is_err()));
        // A file read at 0600 passes, with the bytes that were read.
        std::fs::remove_file(&key).unwrap();
        std::fs::write(&key, "a secret value").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut files = CheckedFiles::default();
        files.insert(canonical.clone(), dir.read_file(&canonical).unwrap());
        with_checked(Arc::new(files), || {
            assert_eq!(secret().unwrap(), b"a secret value");
        });
    }

    /// A file may be a secret's by its owner as well as by its mode.
    #[cfg(unix)]
    #[test]
    fn a_secret_file_is_judged_by_its_owner_too() {
        let me = rustix::process::geteuid().as_raw();
        let mut files = CheckedFiles::default();
        for (name, uid, mode) in [
            ("mine", me, 0o100_600),
            ("theirs", me + 1, 0o100_600),
            ("open", me, 0o100_604),
        ] {
            files.insert_bytes(PathBuf::from(name), b"a secret value", uid, mode);
        }
        let may = |name: &str| files.may_be_secret(Path::new(name));
        assert_eq!(may("mine"), Ok(()));
        assert!(may("theirs").unwrap_err().contains("is owned by uid"));
        assert!(may("open").unwrap_err().contains("mode 0604"));
        assert!(may("another").is_err());
    }

    /// The modules a tenant's build (and a tenants reload's checks) reach, and how many lines
    /// with a direct call that reaches a file ([`CALLS`]) each has outside its tests, with why
    /// none is a tenant's file reached around the checked readers. A new one fails here: route it
    /// through [`checked`] (or [`checked_file`], [`read_to_string`]) and list it, or say here
    /// why it never reads a tenant file.
    const BUILD_MODULES: &[(&str, usize, &str)] = &[
        ("tenancy/runtime.rs", 0, ""),
        ("tenancy/spec.rs", 0, ""),
        ("tenancy/policy_checks.rs", 0, ""),
        ("tenancy/mod.rs", 2, "the names in the tenants directory, which is the platform's; and at start the owner and mode of it and of those above it"),
        ("tenancy/hardlinks.rs", 1, "a setting of the kernel"),
        ("tenancy/held.rs", 1, "whether the tenants directory has an entry of a tenant's name"),
        ("tenancy/policy_reload.rs", 0, ""),
        ("tenancy/paths.rs", 6, "open_no_follow (4) and open_nonblocking (2) open platform files only: the guard, and the default tenant's bounded policy read. TenantDir reads through tenancy::beneath"),
        ("tenancy/beneath.rs", 19, "every open, look and rename in a tenant's directory: the directory itself by its name in the tenants directory, then one component at a time from an open directory (openat, statat, readlinkat, renameat, unlinkat), or a found place in one call (openat2)"),
        ("tenancy/files.rs", 1, "read_to_string: the disk only when no build is on this thread"),
        ("state.rs", 9, "the write of a new key file, and the key of the platform's [encryption] at start, which is refused beside tenancy; the directories of the store and of a new key file, the check of the default tenant's policy path, and the store's own path and device"),
        ("issuer_load.rs", 3, "the platform's issuer key, whether its file is there, and the previous keys at start (a tenant's keys come from its keyring)"),
        ("config.rs", 5, "the platform's config file (Config::load, load_with_env) and archive_dir with its write probe"),
        ("tls.rs", 3, "open_nonblocking: read_file opens the disk only after files::checked_file found no build"),
        ("idp/jwks.rs", 1, "read_ca_file calls the disk reader (attenuo_kms::ca_file) only after files::checked found no build"),
        ("idp/mod.rs", 0, ""),
        ("idp/intake.rs", 0, ""),
        ("actor.rs", 0, ""),
        ("clientauth.rs", 0, ""),
        ("client_pki.rs", 0, ""),
        ("client_crl.rs", 0, ""),
        ("client_spiffe.rs", 0, ""),
        (
            "client_spiffe_endpoint.rs",
            15,
            "of a platform source only: its open helpers and the directory of its state file, that file's read, write, rename and directory sync, and read_small for the bootstrap bundle after files::checked found no build. A tenant's state file goes through StatePlace::Tenant, beneath its directory",
        ),
        ("upstream_credentials.rs", 0, ""),
        ("config/token_brokers.rs", 0, ""),
        ("config/connect.rs", 0, ""),
        ("config/upstream_providers.rs", 0, ""),
        ("connect/mod.rs", 0, ""),
        ("connect/signed_in.rs", 0, ""),
        ("connect/sessions.rs", 0, ""),
        ("user_connection/settings.rs", 0, ""),
        ("upstream_provider/mod.rs", 0, ""),
        ("oidc_client/mod.rs", 0, ""),
        ("user_exchange/source.rs", 0, ""),
        ("user_exchange/settings.rs", 0, ""),
        ("user_exchange/broker.rs", 0, ""),
        ("discovery.rs", 0, ""),
        ("authz/pipeline.rs", 0, ""),
        ("tenant.rs", 0, ""),
        // The MCP proxy of a tenant's state (plan PR 8), built with it.
        ("tenancy/proxy.rs", 0, ""),
        ("authz/authorizer.rs", 0, ""),
        ("cert_binding.rs", 0, ""),
        ("../../attenuo-proxy/src/proxy.rs", 0, ""),
        ("../../attenuo-proxy/src/proxy/ext_authz.rs", 0, ""),
        ("../../attenuo-proxy/src/config.rs", 0, ""),
        ("../../attenuo-proxy/src/credential.rs", 0, ""),
    ];

    /// The calls that count: those that reach a file by a path or a name, and the readers of the
    /// platform's own files. The key of `[encryption]` is one: its key file, its Vault token and
    /// the CA file of its Vault are the platform's, and are read from the disk.
    const CALLS: &[&str] = &[
        "fs::read(",
        "fs::read_to_string(",
        "File::open(",
        "OpenOptions::new(",
        "tokio::fs::",
        "read_small(",
        "fs::read_dir(",
        "fs::read_link(",
        "ca_file::read(",
        "build_wrapper(",
        "OpeningWrapper::start(",
        "key_check(",
        "open_key(",
        "OfServer::at_start(",
        "fs::canonicalize(",
        "fs::metadata(",
        "fs::symlink_metadata(",
        "fs::rename(",
        "fs::write(",
        "fs::remove_file(",
        "fs::create_dir(",
        "fs::create_dir_all(",
        "fs::hard_link(",
        "openat(",
        "openat2(",
        "renameat(",
        "open_no_follow(",
        "open_nonblocking(",
        "fs::open(",
        "statat(",
        "readlinkat(",
        "unlinkat(",
        ".exists()",
        "fs::copy(",
        "fs::set_permissions(",
    ];

    /// No module a tenant's build reaches reads, looks up or changes a file but through the
    /// checked readers, except with the calls [`BUILD_MODULES`] lists with their reasons.
    #[test]
    fn every_read_reachable_from_a_tenant_build_goes_through_the_checked_readers() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        for (module, want, why) in BUILD_MODULES {
            let text = std::fs::read_to_string(src.join(module))
                .unwrap_or_else(|e| panic!("{module}: {e}"));
            // The code before the module's tests.
            let code = text
                .find("\n#[cfg(test)]\nmod ")
                .or_else(|| text.find("\n#[cfg(test)]\n#[path"))
                .map_or(text.as_str(), |i| &text[..i]);
            let got = code
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .filter(|l| CALLS.iter().any(|r| l.contains(r)))
                .count();
            if got != *want {
                found.push(format!(
                    "{module}: {got} direct reads, {want} listed ({why})"
                ));
            }
        }
        assert!(
            found.is_empty(),
            "a direct file read changed in a module a tenant's build reaches: route it through \
             tenancy::files or list it with its reason in BUILD_MODULES:\n  {}",
            found.join("\n  ")
        );
    }
}
