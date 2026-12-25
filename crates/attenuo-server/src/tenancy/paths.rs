//! The path rule of a tenant's files (ADR-0039 section 2, "File paths").
//!
//! A team may own its tenant's directory, so a path in a `tenant.toml` is input from that
//! tenant (A10). Every path it names must be relative, must not contain `..`, and must still
//! be inside the tenant's own directory once symbolic links are resolved: the path and the
//! tenant directory are both made canonical (`std::fs::canonicalize`) and the first must be
//! under the second. Any failure (a missing file, a loop, a permission error) refuses the
//! path. Without the rule a tenant could name another tenant's file, or any file the server
//! can read, as its policy file and read it back.
//!
//! The tenant directory itself, and its `tenant.toml`, must not be symbolic links at all
//! ([`TenantDir::open`]).
//!
//! **Time of check and time of use.** A path is replaced in the loaded config by the canonical
//! path checked here, so every later read goes to the file that was checked, not through the
//! link the tenant wrote. Files are read with `O_NOFOLLOW` on Unix where this module reads them
//! ([`TenantDir::read`]). After a tenant's files are loaded, every path is made canonical again
//! and compared ([`TenantDir::recheck`]): a change refuses the tenant. What stays possible for
//! someone who can write the tenant directory while a reload runs: replacing a directory on the
//! checked path with a link between the check and a reader's open, and back again before the
//! recheck. A reader (the policy loader, the CA file reader) could then read a file outside the
//! directory once. The checks of each section never echo a file's contents, and only digests
//! of the files read here (with `O_NOFOLLOW` and the recheck) are published.

use std::path::{Component, Path, PathBuf};

use attenuo_core::TenantId;

/// Largest file this module reads: 16 MiB.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// A file read through the path rule ([`TenantDir::read_file`]).
pub struct ReadFile {
    /// Its bytes, zeroed when dropped.
    pub bytes: zeroize::Zeroizing<Vec<u8>>,
    /// The owner of the open handle the bytes came from (0 where there is none).
    pub uid: u32,
    /// The mode of that handle, file type bits included (0 where there is none).
    pub mode: u32,
}

/// One tenant's directory, canonical, with every path checked in it so far.
#[derive(Debug)]
pub struct TenantDir {
    tenant: TenantId,
    root: PathBuf,
    checked: Vec<(PathBuf, PathBuf)>,
}

impl TenantDir {
    /// The directory `name` of `parent` (canonical): it must be a directory and not a
    /// symbolic link, so its canonical path is `parent/name` itself.
    ///
    /// # Errors
    ///
    /// Why not, as text.
    pub fn open(parent: &Path, tenant: TenantId) -> Result<Self, String> {
        let path = parent.join(tenant.as_str());
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("its directory cannot be read: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("its directory is a symbolic link, which is refused".into());
        }
        if !meta.is_dir() {
            return Err("it is not a directory".into());
        }
        let root = std::fs::canonicalize(&path)
            .map_err(|e| format!("its directory cannot be resolved: {e}"))?;
        if root != path {
            return Err("its directory does not resolve to itself".into());
        }
        Ok(Self {
            tenant,
            root,
            checked: Vec::new(),
        })
    }

    /// The tenant.
    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    /// The canonical directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Every file path checked so far: as the tenant's file wrote it, and canonical.
    pub fn checked(&self) -> &[(PathBuf, PathBuf)] {
        &self.checked
    }

    /// Check `path`, as the tenant's file wrote it for `field`: relative, no `..`, an
    /// existing regular file inside the tenant directory once links are resolved. Returns the
    /// canonical path, which the loaded config uses in its place.
    ///
    /// # Errors
    ///
    /// Why the path is refused; the message names the field and the path as written.
    pub fn file(&mut self, field: &str, path: &Path) -> Result<PathBuf, String> {
        let canonical = self.inside(field, path, true)?;
        // The place is shown as text (an error, a log line), which is that of one file only while
        // no byte of it had to be replaced.
        if canonical
            .strip_prefix(&self.root)
            .is_ok_and(|name| name.to_str().is_none())
        {
            return Err(format!(
                "{field} `{}` resolves to a name that is not UTF-8, which is refused",
                path.display()
            ));
        }
        let meta = std::fs::metadata(&canonical)
            .map_err(|e| format!("{field} `{}` cannot be read: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "{field} `{}` is not a regular file",
                path.display()
            ));
        }
        self.checked.push((path.to_path_buf(), canonical.clone()));
        Ok(canonical)
    }

    /// As [`file`](Self::file), for a file the server writes (a SPIFFE bundle state file):
    /// its directory must exist inside the tenant directory, and the file, when it exists,
    /// must be a regular file inside it too (not a link).
    ///
    /// # Errors
    ///
    /// As [`file`](Self::file).
    pub fn written_file(&mut self, field: &str, path: &Path) -> Result<PathBuf, String> {
        relative(field, path)?;
        let joined = self.root.join(path);
        let name = joined
            .file_name()
            .ok_or_else(|| format!("{field} `{}` does not name a file", path.display()))?
            .to_owned();
        let parent = joined.parent().unwrap_or(&self.root);
        let parent = std::fs::canonicalize(parent).map_err(|e| {
            format!(
                "{field} `{}`: its directory cannot be resolved: {e}",
                path.display()
            )
        })?;
        if !parent.starts_with(&self.root) {
            return Err(outside(field, path));
        }
        let target = parent.join(name);
        match std::fs::symlink_metadata(&target) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "{field} `{}` is a symbolic link, which is refused",
                    path.display()
                ));
            }
            Ok(m) if !m.is_file() => {
                return Err(format!(
                    "{field} `{}` is not a regular file",
                    path.display()
                ));
            }
            _ => {}
        }
        Ok(target)
    }

    /// `path` relative to the tenant directory and canonical, when it is inside it.
    fn inside(&self, field: &str, path: &Path, must_exist: bool) -> Result<PathBuf, String> {
        relative(field, path)?;
        let joined = self.root.join(path);
        let canonical = std::fs::canonicalize(&joined).map_err(|e| {
            if must_exist {
                format!("{field} `{}` cannot be resolved: {e}", path.display())
            } else {
                format!("{field} `{}`: {e}", path.display())
            }
        })?;
        // After the links are resolved, never before: `a/../../b` and a link out of the
        // directory both end outside.
        if !canonical.starts_with(&self.root) || canonical == self.root {
            return Err(outside(field, path));
        }
        Ok(canonical)
    }

    /// Read the file at `canonical` (a path [`file`](Self::file) returned, or the
    /// `tenant.toml`), without following a symbolic link at its last component, at most
    /// [`MAX_FILE_BYTES`]: its bytes, and the owner and mode of the open handle they came from.
    /// A file with more than one name (a hard link, which may be a file outside the tenant's
    /// directory) is refused, as the open handle shows it.
    ///
    /// The bytes are read into room for the whole file, sized from the open handle, so the
    /// buffer is never grown and no copy of its first bytes is left behind in freed memory; it
    /// is zeroed when dropped, since the file may hold a secret. A file that grew while it was
    /// read is refused.
    ///
    /// # Errors
    ///
    /// Why it cannot be read.
    pub fn read_file(&self, canonical: &Path) -> Result<ReadFile, String> {
        use std::io::Read as _;
        let file = open_no_follow(canonical).map_err(|e| format!("cannot be read: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot be read: {e}"))?;
        if !meta.is_file() {
            return Err("is not a regular file".into());
        }
        // A hard link names a file that may be outside the tenant's directory (a secret of
        // the platform's, or another tenant's), which no path check can see: refused, on the
        // open handle.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if meta.nlink() > 1 {
                return Err(
                    "has more than one name (a hard link), which is refused: a tenant's file \
                     must be its own"
                        .into(),
                );
            }
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(format!("is larger than {MAX_FILE_BYTES} bytes"));
        }
        // One byte more than the file holds, to see that it did not grow.
        let room = meta.len() + 1;
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity(
            usize::try_from(room).map_err(|_| "is too large for this platform".to_owned())?,
        ));
        file.take(room)
            .read_to_end(&mut out)
            .map_err(|e| format!("cannot be read: {e}"))?;
        if out.len() as u64 > meta.len() {
            return Err("grew while it was read".into());
        }
        #[cfg(unix)]
        let (uid, mode) = {
            use std::os::unix::fs::MetadataExt as _;
            (meta.uid(), meta.mode())
        };
        #[cfg(not(unix))]
        let (uid, mode) = (0, 0);
        Ok(ReadFile {
            bytes: out,
            uid,
            mode,
        })
    }

    /// The bytes of [`read_file`](Self::read_file).
    ///
    /// # Errors
    ///
    /// Why it cannot be read.
    pub fn read(&self, canonical: &Path) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        self.read_file(canonical).map(|f| f.bytes)
    }

    /// Resolve every path checked so far again: each must still resolve to the same canonical
    /// path. A tenant whose files moved while they were loaded is refused.
    ///
    /// # Errors
    ///
    /// The first path that changed.
    pub fn recheck(&self) -> Result<(), String> {
        for (written, canonical) in &self.checked {
            let now = std::fs::canonicalize(self.root.join(written)).ok();
            if now.as_deref() != Some(canonical.as_path()) {
                return Err(format!(
                    "`{}` changed while the tenant was loaded",
                    written.display()
                ));
            }
        }
        Ok(())
    }

    /// The names of the files checked so far, each with its place.
    pub(crate) fn names(&self) -> FileNames {
        let named =
            |(written, canonical): &(PathBuf, PathBuf)| (name_of(written), canonical.clone());
        FileNames(self.checked.iter().map(named).collect())
    }
}

/// The name of the file a tenant's file writes as `written`: how digests, compares and answers
/// name it. It is relative to the tenant's directory, with `/` between its parts, and `.` and
/// doubled slashes left out. Links are not followed: two directories that hold the same files
/// have the same names, wherever a link in them leads (a Kubernetes Secret volume links each
/// file through a directory that is named after the time it was made).
pub(crate) fn name_of(written: &Path) -> String {
    let parts = written.components().filter(|c| *c != Component::CurDir);
    let parts: Vec<_> = parts.map(|c| c.as_os_str().to_string_lossy()).collect();
    parts.join("/")
}

/// The name of each file a tenant's file names ([`name_of`]), with its canonical path, in the
/// order of the fields ([`crate::tenancy::spec`]). One file can have several names, through
/// links.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FileNames(Vec<(String, PathBuf)>);

impl FileNames {
    /// The name of the file at `canonical`: the one that the first field that names it writes.
    /// The policy file has one name only ([`crate::tenancy::spec`]).
    pub(crate) fn of(&self, canonical: &Path) -> Option<&str> {
        let mut names = self.0.iter();
        names
            .find(|(_, place)| place == canonical)
            .map(|(name, _)| name.as_str())
    }
}

/// `path` is relative and has no `..`.
fn relative(field: &str, path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{field} is empty"));
    }
    if path.is_absolute() || path.has_root() {
        return Err(format!(
            "{field} `{}` is absolute: a tenant file names its files relative to its own \
             directory",
            path.display()
        ));
    }
    if path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::Prefix(_) | Component::RootDir
        )
    }) {
        return Err(format!(
            "{field} `{}` holds `..`: a tenant file names only files inside its own directory",
            path.display()
        ));
    }
    Ok(())
}

fn outside(field: &str, path: &Path) -> String {
    format!(
        "{field} `{}` resolves outside the tenant's directory (symbolic links included): a \
         tenant file names only files inside its own directory",
        path.display()
    )
}

/// Open `path` for reading without blocking on a FIFO or a device (`O_NONBLOCK` on Unix,
/// which a regular file ignores), following symbolic links: for a platform file, whose path
/// may be a link the operator made (a mounted config map, say).
pub(crate) fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    options.open(path)
}

/// Open `path` for reading without following a symbolic link at its last component (and
/// without blocking on a FIFO) on Unix; elsewhere, refuse a link found just before the open.
pub(crate) fn open_no_follow(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits().cast_signed())
            .open(path)
    }
    #[cfg(not(unix))]
    {
        if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(std::io::Error::other("a symbolic link"));
        }
        std::fs::File::open(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(dir: &Path, name: &str) -> TenantDir {
        std::fs::create_dir_all(dir.join(name)).unwrap();
        TenantDir::open(
            &std::fs::canonicalize(dir).unwrap(),
            TenantId::parse(name).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn a_relative_path_inside_is_accepted_and_made_canonical() {
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tenant(tmp.path(), "acme");
        std::fs::create_dir(t.root().join("sub")).unwrap();
        std::fs::write(
            t.root().join("sub/p.cedar"),
            "permit(principal,action,resource);",
        )
        .unwrap();
        let got = t
            .file("[policy] policies_path", Path::new("./sub/p.cedar"))
            .unwrap();
        assert_eq!(got, t.root().join("sub/p.cedar"));
        assert_eq!(t.names().of(&got), Some("sub/p.cedar"));
        assert_eq!(
            &**t.read(&got).unwrap(),
            b"permit(principal,action,resource);"
        );
        t.recheck().unwrap();
    }

    /// A file has the name the tenant's file writes, without `.` and doubled slashes, wherever a
    /// link leads; a file with two names goes by the one of the first field.
    #[cfg(unix)]
    #[test]
    fn a_file_has_the_name_that_is_written() {
        for (written, name) in [
            ("a/b", "a/b"),
            ("./a//b", "a/b"),
            ("a/./b", "a/b"),
            (".a/..b", ".a/..b"),
            ("A/b.Key", "A/b.Key"),
        ] {
            assert_eq!(name_of(Path::new(written)), name, "{written}");
        }
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tenant(tmp.path(), "acme");
        std::fs::create_dir(t.root().join("..1")).unwrap();
        std::fs::write(t.root().join("..1/key"), "").unwrap();
        std::os::unix::fs::symlink("..1", t.root().join("..data")).unwrap();
        std::os::unix::fs::symlink("..data/key", t.root().join("key")).unwrap();
        std::os::unix::fs::symlink("key", t.root().join("alias")).unwrap();
        let place = t.file("f", Path::new("./key")).unwrap();
        assert_eq!(place, t.root().join("..1/key"));
        assert_eq!(t.file("g", Path::new("alias")).unwrap(), place);
        assert_eq!(t.names().of(&place), Some("key"));
        assert_eq!(t.names().of(&t.root().join("key")), None);
    }

    #[test]
    fn absolute_and_dot_dot_paths_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tenant(tmp.path(), "acme");
        std::fs::write(tmp.path().join("other.cedar"), "").unwrap();
        let e = t
            .file("[policy] policies_path", &tmp.path().join("other.cedar"))
            .unwrap_err();
        assert!(e.contains("is absolute"), "{e}");
        let e = t
            .file("[policy] policies_path", Path::new("../other.cedar"))
            .unwrap_err();
        assert!(e.contains("holds `..`"), "{e}");
        // `..` that would end inside is refused too: the rule is on the text.
        std::fs::create_dir(t.root().join("a")).unwrap();
        std::fs::write(t.root().join("p.cedar"), "").unwrap();
        let e = t.file("f", Path::new("a/../p.cedar")).unwrap_err();
        assert!(e.contains("holds `..`"), "{e}");
        assert!(t.file("f", Path::new("")).unwrap_err().contains("is empty"));
        // The directory itself is not a file.
        assert!(t.file("f", Path::new(".")).is_err());
        // A missing file is refused.
        let e = t.file("f", Path::new("missing.cedar")).unwrap_err();
        assert!(e.contains("cannot be resolved"), "{e}");
    }

    /// A hard link passes every path check (it is a file of its own name, inside the tenant's
    /// directory) but may be the platform's or another tenant's file: the read refuses it,
    /// whichever of its names is read, and reads it again once it has one name.
    #[cfg(unix)]
    #[test]
    fn a_file_with_a_hard_link_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tenant(tmp.path(), "acme");
        let platform = tmp.path().join("platform.secret");
        std::fs::write(&platform, format!("platform-{}", "k".repeat(30))).unwrap();
        std::fs::hard_link(&platform, t.root().join("notify.secret")).unwrap();
        let got = t
            .file("[approvals.notify] secret_path", Path::new("notify.secret"))
            .unwrap();
        let e = t.read(&got).unwrap_err();
        assert!(e.contains("hard link"), "{e}");
        // Within the directory too: two names for one file.
        std::fs::write(t.root().join("a.cedar"), "").unwrap();
        std::fs::hard_link(t.root().join("a.cedar"), t.root().join("b.cedar")).unwrap();
        let a = t.file("f", Path::new("a.cedar")).unwrap();
        assert!(t.read(&a).unwrap_err().contains("hard link"));
        std::fs::remove_file(t.root().join("b.cedar")).unwrap();
        assert!(t.read(&a).is_ok());
    }

    /// Two names that read the same once the bytes that are no text are replaced would be one
    /// file in a digest: such a name is refused, wherever in the path it is, and one that holds
    /// the replacement character itself is a name as any other.
    ///
    /// Linux only: the file systems of macOS refuse such a name.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_link_to_a_name_that_is_not_utf_8_is_refused() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tenant(tmp.path(), "acme");
        let dir = t.root().join(OsStr::from_bytes(b"dir\xfd"));
        std::fs::create_dir(&dir).unwrap();
        for (link, target) in [
            ("one", t.root().join(OsStr::from_bytes(b"key\xfe"))),
            ("two", t.root().join(OsStr::from_bytes(b"key\xff"))),
            ("three", dir.join("key")),
        ] {
            std::fs::write(&target, link).unwrap();
            std::os::unix::fs::symlink(&target, t.root().join(link)).unwrap();
            let e = t.file("f", Path::new(link)).unwrap_err();
            let want = format!("f `{link}` resolves to a name that is not UTF-8");
            assert!(e.contains(&want), "{e}");
        }
        std::fs::write(t.root().join("key\u{fffd}"), "").unwrap();
        let got = t.file("f", Path::new("key\u{fffd}")).unwrap();
        assert_eq!(t.names().of(&got), Some("key\u{fffd}"));
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_out_of_the_tenant_directory_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tenant(tmp.path(), "acme");
        let other = tenant(tmp.path(), "other");
        std::fs::write(
            other.root().join("secret.cedar"),
            "forbid(principal,action,resource);",
        )
        .unwrap();
        // A file link to another tenant's file.
        std::os::unix::fs::symlink(other.root().join("secret.cedar"), t.root().join("p.cedar"))
            .unwrap();
        let e = t
            .file("[policy] policies_path", Path::new("p.cedar"))
            .unwrap_err();
        assert!(e.contains("resolves outside the tenant's directory"), "{e}");
        // A directory link out, with an ordinary name under it.
        std::os::unix::fs::symlink(other.root(), t.root().join("shared")).unwrap();
        let e = t
            .file("[policy] policies_path", Path::new("shared/secret.cedar"))
            .unwrap_err();
        assert!(e.contains("resolves outside the tenant's directory"), "{e}");
        // A link that stays inside is fine: the rule is where the path ends.
        std::fs::write(t.root().join("real.cedar"), "").unwrap();
        std::os::unix::fs::symlink(t.root().join("real.cedar"), t.root().join("alias.cedar"))
            .unwrap();
        let got = t.file("f", Path::new("alias.cedar")).unwrap();
        assert_eq!(got, t.root().join("real.cedar"));
        // The read itself refuses a link at the last component.
        assert!(t.read(&t.root().join("alias.cedar")).is_err());
        // A file written by the server: its directory must be inside, and it is no link.
        let e = t
            .written_file("state", Path::new("shared/state.json"))
            .unwrap_err();
        assert!(e.contains("resolves outside"), "{e}");
        let e = t
            .written_file("state", Path::new("alias.cedar"))
            .unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        assert_eq!(
            t.written_file("state", Path::new("state.json")).unwrap(),
            t.root().join("state.json")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_tenant_directory_that_is_a_link_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let parent = std::fs::canonicalize(tmp.path()).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), parent.join("acme")).unwrap();
        let e = TenantDir::open(&parent, TenantId::parse("acme").unwrap()).unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        std::fs::write(parent.join("file"), "").unwrap();
        let e = TenantDir::open(&parent, TenantId::parse("file").unwrap()).unwrap_err();
        assert!(e.contains("not a directory"), "{e}");
    }

    /// A path that resolves elsewhere after it was checked refuses the tenant at the recheck.
    #[cfg(unix)]
    #[test]
    fn a_path_that_moves_after_the_check_is_caught_by_the_recheck() {
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tenant(tmp.path(), "acme");
        std::fs::create_dir(t.root().join("d")).unwrap();
        std::fs::write(t.root().join("d/p.cedar"), "").unwrap();
        t.file("f", Path::new("d/p.cedar")).unwrap();
        std::fs::create_dir(t.root().join("e")).unwrap();
        std::fs::write(t.root().join("e/p.cedar"), "").unwrap();
        std::fs::rename(t.root().join("d"), t.root().join("old")).unwrap();
        std::os::unix::fs::symlink(t.root().join("e"), t.root().join("d")).unwrap();
        let e = t.recheck().unwrap_err();
        assert!(e.contains("changed while the tenant was loaded"), "{e}");
    }
}
