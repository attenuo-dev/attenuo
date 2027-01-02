//! The path rule of a tenant's files (ADR-0039 section 2, "File paths").
//!
//! A team may own its tenant's directory, so a path in a `tenant.toml` is input from that
//! tenant (A10). Every path it names must be relative, must not contain `..`, and must lead to a
//! file inside the tenant's own directory once symbolic links are resolved. Any failure (a
//! missing file, a loop, a permission error) refuses the path. Without the rule a tenant could
//! name another tenant's file, or any file the server can read, as its policy file and read it
//! back.
//!
//! The tenant directory itself, and its `tenant.toml`, must not be symbolic links at all
//! ([`TenantDir::open`]).
//!
//! **The team can change its directory at any time**, also between two steps of the server. So
//! where a path leads is never decided once and trusted later:
//!
//! - The tenant's directory is opened once for each operation: a load, a build of the tenant's
//!   state, one write of a state file. Everything in it is reached beneath that open handle, one
//!   component at a time (`tenancy::beneath`).
//! - A path is resolved to its *place*, a path below the directory with no link in it. The
//!   loaded config holds the place, under the directory's own path, as the file's name.
//! - A file is opened by its place, and a link met there at any component is refused. Its bytes,
//!   its owner, its mode and its digest are those of the one open handle
//!   ([`TenantDir::read_file`]), and what is made of the file later is made of those bytes
//!   (`tenancy::files`).
//! - A file the server writes is written the same way: its directory is opened by its place for
//!   each write, and the file is made and renamed in the open directory (`WrittenPlace`).
//!
//! What a change of the tree can do is give another file of the same tenant, or an error.
//! [`TenantDir::recheck`] and the digests then say whether the files belong together: every path
//! is resolved again after a tenant's files are loaded, and one that leads elsewhere refuses the
//! tenant.
//!
//! All of this rests on the tenants directory (`[tenancy] directory`) being the platform's: who
//! can write there can put any directory in the place of a tenant's.

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use attenuo_core::TenantId;

use crate::tenancy::beneath::{not_there, Dir, FileId, Kind, Look, NotBeneath, Root};

/// Largest file this module reads: 16 MiB.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Largest `tenant.toml`, and largest tool catalog and schema of a tenant's policies: 4 MiB each.
/// A parse takes many times the size of the file
/// ([`crate::tenancy::bounds::count`]).
pub(crate) const MAX_TENANT_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The most bytes of all the files of one tenant together, `tenant.toml` and each file it names
/// counted once. A load holds them all until the tenant is checked, and
/// [`READS_AT_ONCE`](crate::tenancy::reads::READS_AT_ONCE) tenants are loaded at a time.
pub(crate) const MAX_TENANT_BYTES: u64 = 4 * MAX_FILE_BYTES;

/// How the reason starts for which [`TenantDir::read_file_of`] reads nothing of a file with more
/// than `max` bytes. The size of the file follows.
pub(crate) fn larger_than(max: u64) -> String {
    format!("is larger than {max} bytes")
}

/// A file read through the path rule ([`TenantDir::read_file`]).
pub struct ReadFile {
    /// Its bytes, zeroed when dropped.
    pub bytes: zeroize::Zeroizing<Vec<u8>>,
    /// The owner of the open handle the bytes came from (0 where there is none).
    pub uid: u32,
    /// The mode of that handle, file type bits included (0 where there is none).
    pub mode: u32,
}

#[cfg(test)]
thread_local! {
    /// Tests: called on the reading thread once the size of a file is known, before it is read.
    pub(crate) static AFTER_SIZE: std::cell::RefCell<Option<Box<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
}

/// One tenant's directory, open, with every path checked in it so far.
#[derive(Debug)]
pub struct TenantDir {
    tenant: TenantId,
    parent: PathBuf,
    root: Root,
    checked: Vec<(PathBuf, PathBuf)>,
    /// When no more paths are checked ([`until`](TenantDir::until)).
    until: Option<std::time::Instant>,
    /// A file was refused because it changed meanwhile ([`changed`](TenantDir::changed)).
    changed: AtomicBool,
}

impl TenantDir {
    /// The directory `name` of `parent` (canonical): it must be a directory and not a
    /// symbolic link. It is held open for as long as this value lives.
    ///
    /// # Errors
    ///
    /// Why not, as text.
    pub fn open(parent: &Path, tenant: TenantId) -> Result<Self, String> {
        let root = Root::open(parent, tenant.as_str())?;
        Ok(Self {
            tenant,
            parent: parent.to_path_buf(),
            root,
            checked: Vec::new(),
            until: None,
            changed: AtomicBool::new(false),
        })
    }

    /// Whether a file was refused because it, or where its path leads, was not there or not the
    /// same any more when it was looked for, opened or read: the refusal says nothing of what is
    /// in the file. To one who saw every file there just before, that is a change; to another it
    /// may be a file that never was.
    pub(crate) fn changed(&self) -> bool {
        self.changed.load(Ordering::Relaxed)
    }

    /// Note that a file changed ([`changed`](Self::changed)).
    pub(crate) fn note_change(&self) {
        self.changed.store(true, Ordering::Relaxed);
    }

    /// Refuse each path that [`file`](Self::file) or [`written_file`](Self::written_file) is asked
    /// for after `until`, for a look that may not take long whatever the tenant's links are.
    pub(crate) fn until(&mut self, until: std::time::Instant) {
        self.until = Some(until);
    }

    fn in_time(&self) -> Result<(), String> {
        match self.until {
            Some(until) if std::time::Instant::now() >= until => {
                Err("its paths take too long to follow".into())
            }
            _ => Ok(()),
        }
    }

    /// Note a change when `e` says that a place is not there ([`not_there`]).
    fn note_gone(&self, e: &std::io::Error) {
        if not_there(e) {
            self.note_change();
        }
    }

    /// Where `path` leads ([`Root::resolve`]), noted when that is nowhere.
    fn resolve(&self, path: &Path) -> Result<(PathBuf, Kind), NotBeneath> {
        let found = self.root.resolve(path);
        if found.as_ref().is_err_and(NotBeneath::not_there) {
            self.note_change();
        }
        found
    }

    /// The tenant.
    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    /// The canonical path of the directory.
    pub fn root(&self) -> &Path {
        self.root.path()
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
        self.in_time()?;
        relative(field, path)?;
        let (place, kind) = self.resolve(path).map_err(|e| match e {
            NotBeneath::Outside => outside(field, path),
            e => format!("{field} `{}` cannot be resolved: {e}", path.display()),
        })?;
        if place.as_os_str().is_empty() {
            return Err(outside(field, path));
        }
        // The place is shown as text (an error, a log line), which is that of one file only while
        // no byte of it had to be replaced.
        if place.to_str().is_none() {
            return Err(format!(
                "{field} `{}` resolves to a name that is not UTF-8, which is refused",
                path.display()
            ));
        }
        if kind != Kind::File {
            return Err(format!(
                "{field} `{}` is not a regular file",
                path.display()
            ));
        }
        let canonical = self.root().join(place);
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
        self.in_time()?;
        relative(field, path)?;
        let name = path
            .file_name()
            .ok_or_else(|| format!("{field} `{}` does not name a file", path.display()))?;
        let no_dir = |e: &dyn std::fmt::Display| {
            format!(
                "{field} `{}`: its directory cannot be resolved: {e}",
                path.display()
            )
        };
        let parent = path.parent().unwrap_or(Path::new(""));
        let (place, kind) = self.resolve(parent).map_err(|e| match e {
            NotBeneath::Outside => outside(field, path),
            e => no_dir(&e),
        })?;
        if kind != Kind::Dir {
            return Err(no_dir(&"it is not a directory"));
        }
        let dir = self.root.open_dir(&place).map_err(|e| {
            self.note_gone(&e);
            no_dir(&e)
        })?;
        match dir.kind(name).map_err(|e| no_dir(&e))? {
            None | Some(Kind::File) => Ok(self.root().join(place).join(name)),
            Some(Kind::Link) => Err(format!(
                "{field} `{}` is a symbolic link, which is refused",
                path.display()
            )),
            Some(_) => Err(format!(
                "{field} `{}` is not a regular file",
                path.display()
            )),
        }
    }

    /// The place of the file at `canonical`, a path of [`file`](Self::file) or
    /// [`written_file`](Self::written_file), or the `tenant.toml`.
    fn place<'a>(&self, canonical: &'a Path) -> Result<&'a Path, String> {
        canonical
            .strip_prefix(self.root())
            .map_err(|_| "is not inside the tenant's directory".to_owned())
    }

    /// The file at `canonical` ([`file`](Self::file)), open for reading. A link at any component
    /// is refused, and so is anything but a regular file, as the open handle shows it.
    ///
    /// # Errors
    ///
    /// Why it cannot be read.
    pub(crate) fn open_file(&self, canonical: &Path) -> Result<std::fs::File, String> {
        let unreadable = |e: std::io::Error| format!("cannot be read: {e}");
        let place = self.place(canonical)?;
        let file = self.root.open_file(place).map_err(|e| {
            self.note_gone(&e);
            unreadable(e)
        })?;
        if !file.metadata().map_err(unreadable)?.is_file() {
            return Err("is not a regular file".into());
        }
        Ok(file)
    }

    /// [`open_file`](Self::open_file), with the file's directory held open and its name there, to
    /// ask whether the file is [`its_own`].
    ///
    /// # Errors
    ///
    /// Why it cannot be read.
    pub(crate) fn open_named<'a>(
        &self,
        canonical: &'a Path,
    ) -> Result<(std::fs::File, Dir, &'a OsStr), String> {
        let place = self.place(canonical)?;
        let name = place.file_name().ok_or("does not name a file")?;
        let file = self.open_file(canonical)?;
        let dir = self.root.open_dir(place.parent().unwrap_or(Path::new("")));
        let dir = dir.map_err(|e| {
            self.note_gone(&e);
            format!("cannot be read: {e}")
        })?;
        Ok((file, dir, name))
    }

    /// The device and inode of the file at `canonical`: none when there is no file yet, or it
    /// cannot be reached.
    pub(crate) fn file_id(&self, canonical: &Path) -> Option<FileId> {
        self.root.id(self.place(canonical).ok()?)
    }

    /// Whether the entry `name` of the directory is a symbolic link now.
    pub(crate) fn is_link(&self, name: &str) -> bool {
        let dir = self.root.open_dir(Path::new(""));
        dir.and_then(|d| d.kind(OsStr::new(name)))
            .is_ok_and(|kind| kind == Some(Kind::Link))
    }

    /// Where the server writes the file at `canonical`
    /// ([`written_file`](Self::written_file)), for each write later.
    ///
    /// # Errors
    ///
    /// When it is no file of this directory.
    pub(crate) fn written_place(&self, canonical: &Path) -> Result<WrittenPlace, String> {
        let place = self.place(canonical)?;
        let name = place.file_name().ok_or("does not name a file")?;
        Ok(WrittenPlace {
            parent: self.parent.clone(),
            tenant: self.tenant.clone(),
            dir: place.parent().unwrap_or(Path::new("")).to_path_buf(),
            name: name.to_owned(),
        })
    }

    /// The directory of `written`, a place of this directory, held open.
    ///
    /// # Errors
    ///
    /// The system's, a link at any component included.
    pub(crate) fn dir_of(&self, written: &WrittenPlace) -> std::io::Result<Dir> {
        self.root.open_dir(&written.dir)
    }

    /// Read the file at `canonical` (a path [`file`](Self::file) returned, or the
    /// `tenant.toml`) by its place, with no symbolic link followed at any component, at most
    /// [`MAX_FILE_BYTES`]: its bytes, and the owner and mode of the open handle they came from.
    /// A file that is not the tenant's own (`its_own`) before and after the read is refused.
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
        self.read_file_of(canonical, MAX_FILE_BYTES)
    }

    /// [`read_file`](Self::read_file) of at most `max` bytes: nothing of a larger file is read
    /// ([`larger_than`]).
    ///
    /// # Errors
    ///
    /// Why it cannot be read.
    pub(crate) fn read_file_of(&self, canonical: &Path, max: u64) -> Result<ReadFile, String> {
        use std::io::Read as _;
        let (mut file, dir, name) = self.open_named(canonical)?;
        let own = |file: &std::fs::File| {
            its_own(&dir, name, file).map_err(|e| {
                if matches!(e, NotOwn::Replaced) {
                    self.note_change();
                }
                e.to_string()
            })
        };
        own(&file)?;
        let meta = file
            .metadata()
            .map_err(|e| format!("cannot be read: {e}"))?;
        if meta.len() > max {
            return Err(format!("{} (it has {})", larger_than(max), meta.len()));
        }
        #[cfg(test)]
        AFTER_SIZE.with(|h| {
            if let Some(h) = h.borrow().as_ref() {
                h();
            }
        });
        // One byte more than the file holds, to see that it did not grow.
        let room = meta.len() + 1;
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity(
            usize::try_from(room).map_err(|_| "is too large for this platform".to_owned())?,
        ));
        (&mut file)
            .take(room)
            .read_to_end(&mut out)
            .map_err(|e| format!("cannot be read: {e}"))?;
        if out.len() as u64 > meta.len() {
            self.note_change();
            return Err("grew while it was read".into());
        }
        own(&file)?;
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
            let now = self.root.resolve(written).ok();
            if now.map(|(place, _)| self.root().join(place)).as_ref() != Some(canonical) {
                self.note_change();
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

/// Where the server writes a file of a tenant ([`TenantDir::written_file`]): the names that lead
/// to it from the tenants directory on, none of them a link when it was checked. No directory is
/// held open between two writes: a tenant may name many such files.
#[derive(Debug, Clone)]
pub(crate) struct WrittenPlace {
    parent: PathBuf,
    tenant: TenantId,
    dir: PathBuf,
    name: OsString,
}

impl WrittenPlace {
    /// The file's name in [`open_dir`](Self::open_dir).
    pub(crate) fn name(&self) -> &OsStr {
        &self.name
    }

    /// The file's directory as it is now, held open: the tenant's directory is opened again, and
    /// this one beneath it. A link at any component is refused, also one put there since the
    /// tenant was loaded.
    ///
    /// # Errors
    ///
    /// When it is not reached.
    pub(crate) fn open_dir(&self) -> std::io::Result<Dir> {
        Root::open(&self.parent, self.tenant.as_str())
            .map_err(std::io::Error::other)?
            .open_dir(&self.dir)
    }
}

/// Why a file that was opened by a name in a tenant's directory is not taken for the tenant's
/// own ([`its_own`]).
#[derive(Debug)]
pub(crate) enum NotOwn {
    /// It has another name (a hard link), which may be outside the tenant's directory.
    MoreNames,
    /// The name is gone or of another file since.
    Replaced,
    /// It is no regular file.
    NoFile,
    /// The system's answer.
    Unreadable(std::io::Error),
}

impl std::fmt::Display for NotOwn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MoreNames => f.write_str(
                "has more than one name (a hard link), which is refused: a tenant's file must be \
                 its own",
            ),
            Self::Replaced => f.write_str("changed while it was read"),
            Self::NoFile => f.write_str("is not a regular file"),
            Self::Unreadable(e) => write!(f, "cannot be read: {e}"),
        }
    }
}

/// Whether `file`, opened by `name` in the open directory `dir`, is the tenant's own: the name is
/// still of that file, and is its only one. A file with a second name (a hard link) may be one
/// outside the tenant's directory (a secret of the platform's, or another tenant's), which no
/// path check can see.
///
/// It is asked after the file is opened and again after it is read, and the bytes are used only
/// when it holds both times. The names can still change between two looks. What keeps a file of
/// the platform's from getting a second name in a tenant's directory at all is the system
/// ([`crate::tenancy::hardlinks`]).
///
/// # Errors
///
/// [`NotOwn`].
pub(crate) fn its_own(dir: &Dir, name: &OsStr, file: &std::fs::File) -> Result<(), NotOwn> {
    match dir.look(name, file).map_err(NotOwn::Unreadable)? {
        Look::OnlyName => Ok(()),
        Look::MoreNames => Err(NotOwn::MoreNames),
        Look::Elsewhere => Err(NotOwn::Replaced),
        Look::NoFile => Err(NotOwn::NoFile),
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
        "{field} `{}` resolves outside the tenant's directory (symbolic links included; an \
         absolute one must start with the directory's own resolved path): a tenant file names \
         only files inside its own directory",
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

    /// What is opened is judged by the open handle: a FIFO that took the file's place after the
    /// path was checked is refused, and the read does not wait for a writer.
    #[cfg(unix)]
    #[test]
    fn a_fifo_in_the_place_of_a_checked_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let mut t = tenant(tmp.path(), "acme");
        let at = t.root().join("p.cedar");
        std::fs::write(&at, "").unwrap();
        let found = t.file("f", Path::new("p.cedar")).unwrap();
        t.read(&found).unwrap();
        std::fs::remove_file(&at).unwrap();
        crate::test_mkfifo(&at);
        let e = t.read(&found).unwrap_err();
        assert!(e.contains("is not a regular file"), "{e}");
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
