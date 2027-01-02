//! Files beneath one tenant's directory, reached through open directory handles
//! ([`crate::tenancy::paths`]).
//!
//! A team may own its tenant's directory and change it at any time, also while the server
//! resolves a path in it. So no path in it is given to the system to resolve: the kernel would
//! follow a link that was put there a moment before.
//!
//! - [`Root::open`] opens the tenant's directory once for one operation (a load, a build of the
//!   tenant's state, one write of a state file): the tenants directory, which is the platform's,
//!   then the tenant's entry in it, which may not be a link.
//! - [`Root::resolve`] finds where a path leads. It goes one component at a time, each directory
//!   opened relative to the one before with `O_DIRECTORY` and `O_NOFOLLOW`. A link is read
//!   (`readlinkat`) and its target takes its place in what is left to walk. `..` in a target goes
//!   back to the directory the walk came from, by its open handle, and never above the root. An
//!   absolute target leads somewhere only when it is written with the root's own path. What it
//!   gives is a *place*: a path below the root with no link and no `..` in it.
//! - [`Root::open_file`] and [`Root::open_dir`] open a place, and follow no link at any
//!   component: with `openat2` (`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`) on Linux, and by the
//!   same walk where there is no such call. When the tree changed since the place was found, they
//!   give another file beneath the root, or fail.
//! - [`Dir`] is a directory held open, to read, make and rename files in it by name.
//!
//! No handle is kept after the operation. A mount below the tenant's directory is crossed: what is
//! mounted there is taken as the tenant's.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

/// The most links one path may lead through (as Linux allows).
pub(crate) const MAX_LINKS: usize = 40;

/// The most directories a place may be below the root, and so the most handles one walk holds.
pub(crate) const MAX_DEPTH: usize = 32;

/// The most components one walk goes through, those of link targets included.
pub(crate) const MAX_STEPS: usize = 4096;

/// How a directory is opened to go through it: on Linux with no more than the right to search
/// it (`O_PATH`), elsewhere for reading.
const THROUGH: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(PATH_ONLY);
#[cfg(target_os = "linux")]
const PATH_ONLY: OFlags = OFlags::PATH;
#[cfg(not(target_os = "linux"))]
const PATH_ONLY: OFlags = OFlags::empty();

/// How a file is opened to read it: without waiting on a FIFO, and never as a controlling
/// terminal. What it is, the open handle says.
const READ: OFlags = OFlags::NONBLOCK
    .union(OFlags::NOCTTY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The device and inode of a file.
pub(crate) type FileId = (u64, u64);

/// Why a path leads to nothing beneath the root.
#[derive(Debug)]
pub(crate) enum NotBeneath {
    /// It leads out of the root.
    Outside,
    /// The system's answer for one of its components, or a bound of the walk.
    Io(std::io::Error),
}

impl std::fmt::Display for NotBeneath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Outside => f.write_str("it leads out of the tenant's directory"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl From<Errno> for NotBeneath {
    fn from(e: Errno) -> Self {
        Self::Io(e.into())
    }
}

impl NotBeneath {
    fn bound(why: String) -> Self {
        Self::Io(std::io::Error::other(why))
    }

    /// Whether it leads nowhere ([`not_there`]).
    pub(crate) fn not_there(&self) -> bool {
        matches!(self, Self::Io(e) if not_there(e))
    }
}

/// What is at a place ([`Root::resolve`]) or has a name ([`Dir::kind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link; never what a path leads to.
    Link,
    /// Anything else (a FIFO, a socket, a device).
    Other,
}

impl From<FileType> for Kind {
    fn from(t: FileType) -> Self {
        match t {
            FileType::RegularFile => Self::File,
            FileType::Directory => Self::Dir,
            FileType::Symlink => Self::Link,
            _ => Self::Other,
        }
    }
}

/// What a name in a directory is to a file that was opened by it ([`Dir::look`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Look {
    /// The name is of that file, which has no other.
    OnlyName,
    /// The name is of that file, which has more names.
    MoreNames,
    /// The name is of that file, which is no regular file.
    NoFile,
    /// The name is gone or of something else.
    Elsewhere,
}

/// What became of a file that was put in its place ([`Dir::replace`]).
#[derive(Debug)]
#[must_use]
pub(crate) enum Placed {
    /// It is there, and on disk under its name.
    Flushed,
    /// It is there, but its directory could not be flushed: after a power loss the name may be
    /// of the file before, or missing.
    NotFlushed(std::io::Error),
}

/// The directory of one tenant, open.
#[derive(Debug)]
pub(crate) struct Root {
    dir: OwnedFd,
    path: PathBuf,
}

impl Root {
    /// The directory `name` of `parent`, the platform's own directory by its canonical path.
    ///
    /// # Errors
    ///
    /// When there is none, it is a symbolic link or it is not a directory.
    pub(crate) fn open(parent: &Path, name: &str) -> Result<Self, String> {
        let unreadable =
            |e: Errno| format!("its directory cannot be read: {}", std::io::Error::from(e));
        let tenants = rustix::fs::open(parent, THROUGH, Mode::empty()).map_err(unreadable)?;
        let dir = rustix::fs::openat(&tenants, name, THROUGH, Mode::empty()).map_err(|e| {
            match rustix::fs::statat(&tenants, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(at) => match FileType::from_raw_mode(at.st_mode).into() {
                    Kind::Link => "its directory is a symbolic link, which is refused".to_owned(),
                    Kind::Dir => unreadable(e),
                    _ => "it is not a directory".to_owned(),
                },
                Err(e) => unreadable(e),
            }
        })?;
        Ok(Self {
            dir,
            path: parent.join(name),
        })
    }

    /// The path of the root, for names and messages.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Where `path`, relative to the root, leads once its links are resolved, and what is there.
    /// The place is empty for the root itself.
    ///
    /// # Errors
    ///
    /// [`NotBeneath`].
    pub(crate) fn resolve(&self, path: &Path) -> Result<(PathBuf, Kind), NotBeneath> {
        let mut walk = Walk {
            root: self,
            held: Vec::new(),
            links: 0,
            steps: 0,
            left: VecDeque::new(),
        };
        walk.put_first(path)?;
        while let Some(name) = walk.left.pop_front() {
            walk.steps += 1;
            #[cfg(test)]
            meanwhile::run(meanwhile::At::Resolve(&name));
            if name == ".." {
                if walk.held.pop().is_none() {
                    return Err(NotBeneath::Outside);
                }
            } else if walk.left.is_empty() {
                let at = rustix::fs::statat(walk.at(), &name, AtFlags::SYMLINK_NOFOLLOW)?;
                match FileType::from_raw_mode(at.st_mode).into() {
                    Kind::Link => walk.follow(&name).map_err(|e| match e {
                        NotBeneath::Io(io) if io.raw_os_error() == Some(NOT_A_LINK) => {
                            NotBeneath::bound("a link on it changed while it was followed".into())
                        }
                        e => e,
                    })?,
                    Kind::Dir => walk.enter(name)?,
                    kind => return Ok((self.as_on_disk(walk.place(Some(&name))), kind)),
                }
            } else {
                walk.enter(name)?;
            }
        }
        Ok((self.as_on_disk(walk.place(None)), Kind::Dir))
    }

    /// `place` with its names as the file system keeps them: one that ignores case gives one
    /// file many names, and two fields of a tenant that name it must be seen to. As it is when
    /// the system does not say.
    #[cfg(target_vendor = "apple")]
    fn as_on_disk(&self, place: PathBuf) -> PathBuf {
        let path = |fd: &OwnedFd| {
            let path = rustix::fs::getpath(fd).ok()?;
            Some(PathBuf::from(OsString::from_vec(path.into_bytes())))
        };
        let kept = || {
            let found = path(&self.open_place(&place, READ).ok()?)?;
            Some(found.strip_prefix(path(&self.dir)?).ok()?.to_path_buf())
        };
        kept().unwrap_or(place)
    }

    /// Elsewhere a name is what it is.
    #[cfg(not(target_vendor = "apple"))]
    fn as_on_disk(&self, place: PathBuf) -> PathBuf {
        place
    }

    /// The file at `place` ([`resolve`](Self::resolve)), open for reading. It can be anything
    /// but a link: the caller asks the handle.
    ///
    /// # Errors
    ///
    /// The system's, a link at any component included.
    pub(crate) fn open_file(&self, place: &Path) -> std::io::Result<File> {
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Open);
        self.open_place(place, READ).map(File::from)
    }

    /// The directory at `place`, held open.
    ///
    /// # Errors
    ///
    /// As [`open_file`](Self::open_file).
    pub(crate) fn open_dir(&self, place: &Path) -> std::io::Result<Dir> {
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Open);
        self.open_place(place, THROUGH).map(|dir| Dir(dir.into()))
    }

    /// The device and inode of what is at `place`; `None` when it cannot be read or is a link.
    pub(crate) fn id(&self, place: &Path) -> Option<FileId> {
        let dir = self.open_dir(place.parent()?).ok()?;
        dir.id(place.file_name()?)
    }

    fn open_place(&self, place: &Path, flags: OFlags) -> std::io::Result<OwnedFd> {
        let names: Vec<&OsStr> = place
            .components()
            .map(|c| match c {
                Component::Normal(name) => Ok(name),
                _ => Err(Errno::INVAL),
            })
            .collect::<Result<_, _>>()?;
        let Some((last, dirs)) = names.split_last() else {
            return Ok(rustix::fs::openat(&self.dir, ".", flags, Mode::empty())?);
        };
        #[cfg(target_os = "linux")]
        if let Some(opened) = self.in_one_call(place, flags) {
            return Ok(opened?);
        }
        let mut held: Option<OwnedFd> = None;
        for name in dirs {
            #[cfg(test)]
            meanwhile::run(meanwhile::At::Walk(name));
            let at = held.as_ref().unwrap_or(&self.dir);
            held = Some(rustix::fs::openat(at, *name, THROUGH, Mode::empty())?);
        }
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Walk(last));
        let at = held.as_ref().unwrap_or(&self.dir);
        Ok(rustix::fs::openat(at, *last, flags, Mode::empty())?)
    }

    /// `openat2`, which resolves the whole place and follows no link; `None` where the kernel
    /// does not have it (before Linux 5.6) or a filter on system calls refuses it.
    #[cfg(target_os = "linux")]
    fn in_one_call(&self, place: &Path, flags: OFlags) -> Option<Result<OwnedFd, Errno>> {
        use rustix::fs::ResolveFlags;
        #[cfg(test)]
        if NO_OPENAT2.get() {
            return None;
        }
        let resolve =
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        match rustix::fs::openat2(&self.dir, place, flags, Mode::empty(), resolve) {
            Err(Errno::NOSYS | Errno::PERM) => None,
            opened => Some(opened),
        }
    }
}

/// A path being resolved ([`Root::resolve`]).
struct Walk<'a> {
    root: &'a Root,
    /// The directories gone through below the root, each open, with its name.
    held: Vec<(OsString, OwnedFd)>,
    /// The components still to go through.
    left: VecDeque<OsString>,
    links: usize,
    steps: usize,
}

impl Walk<'_> {
    /// The directory the walk is in.
    fn at(&self) -> &OwnedFd {
        self.held.last().map_or(&self.root.dir, |(_, dir)| dir)
    }

    /// The place of the directory the walk is in, or of `file` in it.
    fn place(&self, file: Option<&OsStr>) -> PathBuf {
        let dirs = self.held.iter().map(|(name, _)| name.as_os_str());
        dirs.chain(file).collect()
    }

    /// Go through `path` before what is left; an absolute one from the root on, when it is
    /// written with the root's path.
    fn put_first(&mut self, path: &Path) -> Result<(), NotBeneath> {
        let path = if path.has_root() {
            self.held.clear();
            path.strip_prefix(&self.root.path)
                .map_err(|_| NotBeneath::Outside)?
        } else {
            path
        };
        let names = path.components().filter(|c| *c != Component::CurDir);
        for (i, name) in names.enumerate() {
            // Before the name is kept: a path can be as long as the tenant's file.
            if self.steps + self.left.len() >= MAX_STEPS {
                return Err(NotBeneath::bound(format!(
                    "it leads through more than {MAX_STEPS} names"
                )));
            }
            self.left.insert(i, name.as_os_str().to_owned());
        }
        Ok(())
    }

    /// Go into the directory `name`, or where the link of that name leads.
    fn enter(&mut self, name: OsString) -> Result<(), NotBeneath> {
        match rustix::fs::openat(self.at(), &name, THROUGH, Mode::empty()) {
            Ok(_) if self.held.len() == MAX_DEPTH => Err(NotBeneath::bound(format!(
                "it is more than {MAX_DEPTH} directories deep"
            ))),
            Ok(dir) => {
                self.held.push((name, dir));
                Ok(())
            }
            // A link, or no directory: `readlinkat` tells which.
            Err(e @ (Errno::NOTDIR | Errno::LOOP)) => match self.follow(&name) {
                Err(NotBeneath::Io(io)) if io.raw_os_error() == Some(NOT_A_LINK) => Err(e.into()),
                followed => followed,
            },
            Err(e) => Err(e.into()),
        }
    }

    /// Put the target of the link `name` in its place.
    fn follow(&mut self, name: &OsStr) -> Result<(), NotBeneath> {
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Follow);
        let target = rustix::fs::readlinkat(self.at(), name, Vec::new())?;
        self.links += 1;
        if self.links > MAX_LINKS {
            return Err(Errno::LOOP.into());
        }
        self.put_first(Path::new(&OsString::from_vec(target.into_bytes())))
    }
}

/// What `readlinkat` answers for what is no link.
const NOT_A_LINK: i32 = Errno::INVAL.raw_os_error();

/// Whether a place could not be found or opened since it is not there: a name that leads to it is
/// gone, or is no directory, or (at an open, which follows none) a link.
pub(crate) fn not_there(e: &std::io::Error) -> bool {
    matches!(
        Errno::from_io_error(e),
        Some(Errno::NOENT | Errno::LOOP | Errno::NOTDIR)
    )
}

/// A directory beneath a [`Root`], held open: what is done in it stays in it, wherever its name
/// leads meanwhile.
#[derive(Debug)]
pub(crate) struct Dir(File);

impl Dir {
    /// The file `name`, open for reading; it can be anything but a link.
    ///
    /// # Errors
    ///
    /// The system's: `ELOOP` for a link.
    pub(crate) fn open_file(&self, name: &OsStr) -> std::io::Result<File> {
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Dir);
        Ok(rustix::fs::openat(&self.0, one(name)?, READ, Mode::empty())?.into())
    }

    /// What the directory is, as the handle shows it: its owner and mode.
    ///
    /// # Errors
    ///
    /// The system's.
    pub(crate) fn owner_and_mode(&self) -> std::io::Result<(u32, u32)> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = self.0.metadata()?;
        Ok((meta.uid(), meta.mode()))
    }

    /// What `name` is, a link not followed; `None` when there is nothing of that name.
    ///
    /// # Errors
    ///
    /// The system's.
    pub(crate) fn kind(&self, name: &OsStr) -> std::io::Result<Option<Kind>> {
        match rustix::fs::statat(&self.0, one(name)?, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(at) => Ok(Some(FileType::from_raw_mode(at.st_mode).into())),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The device and inode of `name`; `None` when it cannot be read or is a link.
    pub(crate) fn id(&self, name: &OsStr) -> Option<FileId> {
        let at = rustix::fs::statat(&self.0, one(name).ok()?, AtFlags::SYMLINK_NOFOLLOW).ok()?;
        let link = FileType::from_raw_mode(at.st_mode) == FileType::Symlink;
        #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)] // `st_dev` is signed on macOS
        (!link).then_some((at.st_dev as u64, at.st_ino as u64))
    }

    /// What `name` is now to the file open as `file`: from one look at the name, a link not
    /// followed.
    ///
    /// # Errors
    ///
    /// The system's.
    pub(crate) fn look(&self, name: &OsStr, file: &File) -> std::io::Result<Look> {
        use std::os::unix::fs::MetadataExt as _;
        let name = one(name)?;
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Look);
        let open = file.metadata()?;
        let at = match rustix::fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(at) => at,
            Err(Errno::NOENT) => return Ok(Look::Elsewhere),
            Err(e) => return Err(e.into()),
        };
        #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)] // `st_dev` is signed on macOS
        let id = (at.st_dev as u64, at.st_ino as u64);
        Ok(if id != (open.dev(), open.ino()) {
            Look::Elsewhere
        } else if !open.is_file() {
            Look::NoFile
        } else if at.st_nlink == 1 && open.nlink() == 1 {
            Look::OnlyName
        } else {
            Look::MoreNames
        })
    }

    /// Put a new file of mode 0600 with `bytes` in the place of `name`: written as `tmp`, which
    /// must not exist, flushed, renamed over `name` (a link there is replaced, not followed), and
    /// the directory flushed. The temporary file is removed on failure.
    ///
    /// # Errors
    ///
    /// The system's: the file in its place is then the one before.
    pub(crate) fn replace(
        &self,
        name: &OsStr,
        tmp: &OsStr,
        bytes: &[u8],
    ) -> std::io::Result<Placed> {
        use std::io::Write as _;
        let (name, tmp) = (one(name)?, one(tmp)?);
        let flags = OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::NOCTTY
            | OFlags::CLOEXEC;
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Dir);
        let mut file = File::from(rustix::fs::openat(
            &self.0,
            tmp,
            flags,
            Mode::RUSR | Mode::WUSR,
        )?);
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Dir);
        let written = written.and_then(|()| Ok(rustix::fs::renameat(&self.0, tmp, &self.0, name)?));
        if let Err(e) = written {
            let _ = rustix::fs::unlinkat(&self.0, tmp, AtFlags::empty());
            return Err(e);
        }
        // The handle may be one that only goes through the directory: another one to flush it.
        let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
        let dir = rustix::fs::openat(&self.0, ".", flags, Mode::empty());
        Ok(
            match dir
                .map_err(Into::into)
                .and_then(|d| File::from(d).sync_all())
            {
                Ok(()) => Placed::Flushed,
                Err(e) => Placed::NotFlushed(e),
            },
        )
    }

    /// Rename `from` to `to`, both in this directory.
    ///
    /// # Errors
    ///
    /// The system's.
    pub(crate) fn rename(&self, from: &OsStr, to: &OsStr) -> std::io::Result<()> {
        #[cfg(test)]
        meanwhile::run(meanwhile::At::Dir);
        Ok(rustix::fs::renameat(
            &self.0,
            one(from)?,
            &self.0,
            one(to)?,
        )?)
    }
}

/// `name`, when it is one name and no path.
fn one(name: &OsStr) -> std::io::Result<&OsStr> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(only)), None) if only == name => Ok(name),
        _ => Err(Errno::INVAL.into()),
    }
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// Tests: this thread opens places by the walk, as on a system without `openat2`.
    static NO_OPENAT2: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tests: run `f` as this system opens places, and by the walk.
#[cfg(test)]
pub(crate) fn both_ways(mut f: impl FnMut()) {
    f();
    #[cfg(target_os = "linux")]
    {
        NO_OPENAT2.set(true);
        f();
        NO_OPENAT2.set(false);
    }
}

/// Tests: what this thread does between two steps, to change the tree at a known point.
#[cfg(test)]
pub(crate) mod meanwhile {
    use std::cell::RefCell;
    use std::ffi::OsStr;

    /// The step about to be done.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum At<'a> {
        /// A walk looks at this component to find where a path leads.
        Resolve(&'a OsStr),
        /// A walk is about to read the link it found.
        Follow,
        /// A place that was found is about to be opened.
        Open,
        /// A place is opened by the walk, which looks at this component.
        Walk(&'a OsStr),
        /// A name in an open directory is about to be opened, made or renamed.
        Dir,
        /// A name in an open directory is about to be compared with the file opened by it.
        Look,
    }

    type Step = Box<dyn FnMut(At<'_>)>;

    thread_local! {
        static STEP: RefCell<Option<Step>> = const { RefCell::new(None) };
    }

    pub(super) fn run(at: At<'_>) {
        // Taken out while it runs: what it does may walk too.
        if let Some(mut step) = STEP.with(|s| s.borrow_mut().take()) {
            step(at);
            STEP.with(|s| *s.borrow_mut() = Some(step));
        }
    }

    /// Call `step` before each step on this thread while `f` runs.
    pub(crate) fn during<R>(step: impl FnMut(At<'_>) + 'static, f: impl FnOnce() -> R) -> R {
        struct Clear;
        impl Drop for Clear {
            fn drop(&mut self) {
                STEP.with(|s| *s.borrow_mut() = None);
            }
        }
        STEP.with(|s| *s.borrow_mut() = Some(Box::new(step)));
        let _clear = Clear;
        f()
    }
}

#[cfg(test)]
#[path = "beneath_tests.rs"]
mod beneath_tests;
