//! `beneath` off Unix: there are no directory handles to work with, so no tenant's directory is
//! opened. Tenancy is refused there before
//! ([`crate::config::TenancySection::check_enabled`]).

use std::convert::Infallible;
use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};

/// The device and inode of a file.
pub(crate) type FileId = (u64, u64);

/// Why a path leads to nothing beneath the root.
#[derive(Debug)]
pub(crate) enum NotBeneath {
    /// It leads out of the root.
    Outside,
    /// The system's answer.
    Io(Infallible),
}

impl std::fmt::Display for NotBeneath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Outside => f.write_str("it leads out of the tenant's directory"),
            Self::Io(never) => match *never {},
        }
    }
}

impl NotBeneath {
    pub(crate) fn not_there(&self) -> bool {
        match self {
            Self::Outside => false,
            Self::Io(never) => match *never {},
        }
    }
}

/// What is at a place or has a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link.
    Link,
}

/// What a name in a directory is to a file that was opened by it.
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

/// What became of a file that was put in its place.
#[derive(Debug)]
#[must_use]
pub(crate) enum Placed {
    /// It is there, and on disk under its name.
    Flushed,
    /// It is there, but its directory could not be flushed.
    NotFlushed(std::io::Error),
}

/// Nothing is ever opened here.
pub(crate) fn not_there(_: &std::io::Error) -> bool {
    false
}

/// The directory of one tenant: none can be opened.
#[derive(Debug)]
pub(crate) struct Root(Infallible);

impl Root {
    pub(crate) fn open(_parent: &Path, _name: &str) -> Result<Self, String> {
        Err("tenancy needs a Unix system".into())
    }

    pub(crate) fn path(&self) -> &Path {
        match self.0 {}
    }

    pub(crate) fn resolve(&self, _path: &Path) -> Result<(PathBuf, Kind), NotBeneath> {
        match self.0 {}
    }

    pub(crate) fn open_file(&self, _place: &Path) -> std::io::Result<File> {
        match self.0 {}
    }

    pub(crate) fn open_dir(&self, _place: &Path) -> std::io::Result<Dir> {
        match self.0 {}
    }

    pub(crate) fn id(&self, _place: &Path) -> Option<FileId> {
        match self.0 {}
    }
}

/// A directory beneath a [`Root`]: there is none.
#[derive(Debug)]
pub(crate) struct Dir(Infallible);

impl Dir {
    pub(crate) fn open_file(&self, _name: &OsStr) -> std::io::Result<File> {
        match self.0 {}
    }

    pub(crate) fn owner_and_mode(&self) -> std::io::Result<(u32, u32)> {
        match self.0 {}
    }

    pub(crate) fn kind(&self, _name: &OsStr) -> std::io::Result<Option<Kind>> {
        match self.0 {}
    }

    pub(crate) fn look(&self, _name: &OsStr, _file: &File) -> std::io::Result<Look> {
        match self.0 {}
    }

    pub(crate) fn replace(&self, _name: &OsStr, _tmp: &OsStr, _: &[u8]) -> std::io::Result<Placed> {
        match self.0 {}
    }

    pub(crate) fn rename(&self, _from: &OsStr, _to: &OsStr) -> std::io::Result<()> {
        match self.0 {}
    }
}
