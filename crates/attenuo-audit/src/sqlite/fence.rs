//! The single-writer fence: an exclusive advisory lock on `<database>.lock`, held by the one
//! process that owns a database file.
//!
//! SQLite's own locking keeps two processes from corrupting a file, but the server keeps state
//! next to the file that assumes it is the only writer: the run lock that serialises a run's
//! budgeted decisions, the replay caches that make a credential single use, the outbox
//! recovery and the loaded policy set all live in the process. A second server on the same
//! file (a rolling update with overlap, a failover script that starts the new instance before
//! the old one is dead) breaks those guarantees silently. [`WriterFence::acquire`] makes the
//! second process fail at start-up instead.
//!
//! The lock is an OS advisory lock (`flock(2)` on Unix, `LockFileEx` on Windows) taken through
//! [`std::fs::File::try_lock`]. It is tied to the open file, so it is released when the fence is
//! dropped and, because the OS closes every file of a process that exits, when the process
//! exits or crashes: a stale lock file left on disk does not block the next start. Two opens
//! of the lock file in one process are independent, so a second fence in the same process is
//! refused too.
//!
//! The fence is advisory: only processes that take it are kept out. The stores themselves
//! ([`SqliteAudit`](super::SqliteAudit), [`SqliteLeaseStore`](super::SqliteLeaseStore)) do
//! not take it, because one server opens the same file through several of them; the server
//! takes it once, before it opens them. `flock` is reliable on a local filesystem and on a
//! `ReadWriteOnce` volume; on NFS it is emulated with `fcntl` locks, which many setups do not
//! honour across hosts, and SQLite in WAL mode does not work there anyway.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::error::AuditError;

/// An exclusive advisory lock on `<database>.lock`, held until dropped.
#[derive(Debug)]
pub struct WriterFence {
    /// Holds the lock; closing it releases the lock.
    file: File,
    path: PathBuf,
}

impl WriterFence {
    /// The lock file of `database`: the same path with `.lock` appended
    /// (`audit.sqlite` → `audit.sqlite.lock`), in the same directory.
    pub fn lock_path(database: &Path) -> PathBuf {
        let mut name = database.as_os_str().to_owned();
        name.push(".lock");
        PathBuf::from(name)
    }

    /// Take the fence of `database`: create `<database>.lock` if needed and lock it
    /// exclusively, without waiting. The process id is written into the file, for the error
    /// another process gets and for an operator who looks. The database itself is not
    /// opened or created.
    ///
    /// The path is resolved first (symbolic links and `..`, through the directory when the
    /// database does not exist yet), so two spellings of one file share one lock. A database that
    /// is a symbolic link to nothing is refused.
    ///
    /// The lock file itself must be a regular file with one name: a symbolic link there is not
    /// followed, and neither the content nor the mode of what is there is changed before that
    /// is known of the open file. The `-wal`, `-shm` and `-journal` files of the
    /// database, when they are there, must be regular files with one name too, because SQLite
    /// writes into them.
    ///
    /// # Errors
    ///
    /// [`AuditError::Fenced`] when another holder has the lock (another process, or another
    /// fence of this process), naming the lock file and the process id it records.
    /// [`AuditError::Storage`] when the lock file cannot be created, opened or locked for
    /// another reason (a missing directory, a read-only filesystem, a filesystem without
    /// locks), or when what is there is no lock file (a symbolic link, a file with a second
    /// name, a directory, a FIFO), and the same for SQLite's files.
    pub fn acquire(database: &Path) -> Result<Self, AuditError> {
        let database = resolve(database);
        if std::fs::symlink_metadata(&database).is_ok_and(|m| m.is_symlink()) {
            // SQLite would make the file the link names, with its own files beside that one.
            return Err(AuditError::Storage(format!(
                "the database {} is a symbolic link to a file that cannot be found: give the \
                 path of the file itself",
                database.display()
            )));
        }
        let path = Self::lock_path(&database);
        let io = |what: &str, e: std::io::Error| {
            AuditError::Storage(format!("{what} {}: {e}", path.display()))
        };
        // Before the open, which says less of a link, and on some systems follows it.
        check_there("the lock file", &path)?;
        // No truncation before the lock is held: the file holds the current holder's pid.
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        // Owner only: `flock` works on a descriptor opened read-only, so anyone who can open
        // the file could hold the fence and keep the server from starting (SR-103).
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        no_link_no_wait(&mut opts);
        #[cfg(test)]
        tests::before_open(&path);
        let mut file = opts
            .open(&path)
            .map_err(|e| io("cannot open the lock file", e))?;
        // Again of the file that was opened, before anything of it is changed.
        let opened = file
            .metadata()
            .map_err(|e| io("cannot read the metadata of", e))?;
        check_one_name("the lock file", &path, &opened)?;
        #[cfg(unix)]
        restrict_to_owner(&file).map_err(|e| io("cannot restrict the mode of", e))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                let mut text = String::new();
                let holder = file
                    .read_to_string(&mut text)
                    .ok()
                    .and_then(|_| text.trim().parse::<u32>().ok());
                return Err(AuditError::Fenced { lock: path, holder });
            }
            Err(TryLockError::Error(e)) => return Err(io("cannot lock", e)),
        }
        check_beside(&database)?;
        // Best effort: the pid is for people, the lock is what counts.
        let _ = file
            .set_len(0)
            .and_then(|()| file.seek(SeekFrom::Start(0)))
            .and_then(|_| writeln!(file, "{}", std::process::id()))
            .and_then(|()| file.flush());
        Ok(Self { file, path })
    }

    /// The lock file this fence holds.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WriterFence {
    fn drop(&mut self) {
        // Closing the file releases the lock as well; unlocking first says so explicitly. The
        // file is left in place: removing it would race a process that just opened it.
        let _ = self.file.unlock();
    }
}

/// The `-wal`, `-shm` and `-journal` files of the database at the resolved path `database`, when
/// they are there, are regular files with one name: before SQLite opens the database, also to
/// read, because it writes into them. SQLite follows no symbolic link at their place. One that
/// gets a second name after this look is not seen.
pub(super) fn check_beside(database: &Path) -> Result<(), AuditError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = database.as_os_str().to_owned();
        name.push(suffix);
        check_there("SQLite's file", Path::new(&name))?;
    }
    Ok(())
}

/// [`check_one_name`] of what is at `path` now, when something is.
fn check_there(what: &str, path: &Path) -> Result<(), AuditError> {
    match std::fs::symlink_metadata(path) {
        Ok(there) => check_one_name(what, path, &there),
        // Nothing is there, or the open says why it cannot be read.
        Err(_) => Ok(()),
    }
}

/// Whether what `found` describes at `path` is a regular file with one name. One with a second
/// name is not the database's alone.
fn check_one_name(what: &str, path: &Path, found: &std::fs::Metadata) -> Result<(), AuditError> {
    #[cfg(unix)]
    let names = std::os::unix::fs::MetadataExt::nlink(found);
    #[cfg(not(unix))]
    let names = 1;
    let is = if found.is_symlink() {
        "is a symbolic link"
    } else if !found.is_file() {
        "is not a regular file"
    } else if names > 1 {
        "has more than one name (a hard link)"
    } else {
        return Ok(());
    };
    Err(AuditError::Storage(format!(
        "{what} {} {is}, so it is left as it is and the database is not opened: see where it \
         comes from. Do not just delete it, because a `-wal` or `-journal` file can hold records \
         of the log that are nowhere else",
        path.display()
    )))
}

/// Open no symbolic link, and do not wait for a device or for another process's lease on the
/// file, nor take a terminal.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
fn no_link_no_wait(opts: &mut OpenOptions) {
    use rustix::fs::OFlags;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    std::os::unix::fs::OpenOptionsExt::custom_flags(opts, flags.bits().cast_signed());
}

/// Elsewhere the look before the open is what keeps a link out.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
fn no_link_no_wait(_opts: &mut OpenOptions) {}

/// Narrow an existing lock file's mode to `0600` when anyone but its owner may open it (one
/// created before SR-103, or by hand). Only the owner (or root) may change a mode: for a file
/// owned by another user the change is refused and the file is left as it is, since the
/// directory's permissions, not this file's, decide who can create one there.
#[cfg(unix)]
fn restrict_to_owner(file: &File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if file.metadata()?.permissions().mode() & 0o077 == 0 {
        return Ok(());
    }
    match file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        other => other,
    }
}

/// `database` with symbolic links and `..` resolved: the file itself when it exists, else its
/// directory joined with its name. Unchanged when neither resolves (the open then reports it).
pub(super) fn resolve(database: &Path) -> PathBuf {
    if let Ok(p) = std::fs::canonicalize(database) {
        return p;
    }
    let dir = match database.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    match (std::fs::canonicalize(dir), database.file_name()) {
        (Ok(dir), Some(name)) => dir.join(name),
        _ => database.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Done once, with the lock file's path, between the look at it and its open.
        static BEFORE_OPEN: std::cell::Cell<Option<fn(&Path)>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn before_open(path: &Path) {
        if let Some(f) = BEFORE_OPEN.take() {
            f(path);
        }
    }

    #[test]
    fn lock_path_appends_lock() {
        assert_eq!(
            WriterFence::lock_path(Path::new("/var/lib/attenuo/audit.sqlite")),
            PathBuf::from("/var/lib/attenuo/audit.sqlite.lock")
        );
    }

    /// A second fence on the same database is refused, naming the lock file and this
    /// process; once the first is dropped, the next one succeeds.
    #[test]
    fn second_fence_is_refused_until_the_first_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let first = WriterFence::acquire(&db).unwrap();
        assert!(first.path().ends_with("audit.sqlite.lock"));
        assert!(!db.exists(), "the fence does not create the database");
        match WriterFence::acquire(&db).unwrap_err() {
            AuditError::Fenced { lock, holder } => {
                assert_eq!(lock, first.path());
                assert_eq!(holder, Some(std::process::id()));
            }
            other => panic!("expected Fenced, got {other:?}"),
        }
        drop(first);
        let again = WriterFence::acquire(&db).unwrap();
        drop(again);
    }

    /// Two spellings of one file share one lock.
    #[test]
    fn spellings_of_one_file_share_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let plain = dir.path().join("audit.sqlite");
        let roundabout = dir.path().join("sub/../audit.sqlite");
        let _held = WriterFence::acquire(&plain).unwrap();
        assert!(matches!(
            WriterFence::acquire(&roundabout),
            Err(AuditError::Fenced { .. })
        ));
    }

    /// A lock file left behind by a process that is gone does not block: the lock, not the
    /// file, is the fence.
    #[test]
    fn a_stale_lock_file_does_not_block() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        std::fs::write(WriterFence::lock_path(&db), "4242\n").unwrap();
        let fence = WriterFence::acquire(&db).unwrap();
        let text = std::fs::read_to_string(fence.path()).unwrap();
        assert_eq!(text.trim(), std::process::id().to_string());
    }

    /// Another file, with a mode and a content that must stay.
    #[cfg(unix)]
    fn other_file(at: &Path) -> impl Fn() + '_ {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(at, "line one\nline two\n").unwrap();
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o644)).unwrap();
        move || {
            assert_eq!(std::fs::read_to_string(at).unwrap(), "line one\nline two\n");
            let mode = std::fs::metadata(at).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o644);
        }
    }

    /// The error of the fence of `db`, which must say `want`.
    #[cfg(unix)]
    fn refused(db: &Path, want: &str) {
        match WriterFence::acquire(db).unwrap_err() {
            AuditError::Storage(e) => assert!(e.contains(want), "{e}"),
            other => panic!("expected Storage, got {other:?}"),
        }
    }

    /// What is at the place of the lock file and is no lock file is refused and left as it is.
    #[cfg(unix)]
    #[test]
    fn what_is_no_lock_file_is_refused_and_left_as_it_is() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let lock = WriterFence::lock_path(&db);
        let other = dir.path().join("other");
        let unchanged = other_file(&other);

        for target in ["other", "missing"] {
            symlink(target, &lock).unwrap();
            refused(&db, "is a symbolic link");
            unchanged();
            assert!(std::fs::symlink_metadata(&lock).unwrap().is_symlink());
            std::fs::remove_file(&lock).unwrap();
        }
        assert!(!dir.path().join("missing").exists());

        std::fs::hard_link(&other, &lock).unwrap();
        refused(&db, "has more than one name");
        unchanged();
        std::fs::remove_file(&lock).unwrap();

        std::fs::create_dir(&lock).unwrap();
        refused(&db, "is not a regular file");
        std::fs::remove_dir(&lock).unwrap();
        // Nothing of the above is left: the next fence is taken.
        WriterFence::acquire(&db).unwrap();
    }

    /// The same for what comes there after the look and before the open.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn what_takes_the_place_of_the_lock_file_before_the_open_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let lock = WriterFence::lock_path(&db);
        let other = dir.path().join("other");
        let unchanged = other_file(&other);
        type Swap = fn(&Path);
        let swaps: [(Swap, &str); 3] = [
            (
                |lock| std::os::unix::fs::symlink("other", lock).unwrap(),
                "cannot open the lock file",
            ),
            (
                |lock| std::os::unix::fs::symlink("missing", lock).unwrap(),
                "cannot open the lock file",
            ),
            (
                |lock| std::fs::hard_link(lock.with_file_name("other"), lock).unwrap(),
                "has more than one name",
            ),
        ];
        for (swap, want) in swaps {
            BEFORE_OPEN.set(Some(swap));
            refused(&db, want);
            unchanged();
            std::fs::remove_file(&lock).unwrap();
        }
        assert!(!dir.path().join("missing").exists());
    }

    /// The files SQLite writes beside the database are held to the same, before the database is
    /// opened and with the lock file left as it was.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_place_of_a_file_of_sqlite_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let lock = WriterFence::lock_path(&db);
        std::fs::write(&lock, "4242\n").unwrap();
        let other = dir.path().join("other");
        let unchanged = other_file(&other);
        for name in [
            "audit.sqlite-wal",
            "audit.sqlite-shm",
            "audit.sqlite-journal",
        ] {
            let beside = dir.path().join(name);
            std::fs::hard_link(&other, &beside).unwrap();
            refused(&db, &format!("{name} has more than one name"));
            std::fs::remove_file(&beside).unwrap();
            std::os::unix::fs::symlink("other", &beside).unwrap();
            refused(&db, &format!("{name} is a symbolic link"));
            std::fs::remove_file(&beside).unwrap();
            unchanged();
            assert_eq!(std::fs::read_to_string(&lock).unwrap(), "4242\n");
            std::fs::write(&beside, "").unwrap();
            WriterFence::acquire(&db).unwrap();
            std::fs::write(&lock, "4242\n").unwrap();
        }
    }

    /// A link to a database that is not there is refused, because what lies beside the file it
    /// names was not looked at. Once the file is there, both paths share its lock.
    #[cfg(unix)]
    #[test]
    fn a_link_to_no_database_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (db, link) = (dir.path().join("audit.sqlite"), dir.path().join("link"));
        std::os::unix::fs::symlink("audit.sqlite", &link).unwrap();
        refused(&link, "is a symbolic link to a file that cannot be found");
        assert!(!WriterFence::lock_path(&link).exists() && !db.exists());
        std::fs::write(&db, "").unwrap();
        let held = WriterFence::acquire(&link).unwrap();
        assert!(held.path().ends_with("audit.sqlite.lock"));
        let second = WriterFence::acquire(&db);
        assert!(matches!(second, Err(AuditError::Fenced { .. })));
    }

    /// The look for the single-writer latch, which opens a database before it has the fence, and
    /// the backup, which takes none, look at SQLite's files themselves.
    #[cfg(unix)]
    #[test]
    fn a_database_with_a_linked_file_beside_it_is_not_opened() {
        use super::super::latch_marker;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        drop(crate::SqliteAudit::open(&db).unwrap());
        let other = dir.path().join("other");
        let unchanged = other_file(&other);
        for name in [
            "audit.sqlite-wal",
            "audit.sqlite-shm",
            "audit.sqlite-journal",
        ] {
            let beside = dir.path().join(name);
            let _ = std::fs::remove_file(&beside);
            std::fs::hard_link(&other, &beside).unwrap();
            let out = dir.path().join("out.sqlite");
            let whys = [
                latch_marker::single_writer_latch(&db, crate::SingleWriterAck::Show)
                    .unwrap_err()
                    .to_string(),
                crate::backup(&db, &out).unwrap_err().to_string(),
            ];
            for why in whys {
                assert!(why.contains("has more than one name"), "{why}");
            }
            unchanged();
            assert!(!out.exists());
            std::fs::remove_file(&beside).unwrap();
        }
    }

    /// A FIFO is refused, also when it comes there just before the open.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_fifo_is_no_lock_file() {
        fn fifo(at: &Path) {
            use rustix::fs::{mknodat, FileType, Mode, CWD};
            mknodat(CWD, at, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        BEFORE_OPEN.set(Some(fifo));
        refused(&db, "is not a regular file");
        refused(&db, "is not a regular file");
    }

    /// SR-103: the lock file is the owner's alone, so another local user cannot open it and
    /// hold the fence. A new one is created `0600`; an older, wider one is narrowed.
    #[cfg(unix)]
    #[test]
    fn the_lock_file_is_owner_only_sr103() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.sqlite");
        let fence = WriterFence::acquire(&db).unwrap();
        assert_eq!(mode(fence.path()), 0o600);
        drop(fence);

        let old = dir.path().join("old.sqlite");
        let lock = WriterFence::lock_path(&old);
        std::fs::write(&lock, "4242\n").unwrap();
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
        let fence = WriterFence::acquire(&old).unwrap();
        assert_eq!(mode(fence.path()), 0o600);
    }

    /// SR-103: the pid in the lock file is the last server that took the fence, which is not
    /// the holder when another program locked the file without writing it. The error says
    /// so instead of naming that pid as the holder.
    #[test]
    fn the_fenced_error_does_not_name_the_recorded_pid_as_the_holder() {
        let text = AuditError::Fenced {
            lock: PathBuf::from("/var/lib/attenuo/audit.sqlite.lock"),
            holder: Some(1234),
        }
        .to_string();
        assert!(!text.contains("another process holds"), "{text}");
        assert!(text.contains("is locked by another process"), "{text}");
        assert!(
            text.contains("records pid 1234, the last attenuo server"),
            "{text}"
        );
        assert!(text.contains("fuser"), "{text}");
        assert!(text.contains("strategy: Recreate"), "{text}");
    }

    #[test]
    fn a_missing_directory_is_a_storage_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("no/such/dir/audit.sqlite");
        assert!(matches!(
            WriterFence::acquire(&db),
            Err(AuditError::Storage(_))
        ));
    }
}
