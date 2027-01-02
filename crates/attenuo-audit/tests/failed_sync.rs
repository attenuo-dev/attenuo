//! The connections of users on a disk whose sync fails (SQLite). This file has a program of its
//! own, since the disk that fails is the one of the whole process.

mod common;

use std::ffi::c_int;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::{SqliteLeaseStore, UserConnectionsIn};
use common::connections::{credential, id, user};
use rusqlite::ffi;

/// What fails next. A sync that fails can be followed by a write that fails.
static NEXT: AtomicU8 = AtomicU8::new(NOTHING);
const NOTHING: u8 = 0;
const SYNC: u8 = 1;
const SYNC_THEN_WRITE: u8 = 2;
const WRITE: u8 = 3;

/// The file system of SQLite's own, and its methods for a write-ahead log.
struct Real(
    *mut ffi::sqlite3_vfs,
    OnceLock<&'static ffi::sqlite3_io_methods>,
);
// SAFETY: SQLite registers the file system for the life of the process and lets every thread call
// it. The methods are never written.
unsafe impl Send for Real {}
unsafe impl Sync for Real {}
static REAL: OnceLock<Real> = OnceLock::new();

/// SQLite's file system, with the write-ahead log's sync and write as [`NEXT`] says, from now on
/// for every file of the process.
fn a_disk_that_can_fail() {
    // SAFETY: the default file system is there from the first call on. The copy has the same
    // functions but for `xOpen`, and is never freed. What the functions below get from SQLite is
    // what it would give to the ones they stand for, and they give it on as it is.
    unsafe {
        assert_eq!(ffi::sqlite3_initialize(), ffi::SQLITE_OK);
        let real = ffi::sqlite3_vfs_find(std::ptr::null());
        assert!(REAL.set(Real(real, OnceLock::new())).is_ok());
        let mut copy = std::ptr::read(real);
        copy.zName = c"can-fail".as_ptr();
        copy.pNext = std::ptr::null_mut();
        copy.xOpen = Some(open);
        let copy = Box::leak(Box::new(copy));
        assert_eq!(ffi::sqlite3_vfs_register(copy, 1), ffi::SQLITE_OK);
    }
}

unsafe extern "C" fn open(
    vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out: *mut c_int,
) -> c_int {
    let real = REAL.get().unwrap();
    let rc = (*real.0).xOpen.unwrap()(vfs, name, file, flags, out);
    if rc == ffi::SQLITE_OK && flags & ffi::SQLITE_OPEN_WAL != 0 {
        let methods = real.1.get_or_init(|| &*(*file).pMethods);
        let mut can_fail = std::ptr::read(*methods);
        can_fail.xSync = Some(sync);
        can_fail.xWrite = Some(write);
        (*file).pMethods = Box::leak(Box::new(can_fail));
    }
    rc
}

unsafe extern "C" fn sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    let then = match NEXT.load(Ordering::SeqCst) {
        SYNC => NOTHING,
        SYNC_THEN_WRITE => WRITE,
        _ => return REAL.get().unwrap().1.get().unwrap().xSync.unwrap()(file, flags),
    };
    NEXT.store(then, Ordering::SeqCst);
    ffi::SQLITE_IOERR_FSYNC
}

unsafe extern "C" fn write(
    file: *mut ffi::sqlite3_file,
    from: *const std::ffi::c_void,
    len: c_int,
    at: ffi::sqlite3_int64,
) -> c_int {
    if NEXT.load(Ordering::SeqCst) == WRITE {
        NEXT.store(NOTHING, Ordering::SeqCst);
        return ffi::SQLITE_IOERR_WRITE;
    }
    REAL.get().unwrap().1.get().unwrap().xWrite.unwrap()(file, from, len, at)
}

/// The token of the user's connection in a copy of the files at `path`, taken as a process that
/// stops now leaves them: the database and the write-ahead log, without the shared memory.
fn token_after_a_stop(path: &Path, keys: &Arc<TestSealing>) -> Option<String> {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.sqlite");
    for end in ["", "-wal"] {
        let of = |p: &Path| format!("{}{end}", p.display());
        std::fs::copy(of(path), of(&copy)).unwrap();
    }
    let store = SqliteLeaseStore::open(&copy).unwrap();
    let store = store.with_value_sealing(keys.clone());
    let got = store.user_connection(&common::dt(), "github", &user("someone"));
    got.unwrap()
        .map(|c| c.credential.unwrap().token().to_owned())
}

/// A deletion that says "nothing is there" is right for the file too. The commit of a sign-in is
/// whole in the file when only its sync failed, though this process has none of it, and the next
/// process would find the connection. Taking the sign-in back ends that, and so does each of the
/// deletions when the taking back failed as well. It is the same in a file that never had a
/// connection as in one that had.
#[test]
fn what_a_deletion_did_not_find_is_not_in_the_file_either() {
    type Deletion = fn(&SqliteLeaseStore) -> usize;
    let t = &common::dt();
    let deletions: [(&str, Deletion); 3] = [
        ("by id", |s| {
            let id = "0123456789abcdef0123456789abcdef";
            s.delete_connection(&common::dt(), id)
                .unwrap()
                .iter()
                .count()
        }),
        ("a user's", |s| {
            let gone = s.delete_user_connections(&common::dt(), &user("someone"));
            gone.unwrap().len()
        }),
        ("a provider's", |s| {
            let step = s.delete_provider_connections(&common::dt(), "github", 10);
            step.unwrap().deleted.len()
        }),
    ];
    a_disk_that_can_fail();
    for before in [0, 1] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("connections.sqlite");
        let keys = Arc::new(TestSealing::default());
        let store = SqliteLeaseStore::open(&path).unwrap();
        let store = store.with_value_sealing(keys.clone());
        let sign_in = |who: &str, token: &str| {
            store.put_user_connection(
                t,
                id(),
                "github",
                &user(who),
                &credential(token),
                common::t0(),
            )
        };
        if before == 1 {
            let one = sign_in("someone", "older").unwrap().at.id;
            assert!(store.delete_connection(t, &one).unwrap().is_some());
        }
        let here = || {
            let got = store.user_connection(t, "github", &user("someone"));
            got.unwrap().is_some()
        };

        NEXT.store(SYNC, Ordering::SeqCst);
        sign_in("someone", "taken back").unwrap_err();
        assert_eq!(NEXT.load(Ordering::SeqCst), NOTHING);
        assert!(!here());
        assert_eq!(token_after_a_stop(&path, &keys), None, "taken back");

        for (what, delete) in &deletions {
            NEXT.store(SYNC_THEN_WRITE, Ordering::SeqCst);
            sign_in("someone", what).unwrap_err();
            assert_eq!(NEXT.load(Ordering::SeqCst), NOTHING);
            assert!(!here());
            let left = token_after_a_stop(&path, &keys);
            assert_eq!(left.as_deref(), Some(*what), "the file has the commit");
            assert_eq!(delete(&store), 0, "{what}");
            assert_eq!(token_after_a_stop(&path, &keys), None, "{what}");
        }
    }
}
