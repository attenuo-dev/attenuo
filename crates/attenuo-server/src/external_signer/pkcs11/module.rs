//! Loading the vendor's module: once per process, from the descriptor it was checked by.
//!
//! `module_path` is opened once. The checks, the hash and the load all use that descriptor, so
//! a file put in its place meanwhile is never run. A symbolic link is followed at that one
//! open, as for the server's key files: vendors ship `libhsm.so -> libhsm.so.5`, and what
//! counts is the file that was opened. As for the key files too, the directories above it are
//! not checked: whoever can write there can make the server refuse to start, and nothing more,
//! since the digest is of the file itself.
//!
//! The dynamic loader knows a library by the name it was given, here `/proc/self/fd/<n>`, and
//! by its inode. If the descriptor were closed, its number could be used again, and a second
//! module would silently be the first one. And PKCS#11 has one `C_Initialize` per process and
//! library, with state of the whole process behind it. So there is one [`Registry`] for the
//! process: it loads one module, keeps its descriptor open and never unloads or finalizes it,
//! and gives the same one to every signer that names the same digest. Another digest needs a
//! restart. ([`library`] names the one case where a file that is no PKCS#11 module, or a broken
//! one, is unloaded again.)

use std::fs::File;
use std::io::Read as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::RvError;
use sha2::{Digest as _, Sha256};

use super::fault::Fault;
use super::login::Logins;
use super::workers::Lost;
use super::SECTION;
use crate::external_signer::limiter::{SystemTime, Time};

/// The longest a start or a keys reload waits for the module to be opened, hashed, loaded and
/// initialized.
pub(super) const LOAD_LIMIT: Duration = Duration::from_secs(10);
/// How often one process tries to load a module that does not load. Each try keeps a
/// descriptor open.
const MAX_TRIES: usize = 8;

/// The module of this process.
pub(super) static MODULE: Registry<Pkcs11> = Registry::new();

/// A module that is loaded and initialized, with what belongs to it for the whole process.
pub(super) struct Module<T> {
    pub(super) token: T,
    /// The logins of its tokens, with the PINs they refused.
    pub(super) logins: Logins,
    /// The threads that wait for it and that nobody waits for.
    pub(super) lost: Arc<Lost>,
}

impl<T> Module<T> {
    pub(super) fn new(token: T) -> Self {
        Self::at(token, Arc::new(SystemTime))
    }

    /// [`Self::new`], with a clock of the caller's.
    pub(super) fn at(token: T, time: Arc<dyn Time>) -> Self {
        Self {
            token,
            logins: Logins::new(time),
            lost: Arc::default(),
        }
    }
}

/// The one module a process loads.
pub(super) struct Registry<T>(Mutex<State<T>>);

struct State<T> {
    /// A thread is opening or loading the module. It stays so when that never ends.
    busy: bool,
    /// The digest of the module that a load was tried of.
    digest: Option<[u8; 32]>,
    module: Option<Arc<Module<T>>>,
    /// The descriptors of the loads that began, one for each try: kept open as long as the
    /// process lives.
    kept: Vec<Arc<File>>,
}

/// Why there is no module.
type Refusal = String;

impl<T: Send + Sync + 'static> Registry<T> {
    pub(super) const fn new() -> Self {
        Self(Mutex::new(State {
            busy: false,
            digest: None,
            module: None,
            kept: Vec::new(),
        }))
    }

    fn state(&self) -> MutexGuard<'_, State<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The module whose file has the digest `want`: the one that is loaded, or the file at
    /// `path`, checked and then loaded by `load`. The file is checked either way, so a reload
    /// says it when the file is no longer the one the config names.
    ///
    /// It waits at most `limit`. A load that takes longer goes on, on the one thread there is
    /// for it, and a later call finds its module.
    ///
    /// # Errors
    ///
    /// When the file is refused, when another module was loaded (or tried) before, when an
    /// earlier load is not done yet, and when the load fails.
    pub(super) fn get(
        &'static self,
        path: &Path,
        want: [u8; 32],
        limit: Duration,
        load: impl FnOnce(&File) -> Result<T, String> + Send + 'static,
    ) -> anyhow::Result<Arc<Module<T>>> {
        {
            let mut state = self.state();
            if state.busy {
                anyhow::bail!(
                    "{SECTION}: an earlier attempt to open or load the module has not ended. If \
                     it does not end, the server must be started again"
                );
            }
            state.busy = true;
        }
        let (done, result) = sync_channel(1);
        let file = path.to_owned();
        let started = std::thread::Builder::new()
            .name("attenuo-pkcs11-load".into())
            .spawn(move || {
                let loading = std::panic::AssertUnwindSafe(|| self.load(&file, want, load));
                let loaded = std::panic::catch_unwind(loading)
                    .unwrap_or_else(|_| Err("the module's answer made no sense".into()));
                // Before the answer is given: who has it may load again.
                self.state().busy = false;
                let _ = done.send(loaded);
            });
        if let Err(e) = started {
            self.state().busy = false;
            anyhow::bail!("{SECTION}: no thread could be started to load the module: {e}");
        }
        match result.recv_timeout(limit) {
            Ok(Ok(module)) => Ok(module),
            Ok(Err(why)) => {
                anyhow::bail!("{SECTION} module_path {}: {why}", path.display())
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => anyhow::bail!(
                "{SECTION} module_path {}: the module was not opened, loaded and initialized \
                 within {} s",
                path.display(),
                limit.as_secs()
            ),
        }
    }

    /// Check the file and load it, or find that its module is loaded.
    fn load(
        &self,
        path: &Path,
        want: [u8; 32],
        load: impl FnOnce(&File) -> Result<T, String>,
    ) -> Result<Arc<Module<T>>, Refusal> {
        let checked = CheckedModule::open(path, want)?;
        let file = Arc::new(checked.file);
        {
            let mut state = self.state();
            match (state.digest, &state.module) {
                (Some(digest), Some(module)) if digest == want => return Ok(Arc::clone(module)),
                (Some(digest), _) if digest != want => {
                    return Err(format!(
                        "this server already loaded the module with the SHA-256 {}, and \
                         module_sha256 names another one. A PKCS#11 module keeps state for the \
                         whole process, so a process loads one and never unloads it: restart the \
                         server to use the new one",
                        hex::encode(digest)
                    ));
                }
                _ if state.kept.len() >= MAX_TRIES => {
                    return Err(format!(
                        "the module did not load {MAX_TRIES} times; restart the server to try \
                         again"
                    ));
                }
                _ => {}
            }
            // From here on this is the module of the process, also when it does not load: the
            // dynamic loader may keep a library that says no. The descriptor is kept, and the
            // try counted, before the module's code runs: it may never come back, or panic.
            state.digest = Some(want);
            state.kept.push(Arc::clone(&file));
        }
        between(path);
        let module = Arc::new(Module::new(load(&file)?));
        self.state().module = Some(Arc::clone(&module));
        Ok(module)
    }
}

/// A module's file, open, with its owner, mode and digest checked through that descriptor.
#[derive(Debug)]
struct CheckedModule {
    file: File,
}

impl CheckedModule {
    /// Open `path` once and check what was opened: a regular file, owned by root or by the
    /// server's user, that no other account can write, with the digest `want`.
    fn open(path: &Path, want: [u8; 32]) -> Result<Self, Refusal> {
        let unreadable = |e: std::io::Error| format!("cannot read the file ({e})");
        let mut file = crate::tls::open_nonblocking(path).map_err(unreadable)?;
        let meta = file.metadata().map_err(unreadable)?;
        if !meta.is_file() {
            return Err("not a regular file".into());
        }
        let euid = rustix::process::geteuid().as_raw();
        module_mode_ok(meta.uid(), meta.mode(), euid)?;
        let mut hash = Sha256::new();
        let mut part = vec![0; 64 * 1024];
        loop {
            match file.read(&mut part) {
                Ok(0) => break,
                Ok(n) => hash.update(&part[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(unreadable(e)),
            }
        }
        let digest: [u8; 32] = hash.finalize().into();
        if digest != want {
            return Err(format!(
                "the file's SHA-256 is {}, not the one in module_sha256; it was not loaded. If \
                 the module was updated on purpose, check the new file and set module_sha256 to \
                 its digest",
                hex::encode(digest)
            ));
        }
        Ok(Self { file })
    }
}

/// Between the check of the file at `path` and the load: nothing, but for the test that puts
/// another file there.
fn between(path: &Path) {
    #[cfg(not(test))]
    let _ = path;
    #[cfg(test)]
    tests::BETWEEN.with_borrow_mut(|swap| {
        if let Some(swap) = swap.take() {
            swap(path);
        }
    });
}

/// The rule for a module's file: owned by root or by the server's effective user, and not
/// writable by its group or by others. Anyone may read it: it is no secret.
fn module_mode_ok(uid: u32, mode: u32, euid: u32) -> Result<(), Refusal> {
    if uid != 0 && uid != euid {
        return Err(format!(
            "the file is owned by uid {uid}, which is neither root nor the server's account (uid \
             {euid}); another account could change the code that the server runs. Make root its \
             owner"
        ));
    }
    if mode & 0o022 != 0 {
        return Err(format!(
            "the file has mode {:04o}, which lets its group or others write it, and so change \
             the code that the server runs. Use mode 0755 or 0644",
            mode & 0o7777
        ));
    }
    Ok(())
}

/// Load the module that `file` holds, through its descriptor. One that loads is never unloaded.
///
/// A library that gives no list of functions is: `C_GetInterface` or `C_GetFunctionList` is
/// missing or fails, `Pkcs11::new` returns the error alone, and the library's last handle goes
/// with it, after its code ran. Nothing here can hold it: every way to open a library
/// (`libloading`, `cryptoki-sys`) is `unsafe`, which this workspace does not allow. A module
/// that started threads before it said no takes their code away from them, which can end the
/// process. At a start the process ends anyway; a keys reload is at risk only when it is the
/// first to name an HSM, with a file whose digest the operator gave and that is not a working
/// PKCS#11 module.
fn library(file: &File) -> Result<Pkcs11, String> {
    let name = format!("/proc/self/fd/{}", file.as_raw_fd());
    let module = Pkcs11::new(&name).map_err(|e| {
        format!(
            "the module could not be loaded: {}. It is loaded through a descriptor ({name}), so \
             a module that looks for files next to itself ($ORIGIN) does not find them, and /proc \
             must be mounted",
            Fault::from(e)
        )
    })?;
    // This clone is never dropped, and the library is unloaded only with the last one.
    std::mem::forget(module.clone());
    Ok(module)
}

/// Load and initialize the module that `file` holds. One that does not initialize stays loaded:
/// it may have threads by then, and unloading would take their code away.
pub(super) fn load_pkcs11(file: &File) -> Result<Pkcs11, String> {
    let module = library(file)?;
    // The module may make threads and must lock with the system's own locks: this server calls
    // it from several threads.
    let args = CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK);
    match module.initialize(args).map_err(Fault::from) {
        Ok(()) => Ok(module),
        // By an earlier try of this process: nothing else in it uses PKCS#11.
        Err(f) if f.rv() == Some(RvError::CryptokiAlreadyInitialized) => Ok(module),
        Err(f) => Err(format!(
            "the module could not be initialized: {}. Check the module's own configuration file \
             and environment variables",
            f.signer_error().detail
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Seek as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Swap = Box<dyn FnOnce(&Path)>;
    thread_local! {
        /// Runs once between the check and the load, on the thread that loads.
        pub(super) static BETWEEN: RefCell<Option<Swap>> = const { RefCell::new(None) };
    }

    const LIMIT: Duration = Duration::from_secs(10);

    fn sha(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn write(path: &Path, bytes: &[u8], mode: u32) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A registry of its own, for ever as the real one is. Its "module" is the bytes of the
    /// file it was loaded from.
    fn registry() -> &'static Registry<Vec<u8>> {
        Box::leak(Box::new(Registry::new()))
    }

    /// Reads the file through its descriptor's name, as the dynamic loader does.
    fn read(file: &File) -> Result<Vec<u8>, String> {
        std::fs::read(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(|e| e.to_string())
    }

    /// Another account must not be able to change the code that runs here.
    #[test]
    fn only_root_and_the_server_may_write_the_module() {
        for (uid, mode) in [(0, 0o755), (0, 0o644), (1000, 0o755), (1000, 0o500)] {
            module_mode_ok(uid, mode | 0o100_000, 1000).unwrap();
        }
        for (uid, mode, why) in [
            (1001, 0o755, "owned by uid 1001"),
            (0, 0o775, "mode 0775"),
            (0, 0o757, "mode 0757"),
            (1000, 0o722, "write it"),
        ] {
            let e = module_mode_ok(uid, mode, 1000).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
    }

    /// The checks are of the file that was opened: a link is followed there, and a directory, a
    /// FIFO, an open mode or another digest is refused.
    #[test]
    fn the_opened_file_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libhsm.so.5");
        write(&path, b"module", 0o644);
        let link = dir.path().join("libhsm.so");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        CheckedModule::open(&link, sha(b"module")).unwrap();
        let e = CheckedModule::open(&path, sha(b"other")).unwrap_err();
        assert!(e.contains(&hex::encode(sha(b"module"))), "{e}");
        write(&path, b"module", 0o664);
        let e = CheckedModule::open(&link, sha(b"module")).unwrap_err();
        assert!(e.contains("mode 0664"), "{e}");
        let e = CheckedModule::open(dir.path(), [0; 32]).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        let e = CheckedModule::open(&fifo, [0; 32]).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
        let e = CheckedModule::open(&dir.path().join("none"), [0; 32]).unwrap_err();
        assert!(e.contains("cannot read"), "{e}");
    }

    /// A file put at the path between the check and the load is not what is loaded.
    #[test]
    fn a_file_swapped_after_the_check_is_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let (path, other) = (dir.path().join("hsm.so"), dir.path().join("other.so"));
        write(&path, b"checked", 0o644);
        write(&other, b"swapped in", 0o644);
        CheckedModule::open(&path, sha(b"checked")).unwrap();
        BETWEEN.set(Some(Box::new(move |at| {
            std::fs::rename(&other, at).unwrap();
        })));
        // On this thread, where the swap is set.
        let module = registry().load(&path, sha(b"checked"), read).unwrap();
        assert_eq!(module.token, b"checked");
        assert_eq!(std::fs::read(&path).unwrap(), b"swapped in", "it was there");
        // The next check sees the new file.
        let e = CheckedModule::open(&path, sha(b"checked")).unwrap_err();
        assert!(e.contains("not the one in module_sha256"), "{e}");
    }

    /// One digest, one load, whatever the path; and each time the file is checked again.
    #[test]
    fn a_module_is_loaded_once_for_the_process() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a.so"), dir.path().join("b.so"));
        write(&a, b"module", 0o644);
        write(&b, b"module", 0o644);
        let registry = registry();
        let loads = Arc::new(AtomicUsize::new(0));
        let get = |path: &Path| {
            let loads = Arc::clone(&loads);
            registry.get(path, sha(b"module"), LIMIT, move |file| {
                loads.fetch_add(1, Ordering::SeqCst);
                read(file)
            })
        };
        let first = get(&a).unwrap();
        let second = get(&b).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        std::fs::write(&a, b"changed").unwrap();
        let e = get(&a).err().unwrap().to_string();
        assert!(e.contains("not the one in module_sha256"), "{e}");
    }

    /// A second module needs a restart, also when the first did not load; the first may be tried
    /// again, a few times.
    #[test]
    fn another_module_needs_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a.so"), dir.path().join("b.so"));
        write(&a, b"one", 0o644);
        write(&b, b"two", 0o644);
        let loaded = registry();
        loaded.get(&a, sha(b"one"), LIMIT, read).unwrap();
        let failed = registry();
        let no = |_: &File| Err("no such symbol".to_owned());
        let e = failed.get(&a, sha(b"one"), LIMIT, no).err().unwrap();
        assert!(e.to_string().contains("no such symbol"), "{e}");
        for registry in [loaded, failed] {
            let e = registry.get(&b, sha(b"two"), LIMIT, read).err().unwrap();
            let e = e.to_string();
            assert!(e.contains("restart the server"), "{e}");
            assert!(e.contains(&hex::encode(sha(b"one"))), "{e}");
        }
        for _ in 1..MAX_TRIES {
            failed.get(&a, sha(b"one"), LIMIT, no).err().unwrap();
        }
        let e = failed.get(&a, sha(b"one"), LIMIT, read).err().unwrap();
        assert!(e.to_string().contains("did not load 8 times"), "{e}");
        assert_eq!(failed.state().kept.len(), MAX_TRIES);
    }

    /// A module that hangs in its load holds a start for the limit only, and one thread. When
    /// it comes back, it is the module.
    #[test]
    fn a_load_that_hangs_is_waited_for_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.so");
        write(&path, b"slow", 0o644);
        let registry = registry();
        let (go, wait) = sync_channel::<()>(1);
        let slow = move |file: &File| {
            wait.recv().unwrap();
            read(file)
        };
        let short = Duration::from_millis(100);
        let started = std::time::Instant::now();
        let e = registry.get(&path, sha(b"slow"), short, slow).err();
        assert!(started.elapsed() < LIMIT);
        let e = e.unwrap().to_string();
        assert!(
            e.contains("not opened, loaded and initialized within"),
            "{e}"
        );
        let e = registry.get(&path, sha(b"slow"), short, read).err();
        assert!(e.unwrap().to_string().contains("has not ended"));
        go.send(()).unwrap();
        for _ in 0..1000 {
            if !registry.state().busy {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let never = |_: &File| Err("loaded again".to_owned());
        let module = registry.get(&path, sha(b"slow"), LIMIT, never).unwrap();
        assert_eq!(module.token, b"slow");
    }

    /// A load that panics is an error, and the registry can be used again. It was a try like any
    /// other, and its descriptor stays open: the library may be loaded.
    #[test]
    fn a_load_that_panics_is_a_try() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.so");
        write(&path, b"odd", 0o644);
        let odd = |_: &File| -> Result<Vec<u8>, String> { panic!("odd") };
        let registry = registry();
        let e = registry.get(&path, sha(b"odd"), LIMIT, odd).err().unwrap();
        assert!(e.to_string().contains("made no sense"), "{e}");
        assert_eq!(registry.state().kept.len(), 1);
        registry.get(&path, sha(b"odd"), LIMIT, read).unwrap();
        let registry = self::registry();
        for _ in 0..MAX_TRIES {
            registry.get(&path, sha(b"odd"), LIMIT, odd).err().unwrap();
        }
        let e = registry.get(&path, sha(b"odd"), LIMIT, read).err().unwrap();
        assert!(e.to_string().contains("did not load 8 times"), "{e}");
        assert_eq!(registry.state().kept.len(), MAX_TRIES);
    }

    /// SoftHSM's library, or a line that says that it is not there.
    fn softhsm() -> Option<&'static Path> {
        let softhsm = Path::new("/usr/lib/softhsm/libsofthsm2.so");
        if softhsm.exists() {
            return Some(softhsm);
        }
        assert!(
            std::env::var("ATTENUO_REQUIRE_SOFTHSM").as_deref() != Ok("1"),
            "ATTENUO_REQUIRE_SOFTHSM=1 and there is no {}",
            softhsm.display()
        );
        eprintln!("skip: no {}", softhsm.display());
        None
    }

    /// A module that an earlier try of the process initialized is good. SoftHSM reads its
    /// configuration then, from the environment or from a file of the system that not every
    /// user may read. So the test runs itself again, in a process with a configuration of its
    /// own.
    #[test]
    fn a_module_that_is_initialized_already_is_good() {
        const CHILD: &str = "ATTENUO_TEST_INITIALIZES";
        let Some(softhsm) = softhsm() else { return };
        if std::env::var_os(CHILD).is_some() {
            let file = File::open(softhsm).unwrap();
            for _ in 0..2 {
                load_pkcs11(&file).unwrap();
            }
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (conf, tokens) = (dir.path().join("softhsm2.conf"), dir.path().join("tokens"));
        std::fs::create_dir(&tokens).unwrap();
        std::fs::write(
            &conf,
            format!("directories.tokendir = {}\n", tokens.display()),
        )
        .unwrap();
        // The test's name: that of its thread is not always it.
        let module = module_path!().split_once("::").unwrap().1;
        let name = format!("{module}::a_module_that_is_initialized_already_is_good");
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env("SOFTHSM2_CONF", &conf)
            .env(CHILD, "1")
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&child.stdout);
        let text = format!("{out}{}", String::from_utf8_lossy(&child.stderr));
        assert!(child.status.success() && out.contains("1 passed"), "{text}");
    }

    /// The real dynamic loader, with copies of SoftHSM's library that differ in a byte at the
    /// end: what is loaded is the file that was checked, also when garbage is at its path by
    /// then; its descriptor stays open; and a second library, loaded beside it, is not taken
    /// for the first.
    #[test]
    fn the_dynamic_loader_loads_the_checked_file() {
        let Some(softhsm) = softhsm() else { return };
        let bytes = std::fs::read(softhsm).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let copy = |name: &str, last: u8| {
            let (path, bytes) = (dir.path().join(name), [&bytes[..], &[last]].concat());
            write(&path, &bytes, 0o644);
            (path, sha(&bytes))
        };
        let (a, sha_a) = copy("a.so", 1);
        let (b, sha_b) = copy("b.so", 2);
        let garbage = dir.path().join("garbage");
        write(&garbage, b"not a library", 0o644);
        BETWEEN.set(Some(Box::new(move |at| {
            std::fs::rename(&garbage, at).unwrap();
        })));
        let leaked = || -> &'static Registry<Pkcs11> { Box::leak(Box::new(Registry::new())) };
        leaked().load(&a, sha_a, library).unwrap();
        // The file has no name any more, so the kernel calls it deleted.
        let deleted = format!("{} (deleted)", a.display());
        let open = std::fs::read_dir("/proc/self/fd").unwrap();
        let mut open = open.filter_map(|e| std::fs::read_link(e.ok()?.path()).ok());
        assert!(open.any(|p| p == Path::new(&deleted)), "it stays open");
        leaked().load(&b, sha_b, library).unwrap();
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        assert!(maps.contains(&deleted) && maps.contains(&*b.to_string_lossy()));
        // Something that is no library is an error with the loader's words, on one line.
        let mut file = File::open(dir.path().join("a.so")).unwrap();
        file.rewind().unwrap();
        let e = library(&file).unwrap_err();
        assert!(
            e.contains("could not be loaded") && !e.contains('\n'),
            "{e}"
        );
    }
}
