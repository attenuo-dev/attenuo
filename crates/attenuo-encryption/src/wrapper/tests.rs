//! The key file behind [`build_wrapper`] and [`OpeningWrapper`]. Vault is in
//! `tests/vault_keyring.rs`, beside the fake Vault.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use attenuo_kms::KeyPurpose;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use super::*;

/// A directory for the key file of one test, and the section that names the file.
struct Place {
    _dir: tempfile::TempDir,
    path: PathBuf,
    section: EncryptionSection,
}

impl Place {
    /// The file is not there yet.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kek.b64");
        let section = format!("backend = \"file\"\nkey_path = {path:?}\n");
        Self {
            _dir: dir,
            path,
            section: toml::from_str(&section).unwrap(),
        }
    }

    fn write(&self, text: &str, mode: u32) {
        let next = self.path.with_extension("next");
        std::fs::write(&next, text).unwrap();
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::rename(next, &self.path).unwrap();
    }

    /// Write a new key, and give its text.
    fn write_key(&self) -> String {
        let mut key = [0u8; 32];
        for part in key.chunks_mut(16) {
            part.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        }
        let text = STANDARD.encode(key);
        self.write(&text, 0o600);
        text
    }
}

fn ctx() -> WrapContext {
    WrapContext::new("acme", "dek-1", KeyPurpose::Dek).unwrap()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

/// Wrap a key and have it back.
#[track_caller]
fn works(w: &dyn KeyWrapper) {
    let key = [7u8; KEY_LEN];
    let wrapped = w.wrap(&key, &ctx(), soon()).unwrap();
    assert_eq!(*w.unwrap(&wrapped, &ctx(), soon()).unwrap(), key);
    let again = w.rewrap(&wrapped, &ctx(), soon()).unwrap();
    assert_eq!(*w.unwrap(&again, &ctx(), soon()).unwrap(), key);
}

/// The kind each of the three calls fails with.
#[track_caller]
fn fails(w: &dyn KeyWrapper, kind: WrapErrorKind) {
    let wrapped = Wrapped::new(1, vec![0; 60]);
    for e in [
        w.wrap(&[7; KEY_LEN], &ctx(), soon()).err(),
        w.unwrap(&wrapped, &ctx(), soon()).err(),
        w.rewrap(&wrapped, &ctx(), soon()).err(),
    ] {
        assert_eq!(e.expect("refused").kind(), kind);
    }
}

#[test]
fn the_key_file_is_opened_at_once_or_not_at_all() {
    let place = Place::new();
    let refused = |section: &EncryptionSection| build_wrapper(section).err().unwrap().to_string();
    let said = refused(&place.section);
    assert!(
        said.contains("does not exist")
            && said.contains("kek.b64")
            && said.contains("[encryption] key_path"),
        "{said}"
    );
    let text = place.write_key();
    let w = build_wrapper(&place.section).unwrap();
    assert_eq!(
        (w.backend(), w.key_ref()),
        ("file", place.path.to_str().unwrap())
    );
    works(&*w);

    place.write(&text, 0o644);
    let said = refused(&place.section);
    assert!(
        said.contains("key_denied") && !said.contains(&text),
        "{said}"
    );
    let mut section = place.section.clone();
    section.key_path = None;
    assert!(refused(&section).contains("key_path is required"));
    section = place.section.clone();
    section.cache_seconds = 1;
    assert!(refused(&section).contains("cache_seconds"));
}

#[test]
fn a_server_starts_without_its_key_file_and_opens_it_when_it_is_there() {
    let place = Place::new();
    let w = OpeningWrapper::start(&place.section).unwrap();
    assert_eq!(
        (w.backend(), w.key_ref()),
        ("file", place.path.to_str().unwrap()),
        "what it will be is known before it is open"
    );
    assert!(!w.is_open());
    for _ in 0..2 {
        fails(&w, WrapErrorKind::KeyNotFound);
        assert!(matches!(
            w.check(soon()),
            Err(VaultCheckError::Failed(e)) if e.kind() == WrapErrorKind::KeyNotFound
        ));
    }
    // A file that breaks a rule by then is an error too, and is asked for again.
    let text = place.write_key();
    place.write(&text, 0o644);
    fails(&w, WrapErrorKind::KeyDenied);
    assert!(!w.is_open());
    place.write(&text, 0o600);
    works(&w);
    assert!(w.is_open());
    w.check(soon()).unwrap();
    // From here on the backend judges its file: gone, and back.
    std::fs::remove_file(&place.path).unwrap();
    fails(&w, WrapErrorKind::KeyNotFound);
    place.write(&text, 0o600);
    works(&w);
    // Another key: refused, then taken as the file that is there. A key wrapped before does not
    // open with it, and does once the right file is back, with no restart.
    let wrapped = w.wrap(&[7; KEY_LEN], &ctx(), soon()).unwrap();
    let unwrap = || w.unwrap(&wrapped, &ctx(), soon()).map(|k| *k);
    let kind = |r: Result<[u8; KEY_LEN], WrapError>| r.map_err(|e| e.kind());
    place.write_key();
    assert_eq!(kind(unwrap()), Err(WrapErrorKind::KeyNotFound));
    assert_eq!(kind(unwrap()), Err(WrapErrorKind::UnwrapRefused));
    place.write(&text, 0o600);
    assert_eq!(kind(unwrap()), Ok([7; KEY_LEN]));
}

#[test]
fn a_server_does_not_start_with_a_key_file_that_breaks_a_rule() {
    let place = Place::new();
    let start = |s: &EncryptionSection| OpeningWrapper::start(s).map(|w| w.is_open());
    let text = place.write_key();
    assert!(start(&place.section).unwrap(), "opened at the start");
    for (text, mode) in [(&*text, 0o644), ("not a key", 0o600), ("", 0o600)] {
        place.write(text, mode);
        let said = start(&place.section).unwrap_err().to_string();
        assert!(
            said.contains("key_denied") && said.contains("kek.b64"),
            "{said}"
        );
    }
    let mut section = place.section.clone();
    section.vault = toml::from_str(
        "address = \"https://vault.example\"\nkey = \"kek\"\ntoken_path = \"/token\"",
    )
    .unwrap();
    let said = start(&section).unwrap_err().to_string();
    assert!(said.contains("[encryption.vault] is for backend"), "{said}");
}

/// One use opens and the others wait for it: they share its error, a deadline ends the wait,
/// and a use that comes after it tries again.
#[test]
fn one_use_opens_at_a_time_and_the_others_share_what_it_finds() {
    let place = Place::new();
    let w = OpeningWrapper::start(&place.section).unwrap();
    let opened = Arc::new(AtomicUsize::new(0));
    let hold = Arc::new(AtomicBool::new(true));
    let (count, held) = (opened.clone(), hold.clone());
    *w.before_open.lock().unwrap() = Some(Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
        while held.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
    }));
    let wrap = |deadline| w.wrap(&[7; KEY_LEN], &ctx(), deadline).map(|_| ());
    std::thread::scope(|s| {
        let first = s.spawn(|| wrap(soon()));
        while opened.load(Ordering::SeqCst) == 0 {
            std::thread::yield_now();
        }
        assert_eq!(
            wrap(Instant::now()).unwrap_err().kind(),
            WrapErrorKind::Timeout,
            "nobody waits past its deadline"
        );
        let others: Vec<_> = (0..8).map(|_| s.spawn(|| wrap(soon()))).collect();
        while w.lock().waiting < 9 {
            std::thread::yield_now();
        }
        hold.store(false, Ordering::SeqCst);
        for call in others.into_iter().chain([first]) {
            let e = call.join().unwrap().unwrap_err();
            assert_eq!(e.kind(), WrapErrorKind::KeyNotFound, "{e}");
        }
    });
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    place.write_key();
    works(&w);
    assert_eq!(
        opened.load(Ordering::SeqCst),
        2,
        "and once open, never again"
    );
}

/// A use that dies as it opens leaves nobody waiting, and the next one opens.
#[test]
fn an_opening_that_panics_strands_nobody() {
    let place = Place::new();
    let w = OpeningWrapper::start(&place.section).unwrap();
    place.write_key();
    *w.before_open.lock().unwrap() = Some(Arc::new(|| panic!("the test's opening dies")));
    std::thread::scope(|s| {
        assert!(s
            .spawn(|| w.wrap(&[7; KEY_LEN], &ctx(), soon()))
            .join()
            .is_err());
    });
    *w.before_open.lock().unwrap() = None;
    assert!(!w.lock().running);
    works(&w);
}
