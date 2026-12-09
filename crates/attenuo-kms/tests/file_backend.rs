//! The `file` backend: wrapping, the context binding, the key file rules and the re-read.
//! Keys are made at run time; no test holds a key literal.

#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_kms::testing::ManualClock;
use attenuo_kms::{
    ErrorClass, FileWrapper, KeyPurpose, KeyWrapper, WrapContext, WrapError, WrapErrorKind,
    Wrapped, KEY_LEN,
};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};

const REREAD: Duration = Duration::from_secs(300);

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).unwrap();
    b
}

/// A KEK made now: its bytes and the text of its key file.
fn new_kek() -> ([u8; KEY_LEN], String) {
    let mut raw = random_bytes::<KEY_LEN>();
    raw[0] |= 1; // never all zero
    let text = format!("{}\n", STANDARD.encode(raw));
    (raw, text)
}

fn write_file(path: &Path, contents: &[u8], mode: u32) {
    let _ = fs::remove_file(path);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    f.write_all(contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

struct Setup {
    _dir: tempfile::TempDir,
    path: PathBuf,
    clock: Arc<ManualClock>,
    text: String,
    wrapper: FileWrapper,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kek.b64");
    let (_, text) = new_kek();
    write_file(&path, text.as_bytes(), 0o600);
    let clock = Arc::new(ManualClock::default());
    let wrapper = FileWrapper::open(&path, REREAD, clock.clone()).unwrap();
    Setup {
        _dir: dir,
        path,
        clock,
        text,
        wrapper,
    }
}

fn ctx(tenant: &str, id: &str, purpose: KeyPurpose) -> WrapContext {
    WrapContext::new(tenant, id, purpose).unwrap()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn round_trip() {
    let s = setup();
    assert_eq!(s.wrapper.backend(), "file");
    assert_eq!(s.wrapper.key_ref(), s.path.display().to_string());
    let key = random_bytes::<KEY_LEN>();
    let c = ctx("acme", "dek-1", KeyPurpose::Dek);
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();
    assert_eq!(w.kek_version(), 1);
    assert_eq!(w.as_bytes().len(), 12 + 32 + 16);
    assert!(
        !w.as_bytes()
            .windows(8)
            .any(|win| key.windows(8).any(|k| k == win)),
        "the wrapped key does not hold the key in the clear"
    );
    assert_eq!(*s.wrapper.unwrap(&w, &c, soon()).unwrap(), key);

    // A fresh nonce each time: two wraps of one key differ and both unwrap.
    let w2 = s.wrapper.wrap(&key, &c, soon()).unwrap();
    assert_ne!(w.as_bytes(), w2.as_bytes());
    assert_eq!(*s.wrapper.unwrap(&w2, &c, soon()).unwrap(), key);

    // Rewrap gives another wrapped key of the same key.
    let r = s.wrapper.rewrap(&w, &c, soon()).unwrap();
    assert_ne!(r.as_bytes(), w.as_bytes());
    assert_eq!(*s.wrapper.unwrap(&r, &c, soon()).unwrap(), key);

    // A second wrapper on the same file (a restart) unwraps what the first wrapped.
    let again = FileWrapper::open(&s.path, REREAD, s.clock.clone()).unwrap();
    assert_eq!(*again.unwrap(&w, &c, soon()).unwrap(), key);
}

fn assert_refused(r: Result<impl Sized, WrapError>, what: &str) {
    match r {
        Ok(_) => panic!("{what}: unwrapped"),
        Err(e) => {
            assert_eq!(e.kind(), WrapErrorKind::UnwrapRefused, "{what}: {e}");
            assert_eq!(e.class(), ErrorClass::Key, "{what}");
        }
    }
}

#[test]
fn wrong_context_fails() {
    let s = setup();
    let key = random_bytes::<KEY_LEN>();
    let c = ctx("acme", "dek-1", KeyPurpose::Dek);
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();

    for (other, what) in [
        (ctx("beta", "dek-1", KeyPurpose::Dek), "another tenant"),
        (
            ctx("default", "dek-1", KeyPurpose::Dek),
            "the default tenant",
        ),
        (ctx("acme", "dek-2", KeyPurpose::Dek), "another key id"),
        (ctx("acme", "dek-1", KeyPurpose::Index), "another purpose"),
    ] {
        assert_refused(s.wrapper.unwrap(&w, &other, soon()), what);
        assert_refused(s.wrapper.rewrap(&w, &other, soon()), what);
    }

    // Every changed byte is refused.
    for i in 0..w.as_bytes().len() {
        let mut b = w.as_bytes().to_vec();
        b[i] ^= 0x01;
        assert_refused(
            s.wrapper.unwrap(&Wrapped::new(1, b), &c, soon()),
            &format!("byte {i} changed"),
        );
    }
    // Cut, extended, or under another KEK version.
    let b = w.as_bytes();
    assert_refused(
        s.wrapper
            .unwrap(&Wrapped::new(1, b[..b.len() - 1].to_vec()), &c, soon()),
        "cut",
    );
    assert_refused(
        s.wrapper
            .unwrap(&Wrapped::new(1, [b, &[0]].concat()), &c, soon()),
        "extended",
    );
    assert_refused(
        s.wrapper.unwrap(&Wrapped::new(2, b.to_vec()), &c, soon()),
        "KEK version 2",
    );

    // Another key file does not unwrap it.
    let other_path = s.path.with_file_name("other.b64");
    let (_, other_text) = new_kek();
    write_file(&other_path, other_text.as_bytes(), 0o600);
    let other = FileWrapper::open(&other_path, REREAD, s.clock.clone()).unwrap();
    assert_refused(other.unwrap(&w, &c, soon()), "another key file");
}

#[test]
fn bad_key_files_are_refused_without_key_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::default());
    let (raw, text) = new_kek();
    let body = text.trim_end();
    let short = STANDARD.encode(&raw[..31]);
    let long = STANDARD.encode([raw.as_slice(), &[9]].concat());
    let zero = STANDARD.encode([0u8; KEY_LEN]);
    let url = body.replace('+', "-").replace('/', "_");
    let no_pad = body.trim_end_matches('=').to_owned();
    let two = format!("{text}{text}");
    let not_b64 = format!("{}!{}", &body[..20], &body[21..]);
    let big = "A".repeat(2000);
    let spaced = format!(" {body}");
    let euid = rustix::process::geteuid().as_raw();

    // (name, contents, mode, expected kind)
    let mut cases: Vec<(&str, String, u32, WrapErrorKind)> = vec![
        ("empty", String::new(), 0o600, WrapErrorKind::KeyDenied),
        ("31 bytes", short, 0o600, WrapErrorKind::KeyDenied),
        ("33 bytes", long, 0o600, WrapErrorKind::KeyDenied),
        ("all zero", zero, 0o600, WrapErrorKind::KeyDenied),
        ("hex", hex(&raw), 0o600, WrapErrorKind::KeyDenied),
        ("no padding", no_pad, 0o600, WrapErrorKind::KeyDenied),
        ("two keys", two, 0o600, WrapErrorKind::KeyDenied),
        ("not base64", not_b64, 0o600, WrapErrorKind::KeyDenied),
        ("leading space", spaced, 0o600, WrapErrorKind::KeyDenied),
        ("too large", big, 0o600, WrapErrorKind::KeyDenied),
        (
            "others may read",
            text.clone(),
            0o604,
            WrapErrorKind::KeyDenied,
        ),
        (
            "group may write",
            text.clone(),
            0o620,
            WrapErrorKind::KeyDenied,
        ),
        (
            "world readable",
            text.clone(),
            0o644,
            WrapErrorKind::KeyDenied,
        ),
        ("setuid", text.clone(), 0o4600, WrapErrorKind::KeyDenied),
    ];
    if url != body {
        cases.push(("URL alphabet", url, 0o600, WrapErrorKind::KeyDenied));
    }
    if euid != 0 {
        // Group read is allowed only when root owns the file.
        cases.push((
            "group may read",
            text.clone(),
            0o640,
            WrapErrorKind::KeyDenied,
        ));
    }

    let secrets = [
        body.to_owned(),
        body[..12].to_owned(),
        hex(&raw),
        hex(&raw[..6]),
    ];
    let check = |name: &str, path: &Path, kind: WrapErrorKind, contents: &str| {
        let e = FileWrapper::open(path, REREAD, clock.clone()).expect_err(name);
        assert_eq!(e.kind(), kind, "{name}: {e}");
        assert_eq!(e.class(), ErrorClass::Key, "{name}");
        let msg = format!("{e} {e:?}");
        assert!(msg.contains(&path.display().to_string()), "{name}: {msg}");
        for s in &secrets {
            assert!(
                !msg.contains(s.as_str()),
                "{name}: the message holds key bytes"
            );
        }
        if contents.len() >= 8 {
            assert!(
                !msg.contains(contents.trim_end()),
                "{name}: the message quotes the file"
            );
        }
    };

    for (i, (name, contents, mode, kind)) in cases.iter().enumerate() {
        let path = dir.path().join(format!("case-{i}"));
        write_file(&path, contents.as_bytes(), *mode);
        check(name, &path, *kind, contents);
    }

    let missing = dir.path().join("missing");
    check("missing", &missing, WrapErrorKind::KeyNotFound, "");
    let sub = dir.path().join("a-directory");
    fs::create_dir(&sub).unwrap();
    check("directory", &sub, WrapErrorKind::KeyDenied, "");

    // A FIFO is refused at once, not waited on. The `mkfifo` command, as rustix has no
    // `mkfifoat` on Apple targets.
    let fifo = dir.path().join("fifo");
    let status = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo: {status}");
    check("fifo", &fifo, WrapErrorKind::KeyDenied, "");

    // The good file opens, and its wrapper never prints the key.
    let good = dir.path().join("good");
    write_file(&good, text.as_bytes(), 0o600);
    let w = FileWrapper::open(&good, REREAD, clock.clone()).unwrap();
    let shown = format!("{w:?} {w:#?}");
    for s in &secrets {
        assert!(!shown.contains(s.as_str()), "Debug prints the key");
    }
    assert!(shown.contains("[redacted]"));
}

#[test]
fn the_file_is_read_again_every_interval() {
    let s = setup();
    let key = random_bytes::<KEY_LEN>();
    let c = ctx("acme", "dek-1", KeyPurpose::Dek);
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();

    // Removed: not noticed before the interval, a key-class error after it.
    fs::remove_file(&s.path).unwrap();
    s.clock.advance(REREAD - Duration::from_secs(1));
    assert_eq!(*s.wrapper.unwrap(&w, &c, soon()).unwrap(), key);
    s.clock.advance(Duration::from_secs(1));
    let e = s.wrapper.unwrap(&w, &c, soon()).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::KeyNotFound, "{e}");
    assert_eq!(e.class(), ErrorClass::Key);
    let e = s.wrapper.wrap(&key, &c, soon()).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::KeyNotFound, "{e}");

    // Put back: the next call reads it again and works.
    write_file(&s.path, s.text.as_bytes(), 0o600);
    assert_eq!(*s.wrapper.unwrap(&w, &c, soon()).unwrap(), key);

    // Replaced by another key: refused after the interval, and the message holds neither.
    let (_, other) = new_kek();
    write_file(&s.path, other.as_bytes(), 0o600);
    s.clock.advance(REREAD);
    let e = s.wrapper.unwrap(&w, &c, soon()).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::KeyNotFound, "{e}");
    let msg = e.to_string();
    assert!(msg.contains("another key"), "{msg}");
    assert!(!msg.contains(other.trim_end()) && !msg.contains(s.text.trim_end()));
    // The new key is not taken up: a restart would be needed.
    assert!(s.wrapper.wrap(&key, &c, soon()).is_err());

    // The first key back: works again.
    write_file(&s.path, s.text.as_bytes(), 0o600);
    assert_eq!(*s.wrapper.unwrap(&w, &c, soon()).unwrap(), key);

    // A file that breaks a rule later is refused as key-class too.
    fs::set_permissions(&s.path, fs::Permissions::from_mode(0o644)).unwrap();
    s.clock.advance(REREAD);
    let e = s.wrapper.unwrap(&w, &c, soon()).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::KeyDenied, "{e}");
}

#[test]
fn a_suspend_or_a_wall_clock_jump_counts_for_the_reread() {
    let s = setup();
    let key = random_bytes::<KEY_LEN>();
    let c = ctx("acme", "dek-1", KeyPurpose::Dek);
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();
    fs::remove_file(&s.path).unwrap();
    s.clock.suspend(REREAD);
    assert_eq!(
        s.wrapper.unwrap(&w, &c, soon()).unwrap_err().kind(),
        WrapErrorKind::KeyNotFound
    );

    let s = setup();
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();
    fs::remove_file(&s.path).unwrap();
    s.clock.wall_back(REREAD);
    assert_eq!(
        s.wrapper.unwrap(&w, &c, soon()).unwrap_err().kind(),
        WrapErrorKind::KeyNotFound
    );
}

#[test]
fn a_passed_deadline_is_a_service_timeout() {
    let s = setup();
    let key = random_bytes::<KEY_LEN>();
    let c = ctx("acme", "dek-1", KeyPurpose::Dek);
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();
    let past = Instant::now();
    for e in [
        s.wrapper.wrap(&key, &c, past).unwrap_err(),
        s.wrapper.unwrap(&w, &c, past).unwrap_err(),
        s.wrapper.rewrap(&w, &c, past).unwrap_err(),
    ] {
        assert_eq!(e.kind(), WrapErrorKind::Timeout);
        assert_eq!(e.class(), ErrorClass::Service);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn opening_a_key_file_marks_the_process_not_dumpable() {
    let _s = setup();
    assert_eq!(attenuo_kms::process::is_dumpable(), Some(false));
}

#[test]
fn a_removed_key_file_withdraws_the_cached_keys_at_the_next_refresh() {
    use attenuo_kms::{CacheConfig, KeyCache};
    let s = setup();
    let cache = KeyCache::new(CacheConfig::default(), s.clock.clone());
    let c = ctx("acme", "dek-1", KeyPurpose::Dek);
    let key = random_bytes::<KEY_LEN>();
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();
    assert_eq!(
        cache.unwrap(&s.wrapper, &w, &c, soon()).unwrap().expose(),
        &key
    );

    fs::remove_file(&s.path).unwrap();
    s.clock.advance(REREAD - Duration::from_secs(1));
    assert!(cache.unwrap(&s.wrapper, &w, &c, soon()).is_ok());
    s.clock.advance(Duration::from_secs(1));
    let e = cache.unwrap(&s.wrapper, &w, &c, soon()).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::KeyNotFound);
    assert_eq!(cache.cached_keys("acme"), 0);
}
