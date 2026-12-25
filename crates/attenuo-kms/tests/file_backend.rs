//! The `file` backend: wrapping, the context binding, the key file rules and the read at
//! every call. Keys are made at run time; no test holds a key literal.

#![cfg(unix)]

mod common;

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_kms::testing::ManualClock;
use attenuo_kms::{
    CacheConfig, ErrorClass, FileWrapper, KeyCache, KeyPurpose, KeyWrapper, WrapContext, WrapError,
    WrapErrorKind, Wrapped, KEY_LEN,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::{aead, hkdf};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::assert_no_key_in;

const CACHE_SECS: u64 = 300;
const SEC: Duration = Duration::from_secs(1);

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
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

struct Setup {
    _dir: tempfile::TempDir,
    path: PathBuf,
    raw: [u8; KEY_LEN],
    text: String,
    wrapper: FileWrapper,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kek.b64");
    let (raw, text) = new_kek();
    write_file(&path, text.as_bytes(), 0o600);
    let wrapper = FileWrapper::open(&path).unwrap();
    Setup {
        _dir: dir,
        path,
        raw,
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

fn is_root() -> bool {
    rustix::process::geteuid().as_raw() == 0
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
    let again = FileWrapper::open(&s.path).unwrap();
    assert_eq!(*again.unwrap(&w, &c, soon()).unwrap(), key);
}

/// Open a wrapped key with this test's own HKDF and AES-GCM, from the KEK's bytes and the
/// written form of the associated data.
fn open_independently(kek: &[u8; KEY_LEN], info: &[u8], aad: &str, blob: &[u8]) -> Option<Vec<u8>> {
    struct L;
    impl hkdf::KeyType for L {
        fn len(&self) -> usize {
            32
        }
    }
    let mut okm = [0u8; 32];
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(kek)
        .expand(&[info], L)
        .unwrap()
        .fill(&mut okm)
        .unwrap();
    open_with(&okm, aad, blob)
}

fn open_with(aes_key: &[u8; 32], aad: &str, blob: &[u8]) -> Option<Vec<u8>> {
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, aes_key).unwrap());
    let nonce = aead::Nonce::try_assume_unique_for_key(&blob[..12]).unwrap();
    let mut buf = blob[12..].to_vec();
    key.open_in_place(nonce, aead::Aad::from(aad.as_bytes()), &mut buf)
        .ok()
        .map(|p| p.to_vec())
}

#[test]
fn the_wrap_is_aes_gcm_under_hkdf_of_the_kek() {
    let s = setup();
    let key = random_bytes::<KEY_LEN>();
    let c = ctx("acme", "ix-7", KeyPurpose::Index);
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();
    let aad = r#"["attenuo-dek-wrap-v1","file",1,"acme","ix-7","index"]"#;
    let info = b"attenuo-kek-file-wrap-v1";
    assert_eq!(
        open_independently(&s.raw, info, aad, w.as_bytes()).as_deref(),
        Some(&key[..]),
        "HKDF-SHA256 of the KEK, empty salt, info attenuo-kek-file-wrap-v1"
    );
    // Not the KEK itself, not another label, not without the backend and version.
    assert!(open_with(&s.raw, aad, w.as_bytes()).is_none());
    assert!(open_independently(&s.raw, b"attenuo-kek-file-wrap-v2", aad, w.as_bytes()).is_none());
    let old_aad = r#"["attenuo-dek-wrap-v1","acme","ix-7","index"]"#;
    assert!(open_independently(&s.raw, info, old_aad, w.as_bytes()).is_none());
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
    // Short, cut, extended, or under another KEK version: refused, no panic.
    let b = w.as_bytes();
    for len in [0, 11, 12, 59] {
        assert_refused(
            s.wrapper
                .unwrap(&Wrapped::new(1, b[..len].to_vec()), &c, soon()),
            &format!("{len} bytes"),
        );
    }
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
    let other = FileWrapper::open(&other_path).unwrap();
    assert_refused(other.unwrap(&w, &c, soon()), "another key file");
}

#[test]
fn bad_key_files_are_refused_without_key_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let (raw, text) = new_kek();
    let body = text.trim_end();
    let short = STANDARD.encode(&raw[..31]);
    let long = STANDARD.encode([raw.as_slice(), &[9]].concat());
    let zero = STANDARD.encode([0u8; KEY_LEN]);
    let url = body.replace('+', "-").replace('/', "_");
    let no_pad = body.trim_end_matches('=').to_owned();
    let two = format!("{text}{text}");
    let not_b64 = format!("{}!{}", &body[..20], &body[21..]);
    let spaced = format!(" {body}");

    // (name, contents, mode, a word the message must hold)
    let mut cases: Vec<(&str, String, u32, &str)> = vec![
        ("empty", String::new(), 0o600, "does not hold a key"),
        ("31 bytes", short, 0o600, "does not hold a key"),
        ("33 bytes", long, 0o600, "does not hold a key"),
        ("all zero", zero, 0o600, "does not hold a key"),
        ("hex", hex(&raw), 0o600, "does not hold a key"),
        ("no padding", no_pad, 0o600, "does not hold a key"),
        ("two keys", two, 0o600, "does not hold a key"),
        ("not base64", not_b64, 0o600, "does not hold a key"),
        ("leading space", spaced, 0o600, "does not hold a key"),
        (
            "too large",
            format!("{text}{}", "\n".repeat(1100)),
            0o600,
            "larger than 1024 bytes",
        ),
        (
            "others may read",
            text.clone(),
            0o604,
            "gives others access",
        ),
        ("group may write", text.clone(), 0o620, "write or execute"),
        ("group may execute", text.clone(), 0o610, "write or execute"),
        ("world readable", text.clone(), 0o644, "gives others access"),
        ("setuid", text.clone(), 0o4600, "setuid, setgid or sticky"),
        ("setgid", text.clone(), 0o2600, "setuid, setgid or sticky"),
        ("sticky", text.clone(), 0o1600, "setuid, setgid or sticky"),
    ];
    if url != body {
        cases.push(("URL alphabet", url, 0o600, "does not hold a key"));
    }
    if !is_root() {
        // Group read is allowed only when root owns the file.
        cases.push(("group may read", text.clone(), 0o640, "not owned by root"));
    }

    let check = |name: &str, path: &Path, kind: WrapErrorKind, word: &str, contents: &str| {
        let e = FileWrapper::open(path).expect_err(name);
        assert_eq!(e.kind(), kind, "{name}: {e}");
        assert_eq!(e.class(), ErrorClass::Key, "{name}");
        let msg = format!("{e} {e:?}");
        assert!(msg.contains(&path.display().to_string()), "{name}: {msg}");
        assert!(msg.contains(word), "{name}: {msg}");
        assert_no_key_in(&msg, &raw, name);
        assert!(
            !msg.contains(body),
            "{name}: the message holds the key text"
        );
        if contents.trim().len() >= 8 {
            assert!(
                !msg.contains(contents.trim()),
                "{name}: the message quotes the file"
            );
        }
    };

    for (i, (name, contents, mode, word)) in cases.iter().enumerate() {
        let path = dir.path().join(format!("case-{i}"));
        write_file(&path, contents.as_bytes(), *mode);
        check(name, &path, WrapErrorKind::KeyDenied, word, contents);
    }

    let missing = dir.path().join("missing");
    check(
        "missing",
        &missing,
        WrapErrorKind::KeyNotFound,
        "does not exist",
        "",
    );
    let sub = dir.path().join("a-directory");
    fs::create_dir(&sub).unwrap();
    check(
        "directory",
        &sub,
        WrapErrorKind::KeyDenied,
        "not a regular file",
        "",
    );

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
    check(
        "fifo",
        &fifo,
        WrapErrorKind::KeyDenied,
        "not a regular file",
        "",
    );

    // Owned by another account (only root can give a file away).
    if is_root() {
        let theirs = dir.path().join("theirs");
        write_file(&theirs, text.as_bytes(), 0o600);
        std::os::unix::fs::chown(&theirs, Some(4321), None).unwrap();
        check(
            "another owner",
            &theirs,
            WrapErrorKind::KeyDenied,
            "owned by uid 4321",
            &text,
        );
        // Root may own it, with group read.
        let roots = dir.path().join("roots");
        write_file(&roots, text.as_bytes(), 0o640);
        assert!(FileWrapper::open(&roots).is_ok());
    } else {
        eprintln!("not root: the owner cases are left to the unit test of the rule");
    }
}

#[test]
fn a_path_that_cannot_lead_to_the_file_is_key_not_found() {
    let s = setup();
    // A path through a regular file (ENOTDIR) and a symbolic link loop (ELOOP).
    let through = s.path.join("x");
    let a = s.path.with_file_name("loop-a");
    let b = s.path.with_file_name("loop-b");
    std::os::unix::fs::symlink(&b, &a).unwrap();
    std::os::unix::fs::symlink(&a, &b).unwrap();
    for p in [through, a] {
        let e = FileWrapper::open(&p).unwrap_err();
        assert_eq!(e.kind(), WrapErrorKind::KeyNotFound, "{}: {e}", p.display());
    }
}

#[test]
fn the_file_is_read_at_every_call() {
    let s = setup();
    let key = random_bytes::<KEY_LEN>();
    let c = ctx("acme", "dek-1", KeyPurpose::Dek);
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();

    // Removed: the next call fails, key-class.
    fs::remove_file(&s.path).unwrap();
    for e in [
        s.wrapper.unwrap(&w, &c, soon()).unwrap_err(),
        s.wrapper.wrap(&key, &c, soon()).unwrap_err(),
        s.wrapper.rewrap(&w, &c, soon()).unwrap_err(),
    ] {
        assert_eq!(e.kind(), WrapErrorKind::KeyNotFound, "{e}");
        assert_eq!(e.class(), ErrorClass::Key);
    }

    // Put back: works again.
    write_file(&s.path, s.text.as_bytes(), 0o600);
    assert_eq!(*s.wrapper.unwrap(&w, &c, soon()).unwrap(), key);

    // Replaced by another key: refused, and the message holds neither key.
    let (other_raw, other) = new_kek();
    write_file(&s.path, other.as_bytes(), 0o600);
    let e = s.wrapper.unwrap(&w, &c, soon()).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::KeyNotFound, "{e}");
    let msg = format!("{e} {e:?}");
    assert!(msg.contains("another key"), "{msg}");
    assert!(!msg.contains("restart"), "{msg}");
    assert_no_key_in(&msg, &other_raw, "another key");
    assert_no_key_in(&msg, &s.raw, "another key");
    // The new key is never taken up.
    assert!(s.wrapper.wrap(&key, &c, soon()).is_err());

    // The first key back: works again.
    write_file(&s.path, s.text.as_bytes(), 0o600);
    assert_eq!(*s.wrapper.unwrap(&w, &c, soon()).unwrap(), key);

    // A file that breaks a rule later is refused as key-class too.
    fs::set_permissions(&s.path, fs::Permissions::from_mode(0o644)).unwrap();
    let e = s.wrapper.unwrap(&w, &c, soon()).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::KeyDenied, "{e}");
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

#[test]
fn a_removed_key_file_ends_every_key_within_cache_seconds() {
    let s = setup();
    let clock = Arc::new(ManualClock::default());
    let cache = KeyCache::new(CacheConfig::default(), clock.clone());
    let wrapped = |tenant: &str, id: &str| {
        let c = ctx(tenant, id, KeyPurpose::Dek);
        let key = random_bytes::<KEY_LEN>();
        let w = s.wrapper.wrap(&key, &c, soon()).unwrap();
        (c, w, key)
    };
    let get = |k: &(WrapContext, Wrapped, [u8; KEY_LEN])| {
        cache
            .unwrap(&s.wrapper, &k.1, &k.0, soon())
            .map(|h| *h.expose())
    };
    let a = wrapped("acme", "dek-1");
    let b = wrapped("acme", "dek-2");
    let c = wrapped("acme", "dek-3");
    let x = wrapped("beta", "dek-1");

    // acme's a at t=0, beta's x at t=20, acme's b at t=40; the file goes at t=50.
    assert_eq!(get(&a).unwrap(), a.2);
    clock.advance(20 * SEC);
    assert_eq!(get(&x).unwrap(), x.2);
    clock.advance(20 * SEC);
    assert_eq!(get(&b).unwrap(), b.2);
    clock.advance(10 * SEC);
    fs::remove_file(&s.path).unwrap();
    let removed_at = 50;

    // A key first asked for after the removal is never served.
    clock.advance(10 * SEC);
    assert_eq!(get(&c).unwrap_err().kind(), WrapErrorKind::KeyNotFound);

    // Each second up to cache_seconds after the removal: whatever is served was unwrapped
    // before the removal; at removal + cache_seconds nothing of either tenant is served.
    let mut t = 60;
    while t < removed_at + CACHE_SECS {
        clock.advance(SEC);
        t += 1;
        for (k, unwrapped_at) in [(&a, 0), (&b, 40), (&x, 20)] {
            if get(k).is_ok() {
                assert!(t < unwrapped_at + CACHE_SECS, "served at t={t}");
            }
        }
    }
    for k in [&a, &b, &c, &x] {
        assert!(
            get(k).is_err(),
            "served past cache_seconds after the removal"
        );
    }
    assert_eq!(cache.cached_keys("acme"), 0);
    assert_eq!(cache.cached_keys("beta"), 0);
}

#[test]
fn the_file_wrapper_never_prints_its_key() {
    let s = setup();
    let shown = format!("{:?} {:#?}", s.wrapper, s.wrapper);
    assert_no_key_in(&shown, &s.raw, "FileWrapper");
    assert!(!shown.contains(s.text.trim_end()));
    assert!(shown.contains("[redacted]"));
}

#[test]
fn a_key_file_seen_half_written_is_read_again() {
    let s = setup();
    let key = random_bytes::<KEY_LEN>();
    let c = ctx("acme", "dek-1", KeyPurpose::Dek);
    let w = s.wrapper.wrap(&key, &c, soon()).unwrap();
    // A rewrite in place: the first read sees the file cut short, the second sees it whole.
    let (path, text) = (s.path.clone(), s.text.clone());
    s.wrapper.set_before_read(Some(Box::new(move |attempt| {
        let contents = if attempt == 0 {
            &text.as_bytes()[..10]
        } else {
            text.as_bytes()
        };
        write_file(&path, contents, 0o600);
    })));
    assert_eq!(*s.wrapper.unwrap(&w, &c, soon()).unwrap(), key);
    // Cut short on both reads: refused.
    let (path, text) = (s.path.clone(), s.text.clone());
    s.wrapper.set_before_read(Some(Box::new(move |_| {
        write_file(&path, &text.as_bytes()[..10], 0o600);
    })));
    let e = s.wrapper.unwrap(&w, &c, soon()).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::KeyDenied, "{e}");
    s.wrapper.set_before_read(None);
}
