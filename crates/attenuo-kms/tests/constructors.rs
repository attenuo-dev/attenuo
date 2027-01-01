//! Building a wrapper or a cache does not mark the process not dumpable. In a test binary
//! of its own with one test, so that the state it reads first is the state the process
//! started in, and no other test has built anything yet.

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn building_a_wrapper_or_a_cache_leaves_the_process_as_it_was() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::Arc;

    use attenuo_kms::process::is_dumpable;
    use attenuo_kms::testing::ManualClock;
    use attenuo_kms::{CacheConfig, FileWrapper, KeyCache, KEY_LEN};
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    if is_dumpable() != Some(true) {
        eprintln!("skipped: this process started not dumpable, so nothing can be seen");
        return;
    }
    let mut raw = [0u8; KEY_LEN];
    SystemRandom::new().fill(&mut raw).unwrap();
    raw[0] |= 1;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kek.b64");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(STANDARD.encode(raw).as_bytes())
        .unwrap();
    let _w = FileWrapper::open(&path).unwrap();
    let _c = KeyCache::new(CacheConfig::default(), Arc::new(ManualClock::default()));
    assert_eq!(is_dumpable(), Some(true));
}
