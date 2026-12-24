//! What the key cache writes to the log about a tenant whose key was withdrawn.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_kms::testing::{FakeWrapper, ManualClock};
use attenuo_kms::{CacheConfig, KeyCache, KeyPurpose, KeyWrapper, WrapContext, WrapErrorKind};

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// The lines since the last call.
    fn lines(&self) -> usize {
        let text = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(text).unwrap().lines().count()
    }
}

/// A page finds the same withdrawal at each of its rows: one line, and another one only when
/// something changed since.
#[test]
fn a_withdrawal_is_logged_once_for_each_change() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .finish();
    // The only test of this binary, so nothing else writes here.
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let kms = FakeWrapper::default();
    let cache = KeyCache::new(CacheConfig::default(), Arc::<ManualClock>::default());
    let ctx = WrapContext::new("acme", "dek-1", KeyPurpose::Dek).unwrap();
    let soon = || Instant::now() + Duration::from_secs(30);
    let wrapped = kms.wrap(&[7; 32], &ctx, soon()).unwrap();
    let get = || cache.unwrap(&kms, &wrapped, &ctx, soon()).unwrap();

    for _ in 0..64 {
        cache.withdraw("acme", WrapErrorKind::UnwrapRefused);
    }
    assert_eq!(log.lines(), 1);
    cache.withdraw("acme", WrapErrorKind::KeyDisabled);
    cache.withdraw("acme", WrapErrorKind::KeyDisabled);
    assert_eq!(log.lines(), 1, "another cause");
    get();
    cache.withdraw("acme", WrapErrorKind::KeyDisabled);
    assert_eq!(log.lines(), 1, "a key came back in between");
    cache.withdraw("beta", WrapErrorKind::KeyDisabled);
    assert_eq!(log.lines(), 1, "another tenant");
}
