//! Log capture for the tests that check what the store logs.

/// A dispatcher that is never dropped, so that at least two are registered while `logged`
/// runs. With one registered, `tracing-core` (0.1.36, `Dispatchers::rebuilder`) judges a
/// callsite registered for the first time on another thread by that thread's own default,
/// which in the tests has no subscriber, and caches `Interest::never`: an event of that
/// callsite on the thread that captures is then dropped. Another test that reaches the same
/// `warn!` first while a capture runs did that. With two, every registration asks every live
/// dispatcher, under the lock a new dispatcher's registration takes.
static SECOND: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();

/// The text the code under `f` logged, at every level.
pub fn logged<R>(f: impl FnOnce() -> R) -> (R, String) {
    SECOND.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));
    #[derive(Clone)]
    struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf(std::sync::Arc::default());
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}
