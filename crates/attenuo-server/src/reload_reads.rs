//! The time limit of the reads a reload makes while it holds its lock.
//!
//! A reload (`POST /admin/keys/reload` and the policy, operators and agents reloads) reads its
//! files from the moment it holds the lock that keeps two reloads apart. A read of a file can
//! take any time (a file on a network mount whose server is gone, a FIFO with no writer), and a
//! thread inside such a read cannot be stopped. So the reload waits for each read at most a
//! fixed time, then answers with an error and frees its lock; what the read gives later is
//! dropped. The next reload starts a read of its own, up to [`MAX_UNENDED`] of one file, and
//! up to [`MAX_UNENDED_TENANTS`] of all the tenants' files.
//!
//! The reads of the reloads that hold the tenants reload's lock are listed in
//! [`crate::tenancy::reads`].

use std::future::Future;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::task::AbortHandle;

/// The longest a reload waits for its config file, its policy file or its key files. With
/// [`CHECK_LIMIT`], the waits of one keys reload stay inside the 60 s of a takeover.
pub(crate) const READ_LIMIT: Duration = Duration::from_secs(10);

/// The longest a keys reload waits for `[issuer.vault]` (its CA and token files, the key's
/// versions and the self-test; Vault's requests have limits of their own, which end sooner),
/// and an agents reload for the check of its lists, which reads every CA and CRL file they name.
pub(crate) const CHECK_LIMIT: Duration = Duration::from_secs(20);

/// How many reads of one file may be under way at once, those no reload waits for any more
/// among them: each holds a thread until it ends. At most three reloads read one file at the
/// same time (keys, operators and agents read the config file).
pub(crate) const MAX_UNENDED: usize = 8;

/// How many reads of tenants' files may be under way at once, whichever tenants they are of:
/// a mount that is gone keeps the files of all of them, and the reads have to leave most of
/// the server's blocking threads (512) to its store.
pub(crate) const MAX_UNENDED_TENANTS: usize = 64;

/// How the name of a read of a tenant's files starts.
const TENANT_FILES: &str = "the files of tenant `";

/// The name of a read of the files of the tenant `name`.
pub(crate) fn of_tenant(name: &str) -> String {
    format!("{TENANT_FILES}{name}`")
}

/// The name of a read of the files that `section` of the config file `text` names. Another
/// `text` gives another name, so [`MAX_UNENDED`] reads that hang do not keep a server from
/// reloading a file that names other paths.
pub(crate) fn of_file(section: &str, text: &str) -> String {
    use sha2::{Digest as _, Sha256};
    format!("{section} {}", hex::encode(Sha256::digest(text)))
}

/// A read that was started.
#[derive(Debug)]
enum Running {
    Task(AbortHandle),
    Thread(std::thread::JoinHandle<()>),
}

impl Running {
    fn is_finished(&self) -> bool {
        match self {
            Self::Task(task) => task.is_finished(),
            Self::Thread(thread) => thread.is_finished(),
        }
    }
}

/// The reads of a server's reloads that have not ended.
#[derive(Debug, Default)]
pub(crate) struct ReloadReads {
    under_way: Mutex<Vec<(String, Running)>>,
    /// Another limit for the reads whose name contains this text, for tests.
    #[cfg(test)]
    limit: Mutex<Option<(String, Duration)>>,
}

impl ReloadReads {
    /// Run `read`, a read of `what`, and wait for it at most `limit`. It goes on in a task of
    /// its own when it is late or when the caller goes away.
    ///
    /// # Errors
    ///
    /// Why there is no result, as text that follows the name of what was read: `read` did not
    /// end in time, or [`MAX_UNENDED`] reads of `what` have not ended and `read` was not run.
    pub(crate) async fn within<T: Send + 'static>(
        &self,
        what: &str,
        limit: Duration,
        read: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, String> {
        let limit = self.limit(what, limit);
        let running = self.start(what, || {
            let running = tokio::spawn(tracing::Instrument::in_current_span(read));
            (Some(Running::Task(running.abort_handle())), running)
        })?;
        match tokio::time::timeout(limit, running).await {
            Ok(Ok(read)) => Ok(read),
            Ok(Err(e)) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Ok(Err(e)) => Err(format!("the read was stopped: {e}")),
            Err(_) => Err(format!("not done within {} s", limit.as_secs_f64())),
        }
    }

    /// [`within`](Self::within) for a caller on a thread that may block, with no runtime to
    /// wait on: `read` runs on a thread of its own, which goes on when it is late.
    ///
    /// # Errors
    ///
    /// As [`within`](Self::within); or `read` panicked, or its thread did not start.
    pub(crate) fn within_blocking<T: Send + 'static>(
        &self,
        what: &str,
        limit: Duration,
        read: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, String> {
        let limit = self.limit(what, limit);
        let (done, result) = std::sync::mpsc::sync_channel(1);
        let mut failed = None;
        self.start(what, || {
            let span = tracing::Span::current();
            let thread = std::thread::Builder::new()
                .name("reload-read".into())
                .spawn(move || {
                    let _ = done.send(span.in_scope(read));
                })
                .map_err(|e| failed = Some(format!("the read was not started: {e}")));
            (thread.ok().map(Running::Thread), ())
        })?;
        if let Some(why) = failed {
            return Err(why);
        }
        result.recv_timeout(limit).map_err(|e| match e {
            std::sync::mpsc::RecvTimeoutError::Timeout => {
                format!("not done within {} s", limit.as_secs_f64())
            }
            std::sync::mpsc::RecvTimeoutError::Disconnected => "the read was stopped".into(),
        })
    }

    /// Start a read of `what` with `start`, which answers it and what the caller waits on,
    /// unless too many have not ended.
    fn start<R>(
        &self,
        what: &str,
        start: impl FnOnce() -> (Option<Running>, R),
    ) -> Result<R, String> {
        let mut under_way = self
            .under_way
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        under_way.retain(|(_, read)| !read.is_finished());
        let unended = under_way.iter().filter(|(w, _)| w == what).count();
        if unended >= MAX_UNENDED {
            return Err(format!("{unended} earlier reads have not ended"));
        }
        if what.starts_with(TENANT_FILES) {
            let of_tenants = under_way
                .iter()
                .filter(|(w, _)| w.starts_with(TENANT_FILES));
            let unended = of_tenants.count();
            if unended >= MAX_UNENDED_TENANTS {
                return Err(format!(
                    "{unended} earlier reads of tenants' files have not ended"
                ));
            }
        }
        let (running, waited) = start();
        under_way.extend(running.map(|r| (what.to_owned(), r)));
        Ok(waited)
    }

    /// `limit`, or the one a test set for `what`.
    pub(crate) fn limit(&self, what: &str, limit: Duration) -> Duration {
        #[cfg(test)]
        let limit = self.test_limit(what).unwrap_or(limit);
        #[cfg(not(test))]
        let _ = what;
        limit
    }

    /// The text of the file at `path`, read within [`READ_LIMIT`].
    ///
    /// # Errors
    ///
    /// As [`within`](Self::within), or the I/O error; each names the file.
    pub(crate) async fn text(&self, path: &std::path::Path) -> Result<String, String> {
        let what = path.display().to_string();
        let file = path.to_owned();
        self.within(&what, READ_LIMIT, async move {
            tokio::fs::read_to_string(&file)
                .await
                .map_err(|e| e.to_string())
        })
        .await
        .and_then(|read| read)
        .map_err(|e| format!("reading {what}: {e}"))
    }

    #[cfg(test)]
    fn test_limit(&self, what: &str) -> Option<Duration> {
        let set = self.limit.lock().unwrap_or_else(PoisonError::into_inner);
        set.as_ref()
            .filter(|(name, _)| what.contains(name))
            .map(|(_, limit)| *limit)
    }

    /// From now on, wait at most `limit` for the reads whose name contains `name`, and the
    /// usual time for every other.
    #[cfg(test)]
    pub(crate) fn set_limit(&self, name: &str, limit: Duration) {
        *self.limit.lock().unwrap_or_else(PoisonError::into_inner) = Some((name.to_owned(), limit));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reads of tenants' files have a bound together, whichever tenant each is of; other
    /// files have their own.
    #[tokio::test(start_paused = true)]
    async fn unended_reads_of_all_the_tenants_files_are_bounded() {
        let reads = ReloadReads::default();
        for i in 0..MAX_UNENDED_TENANTS {
            let what = of_tenant(&format!("t{i}"));
            let late = reads
                .within(&what, READ_LIMIT, std::future::pending::<()>())
                .await;
            assert_eq!(late.unwrap_err(), "not done within 10 s");
        }
        let refused = reads.within(&of_tenant("new"), READ_LIMIT, async {}).await;
        assert_eq!(
            refused.unwrap_err(),
            "64 earlier reads of tenants' files have not ended"
        );
        assert_eq!(reads.within("a", READ_LIMIT, async { 1 }).await, Ok(1));
    }

    /// A read made on a thread that blocks has the same limit and the same bound.
    #[test]
    fn a_read_on_a_thread_of_its_own_ends_by_its_limit() {
        let reads = ReloadReads::default();
        let day = Duration::from_secs(86_400);
        assert_eq!(reads.within_blocking("a", day, || 1), Ok(1));
        let stopped = reads.within_blocking("a", day, || -> u8 { panic!("a read that fails") });
        assert_eq!(stopped.unwrap_err(), "the read was stopped");
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let ended = std::sync::Arc::new(Mutex::new(ended));
        for _ in 0..MAX_UNENDED {
            let ended = std::sync::Arc::clone(&ended);
            let late = reads.within_blocking("b", Duration::from_millis(1), move || {
                let _ = ended.lock().unwrap_or_else(PoisonError::into_inner).recv();
            });
            assert_eq!(late.unwrap_err(), "not done within 0.001 s");
        }
        let refused = reads.within_blocking("b", day, || ());
        assert_eq!(refused.unwrap_err(), "8 earlier reads have not ended");
        assert_eq!(reads.within_blocking("a", day, || 1), Ok(1));
        drop(end);
    }

    /// Reads that never end are refused past the bound, for their own file only, and a read
    /// that ended leaves its place.
    #[tokio::test(start_paused = true)]
    async fn unended_reads_of_one_file_are_bounded() {
        let reads = ReloadReads::default();
        let (end, _) = tokio::sync::broadcast::channel::<()>(1);
        for _ in 0..MAX_UNENDED {
            let mut ended = end.subscribe();
            let late = reads
                .within("a", READ_LIMIT, async move { ended.recv().await })
                .await;
            assert_eq!(late.unwrap_err(), "not done within 10 s");
        }
        let refused = reads.within("a", READ_LIMIT, async { 1 }).await;
        assert_eq!(refused.unwrap_err(), "8 earlier reads have not ended");
        assert_eq!(reads.within("b", READ_LIMIT, async { 1 }).await, Ok(1));
        end.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(reads.within("a", READ_LIMIT, async { 1 }).await, Ok(1));
    }

    /// The files a section names are other files once the config file is another.
    #[test]
    fn another_config_file_names_other_reads() {
        assert_eq!(of_file("a", "x"), of_file("a", "x"));
        assert_ne!(of_file("a", "x"), of_file("a", "y"));
        assert_ne!(of_file("a", "x"), of_file("b", "x"));
    }

    /// A read whose caller went away still counts until it ends.
    #[tokio::test(start_paused = true)]
    async fn a_read_nobody_waits_for_counts() {
        let reads = ReloadReads::default();
        for _ in 0..MAX_UNENDED {
            let read = reads.within("a", READ_LIMIT, std::future::pending::<()>());
            assert!(tokio::time::timeout(Duration::from_millis(1), read)
                .await
                .is_err());
        }
        assert!(reads.within("a", READ_LIMIT, async {}).await.is_err());
    }
}
