//! The time limit of the reads a reload makes while it holds its lock.
//!
//! A reload (`POST /admin/keys/reload` and the policy, operators and agents reloads) reads its
//! files from the moment it holds the lock that keeps two reloads apart. A read of a file can
//! take any time (a file on a network mount whose server is gone, a FIFO with no writer), and a
//! thread inside such a read cannot be stopped. So the reload waits for each read at most a
//! fixed time, then answers with an error and frees its lock; what the read gives later is
//! dropped. The next reload starts a read of its own, up to [`MAX_UNENDED`] of one file.

use std::future::Future;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::task::AbortHandle;

/// The longest a reload waits for its config file, its policy file or its key files. With
/// [`CHECK_LIMIT`], the waits of one keys reload stay inside the 60 s of a takeover. The rollback
/// check of a takeover may read the same keys once more before it: a takeover that then runs out
/// of its time fails, and is tried again.
pub(crate) const READ_LIMIT: Duration = Duration::from_secs(10);

/// The longest a keys reload waits for `[issuer.vault]` (its CA and token files, the key's
/// versions and the self-test; Vault's requests have limits of their own, which end sooner) or
/// for `[issuer.gcp_kms]` (the access token, the public keys and the self-test, with such limits),
/// and an agents reload for the check of its lists, which reads every CA and CRL file they name.
pub(crate) const CHECK_LIMIT: Duration = Duration::from_secs(20);

/// How many reads of one file may be under way at once, those no reload waits for any more
/// among them: each holds a thread until it ends. At most three reloads read one file at the
/// same time (keys, operators and agents read the config file).
pub(crate) const MAX_UNENDED: usize = 8;

/// The name of a read of the files that `section` of the config file `text` names. Another
/// `text` gives another name, so [`MAX_UNENDED`] reads that hang do not keep a server from
/// reloading a file that names other paths.
pub(crate) fn of_file(section: &str, text: &str) -> String {
    use sha2::{Digest as _, Sha256};
    format!("{section} {}", hex::encode(Sha256::digest(text)))
}

/// The reads of a server's reloads that have not ended.
#[derive(Debug, Default)]
pub(crate) struct ReloadReads {
    under_way: Mutex<Vec<(String, AbortHandle)>>,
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
        #[cfg(test)]
        let limit = self.test_limit(what).unwrap_or(limit);
        let running = {
            let mut under_way = self
                .under_way
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            under_way.retain(|(_, read)| !read.is_finished());
            let unended = under_way.iter().filter(|(w, _)| w == what).count();
            if unended >= MAX_UNENDED {
                return Err(format!("{unended} earlier reads have not ended"));
            }
            let running = tokio::spawn(tracing::Instrument::in_current_span(read));
            under_way.push((what.to_owned(), running.abort_handle()));
            running
        };
        match tokio::time::timeout(limit, running).await {
            Ok(Ok(read)) => Ok(read),
            Ok(Err(e)) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Ok(Err(e)) => Err(format!("the read was stopped: {e}")),
            Err(_) => Err(format!("not done within {} s", limit.as_secs_f64())),
        }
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
