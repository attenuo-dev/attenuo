//! The time limit of the reads a reload makes while it holds its lock.
//!
//! A reload (`POST /admin/keys/reload` and the policy, operators and agents reloads) reads its
//! files from the moment it holds the lock that keeps two reloads apart. A read of a file can
//! take any time (a file on a network mount whose server is gone, a FIFO with no writer), and a
//! thread inside such a read cannot be stopped. So the reload waits for each read at most a
//! fixed time, then answers with an error and frees its lock; what the read gives later is
//! dropped. The next reload starts a read of its own, up to [`MAX_UNENDED`] of one file, up to
//! [`MAX_UNENDED_OF_TENANT`] of one tenant's files, and up to [`MAX_UNENDED_TENANTS`] of all the
//! tenants' files. A tenant's files are read for its routes anew after each tenants reload, so
//! these reads have one bound more, [`MAX_UNENDED_FOR_ROUTES`] of one tenant over all the
//! reloads. The keys of tenants are counted apart from their files, with the same two
//! bounds, and by who asks for them: the tenants' own keys reloads ([`keys_of_tenant`],
//! [`claimed_keys_of`]), a tenants reload ([`first_keys_of`], [`named_keys_of`]) or a takeover
//! ([`takeover_keys_of`]).
//!
//! The limits are of the reads only: what is made of the bytes (a policy set parsed and
//! validated, a client list built) takes the processor's time, ends by itself, and is waited
//! for, except where a file is read by what checks it (the certificates of `[[agents]]` and the
//! connection to Vault: [`CHECK_LIMIT`]). A tenant's files are read apart from their checks
//! ([`crate::tenancy::spec`]).
//!
//! **A takeover** runs its reloads one after another inside 60 s, and these limits do not add
//! up to that: with several files that each answer just in time it fails at its 60 s, nothing
//! of it stays in force, the node steps down, and a takeover is tried again, by this node or
//! another. One file that does not answer costs it at most the limit of that read, or the
//! takeover fails with the reload whose file it is. Its last step, the delegated token keys
//! (`take_token_keys` in `crate::takeover`), waits 10 s at most and never more than half of the
//! time that is left, and does not fail: it takes no time from the reads before it.
//!
//! It also waits for the keys reload of a tenant that is under way when it begins. The read of
//! that reload has a limit for this reason too ([`crate::tenancy::key_reload`]).
//!
//! The reads of the reloads that hold the tenants reload's lock are listed in
//! [`crate::tenancy::reads`].

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::AbortHandle;

/// The longest a reload waits for its config file, its policy file or its key files. With
/// [`CHECK_LIMIT`], the waits of one keys reload stay inside the 60 s of a takeover. The rollback
/// check of a takeover may read the same keys once more before it: a takeover that then runs out
/// of its time fails, and is tried again.
pub(crate) const READ_LIMIT: Duration = Duration::from_secs(10);

/// The longest a keys reload waits for `[issuer.vault]` (its CA and token files, the key's
/// versions and the self-test; Vault's requests have limits of their own, which end sooner), for
/// `[issuer.gcp_kms]` (the access token, the public keys and the self-test, with such limits) or
/// for `[issuer.pkcs11]` (its module, the login, the key and the self-test, each with a limit of
/// its own, 20 s together), and an agents reload for the check of its lists, which reads every CA
/// and CRL file they name.
pub(crate) const CHECK_LIMIT: Duration = Duration::from_secs(20);

/// How many reads of one file may be under way at once, those no reload waits for any more
/// among them: each holds a thread until it ends. At most three reloads read one file at the
/// same time (keys, operators and agents read the config file).
pub(crate) const MAX_UNENDED: usize = 8;

/// How many reads of one kind ([`GROUPS`]) may be under way at once, whichever tenants they are
/// of: a mount that is gone keeps the files or the keys of all of them, and the reads of every
/// kind together have to leave the store enough of the server's blocking threads.
pub(crate) const MAX_UNENDED_TENANTS: usize = 64;

/// The blocking threads of the server's runtime (tokio's default), and how many of them are
/// left to the store when every kind of read has as many that hang as it may. The reads of
/// [`named_keys_of`] run on threads of their own ([`ReloadReads::within_blocking`]).
const _: () = {
    let (threads, left_to_the_store) = (512, 128);
    assert!((GROUPS.len() - 1) * MAX_UNENDED_TENANTS + left_to_the_store <= threads);
};

/// How many reads of one tenant's files may be under way at once: a second one is started while
/// the first hangs, by the reload or the request after it, and then none until one ends, so
/// that a few tenants whose files hang leave room for the reads of the others.
pub(crate) const MAX_UNENDED_OF_TENANT: usize = 2;

/// How many reads of one tenant's files for its routes may be under way at once, whichever
/// tenants reload checked the files ([`for_routes`]): those of two reloads. Without it a tenant
/// whose files hang would take two more of the [`MAX_UNENDED_TENANTS`] with each reload, and in
/// the end every other tenant's.
///
/// Reads that never end (of a mount that is gone, also when another one has taken its place) keep
/// their places until the server restarts, and past this bound the tenant is not built although
/// its files can be read again. The log line of the build that failed says so.
pub(crate) const MAX_UNENDED_FOR_ROUTES: usize = 2 * MAX_UNENDED_OF_TENANT;

/// How the name of a read of a tenant's files starts, for a reload and for its routes, and the
/// one of a read of its keys: for its own keys reload, for the keys reload of another tenant,
/// for a tenants reload that has none for it, for a takeover, and for its name.
const TENANT_FILES: &str = "the files of tenant `";
const ROUTE_FILES: &str = "the files for the routes of `";
const RELOADED_KEYS: &str = "the reloaded keys of tenant `";
const CLAIMED_KEYS: &str = "the claimed keys of tenant `";
const FIRST_KEYS: &str = "the first keys of tenant `";
const TAKEOVER_KEYS: &str = "the keys at a takeover of tenant `";
const NAMED_KEYS: &str = "the keys of tenant `";

/// The reads that are bounded together ([`MAX_UNENDED_TENANTS`]): how their names start, and
/// what they are called. Each kind is counted apart, so the reads that hang of the one never
/// refuse the other.
const GROUPS: [(&str, &str); 7] = [
    (TENANT_FILES, "tenants' files"),
    (ROUTE_FILES, "tenants' files for their routes"),
    (RELOADED_KEYS, "tenants' keys"),
    (
        CLAIMED_KEYS,
        "tenants' keys for another tenant's keys reload",
    ),
    (FIRST_KEYS, "tenants' first keys"),
    (TAKEOVER_KEYS, "tenants' keys at a takeover"),
    (NAMED_KEYS, "the keys of tenants' names"),
];

/// The name of a read of the platform chain's key for its reload. It has the bound of one file
/// ([`MAX_UNENDED`]): only an operator of the platform starts these.
pub(crate) const PLATFORM_KEYS: &str = "the reloaded keys of the platform chain";

/// The name of a read of the platform chain's key, or of the making of one, for a takeover or
/// for the full rollback check ([`crate::tenancy::platform`]). Nothing that an admin starts
/// counts with it; the bound is that of one file.
pub(crate) const PLATFORM_KEYS_AT_TAKEOVER: &str = "the platform chain's key at a takeover";

/// The name of a read of the files of the tenant `name`.
pub(crate) fn of_tenant(name: &str) -> String {
    format!("{TENANT_FILES}{name}`")
}

/// The name of a read of the keys of the tenant `name`, for the keys reload an admin of that
/// tenant asks for. It is no read of [`of_tenant`]: the keys are kept elsewhere (the platform's
/// keys directory, or Vault) than the files that a tenants reload reads, so the ones that hang
/// say nothing of the others. A tenant whose keys hang still has its files reloaded, and the
/// reverse. Nor does it count with the reads a tenants reload makes of the keys of a name to
/// serve again: an admin of the tenant could use up the platform's.
pub(crate) fn keys_of_tenant(name: &str) -> String {
    format!("{RELOADED_KEYS}{name}`")
}

/// The name of a read of the keys of the tenant `name`, which has none in force, for the keys
/// reload of another tenant that settles its own against them. The admins of any tenant can
/// start these, so they count with no read of the platform's.
pub(crate) fn claimed_keys_of(name: &str) -> String {
    format!("{CLAIMED_KEYS}{name}`")
}

/// The name of a read of the first keys of the tenant `name`, for a tenants reload.
pub(crate) fn first_keys_of(name: &str) -> String {
    format!("{FIRST_KEYS}{name}`")
}

/// The name of a read of the keys of the tenant `name` for a takeover, which takes the keys of a
/// tenant away when it cannot read them. So nothing else counts with these: neither what the
/// admins of tenants start ([`keys_of_tenant`], [`claimed_keys_of`]) nor the reloads of the
/// platform's admins ([`first_keys_of`]) can use up the reads of a takeover.
pub(crate) fn takeover_keys_of(name: &str) -> String {
    format!("{TAKEOVER_KEYS}{name}`")
}

/// The name of a read of the keys of the tenant `name` to judge its name or its import by
/// ([`crate::tenancy::names`]), for a tenants reload or a retire.
pub(crate) fn named_keys_of(name: &str) -> String {
    format!("{NAMED_KEYS}{name}`")
}

/// The name of a read of the files of the tenant `name` for its routes, as the tenants reload
/// of `reading` checked them: another one gives another name, so the reads that hang since
/// before do not keep the tenant from being built once its files answer, up to
/// [`MAX_UNENDED_FOR_ROUTES`] of them.
pub(crate) fn for_routes(name: &str, reading: Option<time::OffsetDateTime>) -> String {
    let reading = reading.map_or(0, time::OffsetDateTime::unix_timestamp_nanos);
    format!("{}{reading}", routes_of(name))
}

/// How the names of all the reads of [`for_routes`] of the tenant `name` start.
fn routes_of(name: &str) -> String {
    format!("{ROUTE_FILES}{name}`, checked at ")
}

/// The bound that the read `what` has beside those of its name and of its kind: how the names
/// start that count together, and how many of them there may be.
fn wider_bound(what: &str) -> Option<(&str, usize)> {
    let rest = what.strip_prefix(ROUTE_FILES)?;
    // No tenant's name holds a "`".
    let end = ROUTE_FILES.len() + rest.find('`')? + 1;
    Some((&what[..end], MAX_UNENDED_FOR_ROUTES))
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
    /// Whether it ended ([`Ended`]).
    Thread(Arc<AtomicBool>),
}

impl Running {
    fn is_finished(&self) -> bool {
        match self {
            Self::Task(task) => task.is_finished(),
            Self::Thread(ended) => ended.load(Ordering::Acquire),
        }
    }
}

/// Marks the read of a thread as ended when it is dropped, also by a read that panics. The
/// thread itself ends some time after it sent the result, on a busy machine after the next
/// read of the same name was asked for, and a read that gave its result counts no more.
struct Ended(Arc<AtomicBool>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Why there is no result of a read, as text that follows the name of what was read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotRead {
    /// It did not end within this time.
    Late(Duration),
    /// It was not run, since earlier ones have not ended, or it was stopped.
    Refused(String),
}

impl std::fmt::Display for NotRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Late(limit) => write!(f, "not done within {} s", limit.as_secs_f64()),
            Self::Refused(why) => f.write_str(why),
        }
    }
}

/// The reads of a server's reloads that have not ended.
#[derive(Debug, Default)]
pub(crate) struct ReloadReads {
    under_way: Mutex<Vec<(String, Running)>>,
    /// Other limits for the reads whose name contains one of these texts, for tests: the first
    /// that does.
    #[cfg(test)]
    limits: Mutex<Vec<(String, Duration)>>,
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
        let done = self.try_within(what, limit, read).await;
        done.map_err(|not| not.to_string())
    }

    /// [`within`](Self::within), for a caller that tells a late read from one that was not run.
    ///
    /// # Errors
    ///
    /// As [`within`](Self::within).
    pub(crate) async fn try_within<T: Send + 'static>(
        &self,
        what: &str,
        limit: Duration,
        read: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, NotRead> {
        let limit = self.limit(what, limit);
        let started = self.start(what, || {
            let running = tokio::spawn(tracing::Instrument::in_current_span(read));
            (Some(Running::Task(running.abort_handle())), running)
        });
        let running = started.map_err(NotRead::Refused)?;
        match tokio::time::timeout(limit, running).await {
            Ok(Ok(read)) => Ok(read),
            Ok(Err(e)) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Ok(Err(e)) => Err(NotRead::Refused(format!("the read was stopped: {e}"))),
            Err(_) => Err(NotRead::Late(limit)),
        }
    }

    /// How many reads of `what` have not ended.
    pub(crate) fn unended(&self, what: &str) -> usize {
        let under_way = self.under_way.lock();
        let under_way = under_way.unwrap_or_else(PoisonError::into_inner);
        let of_it = under_way.iter().filter(|(w, _)| w == what);
        of_it.filter(|(_, read)| !read.is_finished()).count()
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
            let ended = Arc::new(AtomicBool::new(false));
            let running = Running::Thread(Arc::clone(&ended));
            let thread = std::thread::Builder::new()
                .name("reload-read".into())
                .spawn(move || {
                    // Gone before the caller hears of the read, by the result or by `done`,
                    // which a panic drops after this.
                    let ended = Ended(ended);
                    let result = span.in_scope(read);
                    drop(ended);
                    let _ = done.send(result);
                })
                .map_err(|e| failed = Some(format!("the read was not started: {e}")));
            (thread.ok().map(|_| running), ())
        })?;
        if let Some(why) = failed {
            return Err(why);
        }
        result.recv_timeout(limit).map_err(|e| match e {
            std::sync::mpsc::RecvTimeoutError::Timeout => NotRead::Late(limit).to_string(),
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
        let group = GROUPS.iter().find(|(start, _)| what.starts_with(start));
        // The wider bound first: no reload makes room under it, which its reason says.
        if let Some((start, bound)) = wider_bound(what) {
            let together = under_way.iter().filter(|(w, _)| w.starts_with(start));
            let unended = together.count();
            if unended >= bound {
                return Err(format!(
                    "{unended} earlier reads have not ended, the most there may be for the \
                     routes of one tenant: its files are not read for them again until one ends \
                     or the server restarts"
                ));
            }
        }
        let unended = under_way.iter().filter(|(w, _)| w == what).count();
        if unended >= group.map_or(MAX_UNENDED, |_| MAX_UNENDED_OF_TENANT) {
            return Err(format!("{unended} earlier reads have not ended"));
        }
        if let Some((start, name)) = group {
            let of_group = under_way.iter().filter(|(w, _)| w.starts_with(start));
            let unended = of_group.count();
            if unended >= MAX_UNENDED_TENANTS {
                return Err(format!("{unended} earlier reads of {name} have not ended"));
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
        let set = self.limits.lock().unwrap_or_else(PoisonError::into_inner);
        let found = set.iter().find(|(name, _)| what.contains(name));
        found.map(|(_, limit)| *limit)
    }

    /// Wait until every read that a test held has ended, once the test let them go.
    #[cfg(test)]
    pub(crate) async fn all_ended(&self) {
        let running = || {
            let reads = self.under_way.lock();
            let reads = reads.unwrap_or_else(PoisonError::into_inner);
            reads.iter().any(|(_, read)| !read.is_finished())
        };
        while running() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// From now on, wait at most `limit` for the reads whose name contains `name`, and the
    /// usual time for every other.
    #[cfg(test)]
    pub(crate) fn set_limit(&self, name: &str, limit: Duration) {
        self.set_limits(&[(name, limit)]);
    }

    /// [`set_limit`](Self::set_limit) for several names, the first that fits.
    #[cfg(test)]
    pub(crate) fn set_limits(&self, limits: &[(&str, Duration)]) {
        *self.limits.lock().unwrap_or_else(PoisonError::into_inner) =
            limits.iter().map(|(n, l)| ((*n).to_owned(), *l)).collect();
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
        assert_eq!(
            reads
                .within(&for_routes("t0", None), READ_LIMIT, async { 1 })
                .await,
            Ok(1),
            "a request is not refused for what the reloads left"
        );
    }

    /// The reads of tenants' keys are two of one tenant and 64 of all for each of what they are
    /// for; they count with no other read, and the platform chain's with none of them.
    #[tokio::test(start_paused = true)]
    async fn unended_reads_of_tenants_keys_are_bounded_apart() {
        type Of = fn(&str) -> String;
        let kinds: [(Of, &str); 5] = [
            (keys_of_tenant, "tenants' keys"),
            (
                claimed_keys_of,
                "tenants' keys for another tenant's keys reload",
            ),
            (first_keys_of, "tenants' first keys"),
            (takeover_keys_of, "tenants' keys at a takeover"),
            (named_keys_of, "the keys of tenants' names"),
        ];
        for (at, (of, called)) in kinds.iter().enumerate() {
            let reads = ReloadReads::default();
            let hang = async |what: String| {
                let read = reads.within(&what, READ_LIMIT, std::future::pending::<()>());
                read.await.unwrap_err()
            };
            for i in 0..MAX_UNENDED_TENANTS / MAX_UNENDED_OF_TENANT {
                for _ in 0..MAX_UNENDED_OF_TENANT {
                    assert_eq!(hang(of(&format!("t{i}"))).await, "not done within 10 s");
                }
            }
            assert_eq!(reads.unended(&of("t0")), MAX_UNENDED_OF_TENANT);
            assert_eq!(hang(of("t0")).await, "2 earlier reads have not ended");
            assert_eq!(
                hang(of("new")).await,
                format!("64 earlier reads of {called} have not ended")
            );
            let of_keys = kinds.iter().enumerate().filter(|(i, _)| *i != at);
            let others = of_keys.map(|(_, (of, _))| of("t0"));
            for other in others.chain([
                of_tenant("t0"),
                for_routes("t0", None),
                PLATFORM_KEYS.into(),
            ]) {
                let read = reads.within(&other, READ_LIMIT, async { 1 }).await;
                assert_eq!(read, Ok(1), "{called}: {other}");
            }
        }
    }

    /// The reads for the routes of one tenant leave room for those of the others, and a tenants
    /// reload lets the tenant's files be read again.
    #[tokio::test(start_paused = true)]
    async fn unended_reads_for_the_routes_of_one_tenant_are_few() {
        let reads = ReloadReads::default();
        let at = |s| Some(time::OffsetDateTime::from_unix_timestamp(s).unwrap());
        for _ in 0..MAX_UNENDED_OF_TENANT {
            let what = for_routes("a", at(1));
            let read = reads.within(&what, READ_LIMIT, std::future::pending::<()>());
            assert_eq!(read.await.unwrap_err(), "not done within 10 s");
        }
        let what = for_routes("a", at(1));
        let again = reads.within(&what, READ_LIMIT, async {});
        assert_eq!(again.await.unwrap_err(), "2 earlier reads have not ended");
        for other in [for_routes("a", at(2)), for_routes("b", at(1))] {
            assert_eq!(reads.within(&other, READ_LIMIT, async { 1 }).await, Ok(1));
        }
        // The reads that hang of one tenant after another reload, and no more after a third.
        for _ in 0..MAX_UNENDED_FOR_ROUTES - MAX_UNENDED_OF_TENANT {
            let what = for_routes("a", at(2));
            let read = reads.within(&what, READ_LIMIT, std::future::pending::<()>());
            assert_eq!(read.await.unwrap_err(), "not done within 10 s");
        }
        for reading in [None, at(2), at(3)] {
            let what = for_routes("a", reading);
            let more = reads.within(&what, READ_LIMIT, async {}).await.unwrap_err();
            assert!(more.starts_with("4 earlier reads have not ended"), "{more}");
            assert!(more.ends_with("one ends or the server restarts"), "{more}");
        }
        // Another tenant's do not count.
        let what = for_routes("b", at(3));
        assert_eq!(reads.within(&what, READ_LIMIT, async { 1 }).await, Ok(1));
    }

    /// The reads that hang of a tenant do not count for one whose name its own begins with.
    #[tokio::test(start_paused = true)]
    async fn unended_reads_of_a_longer_name_refuse_none_of_a_shorter_one() {
        let reads = ReloadReads::default();
        let at = |s| Some(time::OffsetDateTime::from_unix_timestamp(s).unwrap());
        for i in 0..MAX_UNENDED_FOR_ROUTES {
            let reload = i64::try_from(i / MAX_UNENDED_OF_TENANT).unwrap();
            let what = for_routes("ab", at(reload));
            let read = reads.within(&what, READ_LIMIT, std::future::pending::<()>());
            assert_eq!(read.await.unwrap_err(), "not done within 10 s");
        }
        let ask = async |name| {
            let what = for_routes(name, at(9));
            reads.within(&what, READ_LIMIT, async { 1 }).await
        };
        assert!(ask("ab").await.is_err());
        assert_eq!(ask("a").await, Ok(1));
    }

    /// The reads for the routes have a bound together, that no other kind counts in.
    #[tokio::test(start_paused = true)]
    async fn unended_reads_for_the_routes_of_all_the_tenants_are_bounded() {
        let reads = ReloadReads::default();
        for i in 0..MAX_UNENDED_TENANTS {
            let what = for_routes(&format!("t{i}"), None);
            let late = reads.within(&what, READ_LIMIT, std::future::pending::<()>());
            assert_eq!(late.await.unwrap_err(), "not done within 10 s");
        }
        let new = for_routes("new", None);
        let refused = reads.within(&new, READ_LIMIT, async {}).await;
        assert_eq!(
            refused.unwrap_err(),
            "64 earlier reads of tenants' files for their routes have not ended"
        );
        for other in [of_tenant("new"), of_tenant("t0"), takeover_keys_of("t0")] {
            assert_eq!(reads.within(&other, READ_LIMIT, async { 1 }).await, Ok(1));
        }
    }

    /// A read on a thread of its own that gave its result, or that panicked, counts no more
    /// from then on, however long its thread takes to go: reads made one after another are
    /// never refused for each other.
    #[test]
    fn reads_that_ended_refuse_none_after_them() {
        let reads = ReloadReads::default();
        let what = named_keys_of("a");
        let day = Duration::from_secs(86_400);
        let stop = Arc::new(AtomicBool::new(false));
        let busy = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let load: Vec<_> = (0..busy)
            .map(|_| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                })
            })
            .collect();
        let began = std::time::Instant::now();
        let mut refused = Vec::new();
        for i in 0..20_000_u32 {
            // One in a hundred fails: each writes its panic to the output of the test.
            let read = if i % 100 == 0 {
                let fails = || -> u32 { panic!("a read that fails") };
                let stopped = reads.within_blocking(&what, day, fails);
                (stopped == Err("the read was stopped".into())).then_some(())
            } else {
                (reads.within_blocking(&what, day, move || i) == Ok(i)).then_some(())
            };
            if read.is_none() || reads.unended(&what) > 0 {
                refused.push(i);
            }
        }
        stop.store(true, Ordering::Relaxed);
        for thread in load {
            thread.join().unwrap();
        }
        assert!(refused.is_empty(), "{} counted on", refused.len());
        assert!(began.elapsed() < Duration::from_secs(120), "{began:?}");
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
