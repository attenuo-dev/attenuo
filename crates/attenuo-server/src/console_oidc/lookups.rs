//! How many look-ups of a console session run at a time.
//!
//! The store calls that look up the session of a request's cookie take turns: some run at a time
//! ([`at_once`]), some wait in the order they came ([`WAITING`], each for [`WAIT`] at most), and
//! one more is refused. One that waits takes no thread and no connection of the database.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::{Config, StoreBackend};

/// Most look-ups that run at a time.
pub(crate) const AT_ONCE: usize = 16;

/// Most look-ups that wait for a turn.
pub(crate) const WAITING: usize = 512;

/// How long a look-up waits for its turn.
pub(crate) const WAIT: Duration = Duration::from_secs(5);

/// How many look-ups run at a time with the store of `config`: [`AT_ONCE`], and on Postgres at
/// most a quarter of `[store] pool_size`, at least one.
pub(crate) fn at_once(config: &Config) -> usize {
    match config.store.backend {
        StoreBackend::Sqlite => AT_ONCE,
        StoreBackend::Postgres => (config.store.pool_size / 4).clamp(1, AT_ONCE),
    }
}

/// No turn: too many look-ups wait already, or this one waited [`WAIT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoTurn;

/// The turn of one look-up. It goes with the store call, not with the request: it is given back
/// when the call has ended, also when the client has gone by then.
#[derive(Debug)]
pub(crate) struct Turn(#[allow(dead_code)] OwnedSemaphorePermit);

/// The turns of the console's look-ups.
#[derive(Debug, Clone)]
pub(crate) struct Lookups {
    turns: Arc<Semaphore>,
    room: Arc<Semaphore>,
}

impl Lookups {
    /// Turns for `at_once` look-ups at a time, at least one.
    pub(crate) fn new(at_once: usize) -> Self {
        Self {
            turns: Arc::new(Semaphore::new(at_once.max(1))),
            room: Arc::new(Semaphore::new(WAITING)),
        }
    }

    /// A turn, after those who came before.
    ///
    /// # Errors
    ///
    /// [`NoTurn`], at once when [`WAITING`] others wait, or after [`WAIT`].
    pub(crate) async fn turn(&self) -> Result<Turn, NoTurn> {
        // A free turn is one nobody waits for: the semaphore hands a returned one to the first
        // in the line.
        if let Ok(free) = Arc::clone(&self.turns).try_acquire_owned() {
            return Ok(Turn(free));
        }
        let _room = self.room.try_acquire().map_err(|_| NoTurn)?;
        match tokio::time::timeout(WAIT, Arc::clone(&self.turns).acquire_owned()).await {
            Ok(Ok(turn)) => Ok(Turn(turn)),
            Ok(Err(_)) | Err(_) => Err(NoTurn),
        }
    }

    /// Tests: every turn that is free now, and with `room` every place in the line too.
    #[cfg(test)]
    pub(crate) fn take_all(&self, room: bool) -> Vec<OwnedSemaphorePermit> {
        let mut taken = Vec::new();
        for (of, take) in [(&self.turns, true), (&self.room, room)] {
            while let Some(one) = take.then(|| of.clone().try_acquire_owned().ok()).flatten() {
                taken.push(one);
            }
        }
        taken
    }

    /// Tests: how many turns are free, and how many more look-ups may wait.
    #[cfg(test)]
    pub(crate) fn free(&self) -> (usize, usize) {
        (
            self.turns.available_permits(),
            self.room.available_permits(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// `n` look-ups that have turns or wait, each started after the one before has asked.
    async fn ask(l: &Lookups, n: usize) -> Vec<tokio::task::JoinHandle<Result<Turn, NoTurn>>> {
        let mut asked = Vec::new();
        for _ in 0..n {
            let l = l.clone();
            asked.push(tokio::spawn(async move { l.turn().await }));
            tokio::task::yield_now().await;
        }
        asked
    }

    /// The numbers of the HTTP API page and the console guide.
    #[test]
    fn the_documented_bounds() {
        assert_eq!((AT_ONCE, WAITING, WAIT.as_secs()), (16, 512, 5));
    }

    #[tokio::test(start_paused = true)]
    async fn so_many_run_so_many_wait_and_one_more_is_refused_at_once() {
        let l = Lookups::new(AT_ONCE);
        let mut running = Vec::new();
        for _ in 0..AT_ONCE {
            running.push(l.turn().await.unwrap());
        }
        assert_eq!(l.free(), (0, WAITING));
        let waiting = ask(&l, WAITING).await;
        assert_eq!(l.free(), (0, 0));
        let started = tokio::time::Instant::now();
        assert_eq!(l.turn().await.unwrap_err(), NoTurn);
        assert_eq!(started.elapsed(), Duration::ZERO, "it does not wait");

        // Those that wait give up after their time, and leave their places.
        for w in waiting {
            assert_eq!(w.await.unwrap().unwrap_err(), NoTurn);
        }
        assert_eq!(started.elapsed(), WAIT);
        assert_eq!(l.free(), (0, WAITING));
        drop(running);
        assert_eq!(l.free(), (AT_ONCE, WAITING));
        l.turn().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn turns_go_in_the_order_of_asking() {
        let l = Lookups::new(1);
        let first = l.turn().await.unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for i in 0..5 {
            let (l, order) = (l.clone(), order.clone());
            tasks.push(tokio::spawn(async move {
                let turn = l.turn().await.unwrap();
                order.lock().unwrap().push(i);
                tokio::time::sleep(Duration::from_millis(10)).await;
                drop(turn);
            }));
            tokio::task::yield_now().await;
        }
        drop(first);
        // One that asks now does not pass those in the line.
        let late = l.turn().await.unwrap();
        assert_eq!(*order.lock().unwrap(), [0, 1, 2, 3, 4]);
        drop(late);
        for t in tasks {
            t.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_leaves_the_line_takes_nothing() {
        let l = Lookups::new(1);
        let held = l.turn().await.unwrap();
        for w in ask(&l, 3).await {
            w.abort();
            assert!(w.await.unwrap_err().is_cancelled());
        }
        assert_eq!(l.free(), (0, WAITING));
        drop(held);
        assert_eq!(l.free(), (1, WAITING));
    }

    #[test]
    fn the_turns_follow_the_pool_on_postgres() {
        let mut c = Config::default();
        assert_eq!(at_once(&c), 16, "SQLite");
        c.store.pool_size = 4;
        assert_eq!(at_once(&c), 16, "SQLite has no pool");
        c.store.backend = StoreBackend::Postgres;
        for (pool, turns) in [
            (1, 1),
            (3, 1),
            (4, 1),
            (7, 1),
            (8, 2),
            (16, 4),
            (64, 16),
            (100, 16),
        ] {
            c.store.pool_size = pool;
            assert_eq!(at_once(&c), turns, "a pool of {pool}");
        }
        assert_eq!(Lookups::new(0).free().0, 1, "never none");
    }
}
