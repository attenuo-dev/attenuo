//! How many look-ups of a console session run at a time, and whose is next.
//!
//! The store calls that look up the session of a request's cookie take turns: some run at a time
//! ([`at_once`]), some wait ([`WAITING`], each for [`WAIT`] at most). They stand in a [`Lane`], as
//! the sign-in callbacks do, with the account as the key: the turns go to the waiting accounts one
//! after the other, one account has at most a quarter of them at a time, at least one ([`share`]), and when the
//! line is full, the newest of the account with the most waiting is refused. The account is the tag
//! in the signed cookie, so no look-up waits without one. The lane has no rate.
//!
//! One that waits takes no thread and no connection of the database. The turn of a look-up goes
//! with the store call and not with the request, so a client that reads its answer slowly keeps
//! none.
//!
//! The console's requests to a tenant's admin routes wait in lines of the same kind, one for each
//! tenant, in front of its admin share ([`AccountTurns::at_admin_share`]). There the turn goes
//! with the request, as the place in the share does.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::config::{Config, StoreBackend};
use crate::oidc_client::places::{Group, Lane, LaneLimits, Place};

/// Most look-ups that run at a time.
pub(crate) const AT_ONCE: usize = 16;

/// Most look-ups that wait for a turn.
pub(crate) const WAITING: usize = 512;

/// How long a look-up waits for its turn.
pub(crate) const WAIT: Duration = Duration::from_secs(5);

/// The log names an account when one more of its look-ups comes while as many wait.
pub(crate) const MANY_WAITING: usize = 32;

/// Most accounts that the log names in [`LOG_WINDOW`].
pub(crate) const NAMED: usize = 10;

/// How long a line on an account stands.
const LOG_WINDOW: Duration = Duration::from_secs(60);

/// Most accounts that are counted among those not named.
const COUNTED: usize = 4096;

/// How many look-ups run at a time with the store of `config`: [`AT_ONCE`], and on Postgres at
/// most a quarter of `[store] pool_size`, at least one.
pub(crate) fn at_once(config: &Config) -> usize {
    match config.store.backend {
        StoreBackend::Sqlite => AT_ONCE,
        StoreBackend::Postgres => (config.store.pool_size / 4).clamp(1, AT_ONCE),
    }
}

/// How many of `at_once` turns one account has at a time: a quarter, at least one.
pub(crate) fn share(at_once: usize) -> usize {
    (at_once / 4).max(1)
}

/// Who a look-up is of, as the signed cookie says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Asks {
    /// The tag of the account.
    pub(crate) account: [u8; 16],
    /// Whether it waits with the accounts whose roles are all from tenants' files. They take
    /// turns with the others, and in a full line they give way while they have more than half.
    pub(crate) of_tenants: bool,
}

/// No turn: the line was full and this account had the most in it, or this one waited [`WAIT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoTurn;

/// One turn, given back when dropped. That of a look-up goes with the store call, not with the
/// request: it comes back when the call has ended, also when the client has gone by then.
#[derive(Debug)]
pub(crate) struct Turn(#[allow(dead_code)] Place);

/// Turns by account: those of the console's look-ups, or those at a tenant's admin share.
#[derive(Clone)]
pub(crate) struct AccountTurns {
    lane: Arc<Lane>,
    places: usize,
    log: Arc<Busy>,
}

impl AccountTurns {
    /// Turns for `at_once` look-ups at a time, at least one.
    pub(crate) fn new(at_once: usize) -> Self {
        let places = at_once.max(1);
        Self::with(places, share(places), Arc::default())
    }

    /// Turns for the requests of console sessions at a tenant's admin share of `places`, with
    /// the log of these. An account has a quarter of them at a time, at least two: an audit
    /// verify can run for long, and leaves the account another for its pages.
    pub(crate) fn at_admin_share(&self, places: usize) -> Self {
        Self::with(places, (places / 4).max(2), self.log.clone())
    }

    fn with(places: usize, per_key: usize, log: Arc<Busy>) -> Self {
        let limits = LaneLimits {
            places,
            per_second: None,
            burst: 0,
            room: WAITING,
            wait: WAIT,
            per_key,
            tenants: places,
        };
        Self {
            lane: Lane::new(limits, None),
            places,
            log,
        }
    }

    /// How many turns there are at a time.
    pub(crate) fn places(&self) -> usize {
        self.places
    }

    /// A turn for a look-up of `asks`, when it is its account's and its own.
    ///
    /// # Errors
    ///
    /// [`NoTurn`], at once for the one that gives way in a full line, or after [`WAIT`].
    pub(crate) async fn turn(&self, asks: Asks) -> Result<Turn, NoTurn> {
        let group = if asks.of_tenants {
            Group::Tenants
        } else {
            Group::Main
        };
        let account = hex::encode(asks.account);
        if self.lane.waiting(&account) >= MANY_WAITING {
            self.log.busy(asks.account, &account);
        }
        match self.lane.place(group, &account).await {
            Ok(place) => Ok(Turn(place)),
            Err(_) => Err(NoTurn),
        }
    }

    /// Tests: every turn that is free now, and with `room` every place in the line too.
    #[cfg(test)]
    pub(crate) fn take_all(&self, room: bool) -> crate::oidc_client::places::HeldPlaces {
        self.lane.hold(room)
    }

    /// Tests: how many look-ups wait with the tenants' accounts, and how many with the others.
    #[cfg(test)]
    pub(crate) fn waiting_by_group(&self) -> (usize, usize) {
        self.lane.waiting_by_group()
    }

    /// Tests: how many turns are free, and how many more look-ups may wait.
    #[cfg(test)]
    pub(crate) fn free(&self) -> (usize, usize) {
        self.lane.free()
    }
}

/// The log lines on accounts with many look-ups that wait: in a window of [`LOG_WINDOW`] one for
/// an account, and for [`NAMED`] accounts at most. The others are counted.
#[derive(Default)]
struct Busy(Mutex<Window>);

#[derive(Default)]
struct Window {
    began: Option<Instant>,
    /// The accounts that have a line.
    named: HashSet<[u8; 16]>,
    /// Those that have none.
    others: HashSet<[u8; 16]>,
    /// How many had none in a window before, until a line says it.
    before: usize,
}

/// What the log gets.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    /// The account, and how many were not named in the window before.
    Account { not_named: usize },
    /// As many accounts are named as may be, and there is another.
    More,
}

impl Busy {
    fn busy(&self, account: [u8; 16], shown: &str) {
        match self.line(account, Instant::now()) {
            Some(Line::Account { not_named }) => tracing::warn!(
                session_account = shown,
                more_than = MANY_WAITING,
                accounts_not_named_before = not_named,
                "many requests of one console account are waiting for a turn; the line \
                 \"console sign-in\" with this session_account says whose it is"
            ),
            Some(Line::More) => tracing::warn!(
                named = NAMED,
                "requests of more console accounts are waiting for a turn than the log names \
                 in a minute; the next line on an account says how many were not named"
            ),
            None => {}
        }
    }

    fn line(&self, account: [u8; 16], now: Instant) -> Option<Line> {
        let mut w = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let over = |began| now.saturating_duration_since(began) >= LOG_WINDOW;
        if w.began.is_none_or(over) {
            *w = Window {
                began: Some(now),
                before: w.before.max(w.others.len()),
                ..Window::default()
            };
        }
        if w.named.contains(&account) {
            return None;
        }
        if w.named.len() < NAMED {
            w.named.insert(account);
            let not_named = std::mem::take(&mut w.before);
            return Some(Line::Account { not_named });
        }
        let first = w.others.is_empty();
        if w.others.len() < COUNTED {
            w.others.insert(account);
        }
        first.then_some(Line::More)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::task::JoinHandle;

    /// A look-up of the account `n`; those from 100 on have all their roles from tenants.
    fn of(n: u8) -> Asks {
        Asks {
            account: [n; 16],
            of_tenants: n >= 100,
        }
    }

    type Asked = JoinHandle<Result<Turn, NoTurn>>;

    /// `n` look-ups of `asks` that have turns or wait, each started after the one before has
    /// asked.
    async fn ask(l: &AccountTurns, asks: Asks, n: usize) -> Vec<Asked> {
        let mut asked = Vec::new();
        for _ in 0..n {
            let l = l.clone();
            asked.push(tokio::spawn(async move { l.turn(asks).await }));
            settle().await;
        }
        asked
    }

    async fn settle() {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    /// How many have been answered with a turn, and with none.
    fn answered(asked: &mut Vec<Asked>) -> (Vec<Turn>, usize) {
        use futures_util::FutureExt;
        let (mut turns, mut refused) = (Vec::new(), 0);
        asked.retain_mut(|a| match a.now_or_never() {
            Some(Ok(Ok(turn))) => {
                turns.push(turn);
                false
            }
            Some(r) => {
                assert_eq!(r.unwrap().unwrap_err(), NoTurn);
                refused += 1;
                false
            }
            None => true,
        });
        (turns, refused)
    }

    /// The numbers of the HTTP API page and the console guide.
    #[test]
    fn the_documented_bounds() {
        assert_eq!((AT_ONCE, WAITING, WAIT.as_secs()), (16, 512, 5));
        assert_eq!((MANY_WAITING, NAMED, LOG_WINDOW.as_secs()), (32, 10, 60));
        let shares = [1, 2, 4, 7, 8, 16].map(share);
        assert_eq!(shares, [1, 1, 1, 1, 2, 4]);
    }

    /// At an admin share of 4, 8 and 16 places an account has 2, 2 and 4 at a time.
    #[tokio::test(start_paused = true)]
    async fn an_account_has_a_quarter_of_an_admin_share_and_at_least_two() {
        for (places, its) in [(4, 2), (8, 2), (16, 4)] {
            let look_ups = AccountTurns::new(1);
            let l = look_ups.at_admin_share(places);
            // One log, so its bounds hold for all lines together.
            assert!(Arc::ptr_eq(&look_ups.log, &l.log));
            let mut asked = ask(&l, of(1), places + 1).await;
            let (turns, _) = answered(&mut asked);
            let free = (l.places(), l.free().0);
            assert_eq!((turns.len(), free), (its, (places, places - its)));
        }
    }

    /// One account has a quarter of the turns at a time. Its others wait, they are not refused,
    /// and another account finds the turns that are left.
    #[tokio::test(start_paused = true)]
    async fn an_account_has_a_quarter_of_the_turns_and_its_others_wait() {
        let l = AccountTurns::new(AT_ONCE);
        let mut page = ask(&l, of(1), 12).await;
        let (first, refused) = answered(&mut page);
        assert_eq!((first.len(), refused), (4, 0));
        assert_eq!(l.free(), (12, WAITING - 8));
        for n in 2..5 {
            l.turn(of(n)).await.unwrap();
        }
        drop(first);
        settle().await;
        let (next, refused) = answered(&mut page);
        assert_eq!((next.len(), refused), (4, 0));
        drop(next);
        settle().await;
        assert_eq!(answered(&mut page).0.len(), 4);
        assert_eq!(l.free(), (AT_ONCE, WAITING));
    }

    /// The turns go to the accounts one after the other, and those of tenants and the others
    /// take turns: what one account sends holds another back by one turn.
    #[tokio::test(start_paused = true)]
    async fn the_accounts_take_turns() {
        let l = AccountTurns::new(1);
        let mut held = vec![l.turn(of(9)).await.unwrap()];
        let mut waiting = Vec::new();
        for n in [1, 1, 1, 100, 100, 101, 2] {
            waiting.push((n, ask(&l, of(n), 1).await));
        }
        let mut order = Vec::new();
        while !waiting.is_empty() {
            held.clear();
            settle().await;
            waiting.retain_mut(|(n, asked)| {
                let (turns, _) = answered(asked);
                if !turns.is_empty() {
                    order.push(*n);
                }
                held.extend(turns);
                !asked.is_empty()
            });
            assert_eq!(held.len(), 1);
        }
        assert_eq!(order, [100, 1, 101, 2, 100, 1, 1]);
    }

    /// Accounts of tenants may have every turn while nobody else waits.
    #[tokio::test(start_paused = true)]
    async fn accounts_of_tenants_may_have_every_turn() {
        let l = AccountTurns::new(AT_ONCE);
        let mut asked = Vec::new();
        for n in 100..104 {
            asked.extend(ask(&l, of(n), 4).await);
        }
        let (turns, _) = answered(&mut asked);
        assert_eq!((turns.len(), l.free().0), (AT_ONCE, 0));
    }

    /// In a full line the newest of the account with the most gives way, at once; another
    /// account's look-up waits and has its turn. Accounts of tenants give way before the others
    /// while they have more than half of the line, however many they are.
    #[tokio::test(start_paused = true)]
    async fn in_a_full_line_the_account_with_the_most_gives_way() {
        let l = AccountTurns::new(AT_ONCE);
        let mut flood = ask(&l, of(1), 4 + WAITING).await;
        let (turns, refused) = answered(&mut flood);
        assert_eq!((turns.len(), refused, l.free().1), (4, 0, 0));
        // Its own next one is the newest.
        assert_eq!(l.turn(of(1)).await.unwrap_err(), NoTurn);
        // Another's has a free turn at once, and the full line keeps nobody out.
        let all = l.take_all(false);
        let mut other = ask(&l, of(2), 1).await;
        assert_eq!(answered(&mut flood).1, 1);
        assert_eq!(answered(&mut other).1, 0);
        drop(all);
        settle().await;
        assert_eq!(answered(&mut other).0.len(), 1);
        drop((turns, flood));

        // 86 accounts of tenants with 6 each fill the line; the platform's 7 stay.
        let l = AccountTurns::new(4);
        let all = l.take_all(false);
        let mut platform = ask(&l, of(1), 7).await;
        let mut tenants = Vec::new();
        for n in 100..186 {
            tenants.extend(ask(&l, of(n), 6).await);
        }
        assert_eq!(answered(&mut tenants).1, 86 * 6 + 7 - WAITING);
        assert_eq!(answered(&mut platform).1, 0);
        drop(all);
    }

    /// One that waits gives up after its time and leaves the line; so does one whose client
    /// went away. Neither keeps a turn.
    #[tokio::test(start_paused = true)]
    async fn one_that_leaves_the_line_takes_nothing() {
        let l = AccountTurns::new(1);
        let held = l.turn(of(1)).await.unwrap();
        for w in ask(&l, of(2), 3).await {
            w.abort();
            assert!(w.await.unwrap_err().is_cancelled());
        }
        assert_eq!(l.free(), (0, WAITING));
        let started = tokio::time::Instant::now();
        let mut waiting = ask(&l, of(1), 2).await;
        waiting.extend(ask(&l, of(3), 2).await);
        for w in waiting {
            assert_eq!(w.await.unwrap().unwrap_err(), NoTurn);
        }
        assert_eq!(started.elapsed(), WAIT);
        assert_eq!(l.free(), (0, WAITING));
        drop(held);
        assert_eq!(l.free(), (1, WAITING));
        // A turn handed to one that is gone at that moment comes back too.
        for _ in 0..2_000 {
            let held = l.turn(of(1)).await.unwrap();
            let gone = ask(&l, of(2), 1).await.remove(0);
            drop(held);
            gone.abort();
            let _ = gone.await;
        }
        assert_eq!(l.free(), (1, WAITING));
    }

    /// The lane has no rate: however many look-ups come, a free turn is given at once.
    #[tokio::test(start_paused = true)]
    async fn the_turns_have_no_rate() {
        let l = AccountTurns::new(1);
        let started = tokio::time::Instant::now();
        for n in 0..5_000u32 {
            l.turn(of((n % 200) as u8)).await.unwrap();
        }
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// One line on an account in a minute and ten accounts at most; the others are counted, and
    /// the next line says how many they were.
    #[test]
    fn the_log_names_ten_accounts_in_a_minute() {
        let busy = Busy::default();
        let t0 = Instant::now();
        let line = |n: u8, s: u64| busy.line([n; 16], t0 + Duration::from_secs(s));
        let named = |not_named| Some(Line::Account { not_named });
        for n in 0..10 {
            assert_eq!(line(n, u64::from(n)), named(0));
            assert_eq!(line(n, 20), None);
        }
        assert_eq!(line(10, 21), Some(Line::More));
        for n in 10..25 {
            assert_eq!(line(n, 59), None);
        }
        assert_eq!(line(3, 59), None);
        // The next minute: one that was not named is, with the number of them.
        assert_eq!(line(12, 60), named(15));
        assert_eq!(line(3, 61), named(0));
        assert_eq!(line(3, 119), None);
        assert_eq!(line(3, 120), named(0));
    }

    /// The log names the account when more than 32 of its look-ups wait, and not for a page
    /// that sends a few at once.
    #[tokio::test(start_paused = true)]
    async fn an_account_with_many_waiting_is_named() {
        let l = AccountTurns::new(4);
        let named = || l.log.0.lock().unwrap().named.clone();
        let _held = ask(&l, of(1), 1 + MANY_WAITING).await;
        assert!(named().is_empty());
        let _one_more = ask(&l, of(1), 1).await;
        assert_eq!(named(), HashSet::from([[1; 16]]));
        // An account with cookies of both kinds has two places in the round and one count.
        let l = AccountTurns::new(4);
        let of_both = |of_tenants| Asks {
            of_tenants,
            ..of(2)
        };
        let _held = ask(&l, of_both(false), 1 + MANY_WAITING / 2).await;
        let _held = ask(&l, of_both(true), MANY_WAITING / 2).await;
        assert!(l.log.0.lock().unwrap().named.is_empty());
        let _one_more = ask(&l, of_both(true), 1).await;
        assert_eq!(l.log.0.lock().unwrap().named.len(), 1);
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
        assert_eq!(AccountTurns::new(0).free().0, 1, "never none");
    }
}
