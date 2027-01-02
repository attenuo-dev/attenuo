//! Tests of [`super`], against a [`Fetch`] that names each token after the key it was asked for.
//! Time is tokio's paused time, which [`TestClock`] follows.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::SystemTime;

use async_trait::async_trait;
use attenuo_core::{AgentId, Capability, DelegationChain};
use attenuo_proxy::UserCredentialSource;
use futures_util::future::{join_all, BoxFuture};
use futures_util::FutureExt;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{advance, sleep, Instant};
use zeroize::Zeroizing;

use super::*;
use crate::user_exchange::settings::Settings;

const IDP: &str = "https://idp.test";

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

// --- keys ---------------------------------------------------------------------------------

/// Knows a user by the `sub`. Only for making keys.
struct BySubject;

#[async_trait]
impl UserCredentialSource for BySubject {
    fn record_value(&self) -> &'static str {
        "test"
    }
    fn user_key<'c>(&self, _: &str, chain: &'c DelegationChain) -> Option<&'c str> {
        Some(&chain.originating_user.subject)
    }
    async fn credential(&self, _: &CredentialKey) -> Result<Obtained, UserCredentialError> {
        Err(UserCredentialError::BrokerUnusable)
    }
    fn newest(&self, _: &CredentialKey) -> Option<UserCredential> {
        None
    }
    fn to_search_for(&self, _: &CredentialUser) -> SearchList {
        SearchList::default()
    }
    fn refused(&self, _: &UserCredential) -> Option<attenuo_proxy::SignIn> {
        None
    }
}

pub(in crate::user_exchange) fn full_key(
    upstream: &str,
    url: &str,
    issuer: &str,
    user: &str,
    agents: &[&str],
) -> CredentialKey {
    let caps = [Capability::new("*", "*")];
    let mut chain = attenuo_proxy::testing::test_chain(user, "planner", caps);
    chain.originating_user.issuer = issuer.to_owned();
    let hop = chain.hops.remove(0);
    chain.hops.extend(agents.iter().map(|agent| {
        let mut hop = hop.clone();
        hop.agent = AgentId::new(*agent);
        hop
    }));
    CredentialKey::of(&BySubject, upstream, url, &chain).unwrap()
}

/// `user` of [`IDP`] with one agent. The upstreams `jira` and `wiki` have the broker `corp`,
/// `crm` has `second` ([`sections`]).
fn key(upstream: &str, user: &str, agent: &str) -> CredentialKey {
    let url = format!("https://{upstream}.test/mcp");
    full_key(upstream, &url, IDP, user, &[agent])
}

fn alice() -> CredentialKey {
    key("jira", "alice", "planner")
}

fn bob() -> CredentialKey {
    key("jira", "bob", "planner")
}

// --- the fake broker ----------------------------------------------------------------------

/// The text of the `n`th token for `key`. It names every part of the key, and none is part of
/// another.
fn text(key: &CredentialKey, n: u64) -> String {
    let user = key.user();
    let agents: Vec<_> = key.agents().iter().map(|a| a.to_string()).collect();
    let parts = [
        user.upstream(),
        user.url(),
        user.issuer(),
        user.user_key(),
        &agents.join("~"),
        &n.to_string(),
    ];
    // A token has no `:`, and no part here has a `_` or a `+`.
    format!("token+{}+", parts.join("+").replace(':', "_"))
}

fn token(key: &CredentialKey, n: u64, expires_in: Option<u64>) -> Result<Fetched, FetchError> {
    Ok(Fetched {
        token: Zeroizing::new(text(key, n)),
        expires_in: expires_in.map(secs),
    })
}

fn statement_for(key: &CredentialKey) -> String {
    format!("statement for {}", text(key, 0))
}

type Behaviour = Box<
    dyn Fn(CredentialKey, u64) -> BoxFuture<'static, Result<Fetched, FetchError>> + Send + Sync,
>;

struct Fake {
    behaviour: Behaviour,
    /// A statement waits for a permit while there is one of these, and this says how many wait.
    signer: Mutex<Option<Arc<Semaphore>>>,
    signing: AtomicUsize,
    /// Every key asked for, in order, and how often each was.
    asked: Mutex<(Vec<CredentialKey>, HashMap<CredentialKey, usize>)>,
    now: AtomicUsize,
    most: AtomicUsize,
}

/// The sections of a configuration with the upstreams of [`key`]: `corp` has a
/// `max_cache_seconds` of 300, `second` one of 3600.
fn sections() -> serde_json::Value {
    let broker = |name: &str, longest: u64| {
        serde_json::json!({
            "name": name, "token_url": format!("https://sso.test/{name}"), "grant": "jwt_bearer",
            "assertion_audience": format!("https://sso.test/{name}"), "idp": IDP, "client_id": "c",
            "client_auth": "client_secret_basic", "client_secret_path": "secret",
            "max_cache_seconds": longest,
        })
    };
    let upstream = |name: &str, broker: &str| {
        serde_json::json!({
            "name": name, "url": format!("https://{name}.test/mcp"),
            "credential": {
                "kind": "user_exchange", "broker": broker, "scope": format!("{name}.read"),
            },
        })
    };
    serde_json::json!({
        "upstreams": [upstream("jira", "corp"), upstream("wiki", "corp"), upstream("crm", "second")],
        "brokers": [broker("corp", 300), broker("second", 3600)],
        "idps": [{ "issuer": IDP }],
    })
}

/// The settings of `sections`, with `secret` as the digest of the client secret.
fn settings_of(sections: serde_json::Value, secret: &str) -> Arc<Settings> {
    let [upstreams, brokers, idps] =
        ["upstreams", "brokers", "idps"].map(|name| sections[name].clone());
    let settings = Settings::of(
        &serde_json::from_value::<Vec<_>>(upstreams).unwrap(),
        &serde_json::from_value::<Vec<_>>(brokers).unwrap(),
        &serde_json::from_value::<Vec<_>>(idps).unwrap(),
        |_| {
            Some(crate::tenancy::digests::ContentSha256::of(
                secret.as_bytes(),
            ))
        },
    );
    Arc::new(settings.unwrap())
}

/// One build's: the settings it was made with, and the broker.
#[derive(Clone)]
struct FakeFetch(Arc<Fake>, Arc<Settings>);

impl FakeFetch {
    fn new(fake: &Arc<Fake>) -> Self {
        Self(fake.clone(), settings_of(sections(), "one"))
    }

    /// The memory of this build in a new [`Tokens`], with its settings in force.
    fn memory(self, outcomes: Arc<dyn CountOutcomes>, clock: Arc<dyn Clock>) -> TokenMemory<Self> {
        let tokens = Tokens::with_clock(None, clock);
        tokens.put_in_force(&self.1);
        TokenMemory::new(self, tokens, outcomes)
    }
}

#[async_trait]
impl Fetch for FakeFetch {
    /// By the name alone, so that a test can use any URL.
    fn settings(&self, key: &CredentialKey) -> Option<&Arc<RouteSettings>> {
        self.1.routes.get(key.user().upstream())
    }

    async fn statement(&self, key: &CredentialKey) -> Result<Zeroizing<String>, FetchError> {
        self.0.signing.fetch_add(1, Ordering::SeqCst);
        let signer = self.0.signer.lock().unwrap().clone();
        if let Some(signer) = signer {
            signer.acquire().await.unwrap().forget();
        }
        self.0.signing.fetch_sub(1, Ordering::SeqCst);
        Ok(Zeroizing::new(statement_for(key)))
    }

    async fn fetch(&self, key: &CredentialKey, statement: &str) -> Result<Fetched, FetchError> {
        assert_eq!(statement, statement_for(key));
        let n = {
            let mut asked = self.0.asked.lock().unwrap();
            asked.0.push(key.clone());
            let n = asked.1.entry(key.clone()).or_default();
            *n += 1;
            *n as u64
        };
        let at_once = self.0.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.most.fetch_max(at_once, Ordering::SeqCst);
        let result = (self.0.behaviour)(key.clone(), n).await;
        self.0.now.fetch_sub(1, Ordering::SeqCst);
        result
    }
}

/// Follows tokio's time.
struct TestClock(Instant);

impl Clock for TestClock {
    fn now(&self) -> ClockReading {
        let passed = self.0.elapsed();
        ClockReading {
            boot: secs(1000) + passed,
            monotonic: secs(1000) + passed,
            wall: SystemTime::UNIX_EPOCH + secs(1_800_000_000) + passed,
        }
    }
}

#[derive(Default)]
struct Counted(Mutex<Vec<(String, Outcome)>>);

impl CountOutcomes for Counted {
    fn count(&self, upstream: &str, outcome: Outcome) {
        self.0.lock().unwrap().push((upstream.to_owned(), outcome));
    }
}

impl State {
    fn nobody_has_a_place(&self) -> bool {
        self.brokers.values().all(|b| b.places_of_users.is_empty())
    }
}

struct Bed {
    memory: Arc<TokenMemory<FakeFetch>>,
    fake: Arc<Fake>,
    counted: Arc<Counted>,
}

/// Two brokers with a `max_cache_seconds` of 300 and 3600.
fn bed<Fut>(behaviour: impl Fn(CredentialKey, u64) -> Fut + Send + Sync + 'static) -> Bed
where
    Fut: std::future::Future<Output = Result<Fetched, FetchError>> + Send + 'static,
{
    let fake = Arc::new(Fake {
        behaviour: Box::new(move |key, n| behaviour(key, n).boxed()),
        signer: Mutex::default(),
        signing: AtomicUsize::new(0),
        asked: Mutex::default(),
        now: AtomicUsize::new(0),
        most: AtomicUsize::new(0),
    });
    let counted = Arc::new(Counted::default());
    let clock = Arc::new(TestClock(Instant::now()));
    let memory = Arc::new(FakeFetch::new(&fake).memory(counted.clone(), clock));
    Bed {
        memory,
        fake,
        counted,
    }
}

/// A broker that answers at once, with tokens that live an hour.
fn good() -> Bed {
    bed(|key, n| async move { token(&key, n, Some(3600)) })
}

/// A broker that always answers with `error`.
fn failing(error: FetchError) -> Bed {
    bed(move |_, _| async move { Err(error) })
}

impl Bed {
    /// Which token of `key` a call gets, by its number, and whether the call waited. It is
    /// checked to be a token of exactly `key`.
    async fn get(&self, key: &CredentialKey) -> Result<(u64, bool), UserCredentialError> {
        let (credential, waited) = self.memory.get(key).await?;
        Ok((self.number(key, &credential), waited))
    }

    fn number(&self, key: &CredentialKey, credential: &UserCredential) -> u64 {
        assert_eq!(credential.key(), key);
        (1..=self.asked(key) as u64)
            .find(|n| *credential == UserCredential::new(key, &text(key, *n), None).unwrap())
            .expect("a token that was fetched for this key")
    }

    /// A call in a task of its own.
    fn call(&self, key: &CredentialKey) -> JoinHandle<Result<UserCredential, UserCredentialError>> {
        let (memory, key) = (self.memory.clone(), key.clone());
        tokio::spawn(async move { memory.get(&key).await.map(|(c, _)| c) })
    }

    /// How often the broker was asked for `key`.
    fn asked(&self, key: &CredentialKey) -> usize {
        let asked = self.fake.asked.lock().unwrap();
        asked.1.get(key).copied().unwrap_or_default()
    }

    fn asked_in_all(&self) -> usize {
        self.fake.asked.lock().unwrap().0.len()
    }

    fn searched(&self, key: &CredentialKey, n: u64) -> bool {
        let list = self.memory.to_search_for(key.user());
        list.appears_in(format!("before {} after", text(key, n)).as_bytes())
    }

    fn counted(&self) -> Vec<Outcome> {
        self.counted
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(_, o)| *o)
            .collect()
    }

    /// The state of the broker of `jira`.
    fn corp<R>(&self, f: impl FnOnce(&mut BrokerState) -> R) -> R {
        self.state(|state| {
            let number = state.routes["jira"].numbers.broker;
            f(state.brokers.get_mut(&number).unwrap())
        })
    }

    fn state<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        self.memory.tokens().with(|state, _| f(state))
    }
}

/// Let every task run as far as it can without time passing.
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

fn wait_for(seconds: u64) -> UserCredentialError {
    UserCredentialError::Unavailable {
        retry_after_seconds: seconds,
    }
}

// --- whose token --------------------------------------------------------------------------

/// Each part of the key, changed alone, is another key with a token of its own.
#[tokio::test(start_paused = true)]
async fn every_part_of_the_key_counts() {
    let url = "https://jira.test/mcp";
    let keys = [
        full_key("jira", url, IDP, "alice", &["planner", "triage"]),
        full_key("wiki", url, IDP, "alice", &["planner", "triage"]),
        full_key(
            "jira",
            "https://jira.test/v2",
            IDP,
            "alice",
            &["planner", "triage"],
        ),
        full_key(
            "jira",
            url,
            "https://other.test",
            "alice",
            &["planner", "triage"],
        ),
        full_key("jira", url, IDP, "bob", &["planner", "triage"]),
        full_key("jira", url, IDP, "alice", &["triage", "planner"]),
        full_key("jira", url, IDP, "alice", &["planner"]),
        full_key("jira", url, IDP, "alice", &["planner", "triage", "triage"]),
        full_key("jira", url, IDP, "alice", &["planner", "other"]),
    ];
    // All at once, no call waits for the fetch of another key.
    let slow = bed(|key, n| async move {
        sleep(secs(1)).await;
        token(&key, n, Some(3600))
    });
    let together = join_all(keys.iter().map(|key| slow.get(key))).await;
    assert!(together.iter().all(|got| *got == Ok((1, true))));
    assert_eq!(slow.asked_in_all(), keys.len());
    // One after the other, none gets the token of another key.
    let bed = good();
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(bed.memory.newest(key), None);
        assert_eq!(bed.get(key).await, Ok((1, true)), "{i}");
        assert_eq!(bed.asked_in_all(), i + 1);
    }
    for key in &keys {
        assert_eq!(bed.get(key).await, Ok((1, false)));
        assert_eq!(bed.number(key, &bed.memory.newest(key).unwrap()), 1);
    }
    assert_eq!(bed.asked_in_all(), keys.len());
    // The lists to search for are by user and upstream, whatever the agents and the URL.
    for key in &keys {
        for other in &keys {
            let list = bed.memory.to_search_for(key.user());
            let found = list.appears_in(text(other, 1).as_bytes());
            let [user, theirs] =
                [key, other].map(|k| [k.user().upstream(), k.user().issuer(), k.user().user_key()]);
            assert_eq!(found, user == theirs);
        }
    }
}

/// Many users, agents and upstreams at once, with fetches that take different times and some
/// that fail, tokens that are refused and time that passes. Every call that gets a token gets one
/// of its own key, and finds it in its own list.
#[tokio::test(start_paused = true)]
async fn a_mixed_run_gives_each_call_its_own_token() {
    let bed = Arc::new(bed(|key: CredentialKey, n| async move {
        let odd = key.user().user_key().len() as u64 * 7 + n * 13;
        sleep(Duration::from_millis(odd % 40)).await;
        match n % 5 {
            4 => Err(FetchError::Busy {
                retry_after_seconds: None,
            }),
            _ => token(&key, n, Some(40 + odd % 90)),
        }
    }));
    let calls = (0..6_000_u64).map(|i| {
        let bed = bed.clone();
        async move {
            sleep(Duration::from_millis(i * 37 % 200_000)).await;
            let user = format!("user-{}", i * 31 % 17);
            let agent = format!("agent-{}", i * 5 % 3);
            let key = key(["jira", "wiki", "crm"][(i % 7 % 3) as usize], &user, &agent);
            let Ok((credential, _)) = bed.memory.get(&key).await else {
                return 0;
            };
            let n = bed.number(&key, &credential);
            assert!(bed.searched(&key, n));
            if i % 11 == 0 {
                bed.memory.refused(&credential);
            }
            1
        }
    });
    let served: usize = join_all(calls.map(tokio::spawn))
        .await
        .into_iter()
        .map(Result::unwrap)
        .sum();
    assert!(served > 4_000, "{served}");
    assert!(bed.asked_in_all() > 153, "{}", bed.asked_in_all());
}

/// The same with threads. The clock stands still and no call waits for a place, so nothing here
/// depends on how fast the machine is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn threads_do_not_mix_users_up() {
    struct Still;
    impl Clock for Still {
        fn now(&self) -> ClockReading {
            ClockReading {
                boot: secs(1),
                monotonic: secs(1),
                wall: SystemTime::UNIX_EPOCH + secs(1_800_000_000),
            }
        }
    }
    let mut bed = bed(|key, n| async move {
        tokio::task::yield_now().await;
        token(&key, n, Some(3600))
    });
    let build = FakeFetch::new(&bed.fake);
    bed.memory = Arc::new(build.memory(bed.counted.clone(), Arc::new(Still)));
    let bed = Arc::new(bed);
    // Four keys for each user, so there is a place for each.
    let calls = (0..8_u64).map(|task| {
        let bed = bed.clone();
        tokio::spawn(async move {
            for i in 0..1_000_u64 {
                let user = format!("user-{}", (i * 7 + task) % 50);
                let upstream = ["jira", "wiki"][(i / 50 % 2) as usize];
                let agent = ["planner", "triage"][(i / 100 % 2) as usize];
                let key = key(upstream, &user, agent);
                match bed.memory.get(&key).await {
                    Ok((credential, _)) => {
                        assert_eq!(bed.number(&key, &credential), 1);
                        assert!(bed.searched(&key, 1));
                        if (i + task) % 97 == 0 {
                            bed.memory.refused(&credential);
                        }
                    }
                    // Refused before, and no time passes.
                    Err(error) => assert_eq!(error, wait_for(10)),
                }
            }
        })
    });
    for call in join_all(calls).await {
        call.unwrap();
    }
    assert_eq!(bed.asked_in_all(), 200);
}

#[tokio::test(start_paused = true)]
async fn an_upstream_without_a_broker_gets_no_token() {
    let bed = good();
    let got = bed.get(&key("none", "alice", "planner")).await;
    assert_eq!(got, Err(UserCredentialError::BrokerUnusable));
    assert_eq!(bed.asked_in_all(), 0);
}

// --- how long a token is sent ---------------------------------------------------------------

/// For how many milliseconds a token is sent: from before the fetch, which takes 4 seconds.
#[tokio::test(start_paused = true)]
async fn a_token_is_sent_until_30_seconds_before_it_expires_and_not_for_longer_than_configured() {
    for (upstream, expires_in, sent_for) in [
        ("jira", Some(100), 70_000),
        ("jira", Some(330), 300_000),
        ("jira", Some(331), 300_000),
        ("jira", Some(3600), 300_000),
        ("jira", Some(80), 50_000),
        ("jira", Some(60), 30_000),
        ("jira", Some(59), 29_500),
        ("jira", Some(30), 15_000),
        ("jira", None, 60_000),
        ("crm", Some(3600), 3_570_000),
        ("crm", Some(u64::MAX), 3_600_000),
        ("crm", None, 60_000),
    ] {
        let bed = bed(move |key, n| async move {
            sleep(secs(4)).await;
            token(&key, n, expires_in)
        });
        let key = key(upstream, "alice", "planner");
        assert_eq!(bed.get(&key).await, Ok((1, true)));
        advance(Duration::from_millis(sent_for - 4_000 - 1)).await;
        assert_eq!(bed.get(&key).await, Ok((1, false)), "{expires_in:?}");
        assert!(bed.memory.newest(&key).is_some());
        advance(Duration::from_millis(1)).await;
        assert_eq!(bed.memory.newest(&key), None, "{expires_in:?}");
        assert_eq!(bed.get(&key).await, Ok((2, true)), "{expires_in:?}");
    }
}

/// One that is used up when it arrives is not sent, also not by the call that waited for it.
#[tokio::test(start_paused = true)]
async fn a_token_that_is_used_up_when_it_comes_is_not_sent() {
    for expires_in in [0, 1, 30] {
        let bed = bed(move |key, n| async move {
            sleep(secs(20)).await;
            token(&key, n, Some(expires_in))
        });
        assert_eq!(bed.get(&alice()).await, Err(wait_for(10)));
        assert_eq!(bed.memory.newest(&alice()), None);
        // It may still be valid, so it is searched for.
        assert_eq!(bed.searched(&alice(), 1), expires_in > 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_stream_ends_when_the_token_expires_or_after_an_hour() {
    let start = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    for (expires_in, seconds) in [(Some(100), 100), (Some(86_400), 86_400), (None, 3_600)] {
        let bed = bed(move |key, n| async move {
            sleep(secs(7)).await;
            token(&key, n, expires_in)
        });
        advance(secs(5)).await;
        let (credential, _) = bed.memory.get(&alice()).await.unwrap();
        let end = start + secs(5) + secs(seconds);
        assert_eq!(credential.stream_end(), Some(end), "{expires_in:?}");
    }
    let bed = bed(|key, n| async move { token(&key, n, Some(u64::MAX)) });
    let (credential, _) = bed.memory.get(&alice()).await.unwrap();
    assert!(credential.stream_end().unwrap() > start + time::Duration::days(3650));
}

// --- one fetch for a key --------------------------------------------------------------------

/// 100 calls at once make one fetch. It goes on when the call that caused it goes away.
#[tokio::test(start_paused = true)]
async fn a_hundred_calls_make_one_fetch_that_outlives_the_first() {
    let bed = bed(|key, n| async move {
        sleep(secs(3)).await;
        token(&key, n, Some(3600))
    });
    let first = bed.call(&alice());
    settle().await;
    let others: Vec<_> = (0..99).map(|_| bed.call(&alice())).collect();
    settle().await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    for other in others {
        assert_eq!(bed.number(&alice(), &other.await.unwrap().unwrap()), 1);
    }
    assert_eq!(bed.asked_in_all(), 1);
    assert_eq!(bed.counted(), [Outcome::Fetched]);

    // Also when nobody is left to wait for it.
    let only = bed.call(&bob());
    settle().await;
    only.abort();
    sleep(secs(3)).await;
    settle().await;
    assert_eq!(bed.get(&bob()).await, Ok((1, false)));
}

/// A request to the broker keeps the place of the request that caused it until it ends, also
/// when that is gone.
#[tokio::test(start_paused = true)]
async fn a_request_to_the_broker_keeps_the_place_of_the_call_that_caused_it() {
    let bed = bed(|key, n| async move {
        sleep(secs(3)).await;
        token(&key, n, Some(3600))
    });
    let place = Arc::new(());
    let user = alice();
    let call = crate::place::holding(Arc::clone(&place), bed.get(&user));
    assert!(tokio::time::timeout(secs(1), call).await.is_err());
    assert_eq!(Arc::strong_count(&place), 2);
    sleep(secs(3)).await;
    settle().await;
    assert_eq!(Arc::strong_count(&place), 1);
}

/// The caller hears whether anything was awaited: its own fetch, that of another call, or
/// nothing.
#[tokio::test(start_paused = true)]
async fn at_once_means_that_nothing_was_awaited() {
    let bed = good();
    let waited = |obtained: Result<Obtained, _>| format!("{:?}", obtained.unwrap());
    let key = alice();
    let (one, other) = tokio::join!(bed.memory.credential(&key), bed.memory.credential(&key));
    assert!(waited(one).contains("waited: true"));
    assert!(waited(other).contains("waited: true"));
    assert_eq!(bed.asked_in_all(), 1);
    let from_memory = bed.memory.credential(&key).now_or_never().unwrap();
    assert!(waited(from_memory).contains("waited: false"));
}

/// A fetch that panics lets go of its key and its places, and says nothing about the broker.
#[tokio::test(start_paused = true)]
async fn a_fetch_that_panics_leaves_nothing_locked() {
    let bed = bed(|key, n| async move {
        assert!(n > 5, "the fetch of this test panics");
        token(&key, n, Some(3600))
    });
    for n in 1..=5 {
        let calls = [bed.call(&alice()), bed.call(&alice())];
        for call in calls {
            assert_eq!(call.await.unwrap(), Err(wait_for(10)));
        }
        assert_eq!(bed.get(&alice()).await, Err(wait_for(10)));
        assert_eq!(bed.asked_in_all(), n);
        advance(secs(10)).await;
    }
    assert_eq!(bed.get(&alice()).await, Ok((6, true)));
    assert_eq!(bed.counted()[0], Outcome::Broken);
    bed.state(|s| {
        assert!(s.running.is_empty() && s.nobody_has_a_place());
    });
    assert_eq!(bed.corp(|b| b.paused_until), Duration::ZERO);
}

/// One that never ends is given up.
#[tokio::test(start_paused = true)]
async fn a_fetch_that_never_ends_is_given_up() {
    let bed = bed(|_, _| std::future::pending());
    let start = Instant::now();
    assert_eq!(bed.get(&alice()).await, Err(wait_for(10)));
    assert_eq!(start.elapsed(), FETCH_LIMIT);
    assert_eq!(bed.counted(), [Outcome::Broken]);
    bed.state(|s| assert!(s.running.is_empty() && s.nobody_has_a_place()));
}

/// One that is dropped, because its runtime ends, lets go of its key too: whether it ran or not.
#[test]
fn a_fetch_that_is_dropped_leaves_nothing_locked() {
    for polls in [1, 5] {
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap()
        };
        let first = runtime();
        let bed = first.block_on(async {
            let bed = bed(|_, _| std::future::pending());
            let key = alice();
            let mut call = Box::pin(bed.memory.get(&key));
            for _ in 0..polls {
                let polled = std::future::poll_fn(|cx| std::task::Poll::Ready(call.poll_unpin(cx)));
                assert!(polled.await.is_pending());
                if polls > 1 {
                    tokio::task::yield_now().await;
                }
            }
            drop(call);
            bed
        });
        assert_eq!(bed.asked_in_all(), usize::from(polls > 1));
        assert_eq!(bed.state(|s| s.running.len()), 1);
        drop(first);
        bed.state(|s| {
            assert!(s.running.is_empty());
            assert!(s.nobody_has_a_place());
        });
        assert_eq!(bed.counted(), [Outcome::Broken]);
        let resting = runtime().block_on(bed.get(&alice()));
        assert!(matches!(
            resting,
            Err(UserCredentialError::Unavailable { .. })
        ));
    }
}

// --- one fetch in 10 seconds ------------------------------------------------------------------

/// Whatever came of a fetch, its key rests for 10 seconds from the end of it. Another user does
/// not.
#[tokio::test(start_paused = true)]
async fn a_key_rests_for_10_seconds_after_a_failure() {
    use UserCredentialError::{BrokerUnusable, SignerUnavailable, UserRefused};
    let signer = |retry_after_seconds| SignerUnavailable {
        retry_after_seconds,
    };
    let busy = |retry_after_seconds| FetchError::Busy {
        retry_after_seconds,
    };
    for (error, rest, first, after_a_second, outcome) in [
        (
            FetchError::UserRefused,
            10,
            UserRefused,
            UserRefused,
            Outcome::UserRefused,
        ),
        (
            FetchError::Unusable,
            10,
            BrokerUnusable,
            BrokerUnusable,
            Outcome::Unusable,
        ),
        (
            FetchError::NotMade,
            10,
            BrokerUnusable,
            BrokerUnusable,
            Outcome::NoStatement,
        ),
        (busy(None), 10, wait_for(10), wait_for(9), Outcome::Busy),
        (busy(Some(3)), 10, wait_for(10), wait_for(9), Outcome::Busy),
        (
            busy(Some(25)),
            25,
            wait_for(25),
            wait_for(24),
            Outcome::Busy,
        ),
        (
            busy(Some(u64::MAX)),
            60,
            wait_for(60),
            wait_for(59),
            Outcome::Busy,
        ),
        (
            FetchError::NoConnection,
            10,
            wait_for(10),
            wait_for(9),
            Outcome::NoAnswer,
        ),
        (
            FetchError::TimedOut,
            10,
            wait_for(10),
            wait_for(9),
            Outcome::NoAnswer,
        ),
        (
            FetchError::Closed,
            10,
            wait_for(10),
            wait_for(9),
            Outcome::NoAnswer,
        ),
        (
            FetchError::SignerUnavailable {
                retry_after_seconds: 2,
            },
            10,
            signer(10),
            signer(9),
            Outcome::SignerUnavailable,
        ),
    ] {
        let bed = bed(move |_, _| async move {
            sleep(secs(8)).await;
            Err(error)
        });
        assert_eq!(bed.get(&alice()).await, Err(first.clone()), "{error:?}");
        // Another user's call is not held up, unless the broker is paused.
        if !matches!(error, FetchError::NoConnection | FetchError::TimedOut) {
            drop(bed.call(&bob()));
            settle().await;
            assert_eq!(bed.asked(&bob()), 1, "{error:?}");
        }
        advance(secs(1)).await;
        assert_eq!(bed.get(&alice()).await, Err(after_a_second), "{error:?}");
        advance(secs(rest - 1) - Duration::from_millis(1)).await;
        let last = match first.clone() {
            UserCredentialError::Unavailable { .. } => wait_for(1),
            SignerUnavailable { .. } => signer(1),
            refusal => refusal,
        };
        assert_eq!(bed.get(&alice()).await, Err(last), "{error:?}");
        assert_eq!(bed.asked(&alice()), 1, "{error:?}");
        advance(Duration::from_millis(1)).await;
        assert_eq!(bed.get(&alice()).await, Err(first), "{error:?}");
        assert_eq!(bed.asked(&alice()), 2, "{error:?}");
        let of_alice = bed.counted();
        assert_eq!(of_alice[0], outcome);
        assert_eq!(
            of_alice
                .iter()
                .filter(|o| **o == Outcome::FromMemoryRefusal)
                .count(),
            2
        );
    }
}

/// An upstream that refuses every token: one fetch in 10 seconds, and nothing to send until
/// then. The rest counts from the end of the fetch.
#[tokio::test(start_paused = true)]
async fn a_refused_token_is_dropped_and_the_next_one_is_fetched_after_the_rest() {
    let bed = bed(|key, n| async move {
        sleep(secs(2)).await;
        token(&key, n, Some(3600))
    });
    for n in 1..=3 {
        let (credential, waited) = bed.memory.get(&alice()).await.unwrap();
        assert!(waited);
        assert_eq!(bed.number(&alice(), &credential), n);
        advance(Duration::from_millis(1500)).await;
        bed.memory.refused(&credential);
        bed.memory.refused(&credential);
        assert_eq!(bed.memory.newest(&alice()), None);
        assert_eq!(bed.get(&alice()).await, Err(wait_for(9)));
        assert_eq!(bed.get(&bob()).await.unwrap().0, 1);
        assert!(bed.searched(&alice(), n));
        advance(Duration::from_millis(if n == 1 { 6_499 } else { 8_499 })).await;
        assert_eq!(bed.get(&alice()).await, Err(wait_for(1)));
        assert_eq!(bed.asked(&alice()) as u64, n);
        advance(Duration::from_millis(1)).await;
    }
    // Refused later than that, the next call fetches at once.
    let (credential, _) = bed.memory.get(&alice()).await.unwrap();
    advance(secs(10)).await;
    bed.memory.refused(&credential);
    assert_eq!(bed.get(&alice()).await, Ok((5, true)));
}

/// A late `401` for an old token, and one for the same user's token of another agent or
/// upstream, leave the token of the key in place.
#[tokio::test(start_paused = true)]
async fn a_late_refusal_leaves_the_newer_token() {
    let bed = good();
    let (old, _) = bed.memory.get(&alice()).await.unwrap();
    advance(secs(300)).await;
    let others = [
        key("wiki", "alice", "planner"),
        key("jira", "alice", "triage"),
    ];
    for other in &others {
        assert_eq!(bed.get(other).await, Ok((1, true)));
    }
    assert_eq!(bed.get(&alice()).await, Ok((2, true)));
    bed.memory.refused(&old);
    assert_eq!(bed.get(&alice()).await, Ok((2, false)));
    // One that this memory never gave out.
    let foreign = UserCredential::new(&alice(), &"x".repeat(20), None).unwrap();
    bed.memory.refused(&foreign);
    let (newer, _) = bed.memory.get(&alice()).await.unwrap();
    assert_eq!(bed.number(&alice(), &newer), 2);
    bed.memory.refused(&newer);
    assert_eq!(bed.memory.newest(&alice()), None);
    for other in &others {
        assert_eq!(bed.get(other).await, Ok((1, false)));
    }
}

/// A call that waited does not get a token whose time is over when it goes on.
#[tokio::test]
async fn a_waiting_call_does_not_get_a_token_past_its_time() {
    /// A clock that goes on by itself for so many seconds when a token came.
    struct Late(AtomicU64, u64);
    impl Clock for Late {
        fn now(&self) -> ClockReading {
            let passed = secs(self.0.load(Ordering::SeqCst));
            ClockReading {
                boot: secs(1000) + passed,
                monotonic: secs(1000) + passed,
                wall: SystemTime::UNIX_EPOCH + secs(1_800_000_000) + passed,
            }
        }
    }
    impl CountOutcomes for Late {
        fn count(&self, _: &str, outcome: Outcome) {
            assert_eq!(outcome, Outcome::Fetched);
            self.0.fetch_add(self.1, Ordering::SeqCst);
        }
    }
    // It is sent for half its life, so for 15 seconds.
    for (passed, expected) in [(14, Ok(true)), (15, Err(wait_for(1)))] {
        let bed = bed(|key, n| async move { token(&key, n, Some(30)) });
        let late = Arc::new(Late(AtomicU64::new(0), passed));
        let memory = FakeFetch::new(&bed.fake).memory(late.clone(), late);
        let got = memory.get(&alice()).await.map(|(_, waited)| waited);
        assert_eq!(got, expected, "{passed}");
    }
}

/// A call that waited does not get a token that the upstream refused to another call before the
/// first one went on.
#[tokio::test(start_paused = true)]
async fn a_waiting_call_does_not_get_a_token_refused_meanwhile() {
    /// Refuses the token as soon as the fetch is over, before the task ends.
    #[derive(Default)]
    struct RefuseAtOnce(Mutex<Option<Arc<TokenMemory<FakeFetch>>>>);
    impl CountOutcomes for RefuseAtOnce {
        fn count(&self, _: &str, outcome: Outcome) {
            let memory = self.0.lock().unwrap().clone().unwrap();
            if outcome == Outcome::Fetched {
                memory.refused(&memory.newest(&alice()).unwrap());
            }
        }
    }
    let bed = good();
    let refuse = Arc::new(RefuseAtOnce::default());
    let clock = Arc::new(TestClock(Instant::now()));
    let memory = Arc::new(FakeFetch::new(&bed.fake).memory(refuse.clone(), clock));
    *refuse.0.lock().unwrap() = Some(memory.clone());
    assert_eq!(memory.get(&alice()).await.unwrap_err(), wait_for(10));
    refuse.0.lock().unwrap().take();
}

// --- a broker that gives no answer ------------------------------------------------------------

/// Nobody asks a broker for 5 seconds after it could not be reached, or after it hung for two
/// users. Another broker goes on, and so do tokens from memory.
#[tokio::test(start_paused = true)]
async fn a_broker_without_an_answer_is_paused_for_everyone() {
    for (error, takes, users) in [
        (FetchError::NoConnection, 1, &["alice"][..]),
        (FetchError::TimedOut, 10, &["alice", "dave"]),
    ] {
        let bed = bed(move |key: CredentialKey, n| async move {
            if ["alice", "dave"].contains(&key.user().user_key()) {
                sleep(secs(takes)).await;
                return Err(error);
            }
            token(&key, n, Some(3600))
        });
        let known = key("wiki", "carol", "planner");
        assert_eq!(bed.get(&known).await, Ok((1, true)));
        for user in users {
            assert_eq!(bed.corp(|b| b.paused_until), Duration::ZERO);
            let hangs = key("jira", user, "planner");
            assert_eq!(bed.get(&hangs).await, Err(wait_for(10)));
        }
        assert_eq!(bed.get(&bob()).await, Err(wait_for(5)), "{error:?}");
        assert_eq!(bed.get(&known).await, Ok((1, false)));
        assert_eq!(bed.get(&key("crm", "bob", "planner")).await, Ok((1, true)));
        advance(Duration::from_millis(4_999)).await;
        let other_upstream = key("wiki", "bob", "triage");
        assert_eq!(bed.get(&other_upstream).await, Err(wait_for(1)));
        assert_eq!(bed.asked(&bob()) + bed.asked(&other_upstream), 0);
        advance(Duration::from_millis(1)).await;
        assert_eq!(bed.get(&bob()).await, Ok((1, true)));
        let paused = bed
            .counted()
            .iter()
            .filter(|o| **o == Outcome::BrokerPaused)
            .count();
        assert_eq!(paused, 2);
    }
}

/// The pause is on before the places are free, so the fetch that gets them next sees it.
#[tokio::test(start_paused = true)]
async fn the_pause_starts_before_the_place_is_free() {
    for error in [FetchError::NoConnection, FetchError::TimedOut] {
        let bed = failing(error);
        if error == FetchError::TimedOut {
            let carol = key("jira", "carol", "planner");
            assert_eq!(bed.get(&carol).await, Err(wait_for(10)));
        }
        let settings = bed.memory.0.fetch.settings(&alice()).unwrap();
        let numbers = bed.state(|s| s.numbers(&alice(), settings).unwrap());
        let end = bed.memory.0.ask(&alice(), settings, numbers).await;
        assert!(matches!(end, End::Failed(_)));
        assert_eq!(bed.get(&bob()).await, Err(wait_for(5)));
    }
}

/// An answer of any kind counts for the key that asked and starts no pause.
#[tokio::test(start_paused = true)]
async fn an_answer_starts_no_pause() {
    for error in [
        FetchError::UserRefused,
        FetchError::Unusable,
        FetchError::Busy {
            retry_after_seconds: Some(30),
        },
        FetchError::NotMade,
        FetchError::SignerUnavailable {
            retry_after_seconds: 30,
        },
    ] {
        let bed = bed(move |key: CredentialKey, n| async move {
            match key.user().user_key() {
                "alice" => Err(error),
                _ => token(&key, n, Some(3600)),
            }
        });
        bed.get(&alice()).await.unwrap_err();
        assert_eq!(bed.get(&bob()).await, Ok((1, true)), "{error:?}");
    }
}

/// A broker that hangs for one user is not paused, however many keys of that user time out and
/// though nobody else calls meanwhile: the next user is served at once.
#[tokio::test(start_paused = true)]
async fn a_broker_that_hangs_for_one_user_on_a_quiet_server_is_not_paused() {
    let bed = bed(|key: CredentialKey, n| async move {
        if key.user().user_key() == "alice" {
            sleep(secs(10)).await;
            return Err(FetchError::TimedOut);
        }
        token(&key, n, Some(3600))
    });
    let hangs: Vec<_> = (0..8)
        .map(|i| {
            key(
                ["jira", "wiki"][i % 2],
                "alice",
                &format!("agent-{}", i / 2),
            )
        })
        .collect();
    for round in 0..3 {
        // One after the other, and then all at once: four of them get a place.
        for hanging in &hangs {
            assert_eq!(bed.get(hanging).await, Err(wait_for(10)));
        }
        let together: Vec<_> = hangs[..4].iter().map(|key| bed.call(key)).collect();
        for call in together {
            call.await.unwrap().unwrap_err();
        }
        let next = key("jira", &format!("user-{round}"), "planner");
        assert_eq!(bed.get(&next).await, Ok((1, true)), "{round}");
        advance(secs(10)).await;
    }
    assert!(!bed.counted().contains(&Outcome::BrokerPaused));
}

/// A broker that hangs for everyone is paused after the second user, whoever that is, and from
/// then on after each time-out. One answer, and the count starts anew.
#[tokio::test(start_paused = true)]
async fn a_broker_that_hangs_for_two_users_is_paused_until_it_answers() {
    static HANGS: AtomicBool = AtomicBool::new(true);
    let bed = bed(|key, n| async move {
        if HANGS.load(Ordering::SeqCst) {
            sleep(secs(10)).await;
            return Err(FetchError::TimedOut);
        }
        token(&key, n, Some(3600))
    });
    // Each request is for a key of its own, so that none rests.
    let n = std::cell::Cell::new(0);
    let new_key = |user: &str| {
        n.set(n.get() + 1);
        key("jira", user, &format!("agent-{}", n.get()))
    };
    let time_out = async |user: &str| -> bool {
        let hanging = new_key(user);
        assert_eq!(bed.get(&hanging).await, Err(wait_for(10)));
        let paused = bed.corp(|b| b.paused_until) > bed.memory.tokens().clock.now().boot;
        advance(secs(5)).await;
        paused
    };
    for _ in 0..2 {
        HANGS.store(true, Ordering::SeqCst);
        assert!(!time_out("alice").await);
        assert!(!time_out("alice").await);
        assert!(time_out("bob").await);
        for user in ["bob", "alice", "carol"] {
            assert!(time_out(user).await);
        }
        HANGS.store(false, Ordering::SeqCst);
        assert_eq!(bed.get(&new_key("alice")).await, Ok((1, true)));
    }
}

/// A connection that fails between the time-outs of two users is no answer, so it does not end the
/// count of users.
#[tokio::test(start_paused = true)]
async fn a_failed_connection_does_not_end_the_count_of_users() {
    let bed = bed(|key: CredentialKey, _| async move {
        if key.user().user_key() == "carol" {
            return Err(FetchError::NoConnection);
        }
        sleep(secs(10)).await;
        Err(FetchError::TimedOut)
    });
    let paused = || bed.corp(|b| b.paused_until) > bed.memory.tokens().clock.now().boot;
    bed.get(&alice()).await.unwrap_err();
    assert!(!paused());
    let carol = key("jira", "carol", "planner");
    bed.get(&carol).await.unwrap_err();
    assert!(paused());
    advance(secs(5)).await;
    assert!(!paused());
    bed.get(&bob()).await.unwrap_err();
    assert!(paused());
}

/// Two requests of two users that time out do not pause a broker that answered another one after
/// they were sent.
#[tokio::test(start_paused = true)]
async fn requests_sent_before_the_last_answer_do_not_count() {
    let bed = bed(|key: CredentialKey, n| async move {
        match key.user().user_key() {
            "bob" => token(&key, n, Some(3600)),
            _ => {
                sleep(secs(10)).await;
                Err(FetchError::TimedOut)
            }
        }
    });
    let carol = key("jira", "carol", "planner");
    let hanging = [bed.call(&alice()), bed.call(&carol)];
    settle().await;
    advance(secs(1)).await;
    assert_eq!(bed.get(&bob()).await, Ok((1, true)));
    for call in hanging {
        assert_eq!(call.await.unwrap(), Err(wait_for(10)));
    }
    let next = key("wiki", "bob", "planner");
    assert_eq!(bed.get(&next).await, Ok((1, true)));
}

/// A connection that the broker closes on the requests of one user stops only the keys of that
/// user. It is no answer either: it does not start the count of users that got none anew.
#[tokio::test(start_paused = true)]
async fn a_closed_connection_counts_for_its_key_only() {
    let bed = bed(|key: CredentialKey, n| async move {
        match key.user().user_key() {
            "mallory" => Err(FetchError::Closed),
            "alice" | "carol" => {
                sleep(secs(10)).await;
                Err(FetchError::TimedOut)
            }
            _ => token(&key, n, Some(3600)),
        }
    });
    let mallorys = [
        key("jira", "mallory", "planner"),
        key("wiki", "mallory", "planner"),
    ];
    for i in 0..60 {
        for hers in &mallorys {
            bed.get(hers).await.unwrap_err();
        }
        let other = key("jira", &format!("user-{i}"), "planner");
        assert_eq!(bed.get(&other).await, Ok((1, true)), "{i}");
        advance(secs(1)).await;
    }
    // Each key was asked for once in 10 seconds.
    assert_eq!(mallorys.each_ref().map(|key| bed.asked(key)), [6, 6]);
    let served = key("wiki", "bob", "planner");
    bed.get(&alice()).await.unwrap_err();
    bed.get(&key("crm", "mallory", "planner"))
        .await
        .unwrap_err();
    bed.get(&mallorys[0]).await.unwrap_err();
    assert_eq!(bed.asked(&mallorys[0]), 7);
    assert_eq!(bed.get(&served).await, Ok((1, true)));

    bed.get(&key("wiki", "alice", "planner")).await.unwrap_err();
    advance(secs(10)).await;
    bed.get(&mallorys[0]).await.unwrap_err();
    assert_eq!(bed.asked(&mallorys[0]), 8);
    bed.get(&key("jira", "carol", "planner")).await.unwrap_err();
    let late = key("wiki", "bob", "triage");
    assert_eq!(bed.get(&late).await, Err(wait_for(5)));
}

/// A call for a key whose fetch still runs waits for it, also while the broker is paused.
#[tokio::test(start_paused = true)]
async fn a_call_joins_a_running_fetch_during_a_pause() {
    let bed = bed(|key: CredentialKey, n| async move {
        if key.user().user_key() == "bob" {
            return Err(FetchError::NoConnection);
        }
        sleep(secs(4)).await;
        token(&key, n, Some(3600))
    });
    let first = bed.call(&alice());
    settle().await;
    assert_eq!(bed.get(&bob()).await, Err(wait_for(10)));
    let triage = key("jira", "alice", "triage");
    assert_eq!(bed.get(&triage).await, Err(wait_for(5)));
    assert_eq!(bed.get(&alice()).await, Ok((1, true)));
    first.await.unwrap().unwrap();
    assert_eq!(bed.asked(&alice()), 1);
}

/// What counts between the time-outs of two users: an answer of the broker, before the second
/// request or during it, and nothing else.
#[tokio::test(start_paused = true)]
async fn a_broker_that_hangs_for_one_user_and_answers_another_is_not_paused() {
    let busy = FetchError::Busy {
        retry_after_seconds: None,
    };
    let signer = FetchError::SignerUnavailable {
        retry_after_seconds: 1,
    };
    // What the broker says to Bob, and when he asks: before Alice's request or during it. Dave's
    // timed out before both.
    for (to_bob, during, paused) in [
        (None, true, false),
        (Some(busy), true, false),
        (Some(FetchError::UserRefused), true, false),
        (Some(FetchError::Unusable), true, false),
        (None, false, false),
        (Some(busy), false, false),
        // No answer of the broker.
        (Some(signer), true, true),
        (Some(FetchError::NotMade), true, true),
        (Some(FetchError::Closed), true, true),
        (Some(FetchError::Closed), false, true),
        (Some(signer), false, true),
    ] {
        let bed = bed(move |key: CredentialKey, n| async move {
            match (key.user().user_key(), to_bob) {
                ("alice" | "dave", _) => {
                    sleep(secs(10)).await;
                    Err(FetchError::TimedOut)
                }
                ("bob", Some(error)) => Err(error),
                _ => token(&key, n, Some(3600)),
            }
        });
        bed.get(&key("jira", "dave", "planner")).await.unwrap_err();
        if !during {
            let _ = bed.get(&bob()).await;
        }
        let hanging = bed.call(&alice());
        settle().await;
        if during {
            advance(secs(1)).await;
            let _ = bed.get(&bob()).await;
        }
        // What another broker answers counts for nothing.
        assert_eq!(
            bed.get(&key("crm", "bob", "planner")).await.is_ok(),
            to_bob.is_none()
        );
        assert_eq!(hanging.await.unwrap(), Err(wait_for(10)));
        let carol = bed.get(&key("jira", "carol", "planner")).await;
        let expected = if paused {
            Err(wait_for(5))
        } else {
            Ok((1, true))
        };
        assert_eq!(carol, expected, "{to_bob:?} {during}");
    }
}

/// A fetch that waited for a place while the broker was paused is not made.
#[tokio::test(start_paused = true)]
async fn a_fetch_that_gets_its_place_during_a_pause_is_not_made() {
    let bed = bed(|_, _| async move {
        sleep(secs(4)).await;
        Err(FetchError::NoConnection)
    });
    let first: Vec<_> = (0..4)
        .map(|i| bed.call(&key("jira", "alice", &format!("agent-{i}"))))
        .collect();
    settle().await;
    let fifth = key("jira", "alice", "agent-4");
    let waiting = bed.call(&fifth);
    for call in first {
        assert_eq!(call.await.unwrap(), Err(wait_for(10)));
    }
    assert_eq!(waiting.await.unwrap(), Err(wait_for(5)));
    assert_eq!(bed.asked(&fifth), 0);
    // It was not made, so the key does not rest.
    advance(secs(5)).await;
    drop(bed.call(&fifth));
    settle().await;
    assert_eq!(bed.asked(&fifth), 1);
}

// --- places -----------------------------------------------------------------------------------

/// A broker that is asked by many: what a fetch waits for is let go by `open`.
fn gated() -> (Bed, Arc<Notify>) {
    let open = Arc::new(Notify::new());
    let gate = open.clone();
    let bed = bed(move |key, n| {
        let gate = gate.clone();
        async move {
            gate.notified().await;
            token(&key, n, Some(3600))
        }
    });
    (bed, open)
}

/// The 65th fetch of a broker waits for a place, gets `503` after 5 seconds, starts no pause and
/// leaves its key free to ask again.
#[tokio::test(start_paused = true)]
async fn a_broker_has_64_places() {
    let (bed, open) = gated();
    let user = |i: usize| key("jira", &format!("user-{i}"), "planner");
    let calls: Vec<_> = (0..64).map(|i| bed.call(&user(i))).collect();
    settle().await;
    assert_eq!(bed.asked_in_all(), 64);
    let start = Instant::now();
    let late = bed.call(&user(64));
    settle().await;
    advance(secs(2)).await;
    // A second call for that key waits with the first, and for no longer.
    let with_it = bed.call(&user(64));
    assert_eq!(late.await.unwrap(), Err(wait_for(1)));
    assert_eq!(with_it.await.unwrap(), Err(wait_for(1)));
    assert_eq!(start.elapsed(), secs(5));
    assert_eq!(bed.asked(&user(64)), 0);
    assert_eq!(bed.counted(), [Outcome::NoPlace]);
    // Another broker has places of its own.
    drop(bed.call(&key("crm", "user-64", "planner")));
    settle().await;
    assert_eq!(bed.asked_in_all(), 65);
    // The next ones get a place in the order they came.
    let late: Vec<_> = (64..70)
        .map(|i| {
            drop(bed.call(&user(i)));
            user(i)
        })
        .collect();
    settle().await;
    assert_eq!(bed.asked_in_all(), 65);
    for i in 0..late.len() {
        open.notify_one();
        settle().await;
        let asked = bed.fake.asked.lock().unwrap().0[65..].to_vec();
        assert_eq!(asked, late[..=i]);
    }
    assert_eq!(bed.fake.most.load(Ordering::SeqCst), 65);
    drop(calls);
}

/// The 5th fetch of one user waits, whatever the agent and the upstream. Other users go on, also
/// one with the same key at another provider.
#[tokio::test(start_paused = true)]
async fn a_user_has_4_places_at_a_broker() {
    let (bed, open) = gated();
    for upstream in ["jira", "wiki"] {
        for agent in ["planner", "triage"] {
            drop(bed.call(&key(upstream, "alice", agent)));
        }
    }
    settle().await;
    let fifth = key("wiki", "alice", "helper");
    let waiting = bed.call(&fifth);
    let sixth = key("jira", "alice", "helper");
    settle().await;
    drop(bed.call(&sixth));
    settle().await;
    assert_eq!(bed.asked_in_all(), 4);
    let namesake = full_key(
        "jira",
        "https://jira.test/mcp",
        "https://other.test",
        "alice",
        &["a"],
    );
    for other in [bob(), key("crm", "alice", "planner"), namesake] {
        drop(bed.call(&other));
        settle().await;
        assert_eq!(bed.asked(&other), 1);
    }
    // One that is over gives its place to the one that waited first.
    open.notify_one();
    settle().await;
    assert_eq!((bed.asked(&fifth), bed.asked(&sixth)), (1, 0));
    sleep(secs(5)).await;
    settle().await;
    assert_eq!(bed.asked(&sixth), 0);
    let no_place = bed
        .counted()
        .iter()
        .filter(|o| **o == Outcome::NoPlace)
        .count();
    assert_eq!(no_place, 1);
    // No pause and no rest came of it.
    open.notify_waiters();
    waiting.await.unwrap().unwrap();
    settle().await;
    drop(bed.call(&sixth));
    settle().await;
    assert_eq!(bed.asked(&sixth), 1);
    open.notify_waiters();
    settle().await;
    bed.state(|s| assert!(s.nobody_has_a_place()));
}

/// A fetch that waits for a place of its own user holds none of the broker's.
#[tokio::test(start_paused = true)]
async fn a_user_who_waits_takes_no_place_from_others() {
    let (bed, _open) = gated();
    for i in 0..80 {
        drop(bed.call(&key("jira", "alice", &format!("agent-{i}"))));
    }
    settle().await;
    drop(bed.call(&bob()));
    settle().await;
    assert_eq!((bed.asked(&bob()), bed.asked_in_all()), (1, 5));
}

// --- settings that change ---------------------------------------------------------------------

/// The settings of [`sections`] with `value` at the JSON pointer `at`.
fn changed(at: &str, value: serde_json::Value) -> Arc<Settings> {
    let mut all = sections();
    *all.pointer_mut(at).unwrap() = value;
    settings_of(all, "one")
}

/// Another scope for `jira`, which leaves its broker as it is.
fn other_scope() -> Arc<Settings> {
    changed("/upstreams/0/credential/scope", serde_json::json!("other"))
}

/// Another client secret for each broker.
fn other_secret() -> Arc<Settings> {
    settings_of(sections(), "two")
}

impl Bed {
    /// The next build of the tenant's state, made with `settings`: with the same broker behind
    /// it and the same [`Tokens`]. They are not in force yet.
    fn build(&self, settings: Arc<Settings>) -> Bed {
        let fetch = FakeFetch(self.fake.clone(), settings);
        let tokens = self.memory.tokens().clone();
        Bed {
            memory: Arc::new(TokenMemory::new(fetch, tokens, self.counted.clone())),
            fake: self.fake.clone(),
            counted: self.counted.clone(),
        }
    }

    fn put_in_force(&self) {
        self.memory.tokens().put_in_force(&self.memory.0.fetch.1);
    }

    /// The next build with `settings`, which are in force.
    fn next(&self, settings: Arc<Settings>) -> Bed {
        let next = self.build(settings);
        next.put_in_force();
        next
    }

    /// This build has other settings than those in force: it gets nothing and asks nobody.
    async fn is_out_of_force(&self, key: &CredentialKey) {
        let asked = self.asked_in_all();
        assert_eq!(self.get(key).await, Err(wait_for(1)));
        assert_eq!(self.counted().last(), Some(&Outcome::SettingsChanged));
        assert_eq!(self.memory.newest(key), None);
        assert_eq!(self.asked_in_all(), asked);
    }
}

/// Alice's fetches take 3 seconds, Bob is refused, and Dave's request finds no connection.
fn varied() -> Bed {
    bed(|key: CredentialKey, n| async move {
        match key.user().user_key() {
            "alice" => sleep(secs(3)).await,
            "bob" => return Err(FetchError::UserRefused),
            "dave" => return Err(FetchError::NoConnection),
            _ => {}
        }
        token(&key, n, Some(3600))
    })
}

/// A build with the same settings goes on where the last one was: with its tokens, its rests, its
/// pauses, its running fetches and its places.
#[tokio::test(start_paused = true)]
async fn the_same_settings_change_nothing() {
    let old = varied();
    let carol = key("jira", "carol", "planner");
    assert_eq!(old.get(&carol).await, Ok((1, true)));
    assert_eq!(old.get(&bob()).await, Err(UserCredentialError::UserRefused));
    let running = old.call(&alice());
    settle().await;
    old.get(&key("jira", "dave", "planner")).await.unwrap_err();

    // Read again from the files, and nothing in them is other.
    for new in [
        old.next(settings_of(sections(), "one")),
        old.next(settings_of(sections(), "one")),
    ] {
        for build in [&old, &new] {
            assert_eq!(build.get(&carol).await, Ok((1, false)));
            assert_eq!(
                build.number(&carol, &build.memory.newest(&carol).unwrap()),
                1
            );
            assert_eq!(
                build.get(&bob()).await,
                Err(UserCredentialError::UserRefused)
            );
            // Paused by the request of Dave.
            assert_eq!(
                build.get(&key("wiki", "erin", "planner")).await,
                Err(wait_for(5))
            );
        }
        assert_eq!(new.corp(|b| b.places_of_users.len()), 1);
        let joined = new.call(&alice());
        settle().await;
        assert_eq!(new.asked(&alice()), 1);
        drop(joined);
    }
    let new = old.next(settings_of(sections(), "one"));
    assert_eq!(new.get(&alice()).await, Ok((1, true)));
    running.await.unwrap().unwrap();
    assert_eq!(new.asked_in_all(), 4);
}

/// Another client secret, for one, is another broker: no token from before is sent for its
/// upstreams, nobody rests there, and it is not paused. The tokens are still searched for. The
/// other broker goes on with its own.
#[tokio::test(start_paused = true)]
async fn a_changed_broker_starts_anew_and_the_others_do_not() {
    let only_corp = || changed("/brokers/0/client_id", serde_json::json!("other"));
    for settings in [only_corp(), other_secret()] {
        let both = settings.routes["crm"] != settings_of(sections(), "one").routes["crm"];
        let old = varied();
        let carol = |upstream| key(upstream, "carol", "planner");
        for upstream in ["jira", "wiki", "crm"] {
            assert_eq!(old.get(&carol(upstream)).await, Ok((1, true)));
        }
        old.get(&bob()).await.unwrap_err();
        let bob_at_crm = key("crm", "bob", "planner");
        old.get(&bob_at_crm).await.unwrap_err();
        for upstream in ["jira", "crm"] {
            old.get(&key(upstream, "dave", "planner"))
                .await
                .unwrap_err();
        }

        let new = old.build(settings);
        // Built first, in force second: until then it gets nothing.
        new.is_out_of_force(&carol("jira")).await;
        assert_eq!(old.get(&carol("jira")).await, Ok((1, false)));
        new.put_in_force();
        old.is_out_of_force(&carol("jira")).await;
        old.is_out_of_force(&key("wiki", "new", "planner")).await;
        for upstream in ["jira", "wiki"] {
            assert_eq!(new.memory.newest(&carol(upstream)), None);
            assert_eq!(new.get(&carol(upstream)).await, Ok((2, true)));
            assert!(new.searched(&carol(upstream), 1));
            assert!(new.searched(&carol(upstream), 2));
        }
        let asked = new.asked(&bob());
        new.get(&bob()).await.unwrap_err();
        assert_eq!(new.asked(&bob()), asked + 1);

        assert_eq!(
            new.memory.newest(&carol("crm")).is_none(),
            both,
            "the other broker"
        );
        let erin = new.get(&key("crm", "erin", "planner")).await;
        assert_eq!(
            erin,
            if both {
                Ok((1, true))
            } else {
                Err(wait_for(5))
            }
        );
        new.get(&bob_at_crm).await.unwrap_err();
        assert_eq!(new.asked(&bob_at_crm), if both { 2 } else { 1 });
        assert!(new.searched(&carol("crm"), 1));
    }
}

/// Another scope is another upstream at the same broker: its own tokens and rests go. The other
/// upstream of the broker keeps them, and the broker its pause and its places.
#[tokio::test(start_paused = true)]
async fn a_changed_upstream_leaves_its_broker_as_it_is() {
    let old = varied();
    let carol = |upstream| key(upstream, "carol", "planner");
    for upstream in ["jira", "wiki"] {
        assert_eq!(old.get(&carol(upstream)).await, Ok((1, true)));
        old.get(&key(upstream, "bob", "planner")).await.unwrap_err();
    }
    let running = old.call(&alice());
    settle().await;
    let new = old.next(other_scope());
    assert_eq!(new.corp(|b| b.places_of_users.len()), 1);
    assert_eq!(new.get(&carol("wiki")).await, Ok((1, false)));
    assert_eq!(new.get(&carol("jira")).await, Ok((2, true)));
    assert!(new.searched(&carol("jira"), 1));
    for (upstream, asked) in [("wiki", 1), ("jira", 2)] {
        let bob = key(upstream, "bob", "planner");
        assert_eq!(new.get(&bob).await, Err(UserCredentialError::UserRefused));
        assert_eq!(new.asked(&bob), asked);
    }
    // The old build still serves the upstream that did not change.
    assert_eq!(old.get(&carol("wiki")).await, Ok((1, false)));
    old.is_out_of_force(&carol("jira")).await;

    // What the broker says counts for it, whoever asked.
    old.get(&key("wiki", "dave", "planner")).await.unwrap_err();
    let new = new.next(settings_of(sections(), "one"));
    assert_eq!(
        new.get(&key("jira", "erin", "planner")).await,
        Err(wait_for(5))
    );
    running.await.unwrap().unwrap_err();
    assert!(new.state(|s| s.nobody_has_a_place()));
}

/// The token of a fetch that ends after its settings went is searched for and never sent. Those
/// who waited for it get none, those with the new settings do not wait for it, and its end lets
/// go of nothing that is theirs.
#[tokio::test(start_paused = true)]
async fn a_fetch_from_before_a_change_gives_no_token_to_send() {
    for settings in [other_scope(), other_secret()] {
        let old = varied();
        let before = old.call(&alice());
        sleep(secs(2)).await;
        let new = old.next(settings);
        let after = new.call(&alice());
        settle().await;
        assert_eq!(new.asked(&alice()), 2);
        assert_eq!(before.await.unwrap(), Err(wait_for(1)));
        assert_eq!(new.counted(), [Outcome::Fetched]);
        // It is not among those that are sent, so the limits hold for it.
        new.state(|s| assert_eq!((s.known.older.len(), s.known.users_of.len()), (1, 1)));
        assert!(new.searched(&alice(), 1));
        assert_eq!(new.memory.newest(&alice()), None);
        // The new fetch still runs, and one more call joins it.
        assert_eq!(new.get(&alice()).await, Ok((2, true)));
        assert_eq!(new.number(&alice(), &after.await.unwrap().unwrap()), 2);
        assert_eq!(new.asked(&alice()), 2);
        assert!(new.searched(&alice(), 1) && new.searched(&alice(), 2));
        assert_eq!(new.get(&alice()).await, Ok((2, false)));
    }
}

/// A fetch from before says nothing about a broker with other settings, and nothing makes its
/// key rest.
#[tokio::test(start_paused = true)]
async fn a_failure_from_before_a_change_counts_for_nothing_after_it() {
    for error in [
        FetchError::NoConnection,
        FetchError::UserRefused,
        FetchError::SignerUnavailable {
            retry_after_seconds: 30,
        },
    ] {
        let old = bed(move |key, n| async move {
            if n == 1 {
                sleep(secs(1)).await;
                return Err(error);
            }
            token(&key, n, Some(3600))
        });
        let before = old.call(&alice());
        settle().await;
        let new = old.next(other_secret());
        assert_eq!(before.await.unwrap(), Err(wait_for(1)), "{error:?}");
        assert_eq!(new.corp(|b| b.paused_until), Duration::ZERO);
        assert_eq!(new.get(&alice()).await, Ok((2, true)), "{error:?}");
    }
}

/// A fetch that waits for a place when its settings go does not ask the broker.
#[tokio::test(start_paused = true)]
async fn a_fetch_that_waited_through_a_change_is_not_made() {
    for settings in [other_scope(), other_secret()] {
        let old = varied();
        let agent = |i: usize| key("jira", "alice", &format!("agent-{i}"));
        let first: Vec<_> = (0..4).map(|i| old.call(&agent(i))).collect();
        settle().await;
        let waiting = old.call(&agent(4));
        settle().await;
        let _new = old.next(settings);
        assert_eq!(waiting.await.unwrap(), Err(wait_for(1)));
        assert_eq!(old.asked(&agent(4)), 0);
        assert_eq!(old.counted().last(), Some(&Outcome::SettingsChanged));
        for call in first {
            assert_eq!(call.await.unwrap(), Err(wait_for(1)));
        }
    }
}

type Happens = Box<dyn Fn(&Bed)>;

/// What happens to `corp` while a fetch is not sent yet, and what its call is told and counted
/// as.
fn before_it_is_sent() -> Vec<(&'static str, Happens, u64, Outcome)> {
    let changed = Outcome::SettingsChanged;
    vec![
        (
            "a scope",
            Box::new(|bed| bed.memory.tokens().put_in_force(&other_scope())),
            1,
            changed,
        ),
        (
            "a secret",
            Box::new(|bed| bed.memory.tokens().put_in_force(&other_secret())),
            1,
            changed,
        ),
        (
            "closed",
            Box::new(|bed| bed.memory.tokens().close()),
            1,
            changed,
        ),
        (
            "paused",
            Box::new(|bed| {
                let now = bed.memory.tokens().clock.now().boot;
                bed.corp(|b| b.paused_until = now + secs(4));
            }),
            4,
            Outcome::BrokerPaused,
        ),
    ]
}

/// What a fetch may send is looked at right before it is sent, after its statement was signed. A
/// change, an end of the tenant or a pause that came while the signer was slow counts.
#[tokio::test(start_paused = true)]
async fn a_fetch_whose_statement_was_signed_too_late_is_not_sent() {
    for (what, happens, left, outcome) in before_it_is_sent() {
        let bed = good();
        let signer = Arc::new(Semaphore::new(0));
        *bed.fake.signer.lock().unwrap() = Some(signer.clone());
        let call = bed.call(&alice());
        settle().await;
        assert_eq!(bed.fake.signing.load(Ordering::SeqCst), 1, "{what}");
        happens(&bed);
        signer.add_permits(1);
        assert_eq!(call.await.unwrap(), Err(wait_for(left)), "{what}");
        assert_eq!(bed.asked_in_all(), 0, "{what}");
        assert_eq!(bed.counted(), [outcome], "{what}");
        bed.state(|s| assert!(s.running.is_empty() && s.rests.len() == 0, "{what}"));
    }
}

/// A fetch that gets its place after such an event does not even have a statement signed.
#[tokio::test(start_paused = true)]
async fn a_fetch_that_waited_for_its_place_too_long_asks_no_signer() {
    for (what, happens, left, outcome) in before_it_is_sent() {
        let (bed, gate) = gated();
        let agent = |i: usize| key("jira", "alice", &format!("agent-{i}"));
        let first: Vec<_> = (0..4).map(|i| bed.call(&agent(i))).collect();
        settle().await;
        let call = bed.call(&alice());
        settle().await;
        // Whoever asks for a statement from here on would wait for ever.
        *bed.fake.signer.lock().unwrap() = Some(Arc::new(Semaphore::new(0)));
        happens(&bed);
        gate.notify_waiters();
        assert_eq!(call.await.unwrap(), Err(wait_for(left)), "{what}");
        assert_eq!(bed.asked_in_all(), 4, "{what}");
        assert!(bed.counted().contains(&outcome), "{what}");
        for call in first {
            let _ = call.await.unwrap();
        }
    }
}

/// The time of a token, and the answers that a time-out is held against, count from when the
/// request is sent and not from before the statement was signed.
#[tokio::test(start_paused = true)]
async fn a_slow_signer_takes_nothing_from_a_tokens_time() {
    let bed = bed(|key: CredentialKey, n| async move {
        match key.user().user_key() {
            "alice" => token(&key, n, Some(100)),
            _ => {
                sleep(secs(10)).await;
                Err(FetchError::TimedOut)
            }
        }
    });
    let signer = Arc::new(Semaphore::new(0));
    *bed.fake.signer.lock().unwrap() = Some(signer.clone());
    let call = bed.call(&alice());
    // Two users more, whose requests get no answer, while alice is answered before they are sent.
    let hanging = ["bob", "carol"].map(|user| bed.call(&key("jira", user, "planner")));
    settle().await;
    assert_eq!(bed.fake.signing.load(Ordering::SeqCst), 3);
    advance(secs(20)).await;
    signer.add_permits(1);
    settle().await;
    assert!(call.is_finished());
    assert_eq!(bed.corp(|b| b.answers), 1);
    signer.add_permits(2);
    settle().await;
    assert_eq!(bed.asked_in_all(), 3);
    advance(secs(69)).await;
    assert_eq!(bed.get(&alice()).await, Ok((1, false)));
    advance(secs(1)).await;
    assert_eq!(bed.memory.newest(&alice()), None);
    for call in hanging {
        call.await.unwrap().unwrap_err();
    }
    // Both were sent after the last answer, so together they pause the broker.
    assert_ne!(bed.corp(|b| b.paused_until), Duration::ZERO);
}

/// A signer that never answers is given up as a broker is, and the broker hears nothing.
#[tokio::test(start_paused = true)]
async fn a_statement_that_never_comes_is_given_up() {
    let bed = good();
    *bed.fake.signer.lock().unwrap() = Some(Arc::new(Semaphore::new(0)));
    let start = Instant::now();
    assert_eq!(bed.get(&alice()).await, Err(wait_for(10)));
    assert_eq!(start.elapsed(), FETCH_LIMIT);
    assert_eq!(bed.asked_in_all(), 0);
    assert_eq!(bed.counted(), [Outcome::Broken]);
    bed.state(|s| assert!(s.running.is_empty() && s.nobody_has_a_place()));
}

/// The signer and the broker have the 60 seconds together, and not each of them.
#[tokio::test(start_paused = true)]
async fn the_statement_and_the_request_share_the_limit() {
    let bed = bed(|_, _| std::future::pending());
    let signer = Arc::new(Semaphore::new(0));
    *bed.fake.signer.lock().unwrap() = Some(signer.clone());
    let start = Instant::now();
    let call = bed.call(&alice());
    settle().await;
    advance(secs(40)).await;
    assert_eq!(bed.asked_in_all(), 0);
    signer.add_permits(1);
    assert_eq!(call.await.unwrap(), Err(wait_for(10)));
    assert_eq!(bed.asked_in_all(), 1);
    assert_eq!(start.elapsed(), FETCH_LIMIT);
}

/// An upstream that went and came back while a fetch ran has nothing to do with that fetch: a
/// call asks for itself.
#[tokio::test(start_paused = true)]
async fn an_upstream_that_comes_back_waits_for_no_fetch_from_before() {
    let bed = varied();
    let before = bed.call(&alice());
    settle().await;
    let mut without = sections();
    without["upstreams"].as_array_mut().unwrap().remove(0);
    let tokens = bed.memory.tokens();
    tokens.put_in_force(&settings_of(without, "one"));
    bed.put_in_force();
    let after = bed.call(&alice());
    assert_eq!(before.await.unwrap(), Err(wait_for(1)));
    after.await.unwrap().unwrap();
    assert_eq!(bed.asked(&alice()), 2);
    assert_eq!(bed.get(&alice()).await, Ok((2, false)));
}

/// A call that waited gets no token when the settings changed after the fetch and before it went
/// on.
#[tokio::test(start_paused = true)]
async fn a_change_right_after_the_fetch_counts_for_the_calls_that_waited() {
    /// Puts other settings in force as soon as a token came, before the task ends.
    struct ChangeAtOnce(OnceLock<Arc<Tokens>>);
    impl CountOutcomes for ChangeAtOnce {
        fn count(&self, _: &str, outcome: Outcome) {
            assert_eq!(outcome, Outcome::Fetched);
            let tokens = self.0.get().unwrap();
            tokens.put_in_force(&other_scope());
            // Also when the old ones are back by then.
            tokens.put_in_force(&settings_of(sections(), "one"));
        }
    }
    let bed = good();
    let change = Arc::new(ChangeAtOnce(OnceLock::new()));
    let clock = Arc::new(TestClock(Instant::now()));
    let memory = FakeFetch::new(&bed.fake).memory(change.clone(), clock);
    assert!(change.0.set(memory.tokens().clone()).is_ok());
    assert_eq!(memory.get(&alice()).await.unwrap_err(), wait_for(1));
    assert_eq!(memory.newest(&alice()), None);
    let list = memory.to_search_for(alice().user());
    assert!(list.appears_in(text(&alice(), 1).as_bytes()));
}

/// With the old settings back, as after a failed takeover, the old build works again. A token or
/// a fetch from before the change does not come back with them.
#[tokio::test(start_paused = true)]
async fn settings_that_come_back_start_anew() {
    let old = varied();
    let carol = key("jira", "carol", "planner");
    assert_eq!(old.get(&carol).await, Ok((1, true)));
    let before = old.call(&alice());
    settle().await;
    let new = old.next(other_secret());
    assert_eq!(new.get(&carol).await, Ok((2, true)));
    old.put_in_force();
    new.is_out_of_force(&carol).await;
    assert_eq!(old.memory.newest(&carol), None);
    assert_eq!(old.get(&carol).await, Ok((3, true)));
    assert_eq!(before.await.unwrap(), Err(wait_for(1)));
    assert_eq!(old.memory.newest(&alice()), None);
    assert_eq!(old.get(&alice()).await, Ok((2, true)));
    for n in 1..=3 {
        assert!(old.searched(&carol, n));
    }
}

/// An upstream that is gone has no token to send any more, also when it comes back.
#[tokio::test(start_paused = true)]
async fn an_upstream_that_is_gone_takes_its_tokens_to_send_with_it() {
    let old = good();
    let at_crm = key("crm", "alice", "planner");
    for key in [&alice(), &at_crm] {
        assert_eq!(old.get(key).await, Ok((1, true)));
    }
    let mut without = sections();
    without["upstreams"].as_array_mut().unwrap().remove(0);
    let new = old.next(settings_of(without, "one"));
    assert_eq!(
        new.get(&alice()).await,
        Err(UserCredentialError::BrokerUnusable)
    );
    old.is_out_of_force(&alice()).await;
    assert!(new.searched(&alice(), 1));
    assert_eq!(new.get(&at_crm).await, Ok((1, false)));
    old.put_in_force();
    assert_eq!(old.get(&alice()).await, Ok((2, true)));
    // With no upstream at all the list to search for still stays.
    old.memory.tokens().put_in_force(&Settings::default());
    old.state(|s| assert!(s.to_send.len() == 0 && s.brokers.is_empty()));
    assert!(old.searched(&alice(), 1) && old.searched(&at_crm, 1));
}

/// A broker may give the same token before and after a change. It is sent when it was got with
/// the settings in force, whichever came first, and it stands once in the list.
#[tokio::test(start_paused = true)]
async fn the_same_token_from_before_and_after_a_change_is_sent() {
    for old_is_last in [false, true] {
        let old = bed(move |key, n| async move {
            sleep(secs(if old_is_last { 3 - 2 * (n - 1) } else { 2 })).await;
            token(&key, 1, Some(3600))
        });
        let before = old.call(&alice());
        settle().await;
        let new = old.next(other_secret());
        let after = new.call(&alice());
        assert_eq!(before.await.unwrap(), Err(wait_for(1)));
        after.await.unwrap().unwrap();
        assert_eq!(new.get(&alice()).await, Ok((1, false)));
        assert_eq!(new.memory.to_search_for(alice().user()).len(), 1);
        // The list goes with neither limit, and the token leaves the first list as any does.
        new.state(|s| assert_eq!((s.known.older.len(), s.known.users_of.len()), (0, 1)));
        new.memory.refused(&new.memory.newest(&alice()).unwrap());
        new.state(|s| assert_eq!((s.known.older.len(), s.known.users_of.len()), (1, 1)));
        assert!(new.searched(&alice(), 1));
    }
}

/// Once closed there is nothing, and nothing comes back: not with the settings, and not from a
/// fetch that runs.
#[tokio::test(start_paused = true)]
async fn what_is_closed_stays_empty() {
    let old = varied();
    let carol = key("jira", "carol", "planner");
    assert_eq!(old.get(&carol).await, Ok((1, true)));
    old.get(&bob()).await.unwrap_err();
    let running = old.call(&alice());
    let waiting: Vec<_> = (0..4)
        .map(|i| old.call(&key("jira", "alice", &format!("agent-{i}"))))
        .collect();
    settle().await;
    let kept = |old: &Bed| old.memory.tokens().kept_for_tests();
    old.memory.tokens().close();
    // At once, also before what was kept is dropped.
    assert_eq!(old.memory.newest(&carol), None);
    assert!(old.memory.to_search_for(carol.user()).is_empty());
    assert!(kept(&old) > 0);
    old.memory.tokens().clear();
    let empty = |s: &mut State| {
        assert_eq!((s.to_send.len(), s.rests.len()), (0, 0));
        assert_eq!((s.known.users.len(), s.known.users_of.len()), (0, 0));
        assert!(s.running.is_empty() && s.routes.is_empty() && s.brokers.is_empty());
        assert_eq!((s.to_send_bytes, s.known.older_bytes), (0, 0));
    };
    old.state(empty);
    let new = old.next(settings_of(sections(), "one"));
    for build in [&old, &new] {
        build.is_out_of_force(&carol).await;
        assert!(build.memory.to_search_for(carol.user()).is_empty());
    }
    for call in waiting.into_iter().chain([running]) {
        assert_eq!(call.await.unwrap(), Err(wait_for(1)));
    }
    assert_eq!(old.asked_in_all(), 6);
    old.state(empty);
    assert_eq!(kept(&old), 0);
}

// --- the limits of the first list ---------------------------------------------------------------

/// The 10,001st token takes the room of the one that would have been sent for the shortest time.
/// That one's key may fetch again at once, and its token is still searched for.
#[tokio::test(start_paused = true)]
async fn the_token_nearest_to_its_end_makes_room() {
    let bed = bed(|key: CredentialKey, n| async move {
        let life = match key.user().user_key() {
            "user-77" => 100,
            "user-10000" => 40,
            _ => 200,
        };
        token(&key, n, Some(life))
    });
    let user = |i: usize| key("jira", &format!("user-{i}"), "planner");
    for i in 0..MAX_TO_SEND {
        bed.get(&user(i)).await.unwrap();
    }
    assert_eq!(bed.state(|s| s.to_send.len()), 10_000);
    assert_eq!(bed.get(&user(77)).await, Ok((1, false)));
    // The new one stays, though it is the one that ends first.
    assert_eq!(bed.get(&user(10_000)).await, Ok((1, true)));
    assert_eq!(bed.get(&user(10_000)).await, Ok((1, false)));
    assert_eq!(bed.state(|s| s.to_send.len()), 10_000);
    assert_eq!(bed.memory.newest(&user(77)), None);
    assert!(bed.searched(&user(77), 1));
    assert_eq!(bed.get(&user(77)).await, Ok((2, true)));
    assert_eq!(bed.asked_in_all(), 10_002);
}

/// The same for 64 MiB.
#[tokio::test(start_paused = true)]
async fn the_first_list_holds_64_mib() {
    let bed = bed(|key, _| async move {
        let mut fetched = token(&key, 1, Some(200))?;
        let pad = "x".repeat(16_384 - fetched.token.len());
        fetched.token.push_str(&pad);
        Ok(fetched)
    });
    let user = |i: usize| key("jira", &format!("user-{i}"), "planner");
    for i in 0..4_096 {
        bed.memory.get(&user(i)).await.unwrap();
    }
    assert_eq!(
        bed.state(|s| (s.to_send.len(), s.to_send_bytes)),
        (4_096, 64 << 20)
    );
    assert!(bed.memory.newest(&user(0)).is_some());
    bed.memory.get(&user(4_096)).await.unwrap();
    assert_eq!(
        bed.state(|s| (s.to_send.len(), s.to_send_bytes)),
        (4_096, 64 << 20)
    );
    assert_eq!(bed.memory.newest(&user(0)), None);
    assert!(bed.memory.newest(&user(4_096)).is_some());
}

// --- the second list ------------------------------------------------------------------------------

/// A token is found until it expires itself, though it left the first list by age or because it
/// was refused. Its end counts from when it came.
#[tokio::test(start_paused = true)]
async fn a_token_is_searched_for_until_it_expires() {
    for (expires_in, searched_for) in [(Some(1000), 1000), (None, 3600)] {
        let bed = bed(move |key, n| async move {
            sleep(secs(2)).await;
            token(&key, n, expires_in)
        });
        let other_agent = key("jira", "alice", "triage");
        let (refused, _) = bed.memory.get(&alice()).await.unwrap();
        bed.memory.refused(&refused);
        assert!(bed.searched(&alice(), 1));
        assert_eq!(bed.get(&other_agent).await, Ok((1, true)));
        assert_eq!(bed.memory.to_search_for(alice().user()).len(), 2);
        // The second came 2 seconds after the first.
        advance(secs(searched_for - 2) - Duration::from_millis(1)).await;
        assert!(bed.searched(&alice(), 1) && bed.searched(&other_agent, 1));
        advance(Duration::from_millis(1)).await;
        assert!(!bed.searched(&alice(), 1) && bed.searched(&other_agent, 1));
        advance(secs(2)).await;
        assert!(bed.memory.to_search_for(alice().user()).is_empty());
        bed.state(|s| assert!(s.known.users.is_empty() && s.known.older.is_empty()));
    }
}

/// The list is made again only when it changed.
#[tokio::test(start_paused = true)]
async fn a_list_is_kept_until_it_changes() {
    let bed = good();
    let made = |bed: &Bed| {
        bed.state(|s| {
            s.known.users[&UserAtUpstream(alice().user().clone())]
                .list
                .is_some()
        })
    };
    let (credential, _) = bed.memory.get(&alice()).await.unwrap();
    assert!(!made(&bed));
    let list = bed.memory.to_search_for(alice().user());
    assert!(made(&bed));
    assert_eq!(bed.get(&alice()).await, Ok((1, false)));
    bed.get(&bob()).await.unwrap();
    // It holds the same tokens after one is refused.
    bed.memory.refused(&credential);
    assert!(made(&bed));
    bed.get(&key("jira", "alice", "triage")).await.unwrap();
    assert!(!made(&bed));
    // One that was given out before does not change.
    assert_eq!(list.len(), 1);
    assert_eq!(bed.memory.to_search_for(alice().user()).len(), 2);
}

/// All of 70 tokens that can be sent are found. Of those that cannot be sent any more, the 65th
/// drops the oldest, and one warning in a minute says so.
#[tokio::test(start_paused = true)]
async fn only_tokens_that_are_not_sent_any_more_have_a_limit() {
    let (_guard, log) = capture();
    let bed = good();
    let agent = |i: usize| key("jira", "alice", &format!("agent-{i}"));
    let mut credentials = Vec::new();
    for i in 0..70 {
        credentials.push(bed.memory.get(&agent(i)).await.unwrap().0);
    }
    assert!((0..70).all(|i| bed.searched(&agent(i), 1)));
    for credential in &credentials[..64] {
        bed.memory.refused(credential);
    }
    assert!((0..70).all(|i| bed.searched(&agent(i), 1)));
    assert_eq!(log.count("no longer searched"), 0);
    bed.memory.refused(&credentials[64]);
    let found =
        |bed: &Bed| -> Vec<usize> { (0..70).filter(|i| bed.searched(&agent(*i), 1)).collect() };
    assert_eq!(found(&bed), (1..70).collect::<Vec<_>>());
    assert_eq!(log.count("no longer searched"), 1);
    bed.memory.refused(&credentials[65]);
    assert_eq!(found(&bed), (2..70).collect::<Vec<_>>());
    assert_eq!(log.count("no longer searched"), 1);
    advance(secs(60)).await;
    bed.memory.refused(&credentials[66]);
    assert_eq!(found(&bed), (3..70).collect::<Vec<_>>());
    assert_eq!(log.count("no longer searched"), 2);
    // The other user's are not touched.
    bed.get(&bob()).await.unwrap();
    bed.memory.refused(&bed.memory.newest(&bob()).unwrap());
    assert!(bed.searched(&bob(), 1));
    assert_eq!(found(&bed).len(), 67);
}

/// Tokens that leave the first list by age come under the limit too, whether a call for their
/// key comes or not.
#[tokio::test(start_paused = true)]
async fn tokens_that_are_too_old_to_send_come_under_the_limit() {
    let bed = good();
    let agent = |i: usize| key("jira", "alice", &format!("agent-{i}"));
    for i in 0..80 {
        bed.get(&agent(i)).await.unwrap();
    }
    advance(secs(300)).await;
    for i in 0..5 {
        bed.get(&key("wiki", &format!("user-{i}"), "planner"))
            .await
            .unwrap();
    }
    assert!(bed.state(|s| s.to_send.len()) <= 5);
    assert_eq!(bed.memory.to_search_for(alice().user()).len(), 64);
    assert!((16..80).all(|i| bed.searched(&agent(i), 1)));
}

/// A broker that gives the same token again: it is one token, with the later end.
#[tokio::test(start_paused = true)]
async fn the_same_token_again_takes_no_room() {
    let bed = bed(|key, n| async move { token(&key, 1, Some(4000 - n)) });
    for _ in 0..12 {
        bed.get(&alice()).await.unwrap();
        advance(secs(300)).await;
        assert_eq!(bed.memory.to_search_for(alice().user()).len(), 1);
    }
    bed.state(|s| {
        assert_eq!((s.known.users_of.len(), s.known.older.len()), (1, 0));
    });
    // Its last answer says that it lives shorter than the first one said.
    let bed = self::bed(|key, n| async move { token(&key, 1, Some(4000 / n)) });
    bed.get(&alice()).await.unwrap();
    advance(secs(300)).await;
    bed.get(&alice()).await.unwrap();
    advance(secs(3699)).await;
    assert!(bed.searched(&alice(), 1));
    advance(secs(1)).await;
    assert!(!bed.searched(&alice(), 1));
}

/// The limits for all users: 50,000 older tokens, or 64 MiB of them. The ones that can be sent do
/// not count.
#[tokio::test(start_paused = true)]
async fn the_limits_of_the_second_list_for_a_tenant() {
    let now = secs(1);
    let mut state = State::new();
    let user = |i: usize| key("jira", &format!("user-{i}"), "planner");
    let keep = |state: &mut State, i: usize, size: usize| {
        let mut token = text(&user(i), 1);
        token.push_str(&"x".repeat(size.saturating_sub(token.len())));
        let fetched = Fetched {
            expires_in: Some(secs(3600)),
            token: Zeroizing::new(token),
        };
        let sent = ClockReading {
            boot: now,
            monotonic: now,
            wall: SystemTime::UNIX_EPOCH,
        };
        let arrived = Arrived::of(&user(i), &fetched, sent, secs(300)).unwrap();
        state.keep(arrived, true, now);
    };
    let listed = |state: &mut State, i: usize| state.known.list(user(i).user(), now).len();
    // User 0 has a token that can be sent, and the next 50,000 have one that cannot.
    keep(&mut state, 0, 0);
    for i in 1..=50_000 {
        keep(&mut state, i, 0);
        state.stop_sending(&user(i), now);
    }
    assert!(state.notes.is_empty());
    assert_eq!((listed(&mut state, 0), listed(&mut state, 1)), (1, 1));
    keep(&mut state, 50_001, 0);
    assert!(state.notes.is_empty());
    state.stop_sending(&user(50_001), now);
    assert_eq!(state.notes.len(), 1);
    assert_eq!((listed(&mut state, 0), listed(&mut state, 1)), (1, 0));
    assert_eq!((listed(&mut state, 2), listed(&mut state, 50_001)), (1, 1));
    assert_eq!(state.known.older.len(), 50_000);
    assert_eq!(state.known.users.len(), 50_001);

    let mut state = State::new();
    for i in 0..4_096 {
        keep(&mut state, i, 16_384);
        state.stop_sending(&user(i), now);
    }
    assert_eq!(state.known.older_bytes, 64 << 20);
    assert!(state.notes.is_empty());
    keep(&mut state, 4_096, 0);
    state.stop_sending(&user(4_096), now);
    assert_eq!(state.notes.len(), 1);
    assert_eq!((listed(&mut state, 0), listed(&mut state, 1)), (0, 1));
    assert_eq!(state.known.older.len(), 4_096);
}

/// Users that come once and never again leave nothing behind for good.
#[tokio::test(start_paused = true)]
async fn users_that_never_come_back_do_not_fill_the_memory() {
    let bed = bed(|key, n| async move {
        match n + key.user().user_key().len() as u64 {
            sum if sum % 2 == 0 => Err(FetchError::UserRefused),
            _ => token(&key, n, Some(90)),
        }
    });
    for i in 0..5_000_u64 {
        let user = format!("user-{i}{}", "x".repeat((i % 2) as usize));
        let _ = bed.get(&key("jira", &user, "planner")).await;
        advance(Duration::from_millis(500)).await;
    }
    bed.state(|s| {
        // 90 seconds of users, two a second, of whom every other one gets a token.
        assert!(s.to_send.len() <= 90, "{}", s.to_send.len());
        assert!(s.rests.len() <= 21, "{}", s.rests.len());
        assert!(s.known.users_of.len() <= 91, "{}", s.known.users_of.len());
        assert!(s.known.users.len() <= 91);
        assert_eq!(s.known.users_of.len(), s.known.users_of.order.len());
        assert!(s.running.is_empty() && s.nobody_has_a_place());
        let bytes: usize = s.to_send.entries.values().map(|(_, _, t)| t.bytes).sum();
        assert_eq!(s.to_send_bytes, bytes);
        let older = s.known.users.values().flat_map(|u| u.older.values());
        assert_eq!(s.known.older_bytes, older.map(|t| t.bytes).sum::<usize>());
    });
}

/// `newest` and `to_search_for` ask no broker.
#[tokio::test(start_paused = true)]
async fn only_a_call_for_a_credential_asks_the_broker() {
    let bed = good();
    assert_eq!(bed.memory.newest(&alice()), None);
    assert!(bed.memory.to_search_for(alice().user()).is_empty());
    settle().await;
    assert_eq!(bed.asked_in_all(), 0);
}

// --- outcomes and logs ----------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn each_outcome_is_told_with_the_upstream() {
    let bed = failing(FetchError::UserRefused);
    let wiki = key("wiki", "alice", "planner");
    bed.get(&wiki).await.unwrap_err();
    bed.get(&wiki).await.unwrap_err();
    let counted = bed.counted.0.lock().unwrap().clone();
    let expected = [Outcome::UserRefused, Outcome::FromMemoryRefusal];
    assert_eq!(counted, expected.map(|o| ("wiki".to_owned(), o)));
    let labels: HashSet<_> = Outcome::ALL.iter().map(|o| o.label()).collect();
    assert_eq!(labels.len(), Outcome::ALL.len());
    for (i, outcome) in Outcome::ALL.into_iter().enumerate() {
        assert_eq!(outcome.index(), i);
    }
}

#[derive(Clone, Default)]
pub(in crate::user_exchange) struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    pub(in crate::user_exchange) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    fn count(&self, part: &str) -> usize {
        self.text().lines().filter(|l| l.contains(part)).count()
    }
}

/// What this thread logs, at every level, until the guard is dropped. A second subscriber lives
/// as long as the process: with one alone, `tracing` turns a log line off for all threads when a
/// thread without a subscriber comes to it first.
pub(in crate::user_exchange) fn capture() -> (tracing::subscriber::DefaultGuard, Log) {
    static OTHER: OnceLock<tracing::Dispatch> = OnceLock::new();
    OTHER.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    (tracing::subscriber::set_default(subscriber), log)
}

/// Every log line this part writes, and `Debug` and `Display` of what it gives out, hold no
/// token and no user. A token that cannot be sent is not shown either.
#[tokio::test(start_paused = true)]
async fn no_log_line_holds_a_token_or_a_user() {
    let (_guard, log) = capture();
    static BAD: AtomicBool = AtomicBool::new(false);
    static TOKENS: AtomicU64 = AtomicU64::new(0);
    let bed = bed(|key: CredentialKey, n| async move {
        TOKENS.fetch_add(1, Ordering::SeqCst);
        match key.user().user_key() {
            "marker-panics" => panic!("the fetch of this test panics"),
            "marker-spaces" => {
                BAD.store(true, Ordering::SeqCst);
                Ok(Fetched {
                    token: Zeroizing::new(format!("{} and a space", text(&key, n))),
                    expires_in: None,
                })
            }
            _ => token(&key, n, Some(3600)),
        }
    });
    let mut shown = String::new();
    for i in 0..70 {
        let key = key("jira", "marker-user", &format!("agent-{i}"));
        let obtained = bed.memory.credential(&key).await.unwrap();
        shown += &format!("{obtained:?}");
        let credential = bed.memory.newest(&key).unwrap();
        shown += &format!("{credential:?}{:?}", bed.memory.to_search_for(key.user()));
        bed.memory.refused(&credential);
    }
    for user in ["marker-panics", "marker-spaces"] {
        for agent in ["planner", "triage"] {
            let error = bed
                .memory
                .credential(&key("jira", user, agent))
                .await
                .unwrap_err();
            shown += &format!("{error:?} {error}");
        }
    }
    assert!(BAD.load(Ordering::SeqCst) && TOKENS.load(Ordering::SeqCst) == 74);
    let unusable = bed
        .counted()
        .iter()
        .filter(|o| **o == Outcome::Unusable)
        .count();
    assert_eq!(unusable, 2);
    for line in ["no longer searched", "cannot be sent", "without a result"] {
        assert_eq!(log.count(line), 1, "{line}: {}", log.text());
    }
    let all = format!("{shown}{}", log.text());
    for secret in ["token+", "marker-"] {
        assert!(!all.contains(secret), "{all}");
    }
}

/// Each log line of the memory of a tenant names the tenant.
#[test]
fn the_log_lines_of_a_tenants_memory_name_the_tenant() {
    let (_guard, log) = capture();
    let notes = || {
        [
            Note::NoLongerSearched,
            Note::NotAToken("jira".into()),
            Note::Broken("jira".into()),
        ]
    };
    Tokens::new(Some("acme")).with(|state, _| state.notes.extend(notes()));
    assert_eq!(log.text().matches("tenant=\"acme\"").count(), 3);
    Tokens::new(None).with(|state, _| state.notes.extend(notes()));
    assert_eq!(log.text().lines().count(), 6);
    assert_eq!(log.text().matches("tenant=").count(), 3);
}
