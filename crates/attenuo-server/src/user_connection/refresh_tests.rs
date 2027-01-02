//! Tests of [`super`], against a store, a tool and a host in memory. The tool names each token
//! after the refresh token it was sent. Time is tokio's paused time, which [`TestClock`] follows.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

use attenuo_audit::{
    ConnectionCredential, ConnectionOfUser, ConnectionPage, DeletedConnection, NewConnectionId,
    ProviderDeletion, PutConnection, PutError, SealingFault,
};
use attenuo_core::{AgentId, Capability};
use attenuo_kms::{Clock, ClockReading};
use attenuo_proxy::testing::test_chain;
use futures_util::future::{join_all, BoxFuture};
use futures_util::FutureExt;
use tokio::task::JoinHandle;
use tokio::time::{advance, sleep, Instant};

use super::super::memory::PLACES;
use super::super::settings::settings_tests::{settings, tracker, IDP, OTHER_IDP};
use super::super::source::UserConnections;
use super::super::under_way::UnderWay;
use super::*;
use crate::config::Config;
use crate::tenancy::routes::routes_tests::proxy_tests::Logged;
use crate::upstream_provider::AccessToken;

type In = super::super::memory::Who;

const DAY: u64 = 86_400;

pub(in crate::user_connection) fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// Follows tokio's time, from fixed values that differ between the clocks.
pub(in crate::user_connection) struct TestClock(Instant);

impl TestClock {
    pub(in crate::user_connection) fn new() -> Arc<Self> {
        Arc::new(Self(Instant::now()))
    }
}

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

// --- the store ----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Op {
    Ready,
    Read,
    ReadId,
    Replace,
    Mark,
}

/// What goes wrong in a call of the store.
enum Fault {
    /// Nothing is done.
    Before(AuditError),
    /// It is done, and the answer is an error.
    After(AuditError),
}

/// Runs before the `n`th call of the kind, counted from 1. It may change the rows.
type Hook = Arc<dyn Fn(&FakeStore, Op, usize) -> Option<Fault> + Send + Sync>;
type Row = (TenantId, UserConnection);

#[derive(Default)]
pub(in crate::user_connection) struct FakeStore {
    rows: Mutex<Vec<Row>>,
    ids: AtomicUsize,
    hook: Mutex<Option<Hook>>,
    calls: Mutex<Vec<Op>>,
}

fn storage() -> AuditError {
    AuditError::Storage("the disk is full".into())
}

fn sealing(kind: SealingFault) -> AuditError {
    let detail = "no answer".into();
    AuditError::Sealing { kind, detail }
}

impl FakeStore {
    fn on(&self, hook: impl Fn(&FakeStore, Op, usize) -> Option<Fault> + Send + Sync + 'static) {
        *self.hook.lock().unwrap() = Some(Arc::new(hook));
    }

    fn off(&self) {
        *self.hook.lock().unwrap() = None;
    }

    fn calls(&self, op: Op) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|o| **o == op)
            .count()
    }

    fn run<R>(&self, op: Op, f: impl FnOnce(&mut Vec<Row>) -> R) -> Result<R, AuditError> {
        self.calls.lock().unwrap().push(op);
        let n = self.calls(op);
        let hook = self.hook.lock().unwrap().clone();
        let fault = hook.and_then(|hook| hook(self, op, n));
        if let Some(Fault::Before(error)) = fault {
            return Err(error);
        }
        let done = f(&mut self.rows.lock().unwrap());
        match fault {
            Some(Fault::After(error)) => Err(error),
            _ => Ok(done),
        }
    }

    /// Sign `who` in with `credential`, as a page does.
    pub(in crate::user_connection) fn put(
        &self,
        tenant: &TenantId,
        who: &In,
        credential: ConnectionCredential,
        at: OffsetDateTime,
    ) -> String {
        let id = format!("{:032x}", self.ids.fetch_add(1, Ordering::Relaxed));
        let user = ConnectionUser::new(who.issuer.as_str(), who.user_key.as_str()).unwrap();
        self.delete(who);
        let row = UserConnection {
            at: ConnectionRef {
                id: id.clone(),
                version: 1,
            },
            provider: who.provider.clone(),
            user,
            credential: Some(credential),
            created_at: at,
            updated_at: at,
        };
        self.rows.lock().unwrap().push((tenant.clone(), row));
        id
    }

    /// Delete the row of `who`.
    pub(in crate::user_connection) fn delete(&self, who: &In) {
        let mut rows = self.rows.lock().unwrap();
        rows.retain(|(_, row)| !is_of(row, who));
    }

    /// Seal every row again: the version goes up and nothing else changes.
    fn seal_again(&self) {
        for (_, row) in self.rows.lock().unwrap().iter_mut() {
            row.at.version += 1;
        }
    }

    /// The row of `who`.
    pub(in crate::user_connection) fn row(&self, who: &In) -> Option<UserConnection> {
        let rows = self.rows.lock().unwrap();
        rows.iter().map(|(_, r)| r).find(|r| is_of(r, who)).cloned()
    }

    /// The id, the version and the token of the row of `who`.
    pub(in crate::user_connection) fn state(
        &self,
        who: &In,
    ) -> Option<(String, u64, Option<String>)> {
        let row = self.row(who)?;
        let token = row.credential.map(|c| c.token().to_owned());
        Some((row.at.id, row.at.version, token))
    }

    fn token(&self, who: &In) -> Option<String> {
        let credential = self.row(who)?.credential?;
        Some(credential.token().to_owned())
    }

    fn change(
        &self,
        op: Op,
        tenant: &TenantId,
        of: &ConnectionRef,
        credential: Option<ConnectionCredential>,
    ) -> Result<ConnectionChange, AuditError> {
        self.run(op, |rows| {
            let row = rows
                .iter_mut()
                .find(|(t, r)| t == tenant && r.at.id == of.id);
            let Some((_, row)) = row else {
                return ConnectionChange::Gone;
            };
            if row.at.version != of.version || row.credential.is_none() {
                return ConnectionChange::Changed;
            }
            row.at.version += 1;
            row.credential = credential;
            ConnectionChange::Done(row.at.clone())
        })
    }
}

fn is_of(row: &UserConnection, who: &In) -> bool {
    row.provider == who.provider
        && row.user.issuer() == who.issuer
        && row.user.key() == who.user_key
}

impl UserConnectionsIn for FakeStore {
    fn put_user_connection(
        &self,
        _: &TenantId,
        _: NewConnectionId,
        _: &str,
        _: &ConnectionUser,
        _: &ConnectionCredential,
        _: OffsetDateTime,
    ) -> Result<PutConnection, PutError> {
        unreachable!("no refresh signs a user in")
    }

    fn ready_to_store_connection(&self, _: &TenantId) -> Result<(), AuditError> {
        self.run(Op::Ready, |_| ())
    }

    fn user_connection(
        &self,
        tenant: &TenantId,
        provider: &str,
        user: &ConnectionUser,
    ) -> Result<Option<UserConnection>, AuditError> {
        self.run(Op::Read, |rows| {
            let of = |(t, r): &&Row| t == tenant && r.provider == provider && r.user == *user;
            rows.iter().find(of).map(|(_, r)| r.clone())
        })
    }

    fn connection_by_id(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<UserConnection>, AuditError> {
        self.run(Op::ReadId, |rows| {
            let row = rows.iter().find(|(t, r)| t == tenant && r.at.id == id);
            row.map(|(_, r)| r.clone())
        })
    }

    fn connections_of_user(
        &self,
        _: &TenantId,
        _: &ConnectionUser,
    ) -> Result<Vec<ConnectionOfUser>, AuditError> {
        unreachable!("no refresh lists")
    }

    fn all_connections_of_user(
        &self,
        _: &TenantId,
        _: &ConnectionUser,
    ) -> Result<Vec<ConnectionOfUser>, AuditError> {
        unreachable!("no refresh lists")
    }

    fn replace_connection_credential(
        &self,
        tenant: &TenantId,
        _: &str,
        of: &ConnectionRef,
        credential: &ConnectionCredential,
        _: OffsetDateTime,
    ) -> Result<ConnectionChange, AuditError> {
        self.change(Op::Replace, tenant, of, Some(credential.clone()))
    }

    fn mark_connection_sign_in_needed(
        &self,
        tenant: &TenantId,
        of: &ConnectionRef,
        _: OffsetDateTime,
    ) -> Result<ConnectionChange, AuditError> {
        self.change(Op::Mark, tenant, of, None)
    }

    fn delete_connection(
        &self,
        _: &TenantId,
        _: &str,
    ) -> Result<Option<DeletedConnection>, AuditError> {
        unreachable!("no refresh deletes")
    }

    fn delete_user_connections(
        &self,
        _: &TenantId,
        _: &ConnectionUser,
    ) -> Result<Vec<DeletedConnection>, AuditError> {
        unreachable!("no refresh deletes")
    }

    fn delete_provider_connections(
        &self,
        _: &TenantId,
        _: &str,
        _: usize,
    ) -> Result<ProviderDeletion, AuditError> {
        unreachable!("no refresh deletes")
    }

    fn list_connections(
        &self,
        _: &TenantId,
        _: Option<&str>,
        _: usize,
    ) -> Result<ConnectionPage, AuditError> {
        unreachable!("no refresh lists")
    }
}

// --- the tool -----------------------------------------------------------------------------

type Answer = Result<Refreshed, AskError>;
/// The answer to the `n`th request, counted from 1, with a refresh token.
type Answers = Arc<dyn Fn(String, usize) -> BoxFuture<'static, Answer> + Send + Sync>;

#[derive(Default)]
pub(in crate::user_connection) struct ToolState {
    answers: Mutex<Option<Answers>>,
    asked: Mutex<Vec<(String, Instant)>>,
    gave: Mutex<Vec<String>>,
    ended: Mutex<Vec<(Credential, Option<Secret>)>>,
    now: AtomicUsize,
    most: AtomicUsize,
}

/// One tool, or one client of it.
#[derive(Clone, Default)]
pub(in crate::user_connection) struct FakeTool(Arc<ToolState>);

/// The refresh token that takes the place of `token`: its number is one more.
fn next(token: &str) -> String {
    let (name, n) = token.rsplit_once('+').unwrap();
    format!("{name}+{}", n.parse::<u64>().unwrap() + 1)
}

/// A new access token and a new refresh token, for an hour.
fn rotated(token: &str) -> Refreshed {
    Refreshed {
        access: AccessToken {
            token: Secret::new(format!("access+{}", next(token))),
            expires_in: Some(secs(3600)),
        },
        new_refresh_token: Some(Secret::new(next(token))),
        refresh_expires_in: None,
        scopes: None,
    }
}

/// As [`rotated`], and the refresh token stays.
fn not_rotated(token: &str) -> Refreshed {
    Refreshed {
        new_refresh_token: None,
        ..rotated(token)
    }
}

impl FakeTool {
    /// Answer with `f` from now on.
    fn answer<Fut>(&self, f: impl Fn(String, usize) -> Fut + Send + Sync + 'static)
    where
        Fut: std::future::Future<Output = Answer> + Send + 'static,
    {
        *self.0.answers.lock().unwrap() = Some(Arc::new(move |token, n| f(token, n).boxed()));
    }

    /// The refresh tokens it was sent, in order.
    pub(in crate::user_connection) fn asked(&self) -> Vec<String> {
        let asked = self.0.asked.lock().unwrap();
        asked.iter().map(|(token, _)| token.clone()).collect()
    }

    fn ended(&self) -> Vec<(Credential, Option<Secret>)> {
        self.0.ended.lock().unwrap().clone()
    }
}

#[async_trait]
impl Tool for FakeTool {
    async fn refresh(&self, refresh_token: &Secret) -> Answer {
        let state = &self.0;
        let token = refresh_token.expose().to_owned();
        let n = {
            let mut asked = state.asked.lock().unwrap();
            asked.push((token.clone(), Instant::now()));
            asked.len()
        };
        let now = state.now.fetch_add(1, Ordering::SeqCst) + 1;
        state.most.fetch_max(now, Ordering::SeqCst);
        let answers = state.answers.lock().unwrap().clone();
        let answer = match answers {
            Some(answers) => answers(token, n).await,
            None => Ok(rotated(&token)),
        };
        state.now.fetch_sub(1, Ordering::SeqCst);
        if let Ok(refreshed) = &answer {
            let token = refreshed.access.token.expose().to_owned();
            state.gave.lock().unwrap().push(token);
        }
        answer
    }

    async fn end_login(
        &self,
        credential: &Credential,
        access: Option<&Secret>,
    ) -> Result<Ended, EndError> {
        let mut ended = self.0.ended.lock().unwrap();
        ended.push((credential.clone(), access.cloned()));
        Ok(Ended::Login)
    }
}

// --- the host -----------------------------------------------------------------------------

#[derive(Default)]
pub(in crate::user_connection) struct FakeHost {
    /// The term of the work is over.
    follows: AtomicBool,
    /// This node does not lead.
    pub(in crate::user_connection) no_term: AtomicBool,
    /// Goes up when this node takes the lead again.
    pub(in crate::user_connection) term: AtomicUsize,
    ended: Mutex<Vec<EndedConnection>>,
    counted: Mutex<Vec<(String, Outcome)>>,
}

impl FakeHost {
    fn serving(&self) -> Option<u64> {
        let leads = !self.no_term.load(Ordering::SeqCst);
        leads.then(|| self.term.load(Ordering::SeqCst) as u64)
    }

    fn ended(&self) -> Vec<EndedConnection> {
        self.ended.lock().unwrap().clone()
    }

    pub(in crate::user_connection) fn counted(&self) -> Vec<Outcome> {
        let counted = self.counted.lock().unwrap();
        counted.iter().map(|(_, outcome)| *outcome).collect()
    }
}

#[async_trait]
impl Host for FakeHost {
    fn leads(&self) -> bool {
        !self.follows.load(Ordering::SeqCst) && self.serving().is_some()
    }

    async fn ended(&self, ended: EndedConnection) {
        self.ended.lock().unwrap().push(ended);
    }

    fn count(&self, provider: &str, outcome: Outcome) {
        let mut counted = self.counted.lock().unwrap();
        counted.push((provider.to_owned(), outcome));
    }
}

// --- the bed ------------------------------------------------------------------------------

/// The logins of one tenant with the settings of [`settings`].
pub(in crate::user_connection) struct Bed {
    pub(in crate::user_connection) connections: Arc<Connections>,
    pub(in crate::user_connection) store: Arc<FakeStore>,
    pub(in crate::user_connection) tool: FakeTool,
    pub(in crate::user_connection) host: Arc<FakeHost>,
    pub(in crate::user_connection) source: Arc<UserConnections<FakeTool>>,
    logins: Arc<Logins<FakeTool>>,
    tenant: TenantId,
}

pub(in crate::user_connection) fn bed() -> Bed {
    bed_with(|_| ())
}

pub(in crate::user_connection) fn bed_with(change: impl FnOnce(&mut Config)) -> Bed {
    let store = Arc::new(FakeStore::default());
    bed_of(TenantId::default_tenant(), store, settings(change))
}

fn bed_of(tenant: TenantId, store: Arc<FakeStore>, settings: Settings) -> Bed {
    let (tool, host) = (FakeTool::default(), Arc::new(FakeHost::default()));
    let connections = connections_of(&host, UnderWay::new());
    build(tenant, connections, store, tool, host, settings)
}

fn connections_of(host: &Arc<FakeHost>, under_way: Arc<UnderWay>) -> Arc<Connections> {
    let host = host.clone();
    let term = Box::new(move || host.serving());
    Connections::with_clock(None, term, under_way, TestClock::new())
}

fn build(
    tenant: TenantId,
    connections: Arc<Connections>,
    store: Arc<FakeStore>,
    tool: FakeTool,
    host: Arc<FakeHost>,
    settings: Settings,
) -> Bed {
    connections.put_in_force(&settings);
    let tools = settings.providers.keys();
    let tools = tools.map(|name| (name.clone(), tool.clone())).collect();
    let logins = Logins::new(
        tenant.clone(),
        settings,
        tools,
        connections.clone(),
        store.clone(),
        host.clone(),
    );
    Bed {
        connections,
        store,
        tool,
        host,
        source: Arc::new(UserConnections::new(Logins(logins.0.clone()))),
        logins: Arc::new(logins),
        tenant,
    }
}

/// `user` of [`IDP`] at `provider`.
pub(in crate::user_connection) fn who(provider: &str, user: &str) -> In {
    In {
        provider: provider.into(),
        issuer: IDP.into(),
        user_key: user.into(),
    }
}

pub(in crate::user_connection) fn alice() -> In {
    who("tracker", "alice")
}

fn bob() -> In {
    who("tracker", "bob")
}

type Got = Result<String, No>;

impl Bed {
    /// The state of the tenant is built again with other settings, which are in force from now
    /// on. What outlives a build stays.
    pub(in crate::user_connection) fn again(&self, change: impl FnOnce(&mut Config)) -> Bed {
        build(
            self.tenant.clone(),
            self.connections.clone(),
            self.store.clone(),
            self.tool.clone(),
            self.host.clone(),
            settings(change),
        )
    }

    /// The tenant is served again after it was gone: all but the memory is as it was. The clock
    /// begins anew with it.
    fn served_again(&self) -> Bed {
        build(
            self.tenant.clone(),
            connections_of(&self.host, self.connections.under_way().clone()),
            self.store.clone(),
            self.tool.clone(),
            self.host.clone(),
            settings(|_| ()),
        )
    }

    pub(in crate::user_connection) fn settings_of(&self, provider: &str) -> Arc<ProviderSettings> {
        self.logins.settings().providers[provider].clone()
    }

    pub(in crate::user_connection) fn wall(&self) -> OffsetDateTime {
        self.connections.now().wall.into()
    }

    pub(in crate::user_connection) fn kept(&self, who: &In) -> Kept {
        let settings = &self.logins.settings().providers[&who.provider];
        Kept {
            settings: settings.digest_for(&who.issuer).unwrap().to_owned(),
            scopes: vec!["read:work".into()],
            refresh_ends_at: None,
            ends_at: self.wall() + time::Duration::days(180),
            account: Some("An Account".into()),
        }
    }

    fn put(&self, who: &In, kind: CredentialKind, token: &str) -> String {
        let credential = self
            .kept(who)
            .with_token(kind, Zeroizing::new(token.into()));
        self.store
            .put(&self.tenant, who, credential.unwrap(), self.wall())
    }

    /// `who` signs in and has the refresh token `<provider>+<user>+<n>`.
    pub(in crate::user_connection) fn sign_in(&self, who: &In, n: u64) -> String {
        let token = format!("{}+{}+{n}", who.provider, who.user_key);
        self.put(who, CredentialKind::RefreshToken, &token)
    }

    /// `who` signs in and has a token that never ends.
    pub(in crate::user_connection) fn sign_in_for_ever(&self, who: &In, token: &str) -> String {
        self.put(who, CredentialKind::AccessToken, token)
    }

    /// The key of a request of `who` by `agent` to `upstream`.
    pub(in crate::user_connection) fn key(
        &self,
        upstream: &str,
        who: &In,
        agent: &str,
    ) -> CredentialKey {
        let mut chain = test_chain(&who.user_key, agent, [Capability::new("*", "*")]);
        chain.hops[0].agent = AgentId::new(agent);
        chain.originating_user.issuer = who.issuer.clone();
        let oid = who.user_key.as_str().into();
        chain.originating_user.attributes.insert("oid".into(), oid);
        let url = &self.logins.settings().upstreams[upstream].url;
        CredentialKey::of(&*self.source, upstream, url, &chain).unwrap()
    }

    async fn ask(&self, who: &In, agent: &str) -> Result<(UserCredential, bool), No> {
        let settings = &self.logins.settings().providers[&who.provider];
        let key = self.key(&who.provider, who, agent);
        self.logins.get(who, &key, settings).await
    }

    /// The text of the token that a call of `who` gets. It is checked to be for its key.
    pub(in crate::user_connection) async fn get(&self, who: &In) -> Got {
        let (credential, _) = self.ask(who, "planner").await?;
        Ok(self.text(&self.key(&who.provider, who, "planner"), &credential))
    }

    /// The text of a credential of `key` that the tool or the store gave.
    pub(in crate::user_connection) fn text(
        &self,
        key: &CredentialKey,
        credential: &UserCredential,
    ) -> String {
        let mut known = self.tool.0.gave.lock().unwrap().clone();
        let rows = self.store.rows.lock().unwrap();
        let stored = rows.iter().filter_map(|(_, r)| r.credential.as_ref());
        known.extend(stored.map(|c| c.token().to_owned()));
        let same = |text: &String| {
            UserCredential::new(key, text, None).is_ok_and(|other| other == *credential)
        };
        known
            .into_iter()
            .find(same)
            .expect("a token of the bed for this key")
    }

    /// A call of `who` in a task of its own.
    fn call(self: &Arc<Self>, who: &In) -> JoinHandle<Got> {
        let (bed, who) = (self.clone(), who.clone());
        tokio::spawn(async move { bed.get(&who).await })
    }

    async fn needs_sign_in(&self, who: &In) -> bool {
        let settings = &self.logins.settings().providers[&who.provider];
        self.logins.needs_sign_in(who, settings).await
    }

    fn searched(&self, who: &In, token: &str) -> bool {
        let list = self.connections.to_search_for(who);
        list.appears_in(format!("before {token} after").as_bytes())
    }

    /// A user ends the connection of `who`, as the page does without the place.
    fn disconnect(connections: &Connections, store: &FakeStore, who: &In) {
        let closing = connections.close(who);
        store.delete(who);
        connections.drop_closed(who, closing.number);
    }
}

const SOON: Got = Err(No::NotNow(Duration::ZERO));

fn later(seconds: u64) -> Got {
    Err(No::NotNow(secs(seconds)))
}

fn token(text: &str) -> Got {
    Ok(text.into())
}

thread_local! {
    /// Held by each call of the store that began on this thread, which is the one thread of a
    /// test on paused time.
    static CALLS: Arc<()> = Arc::default();
}

/// A call of the store begins. One half is for the blocking pool, until the store has answered,
/// and the other for the task that waits, until it has the answer. [`FakeStore`] itself sees a call
/// only between these two.
pub(super) fn a_call_of_the_store() -> (Arc<()>, Arc<()>) {
    CALLS.with(|calls| (calls.clone(), calls.clone()))
}

/// Let every task and every call of the store end that can without time passing.
async fn settle() {
    const AT_MOST: Duration = Duration::from_secs(60);
    let began = std::time::Instant::now();
    // So many rounds of all tasks while no call of the store runs: what one call lets go on may
    // begin the next one.
    let mut quiet = 0;
    while quiet < 50 {
        tokio::task::yield_now().await;
        let running = CALLS.with(|calls| Arc::strong_count(calls) - 1);
        quiet = if running == 0 { quiet + 1 } else { 0 };
        if running > 0 {
            let on = began.elapsed() < AT_MOST;
            assert!(on, "calls of the store still run after {AT_MOST:?}");
            let shortly = || std::thread::sleep(Duration::from_micros(200));
            tokio::task::spawn_blocking(shortly).await.unwrap();
        }
    }
}

// --- one refresh --------------------------------------------------------------------------

/// Fifty calls of five agents without a token make one refresh. All get the same access token,
/// the new refresh token is stored before that, and the next call does not wait.
#[tokio::test(start_paused = true)]
async fn fifty_calls_of_five_agents_make_one_refresh() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, _| async move {
        sleep(secs(1)).await;
        Ok(rotated(&token))
    });
    let (store, tool) = (bed.store.clone(), bed.tool.clone());
    // While the store is at it nobody has the access token.
    let seen = Arc::new(AtomicUsize::new(0));
    let (looked, connections) = (seen.clone(), bed.connections.clone());
    store.on(move |_, op, _| {
        if op == Op::Replace {
            assert_eq!(tool.asked().len(), 1);
            assert!(connections.to_search_for(&alice()).is_empty(), "given out");
            looked.fetch_add(1, Ordering::SeqCst);
        }
        None
    });
    let agents = ["planner", "triage", "writer", "reader", "tester"];
    let who = alice();
    let calls = (0..50).map(|n| bed.ask(&who, agents[n % 5]));
    let got = join_all(calls).await;
    for (n, got) in got.into_iter().enumerate() {
        let (credential, waited) = got.unwrap();
        let key = bed.key("tracker", &alice(), agents[n % 5]);
        assert_eq!(bed.text(&key, &credential), "access+tracker+alice+2");
        assert!(waited);
    }
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(bed.tool.asked(), ["tracker+alice+1"]);
    assert_eq!(
        bed.store.token(&alice()).as_deref(),
        Some("tracker+alice+2")
    );
    let (_, waited) = bed.ask(&alice(), "another").await.unwrap();
    assert!(!waited);
    assert_eq!(bed.host.counted(), [Outcome::Refreshed]);
    assert!(bed.searched(&alice(), "access+tracker+alice+2"));
    // The next one is sent the new refresh token.
    bed.store.off();
    advance(secs(3600)).await;
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+3"));
    assert_eq!(bed.tool.asked()[1], "tracker+alice+2");
}

/// A request that goes away does not stop the refresh, also when it is the only one.
#[tokio::test(start_paused = true)]
async fn a_cancelled_call_does_not_stop_the_refresh() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, _| async move {
        sleep(secs(3)).await;
        Ok(rotated(&token))
    });
    let call = bed.call(&alice());
    settle().await;
    assert_eq!(bed.tool.asked().len(), 1);
    call.abort();
    sleep(secs(4)).await;
    assert_eq!(
        bed.store.token(&alice()).as_deref(),
        Some("tracker+alice+2")
    );
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    assert_eq!(bed.tool.asked().len(), 1);
}

/// A refresh keeps the place of the request that began it until it ends, also when that is gone.
#[tokio::test(start_paused = true)]
async fn a_refresh_keeps_the_place_of_the_call_that_began_it() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, _| async move {
        sleep(secs(3)).await;
        Ok(rotated(&token))
    });
    let (place, user) = (Arc::new(()), alice());
    let call = crate::place::holding(Arc::clone(&place), bed.get(&user));
    assert!(tokio::time::timeout(secs(1), call).await.is_err());
    assert_eq!(Arc::strong_count(&place), 2);
    sleep(secs(3)).await;
    settle().await;
    assert_eq!(Arc::strong_count(&place), 1);
}

/// Holders of `place` besides the test.
fn holders(place: &Arc<()>) -> usize {
    Arc::strong_count(place) - 1
}

/// A mark that is tried again does not keep the place of the request whose refresh was refused: it
/// goes on for as long as the store fails.
#[tokio::test(start_paused = true)]
async fn a_repeated_mark_holds_no_place() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.store
        .on(|_, op, _| (op == Op::Mark).then(|| Fault::Before(storage())));
    bed.tool.answer(|_, _| async move {
        sleep(secs(3)).await;
        Err(AskError::Refused)
    });
    let (place, user) = (Arc::new(()), alice());
    let call = crate::place::holding(Arc::clone(&place), bed.get(&user));
    assert!(tokio::time::timeout(secs(1), call).await.is_err());
    assert_eq!(holders(&place), 1);
    sleep(secs(2)).await;
    settle().await;
    assert_eq!(bed.store.calls(Op::Mark), 1);
    assert_eq!(holders(&place), 0);
    sleep(secs(300)).await;
    assert!(bed.store.calls(Op::Mark) > 5);
    let list = bed.connections.under_way();
    assert_eq!(list.stop(Duration::ZERO).await, 1, "it still goes on");
}

/// The first readings of a store, which wait until this is dropped, so also when a test fails.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<bool>, std::sync::Condvar)>);

impl Gate {
    fn wait(&self) {
        let (open, changed) = &*self.0;
        let open = open.lock().unwrap();
        drop(changed.wait_while(open, |open| !*open).unwrap());
    }
}

/// Opens its [`Gate`] when it is dropped.
struct Opens(Gate);

impl Drop for Opens {
    fn drop(&mut self) {
        let (open, changed) = &*self.0 .0;
        *open.lock().unwrap_or_else(|e| e.into_inner()) = true;
        changed.notify_all();
    }
}

/// The store does not answer the question before the decision for one user. Each of that user's
/// requests goes on after 5 seconds, with "not known" and not with "has to sign in". Another user
/// waits for nothing. A reading keeps the place of its request until the store lets go of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_hangs_holds_the_question_up_for_five_seconds() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.sign_in(&bob(), 1);
    let gate = Gate::default();
    let opens = Opens(gate.clone());
    bed.store.on(move |_, op, n| {
        if op == Op::Read && n <= 3 {
            gate.wait();
        }
        None
    });
    let place = Arc::new(());
    let began = std::time::Instant::now();
    let asks: Vec<_> = (0..3)
        .map(|_| {
            let (bed, place) = (bed.clone(), place.clone());
            tokio::spawn(async move {
                let user = alice();
                let question = bed.needs_sign_in(&user);
                let needs = crate::place::holding(place, question).await;
                (needs, began.elapsed())
            })
        })
        .collect();
    while bed.store.calls(Op::Read) < 3 {
        assert!(began.elapsed() < secs(4));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!bed.needs_sign_in(&bob()).await);
    assert_eq!(bed.get(&bob()).await, token("access+tracker+bob+2"));
    assert!(began.elapsed() < secs(5), "another user does not wait");
    for ask in asks {
        let ask = tokio::time::timeout(secs(20), ask).await;
        let (needs, took) = ask.expect("the question has an end").unwrap();
        assert!(!needs, "it is not known");
        assert!((secs(5)..secs(20)).contains(&took), "{took:?}");
    }
    assert_eq!(holders(&place), 3);
    drop(opens);
    while holders(&place) > 0 {
        assert!(began.elapsed() < secs(40));
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Users, issuers, providers and tenants have tokens of their own.
#[tokio::test(start_paused = true)]
async fn no_token_crosses() {
    let store = Arc::new(FakeStore::default());
    let beds = [
        bed_of(TenantId::default_tenant(), store.clone(), settings(|_| ())),
        bed_of(TenantId::parse("acme").unwrap(), store, settings(|_| ())),
    ];
    let whos = [
        alice(),
        bob(),
        who("code", "alice"),
        In {
            issuer: OTHER_IDP.into(),
            ..alice()
        },
    ];
    let mut all = Vec::new();
    for (tenant, bed) in beds.iter().enumerate() {
        for (n, who) in whos.iter().enumerate() {
            let refresh = format!("tenant{tenant}+who{n}+1");
            let credential = bed
                .kept(who)
                .with_token(CredentialKind::RefreshToken, Zeroizing::new(refresh));
            // Not `sign_in`, which would delete the row of the other tenant.
            let row = UserConnection {
                at: ConnectionRef {
                    id: format!("{tenant}{n}"),
                    version: 1,
                },
                provider: who.provider.clone(),
                user: ConnectionUser::new(who.issuer.as_str(), who.user_key.as_str()).unwrap(),
                credential: Some(credential.unwrap()),
                created_at: bed.wall(),
                updated_at: bed.wall(),
            };
            let mut rows = bed.store.rows.lock().unwrap();
            rows.push((bed.tenant.clone(), row));
            all.push((bed, who, format!("access+tenant{tenant}+who{n}+2")));
        }
    }
    let got = join_all(all.iter().map(|(bed, who, _)| bed.get(who))).await;
    for ((_, _, text), got) in all.iter().zip(got) {
        assert_eq!(got, token(text));
    }
    for (bed, who, text) in &all {
        assert_eq!(bed.get(who).await, token(text));
        for (other_bed, other, other_text) in &all {
            let same = std::ptr::eq(*bed, *other_bed) && who == other;
            assert_eq!(other_bed.searched(other, text), same, "{other_text}");
        }
    }
    assert_eq!(beds.map(|bed| bed.tool.asked().len()), [4, 4]);
}

/// A task that ends without a result lets go of everything: the calls get an answer, and the
/// next refresh works.
#[tokio::test(start_paused = true)]
async fn a_refresh_that_breaks_lets_go() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, n| async move {
        assert!(n > 1, "the first one breaks");
        Ok(rotated(&token))
    });
    assert_eq!(bed.get(&alice()).await, later(10));
    assert_eq!(bed.host.counted(), [Outcome::Broken]);
    sleep(secs(10)).await;
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
}

// --- what the tool says -------------------------------------------------------------------

/// Every answer but a refusal leaves the row as it is. The agents get what the plan says, and
/// the tool is not asked again until the rest is over.
#[tokio::test(start_paused = true)]
async fn an_answer_without_a_token_leaves_the_row() {
    let busy = |retry_after_seconds| AskError::Busy {
        retry_after_seconds,
    };
    let cases = [
        (
            AskError::NotAccepted,
            Err(No::Unusable),
            Outcome::NotAccepted,
            10,
            1,
        ),
        (
            AskError::Unreadable,
            Err(No::Unusable),
            Outcome::Unreadable,
            10,
            1,
        ),
        (busy(None), later(10), Outcome::Busy, 10, 1),
        (busy(Some(3)), later(10), Outcome::Busy, 10, 1),
        (busy(Some(40)), later(40), Outcome::Busy, 40, 1),
        (busy(Some(4000)), later(60), Outcome::Busy, 60, 1),
        (
            AskError::NoConnection,
            later(10),
            Outcome::NoConnection,
            10,
            1,
        ),
        (AskError::NoAnswer, later(10), Outcome::NoAnswer, 10, 2),
        (AskError::TimedOut, later(10), Outcome::NoAnswer, 10, 2),
    ];
    for (error, told, outcome, rest, asked) in cases {
        let bed = bed();
        bed.sign_in(&alice(), 1);
        let before = bed.store.state(&alice());
        bed.tool.answer(move |_, _| async move { Err(error) });
        assert_eq!(bed.get(&alice()).await, told, "{error:?}");
        assert_eq!(bed.host.counted(), [outcome]);
        assert_eq!(bed.tool.asked().len(), asked, "{error:?}");
        sleep(secs(rest - 1)).await;
        let still = match told {
            Err(No::NotNow(_)) => later(1),
            told => told,
        };
        assert_eq!(bed.get(&alice()).await, still, "{error:?}");
        assert!(!bed.needs_sign_in(&alice()).await);
        assert_eq!(bed.tool.asked().len(), asked, "{error:?}");
        assert_eq!(bed.store.state(&alice()), before, "{error:?}");
        assert!(bed.host.ended().is_empty() && bed.tool.ended().is_empty());
        bed.tool
            .answer(|token, _| async move { Ok(rotated(&token)) });
        sleep(secs(1)).await;
        assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    }
}

/// A login that the tool refuses is marked once, with one record, and every call is told that
/// the user has to sign in. Nothing is asked after that.
#[tokio::test(start_paused = true)]
async fn a_refused_login_ends_once() {
    let bed = Arc::new(bed());
    let id = bed.sign_in(&alice(), 1);
    bed.sign_in(&bob(), 1);
    let (connections, tool) = (bed.connections.clone(), bed.tool.clone());
    bed.store.on(move |_, op, _| {
        if op == Op::Mark {
            assert!(
                connections.is_closed(&alice()),
                "marked before it was closed"
            );
            assert_eq!(tool.asked().len(), 1);
        }
        None
    });
    bed.tool.answer(|token, _| async move {
        match token.as_str() {
            "tracker+alice+1" => Err(AskError::Refused),
            _ => Ok(rotated(&token)),
        }
    });
    let who = alice();
    let got = join_all((0..5).map(|_| bed.get(&who))).await;
    assert!(got.iter().all(|got| *got == Err(No::SignIn)), "{got:?}");
    let marked = Some((id.clone(), 2, None));
    assert_eq!(bed.store.state(&alice()), marked);
    assert!(bed.needs_sign_in(&alice()).await);
    assert!(!bed.connections.is_closed(&alice()), "the row says it now");
    sleep(secs(100)).await;
    assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
    assert_eq!(bed.tool.asked(), ["tracker+alice+1"]);
    let ended = bed.host.ended();
    assert_eq!(ended.len(), 1);
    assert_eq!(
        (ended[0].id.as_str(), ended[0].provider.as_str()),
        (id.as_str(), "tracker")
    );
    assert_eq!(
        (ended[0].user.issuer(), ended[0].user.key()),
        (IDP, "alice")
    );
    assert_eq!(ended[0].account.as_deref(), Some("An Account"));
    assert_eq!(bed.host.counted()[0], Outcome::Refused);
    assert!(bed.tool.ended().is_empty());
    assert_eq!(bed.get(&bob()).await, token("access+tracker+bob+2"));
}

/// After no answer the same refresh token is sent once more, 2 seconds later, and never a third
/// time by itself. What decides whether it may be sent is looked at again before that.
#[tokio::test(start_paused = true)]
async fn no_answer_is_tried_once_more() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    bed.tool.answer(|token, n| async move {
        match n {
            1 => Err(AskError::NoAnswer),
            _ => Ok(rotated(&token)),
        }
    });
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    let asked = bed.tool.0.asked.lock().unwrap().clone();
    assert_eq!(bed.tool.asked(), ["tracker+alice+1", "tracker+alice+1"]);
    let between = asked[1].1 - asked[0].1;
    assert!((secs(2)..secs(3)).contains(&between), "{between:?}");

    for change in 0..3 {
        let bed = Arc::new(self::bed());
        bed.sign_in(&alice(), 1);
        bed.tool
            .answer(|_, _| async move { Err(AskError::NoAnswer) });
        let call = bed.call(&alice());
        sleep(secs(1)).await;
        assert_eq!(bed.tool.asked().len(), 1);
        let told = match change {
            0 => {
                bed.host.follows.store(true, Ordering::SeqCst);
                later(10)
            }
            1 => {
                bed.again(|c| tracker(c).client_id = "another".into());
                SOON
            }
            _ => {
                Bed::disconnect(&bed.connections, &bed.store, &alice());
                let _ = bed.connections.close(&alice());
                Err(No::SignIn)
            }
        };
        assert_eq!(call.await.unwrap(), told, "{change}");
        assert_eq!(bed.tool.asked().len(), 1, "{change}");
        assert_eq!(bed.host.counted(), [Outcome::NotSent]);
    }
}

/// A tool that could not be connected to is paused for 5 seconds, for every user, and no other
/// tool is.
#[tokio::test(start_paused = true)]
async fn no_connection_pauses_the_tool() {
    let bed = Arc::new(bed());
    for who in [alice(), bob(), who("code", "alice")] {
        bed.sign_in(&who, 1);
    }
    bed.tool.answer(|token, _| async move {
        match token.as_str() {
            "tracker+alice+1" => Err(AskError::NoConnection),
            _ => Ok(rotated(&token)),
        }
    });
    assert_eq!(bed.get(&alice()).await, later(10));
    sleep(secs(1)).await;
    assert_eq!(bed.get(&bob()).await, later(4));
    assert_eq!(bed.tool.asked().len(), 1);
    assert_eq!(
        bed.get(&who("code", "alice")).await,
        token("access+code+alice+2")
    );
    sleep(secs(4)).await;
    assert_eq!(bed.get(&bob()).await, token("access+tracker+bob+2"));
}

/// At most 64 requests at once go to one tool. One more waits for 5 seconds and is told "not
/// now", and no other tool is held up.
#[tokio::test(start_paused = true)]
async fn sixty_four_requests_at_one_tool() {
    let bed = Arc::new(bed());
    let users: Vec<_> = (0..=PLACES)
        .map(|n| who("tracker", &format!("u{n}")))
        .collect();
    for who in users.iter().chain([&who("code", "alice")]) {
        bed.sign_in(who, 1);
    }
    bed.tool.answer(|token, _| async move {
        if token.starts_with("tracker") {
            sleep(secs(8)).await;
        }
        Ok(rotated(&token))
    });
    let calls: Vec<_> = users.iter().map(|who| bed.call(who)).collect();
    settle().await;
    assert_eq!(bed.tool.asked().len(), PLACES);
    assert_eq!(
        bed.get(&who("code", "alice")).await,
        token("access+code+alice+2")
    );
    let got: Vec<_> = join_all(calls)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(got.iter().filter(|got| got.is_ok()).count(), PLACES);
    let refused: Vec<_> = got.iter().filter(|got| got.is_err()).collect();
    assert_eq!(refused, [&SOON]);
    assert_eq!(bed.tool.0.most.load(Ordering::SeqCst), PLACES + 1);
    assert_eq!(
        bed.host
            .counted()
            .iter()
            .filter(|o| **o == Outcome::NoPlace)
            .count(),
        1
    );
}

/// An access token with no `expires_in` is used for an hour, a short one for half its life, and
/// any other until 30 seconds before its end.
#[tokio::test(start_paused = true)]
async fn how_long_an_access_token_is_used() {
    for (expires_in, used_for) in [(None, 3600), (Some(40), 20), (Some(600), 570)] {
        let bed = bed();
        bed.sign_in(&alice(), 1);
        bed.tool.answer(move |token, _| async move {
            let mut refreshed = rotated(&token);
            refreshed.access.expires_in = expires_in.map(secs);
            Ok(refreshed)
        });
        bed.get(&alice()).await.unwrap();
        sleep(secs(used_for - 1)).await;
        assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
        sleep(secs(1)).await;
        assert_eq!(
            bed.get(&alice()).await,
            token("access+tracker+alice+3"),
            "{expires_in:?}"
        );
    }
}

// --- the store ----------------------------------------------------------------------------

/// The tool is not asked unless the store can take the new refresh token.
#[tokio::test(start_paused = true)]
async fn a_store_that_is_not_ready_sends_nothing() {
    let leader = AuditError::NotLeader { epoch: None };
    type Error = fn() -> AuditError;
    let faults: [(Op, Error, Got); 6] = [
        (Op::Read, storage, later(5)),
        (Op::Ready, storage, later(5)),
        (
            Op::Read,
            || sealing(SealingFault::Unavailable),
            Err(No::Keys),
        ),
        (
            Op::Ready,
            || sealing(SealingFault::Withdrawn),
            Err(No::Keys),
        ),
        (Op::Ready, || sealing(SealingFault::NotConfigured), later(5)),
        (Op::Ready, || AuditError::LeaderFenced { epoch: None }, SOON),
    ];
    assert!(is_not_leading(&leader));
    for (n, (at, error, told)) in faults.into_iter().enumerate() {
        let bed = bed();
        bed.sign_in(&alice(), 1);
        bed.store
            .on(move |_, op, _| (op == at).then(|| Fault::Before(error())));
        assert_eq!(bed.get(&alice()).await, told, "{n}");
        assert!(bed.tool.asked().is_empty(), "{n}");
        assert_eq!(bed.host.counted(), [Outcome::NotReady], "{n}");
        // The question before the decision does not say what cannot be known.
        assert!(!bed.needs_sign_in(&alice()).await, "{n}");
        bed.store.off();
        assert_eq!(
            bed.get(&alice()).await,
            token("access+tracker+alice+2"),
            "{n}"
        );
    }
}

/// A store that fails after the tool's answer is tried again. The calls get "not now" at the
/// first fault, the used refresh token is not sent again, and once the store is back the new one
/// is there.
#[tokio::test(start_paused = true)]
async fn a_new_refresh_token_waits_for_the_store() {
    let bed = Arc::new(bed());
    bed.sign_in(&alice(), 1);
    let broken = Arc::new(AtomicBool::new(true));
    let is_broken = broken.clone();
    bed.store.on(move |_, op, _| {
        let fails = op == Op::Replace && is_broken.load(Ordering::SeqCst);
        fails.then(|| Fault::Before(storage()))
    });
    assert_eq!(bed.get(&alice()).await, later(5));
    for _ in 0..10 {
        sleep(secs(3)).await;
        let got = bed.call(&alice());
        settle().await;
        assert!(got.is_finished(), "told at once");
        assert_eq!(got.await.unwrap(), later(5));
    }
    // Others are not held up at the tool meanwhile.
    let places = bed.connections.places_at_tool(&alice()).unwrap();
    assert_eq!(places.available_permits(), PLACES);
    broken.store(false, Ordering::SeqCst);
    sleep(secs(6)).await;
    assert_eq!(
        bed.store.token(&alice()).as_deref(),
        Some("tracker+alice+2")
    );
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    assert_eq!(bed.tool.asked().len(), 1);
    assert_eq!(bed.host.counted(), [Outcome::Refreshed]);
}

/// After a minute the new refresh token is given up. The row still has the old one, which is
/// sent after the rest: only the tool can say whether it still takes it.
#[tokio::test(start_paused = true)]
async fn a_store_that_fails_for_a_minute_loses_the_token() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.store
        .on(|_, op, _| (op == Op::Replace).then(|| Fault::Before(storage())));
    assert_eq!(bed.get(&alice()).await, later(5));
    sleep(secs(50)).await;
    assert!(bed.host.counted().is_empty(), "it still tries");
    sleep(secs(11)).await;
    assert_eq!(bed.host.counted(), [Outcome::Lost]);
    assert_eq!(
        bed.connections.newest(
            &alice(),
            &bed.key("tracker", &alice(), "planner"),
            &bed.logins.settings().providers["tracker"],
        ),
        None,
        "a token whose login is not stored"
    );
    bed.store.off();
    sleep(secs(10)).await;
    bed.get(&alice()).await.unwrap();
    assert_eq!(bed.tool.asked(), ["tracker+alice+1", "tracker+alice+1"]);
}

/// A fault that came with the answer to a commit does not say that nothing was written: the
/// token is in the row, and it is used.
#[tokio::test(start_paused = true)]
async fn a_commit_whose_answer_was_lost_counts() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.store
        .on(|_, op, n| (op == Op::Replace && n == 1).then(|| Fault::After(storage())));
    bed.tool
        .answer(|token, _| async move { Ok(rotated(&token)) });
    assert_eq!(bed.get(&alice()).await, later(5));
    sleep(secs(1)).await;
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
    assert_eq!(
        bed.store.token(&alice()).as_deref(),
        Some("tracker+alice+2")
    );
    assert_eq!(
        (bed.tool.asked().len(), bed.store.calls(Op::Replace)),
        // The same call again, which the store answers with "changed".
        (1, 2)
    );
}

/// A row that was sealed again has another version and the same token. The new token is stored
/// over it.
#[tokio::test(start_paused = true)]
async fn a_row_that_was_sealed_again_takes_the_new_token() {
    for times in [1, 5] {
        let bed = bed();
        bed.sign_in(&alice(), 1);
        bed.store.on(move |store, op, n| {
            if op == Op::Replace && n <= times {
                store.seal_again();
            }
            None
        });
        assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+2"));
        assert_eq!(
            bed.store.token(&alice()).as_deref(),
            Some("tracker+alice+2")
        );
        assert_eq!(bed.store.calls(Op::Replace), times + 1);
        assert_eq!(bed.tool.asked().len(), 1);
    }
    // The same for a mark.
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.tool
        .answer(|_, _| async move { Err(AskError::Refused) });
    bed.store.on(|store, op, n| {
        if op == Op::Mark && n == 1 {
            store.seal_again();
        }
        None
    });
    assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
    assert_eq!(bed.store.token(&alice()), None);
    assert_eq!(bed.host.ended().len(), 1);
}

/// A row that changes at every try ends the tries. The used refresh token is not sent again in
/// the same refresh.
#[tokio::test(start_paused = true)]
async fn a_row_that_always_changes_ends_the_tries() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.store.on(|store, op, _| {
        if op == Op::Replace {
            store.seal_again();
        }
        None
    });
    assert_eq!(bed.get(&alice()).await, later(10));
    assert_eq!(bed.host.counted(), [Outcome::Lost]);
    assert_eq!(bed.tool.asked().len(), 1);
}

/// What is kept beside a token after a refresh: the scopes when the tool names them, the end of
/// the new refresh token, the account as it was, and the day by the value in the file, counted
/// from the sign-in.
#[tokio::test(start_paused = true)]
async fn what_a_refresh_keeps() {
    for days in [None, Some(30)] {
        let bed = bed_with(|c| c.connect.as_mut().unwrap().max_connection_days = days);
        bed.sign_in(&alice(), 1);
        let (before, signed_in) = (bed.kept(&alice()), bed.wall());
        bed.tool.answer(|token, n| async move {
            let mut refreshed = rotated(&token);
            if n == 1 {
                refreshed.scopes = Some(vec!["less".into()]);
                refreshed.refresh_expires_in = Some(secs(50 * DAY));
            }
            Ok(refreshed)
        });
        advance(secs(5 * DAY)).await;
        let now =
            |bed: &Bed| Kept::of(&bed.store.row(&alice()).unwrap().credential.unwrap()).unwrap();
        bed.get(&alice()).await.unwrap();
        let kept = now(&bed);
        let ends_at = match days {
            None => before.ends_at,
            Some(days) => signed_in + time::Duration::days(i64::from(days)),
        };
        assert_eq!(kept.ends_at, ends_at);
        assert_eq!(kept.scopes, ["less"]);
        let end = signed_in + time::Duration::days(55);
        assert_eq!(kept.refresh_ends_at, Some(end));
        assert_eq!(
            (&kept.account, &kept.settings),
            (&before.account, &before.settings)
        );
        // The next answer names neither: the scopes stay, and the end was that of another token.
        advance(secs(DAY)).await;
        bed.get(&alice()).await.unwrap();
        let kept = now(&bed);
        assert_eq!(
            (kept.scopes, kept.refresh_ends_at),
            (vec!["less".to_owned()], None)
        );
        assert_eq!(kept.ends_at, ends_at);
    }
}

// --- a disconnect and a new sign-in -------------------------------------------------------

/// The steps of a refresh at which something can come in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Read,
    Ready,
    Asked,
    Stored,
}

const STEPS: [Step; 4] = [Step::Read, Step::Ready, Step::Asked, Step::Stored];

/// Run `then` once, at `step`: during the first read, the question to the store or the answer of
/// the tool, or before the store takes the new token (or before the second reading, when the
/// tool gives none).
fn at_step(
    bed: &Arc<Bed>,
    step: Step,
    rotates: bool,
    then: impl Fn(&FakeStore) + Send + Sync + 'static,
) {
    let then = Arc::new(then);
    let (hook, store) = (then.clone(), bed.store.clone());
    bed.store.on(move |store, op, n| {
        let stored = if rotates {
            (Op::Replace, 1)
        } else {
            (Op::Read, 2)
        };
        let here = match step {
            Step::Read => (Op::Read, 1),
            Step::Ready => (Op::Ready, 1),
            Step::Asked => return None,
            Step::Stored => stored,
        };
        if (op, n) == here {
            hook(store);
        }
        None
    });
    bed.tool.answer(move |token, n| {
        if step == Step::Asked && n == 1 {
            then(&store);
        }
        async move {
            Ok(if rotates {
                rotated(&token)
            } else {
                not_rotated(&token)
            })
        }
    });
}

/// A disconnect during a refresh wins, at every step: no call gets a token of the login. When the
/// tool had renewed it by then, the tool is asked to end what it gave.
#[tokio::test(start_paused = true)]
async fn a_disconnect_during_a_refresh_wins() {
    for rotates in [true, false] {
        for step in STEPS {
            let bed = Arc::new(bed());
            bed.sign_in(&alice(), 1);
            let connections = bed.connections.clone();
            at_step(&bed, step, rotates, move |store| {
                Bed::disconnect(&connections, store, &alice());
            });
            let case = format!("{step:?} {rotates}");
            assert_eq!(bed.get(&alice()).await, Err(No::SignIn), "{case}");
            settle().await;
            assert_eq!(bed.store.state(&alice()), None, "{case}");
            assert_eq!(bed.get(&alice()).await, Err(No::SignIn), "{case}");
            assert!(bed.connections.to_search_for(&alice()).is_empty(), "{case}");
            let asked = bed.tool.asked().len();
            if step == Step::Read {
                assert_eq!(asked, 0, "{case}");
            }
            // What the tool gave is ended there.
            let refresh = if rotates {
                "tracker+alice+2"
            } else {
                "tracker+alice+1"
            };
            let login = (
                Credential::Refresh(Secret::new(refresh.into())),
                Some(Secret::new("access+tracker+alice+2".into())),
            );
            assert_eq!(bed.tool.ended(), vec![login; asked], "{case}");
            assert!(
                bed.host.ended().is_empty(),
                "{case}: the tool did not refuse it"
            );
        }
    }
}

/// An operator's delete closes all entries of the user, goes on without the places and deletes the
/// rows while a refresh runs: at every step the refresh gives no token out and stores nothing, and
/// the entry of another user stays open.
#[tokio::test(start_paused = true)]
async fn an_operators_delete_during_a_refresh_wins() {
    for rotates in [true, false] {
        for step in STEPS {
            let bed = Arc::new(bed());
            bed.sign_in(&bob(), 1);
            bed.sign_in(&alice(), 1);
            let connections = bed.connections.clone();
            at_step(&bed, step, rotates, move |store| {
                let who = alice();
                let closed = connections.delete_all_of(&who.issuer, &who.user_key);
                assert!(closed.iter().any(|(closed, _)| *closed == who));
                store.delete(&who);
                for (who, closing) in closed {
                    connections.deleted(&who, closing.number);
                }
            });
            let case = format!("{step:?} {rotates}");
            assert_eq!(bed.get(&alice()).await, Err(No::SignIn), "{case}");
            settle().await;
            assert_eq!(bed.store.state(&alice()), None, "{case}");
            assert_eq!(bed.get(&alice()).await, Err(No::SignIn), "{case}");
            assert!(bed.connections.to_search_for(&alice()).is_empty(), "{case}");
            assert!(bed.store.row(&bob()).is_some(), "{case}");
            assert!(!bed.connections.is_closed(&bob()), "{case}");
        }
    }
}

/// While the entry is closed and the row still there, a refresh that runs gives nothing out, and
/// the row it leaves is the one that is about to go.
#[tokio::test(start_paused = true)]
async fn a_closed_entry_answers_for_the_row() {
    for rotates in [true, false] {
        for step in STEPS {
            let bed = Arc::new(bed());
            bed.sign_in(&alice(), 1);
            let connections = bed.connections.clone();
            at_step(&bed, step, rotates, move |_| {
                let _ = connections.close(&alice());
            });
            assert_eq!(
                bed.get(&alice()).await,
                Err(No::SignIn),
                "{step:?} {rotates}"
            );
            assert!(bed.store.row(&alice()).is_some());
            assert!(bed.needs_sign_in(&alice()).await);
            assert!(bed.connections.to_search_for(&alice()).is_empty());
            assert!(
                bed.tool.ended().is_empty(),
                "whoever closed it ends the login"
            );
            let asked = matches!(step, Step::Asked | Step::Stored);
            assert_eq!(bed.tool.asked().len(), usize::from(asked), "{step:?}");
        }
    }
}

/// The question before the decision reads the row, and a disconnect closes the entry meanwhile:
/// the entry counts, and not the row that was read.
#[tokio::test(start_paused = true)]
async fn a_disconnect_during_the_question_counts() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    assert!(!bed.needs_sign_in(&alice()).await);
    let connections = bed.connections.clone();
    bed.store.on(move |_, op, _| {
        assert_eq!(op, Op::Read);
        let _ = connections.close(&alice());
        None
    });
    assert!(bed.needs_sign_in(&alice()).await);
    assert_eq!(bed.store.calls(Op::Read), 2);
}

/// A new sign-in that another node stored during a refresh counts: its login is used, the new
/// token of the old one is dropped, and nothing is ended at the tool, which could end the newer
/// login too.
#[tokio::test(start_paused = true)]
async fn a_newer_row_is_used_and_nothing_is_ended() {
    for rotates in [true, false] {
        for step in STEPS {
            let bed = Arc::new(bed());
            bed.sign_in(&alice(), 1);
            let newer = bed
                .kept(&alice())
                .with_token(
                    CredentialKind::RefreshToken,
                    Zeroizing::new("tracker+newer+1".into()),
                )
                .unwrap();
            let (tenant, at) = (bed.tenant.clone(), bed.wall());
            at_step(&bed, step, rotates, move |store| {
                store.put(&tenant, &alice(), newer.clone(), at);
            });
            let case = format!("{step:?} {rotates}");
            assert_eq!(
                bed.get(&alice()).await,
                token("access+tracker+newer+2"),
                "{case}"
            );
            assert!(!bed.searched(&alice(), "access+tracker+alice+2"), "{case}");
            let stored = if rotates {
                "tracker+newer+2"
            } else {
                "tracker+newer+1"
            };
            assert_eq!(bed.store.token(&alice()).as_deref(), Some(stored), "{case}");
            assert!(bed.tool.ended().is_empty(), "{case}");
            assert!(bed.tool.asked().len() <= 2, "{case}");
        }
    }
}

/// A disconnect and a new sign-in after it, on this node: the sign-in waits for the refresh, and
/// the entry it opens has nothing of the old login.
#[tokio::test(start_paused = true)]
async fn a_disconnect_and_a_new_sign_in_during_a_refresh() {
    for rotates in [true, false] {
        for step in STEPS {
            let bed = Arc::new(bed());
            bed.sign_in(&alice(), 1);
            let connections = bed.connections.clone();
            let closing = Arc::new(Mutex::new(None));
            let closed = closing.clone();
            at_step(&bed, step, rotates, move |store| {
                *closed.lock().unwrap() = Some(connections.close(&alice()).number);
                store.delete(&alice());
            });
            let call = bed.call(&alice());
            settle().await;
            let place = bed.connections.place(&alice()).await;
            assert!(closing.lock().unwrap().is_some());
            let id = bed.sign_in(&alice(), 8);
            let opening = Opening {
                id,
                token: Secret::new("access+the-first+1".into()),
                life: Life::Ends {
                    expires_in: Some(secs(3600)),
                    sent: bed.connections.now(),
                },
                signed_in: bed.wall(),
                stored_end: None,
                settings: bed.kept(&alice()).settings,
            };
            bed.connections.signed_in(&place, opening);
            drop(place);
            let case = format!("{step:?} {rotates}");
            assert_eq!(call.await.unwrap(), Err(No::SignIn), "{case}");
            let key = bed.key("tracker", &alice(), "planner");
            let settings = &bed.logins.settings().providers["tracker"];
            let newest = bed.connections.newest(&alice(), &key, settings).unwrap();
            assert!(newest == UserCredential::new(&key, "access+the-first+1", None).unwrap());
            assert!(!bed.searched(&alice(), "access+tracker+alice+2"), "{case}");
            assert_eq!(
                bed.store.token(&alice()).as_deref(),
                Some("tracker+alice+8")
            );
            // The one who closed it first does not drop what the sign-in opened.
            let number = closing.lock().unwrap().unwrap();
            bed.connections.drop_closed(&alice(), number);
            assert!(bed.connections.newest(&alice(), &key, settings).is_some());
        }
    }
}

/// A refusal of the old login that comes late leaves the newer row alone, and its login is used.
#[tokio::test(start_paused = true)]
async fn a_late_refusal_leaves_a_newer_row_alone() {
    for at in [None, Some((Op::Read, 2)), Some((Op::Mark, 1))] {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let newer = bed
            .kept(&alice())
            .with_token(
                CredentialKind::RefreshToken,
                Zeroizing::new("tracker+newer+1".into()),
            )
            .unwrap();
        let (tenant, wall) = (bed.tenant.clone(), bed.wall());
        let sign_in = Arc::new(move |store: &FakeStore| {
            store.put(&tenant, &alice(), newer.clone(), wall);
        });
        let (hook, store) = (sign_in.clone(), bed.store.clone());
        bed.store.on(move |store, op, n| {
            if at == Some((op, n)) {
                hook(store);
            }
            None
        });
        bed.tool.answer(move |token, n| {
            if n == 1 && at.is_none() {
                sign_in(&store);
            }
            async move {
                match token.as_str() {
                    "tracker+alice+1" => Err(AskError::Refused),
                    _ => Ok(rotated(&token)),
                }
            }
        });
        assert_eq!(
            bed.get(&alice()).await,
            token("access+tracker+newer+2"),
            "{at:?}"
        );
        assert!(bed.host.ended().is_empty(), "{at:?}");
        assert_eq!(
            bed.store.token(&alice()).as_deref(),
            Some("tracker+newer+2"),
            "{at:?}"
        );
        assert!(!bed.needs_sign_in(&alice()).await);
    }
}

/// A mark that the store does not take is tried again without the place, so the user can sign in
/// meanwhile, and the entry stays closed until the store has said what became of the row.
#[tokio::test(start_paused = true)]
async fn a_mark_is_tried_until_the_store_takes_it() {
    for committed in [false, true] {
        for new_sign_in in [false, true] {
            let case = format!("{committed} {new_sign_in}");
            let bed = Arc::new(bed());
            bed.sign_in(&alice(), 1);
            let broken = Arc::new(AtomicBool::new(true));
            let is_broken = broken.clone();
            bed.store.on(move |_, op, _| {
                let fails = op == Op::Mark && is_broken.load(Ordering::SeqCst);
                fails.then(|| match committed {
                    true => Fault::After(storage()),
                    false => Fault::Before(storage()),
                })
            });
            bed.tool
                .answer(|_, _| async move { Err(AskError::Refused) });
            assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
            // Not from the row, which may have its token still.
            assert!(bed.connections.is_closed(&alice()));
            assert!(bed.needs_sign_in(&alice()).await);
            assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
            assert!(bed.host.ended().is_empty());
            let place = tokio::time::timeout(secs(1), bed.connections.place(&alice())).await;
            drop(place.expect("the place is free"));
            if new_sign_in {
                bed.store.delete(&alice());
                bed.sign_in(&alice(), 8);
            }
            sleep(secs(20)).await;
            broken.store(false, Ordering::SeqCst);
            sleep(secs(31)).await;
            assert!(!bed.connections.is_closed(&alice()), "{case}");
            assert_eq!(bed.tool.asked().len(), 1, "{case}");
            // With a newer row the one that was refused is gone, and says nothing more. Not even
            // when it was marked before: the store does not know the id any more.
            let ended = usize::from(!new_sign_in);
            assert_eq!(bed.host.ended().len(), ended, "{case}");
            assert_eq!(bed.needs_sign_in(&alice()).await, !new_sign_in, "{case}");
        }
    }
}

// --- settings, age and leadership ---------------------------------------------------------

/// Nothing is sent for a row that was made with other settings. The row stays, and with the old
/// settings the next call works.
#[tokio::test(start_paused = true)]
async fn a_row_of_other_settings_is_not_used() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.get(&alice()).await.unwrap();
    let before = bed.store.state(&alice());
    let changes: [fn(&mut Config); 4] = [
        |c| tracker(c).client_id = "another".into(),
        |c| tracker(c).token_url = Some("https://elsewhere.test/token".into()),
        |c| c.upstreams[1].url = "https://elsewhere.test/mcp".into(),
        |c| c.idps[0].user_key_claim = Some(attenuo_token::UserKeyClaim::Oid),
    ];
    for change in changes {
        let now = bed.again(change);
        assert_eq!(now.get(&alice()).await, Err(No::SignIn));
        assert!(now.needs_sign_in(&alice()).await);
        assert_eq!(now.tool.asked().len(), 1);
        assert_eq!(bed.store.state(&alice()), before);
        // The build from before has none either, from memory or from the tool.
        assert_eq!(bed.get(&alice()).await, SOON);
        assert!(!bed.needs_sign_in(&alice()).await, "it cannot say");
    }
    let back = bed.again(|_| ());
    assert_eq!(back.get(&alice()).await, token("access+tracker+alice+3"));
}

/// Settings that change while the store is asked whether it is ready, or during the call: the
/// tool is not asked, or its answer is stored and not used.
#[tokio::test(start_paused = true)]
async fn settings_that_change_during_a_refresh() {
    for step in STEPS {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let connections = bed.connections.clone();
        at_step(&bed, step, true, move |_| {
            connections.put_in_force(&settings(|c| tracker(c).client_id = "another".into()));
        });
        assert_eq!(bed.get(&alice()).await, SOON, "{step:?}");
        let sent = matches!(step, Step::Asked | Step::Stored);
        assert_eq!(bed.tool.asked().len(), usize::from(sent), "{step:?}");
        // The row keeps the settings that the tool was asked with.
        let row = bed.store.row(&alice()).unwrap().credential.unwrap();
        assert_eq!(
            Kept::of(&row).unwrap().settings,
            bed.kept(&alice()).settings
        );
        assert_eq!(
            row.token(),
            if sent {
                "tracker+alice+2"
            } else {
                "tracker+alice+1"
            }
        );
        assert!(
            bed.connections.to_search_for(&alice()).is_empty(),
            "{step:?}"
        );
    }
}

/// A connection past its age is not used, from the row or from memory. The age counts from the
/// sign-in.
#[tokio::test(start_paused = true)]
async fn a_connection_past_its_age_is_not_used() {
    let bed = bed_with(|c| c.connect.as_mut().unwrap().max_connection_days = Some(2));
    bed.sign_in(&alice(), 1);
    advance(secs(2 * DAY - 100)).await;
    bed.get(&alice()).await.unwrap();
    assert!(!bed.needs_sign_in(&alice()).await);
    advance(secs(100)).await;
    // Its access token is good for most of an hour still.
    assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
    assert!(bed.needs_sign_in(&alice()).await);
    advance(secs(DAY)).await;
    assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
    assert_eq!(bed.tool.asked().len(), 1);
    assert!(
        bed.store.row(&alice()).is_some(),
        "the daily look deletes it"
    );
    // Without a value in the file the day that is stored counts, here of the first refresh.
    let bed = bed.again(|_| ());
    assert_eq!(bed.get(&alice()).await, Err(No::SignIn));
    let bed = bed.again(|c| c.connect.as_mut().unwrap().max_connection_days = Some(9));
    assert_eq!(bed.get(&alice()).await, token("access+tracker+alice+3"));
}

/// The age ends while the store is asked whether it is ready: the tool is not asked.
#[tokio::test(start_paused = true)]
async fn the_age_is_looked_at_right_before_the_call() {
    let bed = Arc::new(bed_with(|c| {
        c.connect.as_mut().unwrap().max_connection_days = Some(1)
    }));
    bed.sign_in(&alice(), 1);
    // Every place at the tool is taken for 4 seconds.
    let places = bed.connections.places_at_tool(&alice()).unwrap();
    let all = places
        .acquire_many_owned(u32::try_from(PLACES).unwrap())
        .await
        .unwrap();
    advance(secs(DAY - 3)).await;
    let call = bed.call(&alice());
    sleep(secs(4)).await;
    drop(all);
    assert_eq!(call.await.unwrap(), Err(No::SignIn));
    assert!(bed.tool.asked().is_empty());
}

/// A token that never ends is used without the tool, for as long as the entry allows it.
#[tokio::test(start_paused = true)]
async fn a_token_that_never_ends() {
    let bed = bed();
    let who = who("code", "alice");
    bed.sign_in_for_ever(&who, "a-token-for-ever");
    let not_allowed = |c: &mut Config| c.upstream_providers[1].allow_non_expiring = false;
    for _ in 0..2 {
        let bed = bed.again(|_| ());
        assert!(!bed.needs_sign_in(&who).await);
        assert_eq!(bed.get(&who).await, token("a-token-for-ever"));
        advance(secs(DAY)).await;
        assert_eq!(bed.get(&who).await, token("a-token-for-ever"));
        // The settings change and the digest does not, so the entry in memory stays.
        let bed = bed.again(not_allowed);
        assert!(bed.needs_sign_in(&who).await);
        assert_eq!(bed.get(&who).await, Err(No::SignIn));
        bed.connections.drop_open();
        assert!(bed.needs_sign_in(&who).await);
        assert_eq!(bed.get(&who).await, Err(No::SignIn));
    }
    assert!(bed.tool.asked().is_empty());
    assert!(bed.store.row(&who).unwrap().credential.is_some());
}

/// A node that does not lead, or stops leading, asks no tool and gives nothing out. What the
/// tool gave during the last term is stored, if the store takes it, and not used here.
#[tokio::test(start_paused = true)]
async fn a_node_that_does_not_lead_sends_nothing() {
    for step in STEPS {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let host = bed.host.clone();
        at_step(&bed, step, true, move |_| {
            host.follows.store(true, Ordering::SeqCst)
        });
        assert_eq!(bed.get(&alice()).await, SOON, "{step:?}");
        assert_eq!(bed.host.counted(), [Outcome::NotSent], "{step:?}");
        let sent = matches!(step, Step::Asked | Step::Stored);
        assert_eq!(bed.tool.asked().len(), usize::from(sent), "{step:?}");
        assert!(
            bed.connections.to_search_for(&alice()).is_empty(),
            "{step:?}"
        );
    }
    let bed = bed();
    let who = who("code", "alice");
    bed.sign_in_for_ever(&who, "a-token-for-ever");
    bed.host.follows.store(true, Ordering::SeqCst);
    assert_eq!(bed.get(&who).await, SOON);
}

/// A node that is replaced while it tries the store again stops at once.
#[tokio::test(start_paused = true)]
async fn a_replaced_node_stops_storing() {
    for by_the_store in [true, false] {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let host = bed.host.clone();
        bed.store.on(move |_, op, n| {
            if op != Op::Replace {
                return None;
            }
            if n == 3 && !by_the_store {
                host.follows.store(true, Ordering::SeqCst);
            }
            Some(Fault::Before(if n == 3 && by_the_store {
                AuditError::LeaderFenced { epoch: None }
            } else {
                storage()
            }))
        });
        let _ = bed.get(&alice()).await;
        sleep(secs(120)).await;
        assert_eq!(bed.store.calls(Op::Replace), 3, "{by_the_store}");
        assert_eq!(bed.host.counted(), [Outcome::Lost]);
        assert_eq!(bed.tool.asked().len(), 1);
    }
}

/// This node lost the lead and took it back during a refresh. What the refresh brings is not put
/// among the entries of the new term, though the node leads.
#[tokio::test(start_paused = true)]
async fn a_new_term_during_a_refresh() {
    for step in STEPS {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let host = bed.host.clone();
        at_step(&bed, step, true, move |_| {
            host.term.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(bed.get(&alice()).await, SOON, "{step:?}");
        assert!(
            bed.connections.to_search_for(&alice()).is_empty(),
            "{step:?}"
        );
        bed.store.off();
        assert_eq!(
            bed.get(&alice()).await,
            token("access+tracker+alice+3"),
            "{step:?}"
        );
    }
}

/// The tenant's keys go during a refresh: its access token is not put in memory, at whatever step
/// it was, and the next call reads the row again.
#[tokio::test(start_paused = true)]
async fn keys_that_go_during_a_refresh() {
    for step in STEPS {
        let bed = Arc::new(bed());
        bed.sign_in(&alice(), 1);
        let connections = bed.connections.clone();
        at_step(&bed, step, true, move |_| connections.drop_open());
        assert_eq!(bed.get(&alice()).await, SOON, "{step:?}");
        assert!(
            bed.connections.to_search_for(&alice()).is_empty(),
            "{step:?}"
        );
        bed.store.off();
        // The new refresh token was stored.
        assert_eq!(
            bed.store.token(&alice()).as_deref(),
            Some("tracker+alice+2")
        );
        assert_eq!(
            bed.get(&alice()).await,
            token("access+tracker+alice+3"),
            "{step:?}"
        );
    }
}

/// With a real store, whose rows are sealed: the refreshed token is in the row, a key that cannot
/// be had stops the refresh before the tool is asked, and a refused login has no token left.
#[tokio::test(start_paused = true)]
async fn with_a_store_that_seals() {
    let sealing = Arc::new(attenuo_audit::value_seal::testing::TestSealing::default());
    let store = attenuo_audit::SqliteLeaseStore::open_in_memory().unwrap();
    let store = Arc::new(store.with_value_sealing(sealing.clone()));
    let bed = bed();
    let logins = Logins::new(
        bed.tenant.clone(),
        settings(|_| ()),
        HashMap::from([("tracker".to_owned(), bed.tool.clone())]),
        bed.connections.clone(),
        store.clone(),
        bed.host.clone(),
    );
    let in_force = &logins.settings().providers["tracker"];
    let user = ConnectionUser::new(IDP, "alice").unwrap();
    let credential = bed.kept(&alice()).with_token(
        CredentialKind::RefreshToken,
        Zeroizing::new("tracker+alice+1".into()),
    );
    let put = store.put_user_connection(
        &bed.tenant,
        NewConnectionId::random().unwrap(),
        "tracker",
        &user,
        &credential.unwrap(),
        bed.wall(),
    );
    let id = put.unwrap().at.id;
    let key = bed.key("tracker", &alice(), "planner");
    let row = || {
        let row = store.user_connection(&bed.tenant, "tracker", &user);
        let row = row.unwrap().unwrap();
        assert_eq!(row.at.id, id);
        row.credential.map(|c| c.token().to_owned())
    };
    let get = || async {
        let got = logins.get(&alice(), &key, in_force).await;
        got.map(|(credential, _)| bed.text(&key, &credential))
    };

    assert_eq!(get().await, token("access+tracker+alice+2"));
    assert_eq!(row().as_deref(), Some("tracker+alice+2"));
    advance(secs(3600)).await;
    let away = attenuo_audit::value_seal::testing::unavailable;
    sealing.on_call(move |_, _| Err(away("the key service does not answer")));
    assert_eq!(get().await, Err(No::Keys));
    assert!(!logins.needs_sign_in(&alice(), in_force).await);
    assert_eq!(bed.tool.asked().len(), 1);
    sealing.no_hook();
    assert_eq!(get().await, token("access+tracker+alice+3"));
    assert_eq!(row().as_deref(), Some("tracker+alice+3"));
    advance(secs(3600)).await;
    bed.tool
        .answer(|_, _| async move { Err(AskError::Refused) });
    assert_eq!(get().await, Err(No::SignIn));
    assert_eq!(row(), None);
    assert_eq!(bed.host.ended().len(), 1);
    assert!(logins.needs_sign_in(&alice(), in_force).await);
}

/// The log lines of a store that fails name the provider, and no user and no token.
#[tokio::test(start_paused = true)]
async fn a_log_line_shows_no_user_and_no_token() {
    let logged = Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let bed = bed();
    bed.sign_in(&alice(), 1);
    bed.store
        .on(|_, op, _| (op == Op::Replace).then(|| Fault::Before(storage())));
    let _ = bed.get(&alice()).await;
    sleep(secs(70)).await;
    assert_eq!(bed.host.counted(), [Outcome::Lost]);
    assert_eq!(logged.lines("cannot be read or stored now").len(), 1);
    assert_eq!(logged.lines("could not be stored and is lost").len(), 1);
    assert_eq!(logged.lines("tracker").len(), 2);
    for secret in ["alice", IDP, "access+"] {
        assert_eq!(logged.lines(secret), Vec::<String>::new());
    }
}

/// `Debug` of what goes through here shows no token and no user.
#[tokio::test(start_paused = true)]
async fn debug_shows_nothing() {
    let bed = bed();
    bed.sign_in(&alice(), 1);
    let (credential, _) = bed.ask(&alice(), "planner").await.unwrap();
    let ended = EndedConnection {
        id: "id".into(),
        provider: "tracker".into(),
        user: ConnectionUser::new(IDP, "alice").unwrap(),
        account: None,
    };
    let shown = format!("{:?} {ended:?} {:?}", alice(), bed.logins.settings());
    assert!(!shown.contains("alice") && !shown.contains(IDP), "{shown}");
    assert!(!format!("{credential:?}").contains("access+"));
}

#[path = "interrupted_tests.rs"]
mod interrupted_tests;
#[path = "loopback_tests.rs"]
mod loopback_tests;
#[path = "rules_tests.rs"]
mod rules_tests;
#[path = "stores_tests.rs"]
mod stores_tests;
