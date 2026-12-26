//! The delegated keys over their whole life, on a clock the test sets, SQLite stores that
//! outlive a node, and an authority that can fail. Each test steps the manager by hand.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_audit::{
    AuditLog, AuditSink, AuditStore, DelegatedKeyRow, DelegatedKeysIn, ServerStore, SqliteAudit,
    SqliteLeaseStore,
};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, Clock, Decision, DecisionRecord, OriginatingUser, TenantId,
};
use attenuo_token::{
    DelegatedKey, ExternalSigner, IssuedToken, Issuer, IssuerConfig, KeyCertificate, SignerError,
    SignerErrorKind, TokenError,
};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use time::OffsetDateTime;

use super::manager::{Manager, Parts};
use super::schedule::{LEAD, TRAIL};
use super::{AdoptError, Gate, Keeper, KeyStatus};
use crate::cluster::{Leadership, Scope};
use crate::config::DelegatedKeyTimes;
use crate::issuer_keys::{IssuerKeys, SharedKeys};
use crate::metrics::Metrics;
use crate::tenant::TenantStores;

const T: i64 = 1_780_000_000;
const LIFETIME: i64 = 3_600;
const AHEAD: i64 = 300;
/// The longest lifetime of a token or an approval in these tests.
const LONGEST: i64 = 900;
/// The last use of a key first used at [`T`], and its `not_after`.
const CHANGE: i64 = T - LEAD + LIFETIME - TRAIL;
const END: i64 = T - LEAD + LIFETIME;

/// A clock set by hand, forward and back.
struct SetClock(AtomicI64, Mutex<Option<OnRead>>);

/// What to run at a read, and how many reads come before that one.
type OnRead = (usize, Box<dyn FnOnce() + Send>);

impl SetClock {
    fn new(now: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now), Mutex::default()))
    }

    /// Run `f` when it is read, after `reads` other reads.
    fn on_read_after(&self, reads: usize, f: impl FnOnce() + Send + 'static) {
        *self.1.lock().unwrap() = Some((reads, Box::new(f)));
    }
}

impl std::fmt::Debug for SetClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SetClock").field(&self.0).finish()
    }
}

impl Clock for SetClock {
    fn now_utc(&self) -> OffsetDateTime {
        let mut on_read = self.1.lock().unwrap();
        let due = match on_read.as_mut() {
            Some((reads, _)) if *reads > 0 => {
                *reads -= 1;
                None
            }
            _ => on_read.take(),
        };
        drop(on_read);
        if let Some((_, f)) = due {
            f();
        }
        at(self.0.load(Ordering::SeqCst))
    }
    fn now(&self) -> Instant {
        Instant::now()
    }
}

fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}

/// The authority: a signer outside the process that counts what it signs and can be away.
struct Authority {
    key: Ed25519KeyPair,
    asked: AtomicUsize,
    signed: AtomicUsize,
    away: AtomicBool,
    /// Runs once, while the next signature is made, with what is signed.
    meanwhile: Mutex<Option<Meanwhile>>,
}

type Meanwhile = Box<dyn FnOnce(&[u8]) + Send>;

impl Authority {
    fn new() -> Arc<Self> {
        let rng = ring::rand::SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Arc::new(Self {
            key: Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
            asked: AtomicUsize::new(0),
            signed: AtomicUsize::new(0),
            away: AtomicBool::new(false),
            meanwhile: Mutex::default(),
        })
    }

    fn signed(&self) -> usize {
        self.signed.load(Ordering::SeqCst)
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// Run `f` while the next signature is made.
    fn meanwhile(&self, f: impl FnOnce() + Send + 'static) {
        self.meanwhile_of(move |_| f());
    }

    /// Run `f` with the statement that is signed while the next signature is made.
    fn meanwhile_of(&self, f: impl FnOnce(&[u8]) + Send + 'static) {
        *self.meanwhile.lock().unwrap() = Some(Box::new(f));
    }

    fn away(&self, away: bool) {
        self.away.store(away, Ordering::SeqCst);
    }

    fn issuer(self: &Arc<Self>) -> Issuer {
        self.issuer_of("https://attenuo.test")
    }

    fn issuer_of(self: &Arc<Self>, iss: &str) -> Issuer {
        self.direct_issuer_of(iss).with_delegated_tokens()
    }

    /// An issuer that signs the tokens itself, with this key.
    fn issuer_that_signs(self: &Arc<Self>) -> Issuer {
        self.direct_issuer_of("https://attenuo.test")
    }

    fn direct_issuer_of(self: &Arc<Self>, iss: &str) -> Issuer {
        let config = IssuerConfig {
            issuer: iss.into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        };
        Issuer::with_external_signer(config, self.clone()).unwrap()
    }

    /// The raw public key.
    fn raw(&self) -> [u8; 32] {
        self.key.public_key().as_ref().try_into().unwrap()
    }
}

impl ExternalSigner for Authority {
    fn backend(&self) -> &'static str {
        "test"
    }
    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        attenuo_token::VerifyingKey::from_ed25519(self.raw())
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let meanwhile = self.meanwhile.lock().unwrap().take();
        if let Some(f) = meanwhile {
            f(message);
        }
        if self.away.load(Ordering::SeqCst) {
            let kind = SignerErrorKind::Unavailable;
            return Err(SignerError::new("test", kind, "away"));
        }
        self.signed.fetch_add(1, Ordering::SeqCst);
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

/// What outlives a node: the stores, the clock and the authority.
struct Bed {
    clock: Arc<SetClock>,
    authority: Arc<Authority>,
    leases: Arc<SqliteLeaseStore>,
    audit: Arc<SqliteAudit>,
}

/// One run of the server, as far as the delegated keys go.
struct Node {
    manager: Arc<Manager>,
    keys: SharedKeys,
    metrics: Arc<Metrics>,
    clock: Arc<SetClock>,
    /// The time since the start, for [`Manager::step`].
    since: Mutex<Duration>,
}

impl Bed {
    fn new() -> Self {
        Self {
            clock: SetClock::new(T),
            authority: Authority::new(),
            leases: Arc::new(SqliteLeaseStore::open_in_memory().unwrap()),
            audit: Arc::new(SqliteAudit::open_in_memory().unwrap()),
        }
    }

    fn set(&self, now: i64) {
        self.clock.0.store(now, Ordering::SeqCst);
    }

    fn stores(&self) -> TenantStores {
        let leases: Arc<dyn ServerStore> = self.leases.clone();
        let audit: Arc<dyn AuditStore> = self.audit.clone();
        let log: Arc<dyn AuditLog> = self.audit.clone();
        let two_step = attenuo_audit::TwoStep::new(self.leases.clone(), log);
        TenantStores::new(
            TenantId::default_tenant(),
            leases,
            audit,
            Arc::new(two_step),
        )
    }

    /// A node that has not started, with the keys of `issuer`.
    fn node_of(&self, issuer: Issuer) -> Node {
        self.node_led_by(issuer, Arc::new(Leadership::single()))
    }

    fn node_led_by(&self, issuer: Issuer, leadership: Arc<Leadership>) -> Node {
        self.node_with(issuer, leadership, Some((LIFETIME, AHEAD)), LONGEST)
    }

    /// A node whose issuer key signs the tokens itself.
    fn direct_node(&self, issuer: Issuer) -> Node {
        self.node_with(issuer, Arc::new(Leadership::single()), None, LONGEST)
    }

    fn node_with(
        &self,
        issuer: Issuer,
        leadership: Arc<Leadership>,
        times: Option<(i64, i64)>,
        longest: i64,
    ) -> Node {
        let keys = SharedKeys::new(IssuerKeys::new(issuer).unwrap());
        let metrics = Metrics::new();
        let times = times.map(|(lifetime, ahead)| {
            DelegatedKeyTimes::new(Some(lifetime.unsigned_abs()), Some(ahead.unsigned_abs()))
                .unwrap()
        });
        let manager = Manager::new(Parts {
            stores: self.stores(),
            keys: keys.clone(),
            leadership,
            clock: self.clock.clone(),
            metrics: metrics.clone(),
            times,
            longest: time::Duration::seconds(longest),
        });
        Node {
            manager: Arc::new(manager),
            keys,
            metrics,
            clock: self.clock.clone(),
            since: Mutex::default(),
        }
    }

    fn node(&self) -> Node {
        self.node_of(self.authority.issuer())
    }

    /// A node that started.
    fn start(&self) -> Node {
        let node = self.node();
        node.manager.start().unwrap();
        node
    }

    fn rows(&self) -> Vec<DelegatedKeyRow> {
        let default = TenantId::default_tenant();
        self.leases
            .delegated_keys_in_force(&default, self.clock.now_utc())
            .unwrap()
    }

    /// The `kid`s with a row in force, sorted.
    fn row_kids(&self) -> Vec<String> {
        sorted(self.rows().into_iter().map(|r| r.kid).collect())
    }

    /// The digests of the records of new keys, in order.
    fn records(&self) -> Vec<String> {
        let mine = |r: &DecisionRecord| r.tool == "admin.keys.delegate";
        let allowed = |r: &DecisionRecord| r.decision == Decision::Allow;
        let of = |r: DecisionRecord| {
            assert_eq!(r.originating_subject, "urn:attenuo:token-keys");
            assert_eq!(r.reason, "token_key_certified");
            r.arguments_digest
        };
        let all = self.all_records().into_iter();
        all.filter(|r| mine(r) && allowed(r)).map(of).collect()
    }

    fn all_records(&self) -> Vec<DecisionRecord> {
        let entries = self.audit.range(0, 1_000).unwrap();
        entries.into_iter().map(|e| e.record).collect()
    }

    /// The records of withdrawals, in order.
    fn withdrawals(&self) -> Vec<DecisionRecord> {
        let mut all = self.all_records();
        all.retain(|r| r.tool == "admin.keys.withdraw");
        all
    }

    fn insert(&self, certificate: &KeyCertificate) {
        let default = TenantId::default_tenant();
        let row = DelegatedKeyRow::new(&default, certificate, None, self.clock.now_utc()).unwrap();
        assert!(self.leases.insert_delegated_key(&default, &row).unwrap());
    }

    fn sql(&self, on: Table, sql: &str) {
        let run = |c: &mut rusqlite::Connection| {
            c.execute_batch(sql).unwrap();
            Ok(())
        };
        match on {
            Table::Rows => self.leases.with_connection(run).unwrap(),
            Table::Records => self.audit.with_connection(run).unwrap(),
        }
    }

    /// A copy of the first row that says it is trusted until `until`, with a certificate that
    /// is none.
    fn damaged_row(&self, until: i64) {
        let sql = format!(
            "INSERT INTO delegated_keys (tenant, kid, node, certified_by, not_before, not_after, \
             verify_until, certificate, created_at) SELECT tenant, 'damaged', node, \
             certified_by, 1, 2, {until}, '{{}}', created_at FROM delegated_keys LIMIT 1"
        );
        self.sql(Table::Rows, &sql);
    }

    /// Have every insert into the table fail, until [`mended`](Self::mended).
    fn broken(&self, on: Table) {
        self.broken_at(on, "INSERT");
    }

    /// Have every withdrawal fail, until [`mended`](Self::mended).
    fn broken_withdrawals(&self) {
        self.broken_at(Table::Rows, "UPDATE");
    }

    fn broken_at(&self, on: Table, what: &str) {
        let name = match on {
            Table::Rows => "delegated_keys",
            Table::Records => "audit",
        };
        let sql = format!(
            "CREATE TEMP TRIGGER broken BEFORE {what} ON main.{name} \
             BEGIN SELECT RAISE(ABORT, 'broken'); END;"
        );
        self.sql(on, &sql);
    }

    fn mended(&self, on: Table) {
        self.sql(on, "DROP TRIGGER broken;");
    }
}

#[derive(Clone, Copy)]
enum Table {
    Rows,
    Records,
}

fn sorted(mut kids: Vec<String>) -> Vec<String> {
    kids.sort();
    kids
}

impl Node {
    /// Set the clock to `now` and do what is due, with `passed` gone by since the last step.
    fn step_after(&self, now: i64, passed: Duration) {
        self.clock.0.store(now, Ordering::SeqCst);
        let mut since = self.since.lock().unwrap();
        *since += passed;
        self.manager.step(*since);
    }

    /// As [`step_after`](Self::step_after), with time enough gone by for no pause to matter.
    fn step(&self, now: i64) {
        self.step_after(now, Duration::from_secs(3_600));
    }

    fn token(&self) -> Result<IssuedToken, TokenError> {
        self.keys.snapshot().issuer.issue_root(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "idp".into(),
                authenticated_at: self.clock.now_utc(),
                attributes: Default::default(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("github", "*")]),
            None,
            self.clock.now_utc(),
        )
    }

    fn verifies(&self, token: &str) -> bool {
        let now = self.clock.now_utc();
        self.keys.snapshot().verifier.verify(token, now).is_ok()
    }

    /// The `kid` of the key that signs now, from a token it signed.
    fn signer(&self) -> Option<String> {
        let token = self.token().ok()?;
        assert!(self.verifies(&token.token));
        Some(kid_of(&token.token))
    }

    /// The `kid`s of the delegated keys in the JWKS, sorted. The list of certificates has the
    /// same ones. The only other keys in the JWKS are the retired issuer keys, never the one in
    /// force.
    fn listed(&self) -> Vec<String> {
        let now = self.clock.now_utc();
        let keys = self.keys.snapshot();
        let mut listed: Vec<String> = keys.jwks(now).unwrap()["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().into())
            .collect();
        assert!(!listed.contains(&keys.issuer.key_id()));
        listed.retain(|kid| !keys.all_kids().contains(kid));
        let certified = keys.certificates(now).into_iter();
        let certified = sorted(certified.map(|c| c.kid.clone()).collect());
        assert_eq!(sorted(listed), certified);
        certified
    }

    fn certificate(&self, kid: &str) -> KeyCertificate {
        let keys = self.keys.snapshot();
        let all = keys.certificates(self.clock.now_utc());
        all.into_iter().find(|c| c.kid == kid).unwrap().clone()
    }

    fn metric(&self, name: &str) -> i64 {
        let text = self.metrics.render();
        let line = text.lines().find(|l| {
            l.strip_prefix("attenuo_")
                .is_some_and(|l| l.starts_with(name))
        });
        let line = line.unwrap_or_else(|| panic!("{name}"));
        line.rsplit(' ').next().unwrap().parse().unwrap()
    }
}

fn kid_of(token: &str) -> String {
    use base64::Engine as _;
    let header = token.split('.').next().unwrap();
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .unwrap();
    let header: serde_json::Value = serde_json::from_slice(&header).unwrap();
    header["kid"].as_str().unwrap().into()
}

/// When the key after one first used at [`T`] is asked for.
const ASK: i64 = CHANGE - 2 * AHEAD;

fn digest_of(certificate: &str) -> String {
    let arguments = serde_json::from_str(certificate).unwrap();
    attenuo_core::ToolCall::new("attenuo", "admin.keys.delegate", arguments).arguments_digest()
}

#[test]
fn the_first_key_signs_at_once_and_has_a_record_and_a_row() {
    let bed = Bed::new();
    let node = bed.start();
    let kid = node.signer().unwrap();
    assert_eq!(node.listed(), [kid.as_str()]);
    let rows = bed.rows();
    assert_eq!(rows.len(), 1);
    let certificate = node.certificate(&kid);
    assert_eq!(rows[0].read_certificate().unwrap(), certificate);
    assert_eq!((rows[0].epoch, rows[0].node.as_str()), (None, "single"));
    // The record names that very certificate.
    assert_eq!(bed.records(), [digest_of(&rows[0].certificate)]);
    certificate.verify(&bed.authority.raw()).unwrap();
    assert_eq!(certificate.tenant, "default");
    let times = (certificate.not_before, certificate.not_after);
    assert_eq!(times, (T - LEAD, END));
    assert_eq!(certificate.verify_until, END + LONGEST);
    // One signature of the authority for the key, and none for a token.
    assert_eq!(bed.authority.asked(), 1);
    for _ in 0..20 {
        node.token().unwrap();
    }
    assert_eq!(bed.authority.asked(), 1);
    assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
    assert_eq!(node.metric("delegated_keys_listed"), 1);
    assert_eq!(
        node.metric("delegated_key_not_after_timestamp_seconds"),
        END
    );
}

#[test]
fn the_next_key_is_listed_before_it_signs_and_the_old_one_after() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    let first = node.token().unwrap().token;
    node.step(ASK - 1);
    assert_eq!(node.listed(), [one.as_str()]);
    node.step(ASK);
    assert_eq!(node.listed().len(), 2);
    assert_eq!(node.listed(), bed.row_kids());
    // Listed, and not used before its time, also where its own `not_before` would allow it.
    for now in [ASK, ASK + AHEAD, CHANGE - LEAD, CHANGE - 1] {
        node.step(now);
        assert_eq!(node.signer().unwrap(), one, "{now}");
        assert_eq!(node.listed().len(), 2, "{now}");
    }
    let last = node.token().unwrap();
    node.step(CHANGE);
    let two = node.signer().unwrap();
    assert_ne!(two, one);
    assert_eq!(node.certificate(&two).not_before, CHANGE - LEAD);
    // The tokens of the key before verify until their own end.
    let expires = last.expires_at.unix_timestamp();
    assert_eq!(expires, CHANGE - 1 + 300);
    node.step(expires - 1);
    assert!(node.verifies(&last.token) && !node.verifies(&first));
    assert_eq!(node.listed(), sorted(vec![one.clone(), two.clone()]));
    // And the key is off the list when nothing it signed can be good any more.
    node.step(END + LONGEST - 1);
    assert_eq!(node.listed(), sorted(vec![one, two.clone()]));
    node.clock.0.store(END + LONGEST, Ordering::SeqCst);
    assert_eq!(node.listed(), [two], "with no step in between");
    assert_eq!(bed.authority.signed(), 2);
}

/// Half a day, looked at every 20 s: every token verifies, with the keys a verifier that keeps
/// the list for the whole of the lead time has; every key has a row and a record; and the
/// authority signs once for each.
#[test]
fn over_many_changes_a_verifier_with_an_old_list_never_refuses_a_token() {
    let bed = Bed::new();
    let node = bed.start();
    let mut lists: Vec<(i64, Vec<String>)> = vec![(T, node.listed())];
    let mut used = Vec::new();
    for now in (T..T + 12 * 3_600).step_by(20) {
        node.step_after(now, Duration::from_secs(20));
        let kid = node.signer().unwrap();
        let old = lists.iter().rev().find(|(at, _)| *at <= now - AHEAD);
        let (at, list) = old.unwrap_or(&lists[0]);
        assert!(
            list.contains(&kid),
            "{kid} at {now} is not in the list of {at}"
        );
        assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
        if used.last() != Some(&kid) {
            used.push(kid);
        }
        lists.push((now, node.listed()));
    }
    assert!(used.len() >= 12, "{}", used.len());
    let made = bed.records().len();
    assert_eq!(bed.authority.asked(), made);
    // At most one key more than were used: the next one.
    assert!(made - used.len() <= 1, "{made} {}", used.len());
    assert!(node.listed().len() <= 3);
}

/// Certified, and the record could not be written: nobody hears of the key.
#[test]
fn a_key_without_a_record_is_not_stored_nor_published() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    bed.broken(Table::Records);
    node.step(ASK);
    assert_eq!(bed.authority.signed(), 2);
    assert_eq!(bed.records().len(), 1);
    assert_eq!(bed.row_kids(), [one.as_str()]);
    assert_eq!(node.listed(), [one.as_str()]);
    assert_eq!(node.manager.status(), Some(KeyStatus::Failing));
    assert_eq!(
        node.metric("delegated_key_failures_total{step=\"record\"}"),
        1
    );
    // A start that cannot record its key does not serve.
    let e = bed.node().manager.start().unwrap_err();
    assert!(
        e.to_string().contains("the first delegated token key"),
        "{e}"
    );
    assert_eq!(bed.row_kids(), [one.as_str()]);
    // A restart finds nothing of it.
    bed.mended(Table::Records);
    let next = bed.start();
    let own = next.signer().unwrap();
    assert_eq!(next.listed(), sorted(vec![one, own]));
    assert_eq!(next.listed(), bed.row_kids());
    // And the node that failed goes on by itself.
    node.step(ASK + 60);
    assert_eq!(node.listed().len(), 2);
    assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
}

/// Recorded, and the row could not be written: a record of a key that signed nothing.
#[test]
fn a_key_without_a_row_is_not_published() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    bed.broken(Table::Rows);
    node.step(ASK);
    assert_eq!(bed.records().len(), 2);
    assert_eq!(bed.row_kids(), [one.as_str()]);
    assert_eq!(node.listed(), [one.as_str()]);
    assert_eq!(
        node.metric("delegated_key_failures_total{step=\"store\"}"),
        1
    );
    assert!(bed.node().manager.start().is_err());
    bed.mended(Table::Rows);
    let next = bed.start();
    let own = next.signer().unwrap();
    assert_eq!(next.listed(), sorted(vec![one, own]));
    assert_eq!(next.listed(), bed.row_kids());
}

/// Stored, and not put in force: the row is there, so whoever starts next lists the key, and no
/// token of it exists.
#[test]
fn a_key_with_a_row_that_was_not_published_is_listed_by_the_next_start() {
    let bed = Bed::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let leads = Arc::new(Leadership::manual(Some(1)));
    runtime.block_on(leads.ensure_ready());
    let (term, epoch) = leads.serving().unwrap();
    let scope = Some(Scope::Term { term, epoch });
    let node = bed.node_led_by(bed.authority.issuer(), leads.clone());
    Scope::run(scope, || node.manager.start().unwrap());
    let one = node.signer().unwrap();
    // The term ends once the row is there: the record and the row each read the clock.
    let clock = bed.clock.clone();
    bed.authority.meanwhile(move || {
        clock.on_read_after(2, move || leads.set_serving(None));
    });
    Scope::run(scope, || node.step(ASK));
    assert_eq!(node.listed(), [one.as_str()], "nothing changed in memory");
    assert_eq!(node.signer().unwrap(), one);
    assert_eq!((bed.records().len(), bed.row_kids().len()), (2, 2));
    assert_eq!(
        node.metric("delegated_key_failures_total{step=\"publish\"}"),
        0,
        "the end of a term is no failure"
    );
    let next = bed.start();
    assert_eq!(next.listed().len(), 3);
    assert_eq!(next.listed(), bed.row_kids());
    assert_ne!(next.signer().unwrap(), one);
}

/// Published or used: a restart lists every key, signs with one of its own, and the tokens of
/// the run before verify until their end.
#[test]
fn a_restart_lists_the_keys_before_it_and_signs_with_its_own() {
    for now in [ASK, CHANGE] {
        let bed = Bed::new();
        let node = bed.start();
        node.step(now);
        let before = node.listed();
        assert_eq!(before.len(), 2);
        let token = node.token().unwrap().token;
        drop(node);
        let next = bed.start();
        assert!(next.verifies(&token), "{now}");
        let own = next.signer().unwrap();
        assert!(
            !before.contains(&own),
            "{now}: the private half is not kept"
        );
        let mut all = before;
        all.push(own.clone());
        assert_eq!(next.listed(), sorted(all));
        // Its own rotation is not disturbed by the key it found and cannot use.
        next.step(now + CHANGE - T);
        assert_ne!(next.signer().unwrap(), own);
    }
}

/// The authority is away for longer than the key has left. The key signs to its end and not a
/// second longer, then nothing does; the authority itself never signs a token; and the first
/// key after it signs at once.
#[test]
fn without_the_authority_the_key_signs_until_its_end_and_no_longer() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    bed.authority.away(true);
    for now in [ASK, CHANGE - 1, CHANGE, END - 1] {
        node.step(now);
        assert_eq!(node.signer().unwrap(), one, "{now}");
        assert_eq!(node.manager.status(), Some(KeyStatus::Failing), "{now}");
    }
    let last = node.token().unwrap().token;
    // With no step: the time alone ends it.
    node.clock.0.store(END, Ordering::SeqCst);
    let Err(TokenError::Signer(e)) = node.token() else {
        panic!("a key signed at its end");
    };
    assert_eq!(e.kind, SignerErrorKind::Unavailable);
    assert_eq!(node.manager.status(), Some(KeyStatus::None));
    let (_, log) = logged(|| node.step(END));
    assert!(log.contains("no delegated key signs"), "{log}");
    assert_eq!(node.metric("delegated_key_not_after_timestamp_seconds"), 0);
    assert_eq!(node.metric("delegated_keys_listed"), 1);
    assert!(node.verifies(&last), "what was signed is still good");
    assert_eq!(bed.authority.signed(), 1);
    // A start without it is refused.
    assert!(bed.node().manager.start().is_err());

    bed.authority.away(false);
    let ((), log) = logged(|| node.step(END + 40));
    assert!(
        log.contains("in order again") && log.contains("it signs at once"),
        "{log}"
    );
    let two = node.signer().unwrap();
    assert_ne!(two, one);
    assert_eq!(node.certificate(&two).not_before, END + 40 - LEAD);
    assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
}

/// An authority that is away for less than the lead time changes nothing for a verifier; one
/// that is away for longer has the next key listed late, and it still takes over at its time.
#[test]
fn a_late_key_takes_over_at_the_planned_time() {
    for (back, late) in [(ASK + AHEAD - 1, false), (ASK + AHEAD + 100, true)] {
        let bed = Bed::new();
        let node = bed.start();
        let one = node.signer().unwrap();
        bed.authority.away(true);
        node.step(ASK);
        bed.authority.away(false);
        let ((), log) = logged(|| node.step(back));
        assert_eq!(node.listed().len(), 2);
        assert_eq!(log.contains("it was made late"), late, "{log}");
        node.step(CHANGE - 1);
        assert_eq!(node.signer().unwrap(), one);
        node.step(CHANGE);
        assert_ne!(node.signer().unwrap(), one);
    }
}

/// The pauses between tries: 2 s, twice as long each time, 60 s at most. The log has one
/// warning, whatever the number of tries.
#[test]
fn a_failed_try_is_made_again_after_longer_and_longer() {
    let bed = Bed::new();
    let node = bed.start();
    bed.authority.away(true);
    node.step(ASK - 1);
    let mut tries = Vec::new();
    let ((), log) = logged(|| {
        for s in 0..240 {
            let before = bed.authority.asked();
            // The clock stands still: the pauses do not go by it.
            node.step_after(ASK, Duration::from_secs(1));
            if bed.authority.asked() > before {
                tries.push(s);
            }
        }
    });
    let pauses: Vec<i32> = tries.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(pauses, [2, 4, 8, 16, 32, 60, 60]);
    assert_eq!(log.matches("could not be made").count(), 1, "{log}");
    let failed = node.metric("delegated_key_failures_total{step=\"certify\"}");
    assert_eq!(failed, 8);
    // Once it goes well the pauses begin anew.
    bed.authority.away(false);
    node.step_after(ASK, Duration::from_secs(60));
    assert_eq!(node.listed().len(), 2);
    bed.authority.away(true);
    node.step(CHANGE);
    node.step(CHANGE + LIFETIME - LEAD - TRAIL - 2 * AHEAD);
    let before = bed.authority.asked();
    let now = node.clock.0.load(Ordering::SeqCst);
    node.step_after(now, Duration::from_secs(1));
    assert_eq!(bed.authority.asked(), before);
    node.step_after(now, Duration::from_secs(1));
    assert_eq!(bed.authority.asked(), before + 1);
}

/// A clock set to a time at which no key of the node may sign gives a new key at once; a small
/// step, either way, changes nothing.
#[test]
fn a_clock_that_was_set_gets_a_key_for_its_time() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    for now in [T - LEAD, ASK - 1] {
        node.step(now);
        assert_eq!(node.signer().unwrap(), one, "{now}");
        assert_eq!(bed.authority.signed(), 1);
    }
    for now in [T - LEAD - 1, T - 40 * 86_400, T + 40 * 86_400, T] {
        let before = bed.records().len();
        node.clock.0.store(now, Ordering::SeqCst);
        let held = node.token().is_ok();
        assert!(!held, "{now}: no key of another time signs");
        node.step(now);
        let kid = node.signer().unwrap();
        assert_eq!(node.certificate(&kid).not_before, now - LEAD);
        assert_eq!(bed.records().len(), before + 1);
    }
}

/// Past the end of the key in use with the next one there: that one takes over, late as it is.
#[test]
fn a_clock_set_forward_uses_the_key_that_is_there() {
    let bed = Bed::new();
    let node = bed.start();
    node.step(ASK);
    let listed = node.listed();
    node.step(END + 100);
    assert!(listed.contains(&node.signer().unwrap()));
    assert_eq!(node.listed(), listed);
    assert_eq!(bed.records().len(), 2);
    // Set back to before both: a new one, and the two others stay listed.
    node.step(T - 7_200);
    assert_eq!(node.listed().len(), 3);
    assert!(!listed.contains(&node.signer().unwrap()));
}

/// A clock that jumps back and forth every second does not have a key made each time.
#[test]
fn a_clock_that_keeps_jumping_makes_few_keys() {
    let bed = Bed::new();
    let node = bed.start();
    for s in 0..60 {
        let far = if s % 2 == 0 { 40 * 86_400 } else { 0 };
        node.step_after(T + far + s, Duration::from_secs(1));
    }
    assert!(bed.records().len() <= 7, "{}", bed.records().len());
}

/// A damaged row: the node trusts none of them, makes no key and signs nothing, and says so. It
/// starts all the same, and once the rows are withdrawn it goes on by itself.
#[test]
fn a_table_that_cannot_be_read_signs_and_trusts_nothing() {
    let bed = Bed::new();
    let token = bed.start().token().unwrap().token;
    bed.damaged_row(T + 9_000);
    let node = bed.node();
    let (started, log) = logged(|| node.manager.start());
    started.unwrap();
    assert!(log.contains("cannot be read"), "{log}");
    assert!(log.contains("no delegated key signs"), "{log}");
    assert_eq!(node.manager.status(), Some(KeyStatus::None));
    assert!(matches!(node.token(), Err(TokenError::Signer(_))));
    assert!(!node.verifies(&token) && node.listed().is_empty());
    assert_eq!(
        node.metric("delegated_key_failures_total{step=\"read\"}"),
        1
    );
    node.step(T + 5);
    assert_eq!(
        bed.authority.asked(),
        1,
        "no key while the others are unknown"
    );
    assert_eq!(bed.records().len(), 1);
    let default = TenantId::default_tenant();
    let gone = bed.leases.withdraw_delegated_keys(&default, at(T + 5));
    assert_eq!(gone.unwrap().len(), 2);
    node.step(T + 10);
    assert!(node.signer().is_some());
    assert_eq!(node.listed(), bed.row_kids());
    assert!(!node.verifies(&token), "withdrawn");
}

/// A key and its certificate from `issuer`, that signs from `from` until `to`.
fn certified(issuer: &Issuer, from: i64, to: i64) -> (DelegatedKey, KeyCertificate) {
    let key = DelegatedKey::generate().unwrap();
    let until = at(to + LONGEST);
    let c = issuer.certify(&key, "default", "other", at(from), at(to), until);
    (key, c.unwrap())
}

/// A row is not trusted because it is there. Each of these is left out with its `kid` in the
/// log, and the good one beside them is trusted.
#[test]
fn a_row_the_issuer_key_did_not_sign_is_not_trusted() {
    let bed = Bed::new();
    let node = bed.start();
    let token = node.token().unwrap().token;
    let good = node.signer().unwrap();
    let ours = bed.authority.issuer();
    let (_, stranger) = certified(&Authority::new().issuer(), T, T + 600);
    // Signed by another key, and said to be by ours.
    let mut forged = stranger.clone();
    forged.certified_by = ours.key_id();
    let (_, elsewhere) = certified(&bed.authority.issuer_of("https://other.test"), T, T + 600);
    // Ours, and stretched afterwards.
    let (_, mut stretched) = certified(&ours, T, T + 600);
    stretched.verify_until += 86_400;
    let (_, mut unknown) = certified(&Authority::new().issuer(), T, T + 600);
    unknown.certified_by.clone_from(&stranger.certified_by);
    let bad = [forged, elsewhere, stretched, unknown];
    for c in &bad {
        bed.insert(c);
    }
    let node = bed.node();
    let (started, log) = logged(|| node.manager.start());
    started.unwrap();
    let own = node.signer().unwrap();
    assert_eq!(node.listed(), sorted(vec![good, own]));
    assert!(node.verifies(&token));
    for c in &bad {
        assert!(log.contains(&c.kid), "{log}");
        assert!(!log.contains(&c.signature), "{log}");
    }
}

impl Bed {
    /// A node that started with `new` for its issuer key, and that of the bed as a retired one.
    fn start_after_a_change_to(&self, new: &Arc<Authority>) -> Node {
        let mut issuer = new.issuer();
        let raw = self.authority.raw();
        issuer.trust_previous_public_key(raw).unwrap();
        let node = self.node_of(issuer);
        node.manager.start().unwrap();
        node
    }
}

/// The issuer key was changed: the certificates of the retired one are trusted while the config
/// lists it, and those of a key that is not listed are not.
#[test]
fn the_keys_of_a_retired_authority_are_trusted_while_it_is_listed() {
    let bed = Bed::new();
    let old = bed.start();
    let token = old.token().unwrap().token;
    let kid = old.signer().unwrap();
    let new = Authority::new();
    let without = bed.node_of(new.issuer());
    without.manager.start().unwrap();
    assert!(!without.verifies(&token));
    assert!(!without.listed().contains(&kid));
    let with = bed.start_after_a_change_to(&new);
    assert!(with.verifies(&token));
    assert!(with.listed().contains(&kid));
    assert_ne!(with.signer().unwrap(), kid);
}

/// What a retired authority certifies for a time of more than a day after the change is not
/// trusted, however long ago the change was: also when no key of that time is in force.
#[test]
fn a_retired_authority_certifies_nothing_long_after_the_change() {
    let bed = Bed::new();
    let new = Authority::new();
    drop(bed.start_after_a_change_to(&new));
    let (changed, day) = (T - LEAD, 86_400);
    let ours = bed.authority.issuer();
    let (_, within) = certified(&ours, T, changed + day);
    let (_, beyond) = certified(&ours, T, changed + day + 1);
    bed.insert(&within);
    bed.insert(&beyond);
    // A row that only says it is of the new authority does not say since when that is in use.
    let long_ago = T - 9 * day;
    let (_, mut forged) = certified(&Authority::new().issuer(), long_ago, long_ago + 600);
    forged.certified_by = new.issuer().key_id();
    bed.insert(&forged);
    let (node, log) = logged(|| bed.start_after_a_change_to(&new));
    assert!(node.listed().contains(&within.kid));
    assert!(!node.listed().contains(&beyond.kid));
    assert!(
        log.contains(&beyond.kid) && !log.contains(&within.kid),
        "{log}"
    );
    drop(node);
    // Ten days later, with nothing of the first days in force any more.
    let later = T + 10 * day;
    bed.set(later);
    let (_, late) = certified(&ours, later - 60, later + 600);
    bed.insert(&late);
    assert_eq!(bed.row_kids(), [late.kid.as_str()]);
    let node = bed.start_after_a_change_to(&new);
    assert!(!node.listed().contains(&late.kid));
    // Before a new authority has certified anything, the change is now.
    let node = bed.start_after_a_change_to(&Authority::new());
    assert!(node.listed().contains(&late.kid));
}

/// A damaged row that is past its time does not keep the server from its keys. It only hides
/// since when the issuer key is in use, and then no retired one is trusted.
#[test]
fn a_damaged_row_of_the_past_leaves_out_the_retired_authority_only() {
    let bed = Bed::new();
    let old = bed.start().signer().unwrap();
    bed.damaged_row(T - 1);
    let new = Authority::new();
    let (node, log) = logged(|| bed.start_after_a_change_to(&new));
    assert!(log.contains("not known since when"), "{log}");
    let own = node.signer().unwrap();
    assert_eq!(node.listed(), [own.as_str()]);
    // Under the old key nothing changes: its certificates need no such time.
    assert!(bed.start().listed().contains(&old));
}

/// A delegated key in `previous_key_paths` would be trusted with no end, for tokens and for the
/// audit log: the start is refused, whatever became of the row.
#[test]
fn a_delegated_key_among_the_retired_keys_refuses_the_start() {
    let bed = Bed::new();
    let (key, certificate) = certified(&bed.authority.issuer(), T, T + 600);
    bed.insert(&certificate);
    let refused = || {
        let mut issuer = bed.authority.issuer();
        issuer.trust_previous_public_key(key.public_key()).unwrap();
        let e = bed.node_of(issuer).manager.start().unwrap_err().to_string();
        assert!(
            e.contains("previous_key_paths") && e.contains(&certificate.kid),
            "{e}"
        );
    };
    refused();
    bed.set(T + 40 * 86_400);
    refused();
    bed.set(T);
    let default = TenantId::default_tenant();
    let gone = bed.leases.withdraw_delegated_keys(&default, at(T)).unwrap();
    assert_eq!(gone, [certificate.kid.as_str()]);
    refused();
    assert_eq!(
        bed.authority.asked(),
        1,
        "before the authority is asked for a key"
    );
    assert!(bed.records().is_empty());
}

/// The issuer key is replaced while the old one certifies: the certificate is not used, and the
/// next try is with the new one.
#[test]
fn a_certificate_of_an_issuer_key_that_was_replaced_meanwhile_is_not_used() {
    let bed = Bed::new();
    let node = bed.start();
    let new = Authority::new();
    let (keys, replacement) = (node.keys.clone(), new.issuer());
    bed.authority.meanwhile(move || {
        let changing = crate::cluster::Changing::for_tests();
        keys.swap(IssuerKeys::new(replacement).unwrap(), &changing);
    });
    let rows = bed.row_kids();
    node.step(ASK);
    assert_eq!(bed.authority.signed(), 2);
    assert_eq!((bed.records().len(), bed.row_kids()), (1, rows));
    node.step(ASK + 5);
    assert_eq!(bed.records().len(), 2);
    let kid = new.issuer().key_id();
    assert_eq!(
        bed.rows().iter().filter(|r| r.certified_by == kid).count(),
        1
    );
}

/// A new key waits for a keys reload that puts its keys in force, and the reload does not wait
/// for the authority.
#[test]
fn a_new_key_and_a_keys_reload_go_in_force_one_after_the_other() {
    let bed = Bed::new();
    let node = Arc::new(bed.start());
    let (asked, seen) = std::sync::mpsc::channel();
    let (answer, answered) = std::sync::mpsc::channel::<()>();
    bed.authority.meanwhile(move || {
        asked.send(()).unwrap();
        answered.recv().unwrap();
    });
    let stepping = {
        let node = node.clone();
        std::thread::spawn(move || node.step(ASK))
    };
    seen.recv_timeout(Duration::from_secs(30)).unwrap();
    // Free while the authority signs.
    let adopting = node.manager.adopting();
    answer.send(()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!((bed.records().len(), bed.row_kids().len()), (1, 1));
    drop(adopting);
    stepping.join().unwrap();
    assert_eq!((bed.records().len(), bed.row_kids().len()), (2, 2));
    assert_eq!(node.listed().len(), 2);
}

/// What came with the issuer keys from the config stays with every set that is made for a new key:
/// the longest lifetime of a token, and the files that a reload compares.
#[test]
fn a_new_key_changes_neither_the_longest_lifetime_nor_the_files_of_the_keys() {
    let bed = Bed::new();
    let node = bed.node();
    let longest = time::Duration::seconds(LONGEST);
    let paths = crate::issuer_keys::KeyPaths {
        previous: vec!["retired.pem".into()],
        ..Default::default()
    };
    let keys = IssuerKeys::new(bed.authority.issuer()).unwrap();
    let keys = keys.with_max_ttl(longest).with_paths(paths.clone());
    let changing = crate::cluster::Changing::for_tests();
    node.keys.swap(keys, &changing);
    node.manager.start().unwrap();
    for change in ["the first key", "the next key", "its first use", "none"] {
        let keys = node.keys.snapshot();
        assert_eq!(
            (keys.max_ttl(), keys.paths()),
            (longest, &paths),
            "{change}"
        );
        match change {
            "the first key" => node.step(ASK),
            "the next key" => node.step(CHANGE),
            "its first use" => drop(node.withdraw().unwrap()),
            _ => assert!(!keys.has_delegated_keys()),
        }
    }
}

/// The end of the server waits for a key that is being recorded, stored and published: none has a
/// record and a row and is not listed.
#[test]
fn the_end_waits_for_a_key_that_is_being_published() {
    let bed = Bed::new();
    let node = bed.start();
    let (manager, clock) = (node.manager.clone(), bed.clock.clone());
    let ended = Arc::new(AtomicBool::new(false));
    let (in_it, closer) = (ended.clone(), Arc::new(Mutex::new(None)));
    let closes = closer.clone();
    // The first look at the clock after the signature is for the record.
    bed.authority.meanwhile(move || {
        clock.on_read_after(0, move || {
            let ended = in_it.clone();
            *closes.lock().unwrap() = Some(std::thread::spawn(move || {
                manager.gate().close();
                ended.store(true, Ordering::SeqCst);
            }));
            // Long enough for a close that does not wait.
            std::thread::sleep(Duration::from_millis(200));
            assert!(!in_it.load(Ordering::SeqCst), "it did not wait");
        });
    });
    node.step(ASK);
    closer.lock().unwrap().take().unwrap().join().unwrap();
    assert!(ended.load(Ordering::SeqCst));
    assert_eq!((bed.records().len(), node.listed().len()), (2, 2));
    assert_eq!(node.listed(), bed.row_kids());
}

/// The server ends while the authority signs: the key is not recorded, stored or published.
#[test]
fn nothing_is_written_once_the_server_ends() {
    let bed = Bed::new();
    let node = bed.start();
    let manager = node.manager.clone();
    bed.authority.meanwhile(move || manager.gate().close());
    node.step(ASK);
    assert_eq!(bed.authority.signed(), 2);
    assert_eq!((bed.records().len(), bed.row_kids().len()), (1, 1));
    assert_eq!(node.listed().len(), 1);
    // It is not a failure either.
    assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
}

#[test]
fn a_closed_gate_lets_nobody_in_and_ends_the_wait() {
    let gate = Gate::default();
    assert!(gate.enter().is_some());
    assert!(!gate.wait(Duration::from_millis(1)));
    gate.close();
    assert!(gate.enter().is_none());
    let start = Instant::now();
    assert!(gate.wait(Duration::from_secs(60)));
    assert!(start.elapsed() < Duration::from_secs(30));
}

/// A step that panics is tried again after the same pauses as one that failed, not every second.
#[test]
fn a_step_that_panicked_waits_like_one_that_failed() {
    let bed = Bed::new();
    let node = bed.start();
    let ((), log) = logged(|| {
        node.manager.panicked(Duration::from_secs(100));
        node.manager.panicked(Duration::from_secs(102));
    });
    assert_eq!(log.matches("panicked").count(), 2, "{log}");
    assert_eq!(node.manager.status(), Some(KeyStatus::Failing));
    *node.since.lock().unwrap() = Duration::from_secs(102);
    node.step_after(ASK, Duration::from_secs(3));
    assert_eq!(bed.authority.asked(), 1);
    node.step_after(ASK, Duration::from_secs(1));
    assert_eq!(bed.authority.asked(), 2);
    assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
}

/// The thread does what is due by itself, outlives a panic, and ends with its keeper.
#[test]
fn the_thread_keeps_the_keys_and_ends_with_its_keeper() {
    let bed = Bed::new();
    let node = bed.node();
    let manager = Arc::downgrade(&node.manager);
    let Node {
        manager: own, keys, ..
    } = node;
    let keeper = Keeper::start(Arc::into_inner(own).unwrap()).unwrap();
    assert_eq!(manager.strong_count(), 0, "the keeper has its own");
    let kept = Arc::downgrade(&keeper.manager);
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(60), "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let listed = || keys.snapshot().certificates(bed.clock.now_utc()).len();
    assert_eq!(listed(), 1);
    // Later than the shortest time between two keys, which goes by the real time here.
    bed.authority
        .meanwhile(|| panic!("a panic of the authority"));
    bed.set(ASK);
    until("the next key", &|| listed() == 2);
    assert_eq!(keeper.status(), Some(KeyStatus::Ok));
    drop(keeper);
    until("the end of the thread", &|| kept.strong_count() == 0);
}

/// Everything about a key that leaves the process: the log, the metrics, the lists, the row and
/// the texts of the types. The public half is in them, and nothing under any other name.
#[test]
fn what_is_shown_of_a_key_is_its_certificate_and_nothing_else() {
    let bed = Bed::new();
    let node = bed.node();
    let ((), log) = logged(|| {
        node.manager.start().unwrap();
        node.step(ASK);
        node.step(CHANGE);
    });
    let keys = node.keys.snapshot();
    let shown = [
        log,
        format!("{keys:?}"),
        format!("{:?}", keys.issuer),
        node.metrics.render(),
    ];
    for text in &shown {
        assert!(!text.contains("PRIVATE"), "{text}");
        for row in bed.rows() {
            let c = row.read_certificate().unwrap();
            assert!(!text.contains(&c.signature), "{text}");
        }
    }
    let members = |v: &serde_json::Value| {
        let mut names: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        names.sort();
        names.join(" ")
    };
    let certificate = "certified_by iss kid node not_after not_before signature tenant \
                       verify_until x";
    for row in bed.rows() {
        let stored = serde_json::from_str(&row.certificate).unwrap();
        assert_eq!(members(&stored), certificate);
    }
    for key in keys.jwks(bed.clock.now_utc()).unwrap()["keys"]
        .as_array()
        .unwrap()
    {
        assert_eq!(members(key), "alg crv kid kty use x");
    }
}

impl Node {
    /// What a keys reload does with the delegated keys, for the issuer key of `to` and `retired`
    /// ones. Answers whether a step is due at once.
    fn reload(&self, to: &Arc<Authority>, retired: &[[u8; 32]]) -> Result<bool, AdoptError> {
        let mut issuer = to.issuer();
        for key in retired {
            issuer.trust_previous_public_key(*key).unwrap();
        }
        self.reload_with(issuer)
    }

    fn reload_with(&self, issuer: Issuer) -> Result<bool, AdoptError> {
        let mut adopting = self.manager.adopting();
        let new = adopting.keys(IssuerKeys::new(issuer).unwrap())?;
        self.keys.swap(new, &crate::cluster::Changing::for_tests());
        Ok(adopting.done())
    }

    fn withdraw(&self) -> Result<super::Withdrawal, crate::error::ApiError> {
        self.manager.withdraw(&operator(), false)
    }
}

fn operator() -> crate::operators::AdminIdentity {
    crate::operators::AdminIdentity::legacy()
}

fn named(name: &str) -> crate::operators::AdminIdentity {
    crate::operators::AdminIdentity {
        name: name.into(),
        ..operator()
    }
}

/// The issuer key is changed and the old one stays listed: the key in use signs on, the first key
/// of the new authority is made at once, is listed for the whole lead time before it signs, and
/// then takes over, long before the old one's time is up.
#[test]
fn after_a_reload_the_old_key_signs_until_one_of_the_new_authority_was_listed() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    let token = node.token().unwrap().token;
    let new = Authority::new();
    let due = node.reload(&new, &[bed.authority.raw()]).unwrap();
    assert!(!due, "a key signs");
    assert_eq!(node.signer().unwrap(), one);
    assert!(node.verifies(&token));
    let old_signatures = bed.authority.signed();
    node.step(T + 5);
    assert_eq!((new.signed(), bed.authority.signed()), (1, old_signatures));
    let listed = node.listed();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed, bed.row_kids());
    for now in [T + 6, T + 5 + AHEAD - 1] {
        node.step(now);
        assert_eq!(node.signer().unwrap(), one, "{now}");
    }
    let late = node.token().unwrap().token;
    node.step(T + 5 + AHEAD);
    let two = node.signer().unwrap();
    assert_ne!(two, one);
    assert_eq!(node.certificate(&two).certified_by, new.issuer().key_id());
    assert!(node.verifies(&late));
    // One key was made for the change, and the next one in its turn.
    node.step(T + 5 + AHEAD + 60);
    assert_eq!(new.signed(), 1);
    assert_eq!(node.listed(), listed);
}

/// The issuer key is changed near the end of the key in use: the new one takes over then, listed
/// for as long as there was. And the one that was to come next, of the old authority, is not
/// used.
#[test]
fn a_next_key_of_the_old_authority_is_not_used_after_a_reload() {
    let bed = Bed::new();
    let node = bed.start();
    node.step(ASK);
    let before = node.listed();
    assert_eq!(before.len(), 2);
    let new = Authority::new();
    node.reload(&new, &[bed.authority.raw()]).unwrap();
    assert_eq!(node.listed(), before, "both have a row");
    node.step(CHANGE - 100);
    assert_eq!(node.listed().len(), 3);
    node.step(CHANGE);
    let two = node.signer().unwrap();
    assert!(!before.contains(&two));
    assert_eq!(node.certificate(&two).certified_by, new.issuer().key_id());
}

/// The old issuer key is not listed any more: its keys and their tokens go with it, and a new
/// one is due at once.
#[test]
fn a_reload_that_drops_the_authority_takes_its_keys() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    let token = node.token().unwrap().token;
    let new = Authority::new();
    assert!(node.reload(&new, &[]).unwrap(), "nothing signs");
    assert!(!node.verifies(&token) && node.listed().is_empty());
    assert!(matches!(node.token(), Err(TokenError::Signer(_))));
    // No pause of before holds it back.
    node.step_after(T, Duration::ZERO);
    let two = node.signer().unwrap();
    assert_eq!(node.listed(), [two.as_str()]);
    assert_ne!(two, one);
    // Listed again, its certificate is good for as long as it says.
    node.reload(&new, &[bed.authority.raw()]).unwrap();
    assert!(node.verifies(&token));
    assert_eq!(node.signer().unwrap(), two);
}

/// A reload with the same issuer key changes nothing about the delegated ones, the next one
/// included.
#[test]
fn a_reload_with_the_same_authority_keeps_every_key() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    node.step(ASK);
    let listed = node.listed();
    assert!(!node.reload(&bed.authority, &[]).unwrap());
    assert_eq!(node.listed(), listed);
    assert_eq!(node.signer().unwrap(), one);
    node.step(CHANGE - 1);
    assert_eq!(node.signer().unwrap(), one);
    node.step(CHANGE);
    assert_ne!(node.signer().unwrap(), one);
    assert_eq!(bed.records().len(), 2);
}

/// A retired key that was a delegated one is refused by a reload as by a start, and nothing is
/// changed. A store that cannot say whether one was refuses it too.
#[test]
fn a_reload_refuses_a_delegated_key_among_the_retired_ones() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    let raw = node.keys.snapshot().issuer.key_id();
    let (key, certificate) = certified(&bed.authority.issuer(), T, T + 600);
    bed.insert(&certificate);
    let refused = node.reload(&bed.authority, &[key.public_key()]);
    let Err(AdoptError::Delegated(kid, "previous_key_paths")) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(kid, certificate.kid);
    bed.sql(Table::Rows, "ALTER TABLE delegated_keys RENAME TO away;");
    let retired = [Authority::new().raw()];
    let refused = node.reload(&bed.authority, &retired);
    assert!(matches!(refused, Err(AdoptError::Failed(_))), "{refused:?}");
    bed.sql(Table::Rows, "ALTER TABLE away RENAME TO delegated_keys;");
    assert_eq!(node.signer().unwrap(), one);
    assert_eq!(node.keys.snapshot().issuer.key_id(), raw);
    node.step(ASK);
    assert_eq!(node.listed().len(), 2, "it goes on");
}

/// The rows cannot be read at a reload: the keys this node knows are taken, and it goes on with
/// them.
#[test]
fn a_reload_without_the_rows_keeps_the_keys_it_knows() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    bed.damaged_row(T + 9_000);
    let new = Authority::new();
    let (due, log) = logged(|| node.reload(&new, &[bed.authority.raw()]).unwrap());
    assert!(!due);
    assert!(log.contains("cannot be read"), "{log}");
    assert_eq!(node.listed(), [one.as_str()]);
    node.step(T + 5);
    node.step(T + 5 + AHEAD);
    assert_ne!(node.signer().unwrap(), one);
    // Without the old authority nothing of them is left.
    assert!(node.reload(&Authority::new(), &[]).unwrap());
    assert!(node.listed().is_empty());
}

/// A server that could not read the rows at its start does not know the keys in force. A reload
/// that cannot read them either does not make it forget that: it makes no key until it could.
#[test]
fn a_reload_does_not_count_rows_that_were_never_read_as_read() {
    let bed = Bed::new();
    let one = bed.start().signer().unwrap();
    bed.damaged_row(T + 60);
    let node = bed.start();
    assert_eq!(node.signer(), None);
    assert!(node.reload(&bed.authority, &[]).unwrap());
    node.step(T + 30);
    assert_eq!((node.signer(), bed.records().len()), (None, 1));
    // The damaged row is past its time.
    node.step(T + 120);
    assert!(node.signer().is_some());
    assert!(node.listed().contains(&one));
}

/// A key that is certified while a reload or a withdrawal goes in force is thrown away, also
/// when the issuer key is the same, and the next step makes one. It is no failure.
#[test]
fn a_key_that_was_planned_before_a_change_is_not_used() {
    for withdrawal in [false, true] {
        let bed = Bed::new();
        let node = Arc::new(bed.start());
        let (inner, authority) = (node.clone(), bed.authority.clone());
        bed.authority.meanwhile(move || {
            if withdrawal {
                assert_eq!(inner.withdraw().unwrap().withdrawn.len(), 1);
            } else {
                inner.reload(&authority, &[]).unwrap();
            }
        });
        node.step(ASK);
        assert_eq!(bed.records().len(), 1, "{withdrawal}");
        assert_eq!(bed.row_kids().len(), usize::from(!withdrawal));
        assert_eq!(node.signer().is_some(), !withdrawal);
        node.step_after(ASK, Duration::ZERO);
        assert_eq!(bed.records().len(), 2);
        assert!(node.signer().is_some());
        assert_eq!(node.listed(), bed.row_kids());
        assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
        assert_eq!(
            node.metric("delegated_key_failures_total{step=\"certify\"}"),
            0
        );
    }
}

/// Two steps at one time, as of the thread and of a request that needs a key, make one key.
#[test]
fn two_steps_at_once_make_one_key() {
    let bed = Bed::new();
    let node = Arc::new(bed.start());
    let (asked, seen) = std::sync::mpsc::channel();
    let (answer, answered) = std::sync::mpsc::channel::<()>();
    bed.authority.meanwhile(move || {
        asked.send(()).unwrap();
        answered.recv().unwrap();
    });
    let step = |node: &Arc<Node>| {
        let (manager, since) = (node.manager.clone(), Duration::from_secs(3_600));
        std::thread::spawn(move || manager.step(since))
    };
    bed.set(ASK);
    let first = step(&node);
    seen.recv_timeout(Duration::from_secs(30)).unwrap();
    let second = step(&node);
    std::thread::sleep(Duration::from_millis(100));
    answer.send(()).unwrap();
    first.join().unwrap();
    second.join().unwrap();
    assert_eq!(bed.authority.asked(), 2);
    assert_eq!(bed.records().len(), 2);
}

fn withdrawal_digest(arguments: serde_json::Value) -> String {
    attenuo_core::ToolCall::new("attenuo", "admin.keys.withdraw", arguments).arguments_digest()
}

/// A withdrawal takes every key at once, those of another run and one that ended within the
/// hour too; nothing of them verifies; and the next step makes a key that signs at once.
#[test]
fn a_withdrawal_takes_every_key_and_the_next_one_signs_at_once() {
    let bed = Bed::new();
    let tokens = [bed.start(), bed.start()].map(|n| n.token().unwrap().token);
    let ended = certified(&bed.authority.issuer(), T - 5_000, T - LONGEST - 60).1;
    bed.insert(&ended);
    let node = bed.start();
    let mine = node.token().unwrap().token;
    assert_eq!(node.listed().len(), 3);
    let mut all = bed.row_kids();
    all.push(ended.kid.clone());
    let done = node.withdraw().unwrap();
    assert_eq!(sorted(done.withdrawn.clone()), sorted(all.clone()));
    assert_eq!(done.in_force, done.withdrawn);
    assert!(!done.read_failed);
    assert!(node.listed().is_empty() && bed.row_kids().is_empty());
    for token in tokens.iter().chain([&mine]) {
        assert!(!node.verifies(token));
    }
    assert!(matches!(node.token(), Err(TokenError::Signer(_))));
    // Recorded as the operator's, with both lists.
    let records = bed.withdrawals();
    assert_eq!(records.len(), 1);
    assert_eq!(Some(records[0].id), done.audit_id);
    assert_eq!(records[0].originating_subject, "urn:attenuo:admin");
    let args = serde_json::json!({
        "in_force": done.in_force, "read_failed": false, "withdrawn": done.withdrawn,
    });
    assert_eq!(records[0].arguments_digest, withdrawal_digest(args));
    node.step_after(T, Duration::ZERO);
    let new = node.signer().unwrap();
    assert!(!all.contains(&new));
    assert_eq!(node.listed(), [new.as_str()]);
    // A restart does not bring them back.
    let next = bed.start();
    assert!(!next.verifies(&mine));
    assert_eq!(next.listed().len(), 2);
}

/// The key service is away: the keys are withdrawn all the same, no token is signed until it is
/// back, and then one is.
#[test]
fn a_withdrawal_needs_no_authority() {
    let bed = Bed::new();
    let node = bed.start();
    let token = node.token().unwrap().token;
    bed.authority.away(true);
    let done = node.withdraw().unwrap();
    assert_eq!(done.withdrawn.len(), 1);
    assert_eq!(bed.authority.asked(), 1, "it was not asked");
    node.step(T);
    assert!(node.signer().is_none() && !node.verifies(&token));
    assert_eq!(node.manager.status(), Some(KeyStatus::None));
    bed.authority.away(false);
    node.step(T + 5);
    assert!(node.signer().is_some());
    assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
}

/// A damaged row stops the read and not the withdrawal, which is the way out of it.
#[test]
fn a_withdrawal_takes_the_rows_that_cannot_be_read() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    bed.damaged_row(T + 9_000);
    let broken = bed.node();
    broken.manager.start().unwrap();
    assert_eq!(broken.manager.status(), Some(KeyStatus::None));
    let done = broken.withdraw().unwrap();
    assert!(done.read_failed);
    assert_eq!(
        sorted(done.withdrawn.clone()),
        sorted(vec!["damaged".into(), one])
    );
    assert!(done.in_force.is_empty(), "it never read any");
    let args = serde_json::json!({
        "in_force": [], "read_failed": true, "withdrawn": done.withdrawn,
    });
    assert_eq!(
        bed.withdrawals()[0].arguments_digest,
        withdrawal_digest(args)
    );
    broken.step(T + 1);
    assert_eq!(broken.manager.status(), Some(KeyStatus::Ok));
}

/// The audit log takes no record: the withdrawal stands, is logged and counted; and one that has
/// to be recorded first changes nothing.
#[test]
fn a_withdrawal_stands_without_its_record_unless_that_has_to_come_first() {
    let bed = Bed::new();
    let node = bed.start();
    let token = node.token().unwrap().token;
    bed.broken(Table::Records);
    assert!(node.manager.withdraw(&operator(), true).is_err());
    assert!(node.verifies(&token) && node.signer().is_some());
    assert_eq!(bed.row_kids().len(), 1);
    let (done, log) = logged(|| node.withdraw().unwrap());
    assert_eq!((done.withdrawn.len(), done.audit_id), (1, None));
    assert!(!node.verifies(&token) && bed.row_kids().is_empty());
    assert!(log.contains("was not audited"), "{log}");
    let counted = node.metric("admin_actions_unaudited_total{tool=\"admin.keys.withdraw\"}");
    assert_eq!(counted, 1);
    bed.mended(Table::Records);
    node.step(T);
    // With its record first: what is in force, and not yet what was withdrawn.
    let kid = node.signer().unwrap();
    let done = node.manager.withdraw(&operator(), true).unwrap();
    assert_eq!(done.withdrawn, [kid.as_str()]);
    let records = bed.withdrawals();
    assert_eq!(records.len(), 1);
    assert_eq!(Some(records[0].id), done.audit_id);
    let args = serde_json::json!({ "in_force": [kid], "read_failed": false });
    assert_eq!(records[0].arguments_digest, withdrawal_digest(args));
}

/// The store does not take the withdrawal: nothing is trusted or signed here all the same, no key
/// is made, and the withdrawal is tried again until it is there, with its record. A reload in
/// between brings nothing back.
#[test]
fn a_withdrawal_that_the_store_refuses_is_owed() {
    let bed = Bed::new();
    let node = bed.start();
    let token = node.token().unwrap().token;
    let kid = node.signer().unwrap();
    bed.broken_withdrawals();
    let refused = node.withdraw().unwrap_err();
    assert_eq!(refused.stable_code(), "delegated_keys_not_withdrawn");
    assert_eq!(refused.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(bed.withdrawals().is_empty());
    let nothing = || {
        assert!(!node.verifies(&token) && node.signer().is_none());
        assert!(node.listed().is_empty());
        assert_eq!(node.manager.status(), Some(KeyStatus::None));
        assert_eq!(bed.authority.asked(), 1, "no key while one is owed");
    };
    nothing();
    // The pause of a failed try holds here too.
    node.step_after(T, Duration::ZERO);
    let failed = || node.metric("delegated_key_failures_total{step=\"withdraw\"}");
    assert_eq!(failed(), 1);
    node.step(T + 5);
    assert_eq!(failed(), 2);
    nothing();
    node.reload(&bed.authority, &[]).unwrap();
    nothing();
    bed.mended(Table::Rows);
    node.step(T + 10);
    let new = node.signer().unwrap();
    assert_eq!(node.listed(), [new.as_str()]);
    assert_eq!(bed.row_kids(), [new.as_str()]);
    assert!(!node.verifies(&token));
    let args = serde_json::json!({ "in_force": [kid], "withdrawn": [kid] });
    let records = bed.withdrawals();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].arguments_digest, withdrawal_digest(args));
}

/// The store took a withdrawal and answered with an error, so it is owed. Asking again marks no
/// row, but the first one took a key out of memory: the record may use the checkpoint slack, and
/// that of one that takes nothing may not.
#[test]
fn a_withdrawal_after_an_owed_one_that_took_keys_may_use_the_slack() {
    let mut bed = Bed::new();
    let signer = bed.authority.issuer().detached_signer();
    let audit = SqliteAudit::open_in_memory().unwrap();
    bed.audit = Arc::new(audit.with_checkpointing(signer, 2));
    let node = bed.start();
    bed.authority.away(true);
    let ordinary = || {
        let (who, now) = (operator(), bed.clock.now_utc());
        crate::routes::admin_record(
            &who,
            "admin.test",
            Decision::Allow,
            "ok",
            Vec::new(),
            serde_json::json!({}),
            now,
        )
    };
    let mut appended = 0;
    while AuditSink::append(&*bed.audit, ordinary()).is_ok() {
        appended += 1;
        assert!(appended < 20, "the log has a bound");
    }
    bed.broken_withdrawals();
    node.withdraw().unwrap_err();
    bed.mended(Table::Rows);
    let took = "UPDATE delegated_keys SET withdrawn_at = created_at";
    bed.sql(Table::Rows, took);
    let done = node.withdraw().unwrap();
    assert!(done.withdrawn.is_empty() && done.audit_id.is_some());
    let done = node.withdraw().unwrap();
    assert!(done.withdrawn.is_empty() && done.audit_id.is_none());
}

/// The record of a withdrawal made later is of the operator who asked for it. Another one who
/// asks again has it made at once, with a record of their own, and it is not made twice: the
/// key that comes after it stays.
#[test]
fn an_owed_withdrawal_is_of_the_operator_who_asked_last_and_is_made_once() {
    let bed = Bed::new();
    let node = bed.start();
    let ask = |name| node.manager.withdraw(&named(name), false);
    let owed_and_mended = || {
        bed.broken_withdrawals();
        ask("carol").unwrap_err();
        bed.mended(Table::Rows);
    };
    let by = || -> Vec<String> {
        let all = bed.withdrawals().into_iter();
        all.map(|r| r.originating_subject).collect()
    };
    let one = node.signer().unwrap();
    owed_and_mended();
    node.step(T + 5);
    assert_eq!(by(), ["urn:attenuo:admin:carol"]);
    let two = node.signer().unwrap();
    owed_and_mended();
    let done = ask("dave").unwrap();
    assert_eq!(done.withdrawn, [two.as_str()]);
    // It names what the first one took out of memory.
    assert_eq!(done.in_force, [two.as_str()]);
    let both = ["urn:attenuo:admin:carol", "urn:attenuo:admin:dave"];
    assert_eq!(by(), both);
    node.step(T + 10);
    let three = node.signer().unwrap();
    assert!(![&one, &two].contains(&&three));
    node.step(T + 15);
    assert_eq!((by().len(), node.signer().unwrap()), (2, three));
}

/// After many failures the next try is a minute away. A withdrawal and a keys reload end that
/// wait, and the failure after them has the first pause again.
#[test]
fn a_withdrawal_and_a_reload_end_a_long_pause() {
    for reload in [false, true] {
        let bed = Bed::new();
        let node = bed.start();
        let secs = Duration::from_secs;
        bed.authority.away(true);
        for _ in 0..8 {
            node.step(ASK);
        }
        let asked = |after| {
            let before = bed.authority.asked();
            node.step_after(ASK, after);
            bed.authority.asked() - before
        };
        assert_eq!(asked(secs(59)), 0, "the pause is a minute now");
        if reload {
            node.reload(&bed.authority, &[]).unwrap();
        } else {
            node.withdraw().unwrap();
        }
        assert_eq!(asked(Duration::ZERO), 1, "{reload}");
        assert_eq!(asked(secs(1)), 0, "{reload}");
        assert_eq!(asked(secs(1)), 1, "{reload}");
    }
}

const YEAR: i64 = 31_536_000;

/// The clock is a year ahead when the keys are withdrawn, so none of them is in force by it.
/// The rows this node read or made are marked all the same, whatever the thread did by that
/// clock before; and once the clock is right again no start trusts the keys.
#[test]
fn a_withdrawal_on_a_clock_far_ahead_takes_the_keys_of_before() {
    // What comes between the clock and the withdrawal.
    for between in ["nothing", "a step", "a reload", "a failed one"] {
        let bed = Bed::new();
        let other = bed.start();
        let node = bed.start();
        // Made by another run after this one began: known since the reload.
        let third = bed.start();
        node.reload(&bed.authority, &[]).unwrap();
        let tokens = [&other, &node, &third].map(|n| n.token().unwrap().token);
        let mut kids = bed.row_kids();
        assert_eq!(kids.len(), 3);
        bed.set(T + YEAR);
        match between {
            "a step" => {
                node.step(T + YEAR);
                kids.push(node.signer().unwrap());
            }
            "a reload" => {
                node.reload(&bed.authority, &[]).unwrap();
            }
            "a failed one" => {
                bed.broken_withdrawals();
                node.withdraw().unwrap_err();
                bed.mended(Table::Rows);
            }
            _ => {}
        }
        let done = node.withdraw().unwrap();
        assert_eq!(sorted(done.withdrawn.clone()), sorted(kids), "{between}");
        assert_eq!(done.in_force.len(), done.withdrawn.len(), "{between}");
        assert_eq!(done.found_none(), None);
        bed.set(T + 60);
        let next = bed.start();
        assert_eq!(next.listed(), [next.signer().unwrap()], "{between}");
        for token in &tokens {
            assert!(!next.verifies(token), "{between}");
        }
    }
}

/// A keys reload on a clock that is ahead, by less than the keys have left, reads the rows once
/// more. A withdrawal long after it, with the clock still ahead, takes them all the same.
#[test]
fn a_reload_on_a_clock_ahead_does_not_shorten_what_a_withdrawal_knows() {
    let bed = Bed::new();
    let mut node = bed.start();
    let kids = bed.row_kids();
    let ahead = END + LONGEST - 60;
    bed.set(ahead);
    node.reload(&bed.authority, &[]).unwrap();
    let passed = 3_700;
    let manager = Arc::get_mut(&mut node.manager).unwrap();
    manager.let_pass(Duration::from_secs(passed));
    let passed = i64::try_from(passed).unwrap();
    bed.set(ahead + passed);
    assert_eq!(node.withdraw().unwrap().withdrawn, kids);
    bed.set(T + passed);
    assert!(bed.rows().is_empty(), "the keys had time left");
}

/// Each way in which a node learns of a row is enough: it made the key, it read the rows at its
/// start, or a keys reload read them.
#[test]
fn a_row_is_known_however_the_node_learned_of_it() {
    for way in ["made", "read at the start", "read at a reload"] {
        let bed = Bed::new();
        let direct = || {
            let node = bed.direct_node(bed.authority.issuer_that_signs());
            node.manager.start().unwrap();
            node
        };
        let node = match way {
            "made" => bed.start(),
            "read at the start" => {
                bed.start();
                direct()
            }
            _ => {
                let node = direct();
                bed.start();
                let issuer = bed.authority.issuer_that_signs();
                node.reload_with(issuer).unwrap();
                node
            }
        };
        let kids = bed.row_kids();
        assert_eq!(kids.len(), 1);
        bed.set(T + YEAR);
        assert_eq!(node.withdraw().unwrap().withdrawn, kids, "{way}");
    }
}

/// As above, for one that the store did not take at first and the thread makes later.
#[test]
fn an_owed_withdrawal_on_a_clock_far_ahead_takes_the_keys_of_before() {
    let bed = Bed::new();
    let (_other, node) = (bed.start(), bed.start());
    let kids = bed.row_kids();
    bed.set(T + YEAR);
    bed.broken_withdrawals();
    node.withdraw().unwrap_err();
    bed.mended(Table::Rows);
    node.step(T + YEAR);
    bed.set(T);
    assert!(bed.rows().iter().all(|r| !kids.contains(&r.kid)));
    let records = bed.withdrawals();
    let args = |kids: &[String]| {
        let args = serde_json::json!({ "in_force": kids, "withdrawn": kids });
        withdrawal_digest(args)
    };
    let digest = &records[0].arguments_digest;
    let back: Vec<String> = kids.iter().rev().cloned().collect();
    assert!([args(&kids), args(&back)].contains(digest));
}

/// Once the store took a withdrawal the rows of before are done with: the next one is of its own
/// time. One that marks no row says so, with the time by the clock.
#[test]
fn a_withdrawal_that_finds_no_key_says_so() {
    let bed = Bed::new();
    let direct = bed.direct_node(bed.authority.issuer_that_signs());
    direct.manager.start().unwrap();
    let done = direct.withdraw().unwrap();
    assert!(done.withdrawn.is_empty() && done.in_force.is_empty());
    let said = done.found_none().unwrap();
    let time = "2026-05-28T20:26:40Z";
    assert!(said.contains(time) && said.contains("clock"), "{said}");

    let node = bed.start();
    let done = node.withdraw().unwrap();
    assert_eq!((done.withdrawn.len(), done.found_none()), (1, None));
    // A row this node never knew, ended since long by a clock that is ahead.
    let (_, c) = certified(&bed.authority.issuer(), T, T + LIFETIME);
    bed.insert(&c);
    bed.set(T + YEAR);
    let done = node.withdraw().unwrap();
    assert!(done.withdrawn.is_empty() && done.in_force.is_empty());
    assert!(done.found_none().is_some());
}

/// A certificate past its time stays in memory for an hour, for a clock that is set back: what
/// its key signed verifies again then, without a read of the rows. After that it is gone.
#[test]
fn an_ended_key_is_found_again_when_the_clock_is_set_back() {
    for (late, known) in [(KEPT / 2, true), (KEPT + 60, false)] {
        let bed = Bed::new();
        let node = bed.start();
        let token = node.token().unwrap().token;
        // The time of the key ends, and another one is made after that.
        node.step(END + LONGEST + late);
        assert_eq!(node.listed().len(), 1);
        assert!(!node.verifies(&token));
        bed.set(T + 60);
        assert_eq!(node.verifies(&token), known, "{late}");
    }
}

/// For how long the manager keeps a certificate past its time.
const KEPT: i64 = 3_600;

/// Where the issuer key signs the tokens there is no key to make. Those of a time before stay
/// listed until theirs, beside the issuer key, and can be withdrawn; and a server that never had
/// one says nothing of them.
#[test]
fn after_a_change_back_the_keys_in_force_are_listed_until_their_time() {
    let bed = Bed::new();
    let direct = |bed: &Bed| {
        let node = bed.direct_node(bed.authority.issuer_that_signs());
        node.manager.start().unwrap();
        node
    };
    let never = direct(&bed);
    assert_eq!(never.keys.snapshot().generation(), 0, "nothing was changed");
    assert_eq!(never.keys.snapshot().jwks_max_age(at(T)), None);
    assert_eq!(never.manager.status(), None);
    assert!(!never.manager.has_work());

    let before = bed.start();
    let (token, kid) = (before.token().unwrap().token, before.signer().unwrap());
    let asked = bed.authority.asked();
    let node = direct(&bed);
    assert!(node.verifies(&token));
    assert!(!node.manager.has_work() && node.manager.status().is_none());
    assert_eq!(node.metric("delegated_keys_listed"), 1);
    let own = node.keys.snapshot().issuer.key_id();
    let kids = |now: i64| -> Vec<String> {
        let jwks = node.keys.snapshot().jwks(at(now)).unwrap();
        let kids = jwks["keys"].as_array().unwrap().iter();
        kids.map(|k| k["kid"].as_str().unwrap().into()).collect()
    };
    assert_eq!(kids(T), [own.clone(), kid.clone()]);
    assert_eq!(kids(END + LONGEST - 1), [own.clone(), kid.clone()]);
    assert_eq!(kids(END + LONGEST), std::slice::from_ref(&own));
    let age = |now: i64| node.keys.snapshot().jwks_max_age(at(now));
    assert_eq!(age(END + LONGEST - 7), Some(time::Duration::seconds(7)));
    assert_eq!(age(END + LONGEST), None);
    // The issuer key signs, and no key is made, now or later.
    for now in [T, ASK, END] {
        node.step(now);
        assert_eq!(kid_of(&node.token().unwrap().token), own);
    }
    assert_eq!(bed.records().len(), 1);
    assert_eq!(bed.authority.asked(), asked + 3 * 2, "two for each token");
    // A keys reload keeps it, and one that drops its authority does not.
    bed.set(T + 60);
    node.reload_with(bed.authority.issuer_that_signs()).unwrap();
    assert!(node.verifies(&token));
    node.withdraw().unwrap();
    assert!(!node.verifies(&token));
    assert_eq!(kids(T + 60), [own]);
    assert!(!direct(&bed).verifies(&token));
}

/// Rows that cannot be read do not keep such a server from starting or signing: none of the old
/// keys is trusted, `/readyz` says so, and it is tried again.
#[test]
fn after_a_change_back_a_damaged_row_takes_the_old_keys_only() {
    let bed = Bed::new();
    let token = bed.start().token().unwrap().token;
    bed.damaged_row(T + 9_000);
    let node = bed.direct_node(bed.authority.issuer_that_signs());
    let ((), log) = logged(|| node.manager.start().unwrap());
    assert!(log.contains("none of them is trusted"), "{log}");
    assert!(!log.contains("no delegated key signs"), "{log}");
    assert!(node.token().is_ok() && !node.verifies(&token));
    assert_eq!(node.manager.status(), Some(KeyStatus::Failing));
    assert!(node.manager.has_work());
    node.withdraw().unwrap();
    assert_eq!(node.manager.status(), None, "at once");
    node.step(T + 5);
    assert_eq!(node.manager.status(), None);
    assert!(!node.manager.has_work());
}

/// The thread of a server whose issuer key signs the tokens runs only while something is left to
/// do.
#[test]
fn the_thread_ends_when_nothing_is_left_to_do() {
    let bed = Bed::new();
    drop(bed.start());
    let node = bed.direct_node(bed.authority.issuer_that_signs());
    let keeper = Keeper::start(Arc::into_inner(node.manager).unwrap()).unwrap();
    let runs = || *keeper.runs.lock().unwrap();
    assert!(!runs());
    bed.broken_withdrawals();
    assert!(keeper.withdraw(&operator(), false).is_err());
    assert!(runs(), "the withdrawal is owed");
    bed.mended(Table::Rows);
    let start = Instant::now();
    while runs() {
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(bed.row_kids().is_empty());
    assert_eq!(bed.withdrawals().len(), 1);
}

/// A server that ends and starts again every ten seconds would list one key more each time. Once
/// there are many the key of a start waits, so far apart that their number has a bound
/// (`schedule`), the server says what is the matter, and no start is refused. One that then goes
/// on running gets its key within a minute, and a withdrawal makes room.
#[test]
fn starts_over_and_over_do_not_grow_the_list_without_a_bound() {
    let bed = Bed::new();
    // What the schedule needs for these times, and the starts that nothing holds back.
    let free = 3 + 128;
    for _ in 0..free - 4 {
        let (_, c) = certified(&bed.authority.issuer(), T - 60, T - 60 + LIFETIME);
        bed.insert(&c);
    }
    let made: Vec<i64> = (0..30)
        .map(|i| T + 10 * i)
        .filter(|&start| {
            bed.set(start);
            let node = bed.node();
            let ((), log) = logged(|| node.manager.start().unwrap());
            if node.signer().is_some() {
                assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
                return true;
            }
            assert!(node.listed().len() >= free);
            assert_eq!(node.manager.status(), Some(KeyStatus::Waiting));
            assert!(
                log.contains("has to wait") && log.contains("listed="),
                "{log}"
            );
            let ((), log) = logged(|| node.step_after(start + 1, Duration::from_secs(1)));
            assert!(!log.contains("has to wait"), "said once: {log}");
            false
        })
        .collect();
    // Four at once, and from then on one in 36 s.
    let after = |s: i64| T + 30 + s;
    assert_eq!(made[..4], [T, T + 10, T + 20, T + 30]);
    assert_eq!(made[4..], [40, 80, 120, 160, 200, 240].map(after));
    let mut now = T + 300;
    bed.set(now);
    let node = bed.node();
    node.manager.start().unwrap();
    while node.signer().is_none() {
        assert_eq!(node.manager.status(), Some(KeyStatus::Waiting));
        now += 1;
        assert!(now <= T + 306);
        node.step_after(now, Duration::from_secs(1));
    }
    assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
    let node = bed.node();
    node.manager.start().unwrap();
    assert_eq!(node.manager.status(), Some(KeyStatus::Waiting));
    node.withdraw().unwrap();
    node.step_after(now, Duration::ZERO);
    assert_eq!(node.manager.status(), Some(KeyStatus::Ok));
    assert_eq!(node.listed().len(), 1);
}

/// The withdrawal of an operator who is a tenant's comes with its record or not at all, over the
/// route as well; that of a platform's stands without one.
#[tokio::test]
async fn the_withdrawal_of_a_tenants_operator_needs_its_record() {
    let dir = tempfile::tempdir().unwrap();
    let (key, store) = (dir.path().join("key.pem"), dir.path().join("audit.sqlite"));
    let config = IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    };
    std::fs::write(&key, Issuer::generate(config).private_key_pem()).unwrap();
    let text = format!(
        "[issuer]\nissuer = \"https://attenuo.test\"\nprivate_key_pem_path = {key:?}\n\
         [audit]\nsqlite_path = {store:?}\n"
    );
    let path = dir.path().join("attenuo.toml");
    std::fs::write(&path, text).unwrap();
    let config = crate::Config::load(&path).unwrap();
    let times = DelegatedKeyTimes::new(None, None).unwrap();
    let clock = SetClock::new(T);
    let state =
        crate::AppState::from_config_with_delegated_keys_for_tests(&config, clock, times).unwrap();
    let state = Arc::new(state);
    let raw = rusqlite::Connection::open(&store).unwrap();
    raw.busy_timeout(Duration::from_secs(20)).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER broken BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'broken'); END;",
    )
    .unwrap();
    let ask = |who| {
        let state = Arc::clone(&state);
        async move {
            let body = axum::body::Bytes::from_static(b"{\"withdraw_delegated_keys\": true}");
            crate::routes::keys::reload_keys(
                axum::extract::State(Arc::clone(&state)),
                crate::tenant::TenantCtx::of(Arc::clone(state.tenants().default_tenant())),
                axum::Extension(who),
                crate::routes::extract::Body(body),
            )
            .await
        }
    };
    let withdrawn = || -> i64 {
        let sql = "SELECT count(*) FROM delegated_keys WHERE withdrawn_at IS NOT NULL";
        raw.query_row(sql, [], |r| r.get(0)).unwrap()
    };
    let one = state.delegated_keys().sign_again();
    let mut tenants = named("carol");
    tenants.scope = crate::operators::AdminScope::Tenant(TenantId::default_tenant());
    ask(tenants).await.unwrap_err();
    assert_eq!((withdrawn(), state.delegated_keys().sign_again()), (0, one));
    let answer = ask(operator()).await.unwrap().0;
    assert_eq!(withdrawn(), 1);
    assert!(answer["withdrawal"]["audit_id"].is_null(), "{answer}");
}

/// Many keys are in force, and the successor of the one that signs is made in its turn all the
/// same.
#[test]
fn the_next_key_in_turn_never_waits_for_room() {
    let bed = Bed::new();
    let node = bed.start();
    let one = node.signer().unwrap();
    // Made as by starts over and over, the last of them a moment ago.
    for i in 0..200 {
        let (_, c) = certified(&bed.authority.issuer(), ASK - 230 + i, T + 2 * LIFETIME);
        bed.insert(&c);
    }
    bed.set(ASK);
    node.reload(&bed.authority, &[]).unwrap();
    assert_eq!(node.listed().len(), 201);
    node.step(ASK);
    assert_eq!(node.listed().len(), 202);
    node.step(CHANGE);
    assert_ne!(node.signer().unwrap(), one);
}

/// Times with which even keys in turn would make the list too long are refused at the start.
#[test]
fn times_that_would_list_too_many_keys_refuse_the_start() {
    let bed = Bed::new();
    let node = |longest: i64| {
        let single = Arc::new(Leadership::single());
        bed.node_with(bed.authority.issuer(), single, Some((600, 60)), longest)
    };
    let day = 86_400;
    let e = node(4 * day).manager.start().unwrap_err().to_string();
    assert!(e.contains("max_ttl_seconds"), "{e}");
    assert_eq!(bed.authority.asked(), 0);
    node(3 * day).manager.start().unwrap();
}

/// The `kid` in a statement that is signed.
fn kid_signed(message: &[u8]) -> String {
    let text = String::from_utf8_lossy(message);
    let json = text.find('{').unwrap();
    let statement: serde_json::Value = serde_json::from_str(&text[json..]).unwrap();
    statement["kid"].as_str().unwrap().into()
}

/// The store has a row of the new key's `kid` when it is asked to write one. With the very
/// certificate it is the row that was to be written, as after an answer that got lost or a commit
/// that ended in an error, and the key is used. With another certificate, or once the row is
/// withdrawn, the key is refused, and the refusal is recorded.
#[test]
fn a_row_that_is_there_already_is_read_back_and_compared() {
    for (case, used) in [
        ("it was there", true),
        ("an error", true),
        ("another", false),
        ("withdrawn", false),
    ] {
        let bed = Bed::new();
        let node = bed.start();
        let one = node.signer().unwrap();
        // The next insert is made twice: the store writes the row and then answers that it was
        // there, or with an error; or another certificate comes first.
        let other = certified(&bed.authority.issuer(), T, T + 60).1;
        let (leases, clock) = (bed.leases.clone(), bed.clock.clone());
        let authority = bed.authority.clone();
        let made = Arc::new(Mutex::new(String::new()));
        let kept = made.clone();
        bed.authority.meanwhile_of(move |message| {
            let kid = kid_signed(message);
            *kept.lock().unwrap() = kid.clone();
            let text = String::from_utf8_lossy(message);
            let json = &text[text.find('{').unwrap()..];
            let mut members: serde_json::Value = serde_json::from_str(json).unwrap();
            use base64::Engine as _;
            let signature = authority.key.sign(message);
            members["signature"] = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(signature.as_ref())
                .into();
            members["certified_by"] = authority.issuer().key_id().into();
            let mut c: KeyCertificate = serde_json::from_value(members).unwrap();
            if case == "another" {
                c.x.clone_from(&other.x);
            }
            let default = TenantId::default_tenant();
            let row = DelegatedKeyRow::new(&default, &c, None, clock.now_utc()).unwrap();
            assert!(leases.insert_delegated_key(&default, &row).unwrap());
            match case {
                "an error" => leases
                    .with_connection(|c| Ok(c.execute_batch("PRAGMA query_only = ON")?))
                    .unwrap(),
                "withdrawn" => {
                    let kids = leases.withdraw_delegated_keys(&default, clock.now_utc());
                    assert_eq!(kids.unwrap().len(), 2);
                }
                _ => {}
            }
        });
        let ((), log) = logged(|| node.step(ASK));
        bed.sql(Table::Rows, "PRAGMA query_only = OFF");
        let kid = made.lock().unwrap().clone();
        assert_eq!(node.listed().contains(&kid), used, "{case}: {log}");
        assert_eq!(node.signer().unwrap(), one);
        let denied: Vec<_> = bed
            .all_records()
            .into_iter()
            .filter(|r| r.decision == Decision::Deny)
            .map(|r| (r.tool, r.reason, r.originating_subject))
            .collect();
        if used {
            assert!(denied.is_empty());
            assert!(log.contains("there already"), "{log}");
            node.step(CHANGE);
            assert_eq!(node.signer().unwrap(), kid);
        } else {
            let of = |s: &str| s.to_owned();
            assert_eq!(
                denied,
                [(
                    of("admin.keys.delegate"),
                    of("token_key_conflict"),
                    of("urn:attenuo:token-keys")
                )]
            );
            assert_eq!(
                node.metric("delegated_key_failures_total{step=\"store\"}"),
                1
            );
            // Another key, with a `kid` of its own, is made at the next try.
            node.step(ASK + 60);
            assert_eq!(node.listed().len(), 2);
        }
    }
}

/// A node that leads for a time and then does not: a [`Leadership`] a test sets, on the stores of
/// the bed.
struct Leader {
    node: Node,
    leads: Arc<Leadership>,
    runtime: tokio::runtime::Runtime,
}

impl Leader {
    fn new(bed: &Bed) -> Self {
        let leads = Arc::new(Leadership::manual(None));
        let node = bed.node_led_by(bed.authority.issuer(), leads.clone());
        Self::of(node, leads)
    }

    /// One whose issuer key signs the tokens itself.
    fn direct(bed: &Bed) -> Self {
        let leads = Arc::new(Leadership::manual(None));
        let issuer = bed.authority.issuer_that_signs();
        Self::of(bed.node_with(issuer, leads.clone(), None, LONGEST), leads)
    }

    fn of(node: Node, leads: Arc<Leadership>) -> Self {
        node.manager.start().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        Self {
            node,
            leads,
            runtime,
        }
    }

    /// Take the lead at `epoch`, and do what a takeover does with the token keys.
    fn lead(&self, epoch: u64) {
        self.leads.set_serving(Some(epoch));
        self.runtime.block_on(self.leads.ensure_ready());
        self.node.manager.turn();
    }

    fn lose(&self) {
        self.leads.set_serving(None);
        self.node.manager.turn();
    }
}

/// A standby makes no key. The node that takes the lead lists the keys of the one before, whose
/// tokens verify, and signs with one of its own that names its epoch. The node that lost the
/// lead has no key left in memory and signs nothing; when it leads again it begins anew.
#[test]
fn a_new_leader_lists_the_old_keys_and_the_old_leader_signs_nothing_more() {
    let bed = Bed::new();
    let (a, b) = (Leader::new(&bed), Leader::new(&bed));
    a.node.manager.turn();
    assert!(a.node.listed().is_empty() && bed.records().is_empty());
    assert_eq!(a.node.metric("delegated_keys_listed"), 0);
    a.lead(1);
    let one = a.node.signer().unwrap();
    let certificate = a.node.certificate(&one);
    assert_eq!(certificate.node, "leader-1");
    assert_eq!(bed.rows()[0].epoch, Some(1));
    let token = a.node.token().unwrap().token;
    a.lose();
    assert!(a.node.token().is_err());
    assert!(a.node.listed().is_empty());
    let generation = a.node.keys.snapshot().generation();
    a.node.manager.turn();
    assert_eq!(a.node.keys.snapshot().generation(), generation, "once");
    b.lead(2);
    assert!(b.node.verifies(&token));
    let two = b.node.signer().unwrap();
    assert_ne!(two, one);
    assert_eq!(b.node.certificate(&two).node, "leader-2");
    assert_eq!(b.node.listed(), sorted(vec![one.clone(), two.clone()]));
    // Its key goes on over a step, and is not made again.
    b.node.manager.turn();
    assert_eq!(b.node.signer().unwrap(), two);
    b.lose();
    a.lead(3);
    let three = a.node.signer().unwrap();
    assert!(
        ![&one, &two].contains(&&three),
        "its old private half is gone"
    );
    assert_eq!(a.node.listed(), sorted(vec![one, two, three]));
}

/// A node loses the lead and has it back before its thread looks: the key of the ended term is
/// forgotten all the same, and one that names the new epoch signs.
#[test]
fn a_node_that_leads_again_at_once_begins_anew() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    a.lead(1);
    let one = a.node.signer().unwrap();
    a.leads.set_serving(None);
    a.lead(2);
    let two = a.node.signer().unwrap();
    assert_ne!(two, one);
    assert_eq!(a.node.certificate(&two).node, "leader-2");
    assert_eq!(a.node.listed(), sorted(vec![one, two]));
}

/// The clock of the new leader is behind: the keys of the old one, whose first use is still ahead
/// there, are listed and verify, and its own key is for its own time. One whose clock is ahead
/// drops the old keys when their time is up by its clock, and no later.
#[test]
fn a_new_leader_whose_clock_is_off_has_a_key_for_its_own_time() {
    for (off, listed) in [(-600, 2), (-40, 2), (LIFETIME, 2), (LIFETIME + LONGEST, 1)] {
        let bed = Bed::new();
        let (a, b) = (Leader::new(&bed), Leader::new(&bed));
        a.lead(1);
        a.lose();
        bed.set(T + off);
        b.lead(2);
        let own = b.node.signer().unwrap();
        assert_eq!(b.node.certificate(&own).not_before, T + off - LEAD, "{off}");
        assert_eq!(b.node.listed().len(), listed, "{off}");
    }
}

/// A withdrawal that is still owed when the term ends is not made in a later one, where another
/// leader may have made keys since. The log says so.
#[test]
fn a_withdrawal_owed_by_an_ended_term_is_not_made_later() {
    let bed = Bed::new();
    let (a, b) = (Leader::new(&bed), Leader::new(&bed));
    a.lead(1);
    bed.broken_withdrawals();
    let scope = |term, epoch| Some(Scope::Term { term, epoch });
    let (term, epoch) = a.leads.serving().unwrap();
    let refused = Scope::run(scope(term, epoch), || a.node.withdraw());
    assert!(refused.is_err());
    bed.mended(Table::Rows);
    let ((), log) = logged(|| a.lose());
    assert!(log.contains("ask for it again"), "{log}");
    b.lead(2);
    b.lose();
    a.lead(3);
    assert_eq!(bed.row_kids().len(), 3);
    assert_eq!(a.node.listed(), bed.row_kids());
    // Work of an ended term withdraws nothing.
    let refused = Scope::run(scope(term, epoch), || a.node.withdraw());
    assert_eq!(refused.unwrap_err().stable_code(), "not_leader");
    assert_eq!(bed.row_kids().len(), 3);
}

impl Leader {
    /// The scope of work of the term that is served now.
    fn scope(&self) -> Scope {
        let (term, epoch) = self.leads.serving().unwrap();
        Scope::Term { term, epoch }
    }

    /// Lose the lead and have it back, with nobody looking.
    fn lead_again(&self, epoch: u64) {
        self.leads.set_serving(None);
        self.leads.set_serving(Some(epoch));
        self.runtime.block_on(self.leads.ensure_ready());
    }

    /// A step in `scope`, with no pause in its way.
    fn step_in(&self, scope: Scope) {
        let step = || self.node.manager.step(Duration::from_secs(3_600));
        Scope::run(Some(scope), step);
    }
}

/// A step that waited while its term ended, and whose turn comes when the node leads again,
/// leaves the keys of the new term alone, and the withdrawal it owes.
#[test]
fn a_step_of_an_ended_term_changes_nothing() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    a.lead(1);
    let old = a.scope();
    a.lead_again(2);
    a.node.manager.turn();
    let (two, asked) = (a.node.signer().unwrap(), bed.authority.asked());
    let generation = a.node.keys.snapshot().generation();
    a.step_in(old);
    assert_eq!(a.node.signer(), Some(two.clone()));
    assert_eq!(a.node.keys.snapshot().generation(), generation);
    // The key in use is the one the next step goes on with.
    a.step_in(a.scope());
    assert_eq!(a.node.signer(), Some(two));
    assert_eq!(bed.authority.asked(), asked);

    bed.broken_withdrawals();
    Scope::run(Some(a.scope()), || a.node.withdraw()).unwrap_err();
    let ((), log) = logged(|| a.step_in(old));
    assert!(!log.contains("ask for it again"), "{log}");
    bed.mended(Table::Rows);
    a.step_in(a.scope());
    assert_eq!(bed.withdrawals().len(), 1, "it was still owed");
    assert_eq!(bed.row_kids(), [a.node.signer().unwrap()]);
}

/// The term ends while the authority certifies a key: it has no record and no row, and it does
/// not count as a failure, which a new term would wait for.
#[test]
fn a_key_certified_as_the_term_ends_is_dropped() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    let leads = a.leads.clone();
    bed.authority.meanwhile(move || leads.set_serving(None));
    a.lead(1);
    assert_eq!(bed.authority.asked(), 1);
    assert!(bed.records().is_empty() && bed.rows().is_empty());
    let failures = |step| {
        let name = format!("delegated_key_failures_total{{step=\"{step}\"}}");
        a.node.metric(&name)
    };
    let steps = ["read", "certify", "record", "store", "publish", "withdraw"];
    assert_eq!(steps.map(failures), [0; 6]);
}

/// A withdrawal waits for a keys reload, and its term ends meanwhile: it does nothing, and says
/// so as every request of an ended term does.
#[test]
fn a_withdrawal_that_waited_past_its_term_changes_nothing() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    a.lead(1);
    let (scope, rows) = (Some(a.scope()), bed.row_kids());
    let reload = a.node.manager.adopting();
    let refused = std::thread::scope(|threads| {
        let withdrawal = threads.spawn(|| {
            // With its record first: that would be there.
            Scope::run(scope, || a.node.manager.withdraw(&operator(), true))
        });
        // Long enough for it to be admitted and to wait. When it is not, the test shows less.
        std::thread::sleep(Duration::from_millis(300));
        assert!(!withdrawal.is_finished());
        a.leads.set_serving(None);
        drop(reload);
        withdrawal.join().unwrap().unwrap_err()
    });
    assert_eq!(refused.stable_code(), "not_leader");
    assert!(bed.withdrawals().is_empty());
    assert_eq!(bed.row_kids(), rows);
}

/// The term ends after a withdrawal had its turn and before the keys are out of memory: the
/// answer is the one of a node that does not lead, and not a fault of the server.
#[test]
fn a_withdrawal_whose_term_ends_in_it_answers_not_leader() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    a.lead(1);
    let leads = a.leads.clone();
    let scope = Some(a.scope());
    bed.clock.on_read_after(0, move || leads.set_serving(None));
    let refused = Scope::run(scope, || a.node.withdraw()).unwrap_err();
    assert_eq!(refused.stable_code(), "not_leader");
    assert_eq!(refused.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(bed.row_kids().len(), 1);
    a.node.manager.turn();
    assert!(a.node.listed().is_empty());
}

/// A withdrawal may be the first thing that a new term does with the keys, before a step of the
/// thread: what it owes is of that term, and the first step makes it.
#[test]
fn a_withdrawal_before_the_first_step_of_a_term_is_of_that_term() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    a.lead(1);
    a.lead_again(2);
    bed.broken_withdrawals();
    Scope::run(Some(a.scope()), || a.node.withdraw()).unwrap_err();
    bed.mended(Table::Rows);
    a.step_in(a.scope());
    assert_eq!(bed.withdrawals().len(), 1);
    assert_eq!(bed.row_kids(), [a.node.signer().unwrap()]);
}

/// The rows a node knew in an ended term are not of the next one: another leader may have
/// withdrawn them since, and the record names what this withdrawal found.
#[test]
fn a_new_term_knows_no_rows_of_the_one_before() {
    let bed = Bed::new();
    let (a, b) = (Leader::new(&bed), Leader::new(&bed));
    a.lead(1);
    b.lead(2);
    Scope::run(Some(b.scope()), || b.node.withdraw()).unwrap();
    b.lose();
    a.lead_again(3);
    a.node.manager.turn();
    let own = a.node.signer().unwrap();
    let done = Scope::run(Some(a.scope()), || a.node.withdraw()).unwrap();
    assert_eq!(done.in_force, [own.as_str()]);
    assert_eq!(done.withdrawn, [own.as_str()]);
}

/// A node trusts keys of the leader before it, another one leads and withdraws them, and the node
/// leads again before its thread looked: it trusts none of them, also when the rows cannot be
/// read then. The same with either way of signing.
#[test]
fn keys_that_another_leader_withdrew_are_not_trusted_again() {
    for (direct, damaged) in [(true, false), (true, true), (false, false), (false, true)] {
        let bed = Bed::new();
        let b = Leader::new(&bed);
        let a = if direct {
            Leader::direct(&bed)
        } else {
            Leader::new(&bed)
        };
        b.lead(1);
        let (token, kid) = (b.node.token().unwrap().token, b.node.signer().unwrap());
        b.lose();
        a.lead(2);
        assert!(a.node.verifies(&token) && a.node.manager.has_work());
        b.lead(3);
        let done = Scope::run(Some(b.scope()), || b.node.withdraw()).unwrap();
        assert!(done.withdrawn.contains(&kid));
        b.lose();
        if damaged {
            bed.damaged_row(T + 9_000);
        }
        a.lead_again(4);
        a.node.manager.turn();
        assert!(!a.node.verifies(&token), "{direct} {damaged}");
        let failing = match (direct, damaged) {
            (true, true) => Some(KeyStatus::Failing),
            (true, false) => None,
            (false, true) => Some(KeyStatus::None),
            (false, false) => Some(KeyStatus::Ok),
        };
        assert_eq!(a.node.manager.status(), failing);
        let keys = a.node.keys.snapshot();
        let listed = keys.certificates(at(T));
        assert!(listed.iter().all(|c| c.kid != kid));
        assert_eq!(listed.len(), usize::from(!direct && !damaged));
    }
}

/// The first thing of a takeover forgets the keys of an earlier term, without a step and without
/// the rows: a keys reload before the first step of the term, which knows the rows only by what is
/// in memory, does not bring them back. A takeover that begins once more in the term starts anew too,
/// and work of an ended term changes nothing with it.
#[test]
fn a_takeover_drops_the_keys_of_an_earlier_term_first() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    a.lead(1);
    let (token, old) = (a.node.token().unwrap().token, a.scope());
    a.lead_again(2);
    assert!(a.node.verifies(&token), "what this is about");
    let begin = |scope| Scope::run(Some(scope), || a.node.manager.begin_term());
    begin(old).unwrap_err();
    assert!(a.node.verifies(&token));
    begin(a.scope()).unwrap();
    assert!(!a.node.verifies(&token) && a.node.listed().is_empty());
    bed.damaged_row(T + 9_000);
    Scope::run(Some(a.scope()), || a.node.reload(&bed.authority, &[])).unwrap();
    assert!(!a.node.verifies(&token));
    let over = "UPDATE delegated_keys SET withdrawn_at = created_at WHERE kid = 'damaged'";
    bed.sql(Table::Rows, over);
    a.node.manager.turn();
    assert!(a.node.verifies(&token) && a.node.signer().is_some());
    begin(a.scope()).unwrap();
    assert!(a.node.listed().is_empty());
    a.node.manager.turn();
    assert!(a.node.verifies(&token) && a.node.signer().is_some());
}

/// A takeover that was cut off waits for a keys reload with its first thing to do, and the node
/// leads again by the time its turn comes: it leaves the keys of the later term alone.
#[test]
fn a_takeover_that_waited_past_its_term_drops_nothing() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    a.lead(1);
    let (token, old) = (a.node.token().unwrap().token, a.scope());
    let reload = a.node.manager.adopting();
    std::thread::scope(|threads| {
        let late = threads.spawn(|| Scope::run(Some(old), || a.node.manager.begin_term()));
        // Long enough for it to wait. When it is not, the test shows less.
        std::thread::sleep(Duration::from_millis(300));
        assert!(!late.is_finished());
        a.lead_again(2);
        drop(reload);
        late.join().unwrap().unwrap_err();
    });
    assert!(a.node.verifies(&token));
}

/// A step waits for the authority, which may be a key service that does not answer: a takeover
/// does not wait for it, and the key of that step is not used.
#[test]
fn a_takeover_does_not_wait_for_a_step_that_waits_for_the_authority() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    a.lead(1);
    a.lead_again(2);
    let (manager, scope) = (Arc::clone(&a.node.manager), a.scope());
    let (done, begun) = std::sync::mpsc::channel();
    let in_time = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&in_time);
    bed.authority.meanwhile(move || {
        std::thread::spawn(move || {
            let begun = Scope::run(Some(scope), || manager.begin_term());
            done.send(begun.is_ok()).unwrap();
        });
        let begun = begun.recv_timeout(Duration::from_secs(10));
        seen.store(begun == Ok(true), Ordering::SeqCst);
    });
    a.node.manager.turn();
    assert!(in_time.load(Ordering::SeqCst));
    assert_eq!(bed.rows().len(), 1, "the key of the first term only");
    a.node.manager.turn();
    assert!(a.node.signer().is_some());
}

/// `/readyz` of a node whose issuer key signs the tokens. A new leader is `failing` until it has
/// read the rows, also when the read has not failed. One that stands by says nothing of what
/// failed when it led, and a new term says in the log that they cannot be read, as the first did.
#[test]
fn a_new_leader_is_failing_until_it_has_read_the_rows() {
    let bed = Bed::new();
    let (_, c) = certified(&bed.authority.issuer(), T, T + LIFETIME);
    bed.insert(&c);
    let a = Leader::direct(&bed);
    let begin = || Scope::run(Some(a.scope()), || a.node.manager.begin_term()).unwrap();
    let status = || a.node.manager.status();
    assert_eq!(status(), None);
    a.lead_again(1);
    begin();
    assert_eq!(status(), Some(KeyStatus::Failing));
    a.leads.set_serving(None);
    assert_eq!(status(), None, "it does not serve");
    a.lead_again(2);
    begin();
    a.node.manager.turn();
    assert_eq!(status(), None);
    // A keys reload reads them too, and a withdrawal leaves none to read.
    begin();
    Scope::run(Some(a.scope()), || {
        a.node.reload_with(bed.authority.issuer_that_signs())
    })
    .unwrap();
    assert_eq!(status(), None);
    begin();
    Scope::run(Some(a.scope()), || a.node.withdraw()).unwrap();
    assert_eq!(status(), None);

    bed.damaged_row(T + 9_000);
    let unread = "the certificates of the delegated token keys of before cannot be read";
    for epoch in [3, 4] {
        a.lead_again(epoch);
        let ((), log) = logged(|| {
            begin();
            a.node.manager.turn();
        });
        assert!(log.contains(unread), "{epoch}: {log}");
        assert_eq!(status(), Some(KeyStatus::Failing));
    }
    a.lose();
    assert_eq!(status(), None);
}

/// Such a node has a thread while it holds keys of before, and the thread takes them out of memory
/// when the node does not lead any more, and ends then. A keys reload that brings some back starts
/// it, and so does a takeover that could not read the rows.
#[test]
fn a_node_that_signs_with_the_issuer_key_drops_the_keys_of_before_with_the_lead() {
    let bed = Bed::new();
    let a = Leader::direct(&bed);
    let (keys, leads) = (a.node.keys.clone(), a.leads.clone());
    let keeper = Keeper::start(Arc::into_inner(a.node.manager).unwrap()).unwrap();
    let runs = || *keeper.runs.lock().unwrap();
    let lead = |epoch| {
        leads.set_serving(Some(epoch));
        a.runtime.block_on(leads.ensure_ready());
        let (term, epoch) = leads.serving().unwrap();
        Some(Scope::Term { term, epoch })
    };
    let until_it_ends = || {
        let start = Instant::now();
        while runs() {
            assert!(start.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let scope = lead(1);
    Scope::run(scope, || keeper.take_over());
    assert!(!runs(), "there is no key");
    let (_, c) = certified(&bed.authority.issuer(), T, T + LIFETIME);
    bed.insert(&c);
    let mut adopting = keeper.adopting();
    let new = IssuerKeys::new(bed.authority.issuer_that_signs()).unwrap();
    let new = Scope::run(scope, || adopting.keys(new)).unwrap();
    keys.swap(new, &crate::cluster::Changing::for_tests());
    keeper.adopted(adopting);
    assert!(keys.snapshot().has_delegated_keys() && runs());
    leads.set_serving(None);
    until_it_ends();
    assert!(!keys.snapshot().has_delegated_keys());

    bed.damaged_row(T + 9_000);
    Scope::run(lead(2), || keeper.take_over());
    assert!(!keys.snapshot().has_delegated_keys());
    assert_eq!(keeper.status(), Some(KeyStatus::Failing));
    assert!(runs(), "the rows are read again");
    leads.set_serving(None);
    until_it_ends();
}

/// A takeover that is refused leaves the node with the files it had before and without the
/// delegated keys: whether they are still in force is known to whoever leads. The thread of the
/// keys has ended here, so that it is the takeover that drops them.
#[tokio::test]
async fn a_refused_takeover_leaves_no_delegated_key_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("attenuo.toml");
    let text = format!(
        "[issuer]\nissuer = \"https://attenuo.test\"\nprivate_key_pem_path = {:?}\n\n\
         [audit]\nsqlite_path = \":memory:\"\n\n[admin]\ntoken = \"{}\"\n",
        dir.path().join("issuer.pem").to_str().unwrap(),
        "admin-".repeat(8)
    );
    std::fs::write(&file, text).unwrap();
    let state = crate::state::AppState::from_config_with_leadership(
        &crate::config::Config::load(&file).unwrap(),
        attenuo_core::clock::system_clock(),
        Leadership::manual(None),
    );
    let state = Arc::new(state.unwrap());
    crate::takeover::install(&state);
    let tenant = Arc::clone(state.tenants().default_tenant());
    let keys = || tenant.keys.snapshot();
    let now = state.now().unix_timestamp();
    let (_, c) = certified(&keys().issuer, now, now + LIFETIME);
    let row = DelegatedKeyRow::new(tenant.stores.leases.tenant(), &c, None, at(now)).unwrap();
    let leases = &*tenant.stores.leases;
    assert!(attenuo_audit::DelegatedKeys::insert_delegated_key(leases, &row).unwrap());

    state.leadership.set_serving(Some(1));
    state.leadership.ensure_ready().await;
    assert!(state.leadership.is_serving());
    assert_eq!(keys().certificates(at(now)).len(), 1);
    state.delegated_keys().manager.gate().close();
    std::fs::write(&file, "no config").unwrap();
    state.leadership.set_serving(None);
    assert!(keys().has_delegated_keys(), "what this is about");
    state.leadership.set_serving(Some(2));
    state.leadership.ensure_ready().await;
    assert!(!state.leadership.is_serving(), "it was refused");
    assert!(!keys().has_delegated_keys());
}

/// A leader without a row and without a key: its JWK Set says for how long to keep it, as that of
/// every server whose tokens delegated keys sign, since a key may come at any time.
#[test]
fn a_new_leader_without_a_key_says_how_long_to_keep_its_empty_list() {
    let bed = Bed::new();
    let a = Leader::new(&bed);
    bed.authority.away(true);
    a.lead(1);
    assert!(a.node.listed().is_empty() && bed.rows().is_empty());
    let age = a.node.keys.snapshot().jwks_max_age(at(T));
    assert_eq!(age, Some(time::Duration::seconds(AHEAD / 2)));
}

/// Run `f` and answer what it logged on this thread.
fn logged<R>(f: impl FnOnce() -> R) -> (R, String) {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // A dispatcher that lives as long as the process keeps tracing's cached interest in the
    // events of these tests.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    (out, text)
}
