//! The delegated keys over their whole life, on a clock the test sets, SQLite stores that
//! outlive a node, and an authority that can fail. Each test steps the manager by hand.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_audit::{
    AuditLog, AuditSink, AuditStore, DelegatedKeyRow, DelegatedKeysIn, ServerStore, SqliteAudit,
    SqliteLeaseStore,
};
use attenuo_core::{AgentId, Capability, CapabilitySet, Clock, OriginatingUser, TenantId};
use attenuo_token::{
    DelegatedKey, ExternalSigner, IssuedToken, Issuer, IssuerConfig, KeyCertificate, SignerError,
    SignerErrorKind, TokenError,
};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use time::OffsetDateTime;

use super::manager::{Manager, Parts};
use super::schedule::{LEAD, TRAIL};
use super::{Gate, Keeper, KeyStatus, ONLY_NODE};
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
#[derive(Debug)]
struct SetClock(AtomicI64);

impl Clock for SetClock {
    fn now_utc(&self) -> OffsetDateTime {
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
    /// Runs once, while the next signature is made.
    meanwhile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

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
        *self.meanwhile.lock().unwrap() = Some(Box::new(f));
    }

    fn away(&self, away: bool) {
        self.away.store(away, Ordering::SeqCst);
    }

    fn issuer(self: &Arc<Self>) -> Issuer {
        self.issuer_of("https://attenuo.test")
    }

    fn issuer_of(self: &Arc<Self>, iss: &str) -> Issuer {
        let config = IssuerConfig {
            issuer: iss.into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        };
        Issuer::with_external_signer(config, self.clone())
            .unwrap()
            .with_delegated_tokens()
    }
}

impl ExternalSigner for Authority {
    fn backend(&self) -> &'static str {
        "test"
    }
    fn public_key(&self) -> [u8; 32] {
        self.key.public_key().as_ref().try_into().unwrap()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let meanwhile = self.meanwhile.lock().unwrap().take();
        if let Some(f) = meanwhile {
            f();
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
            clock: Arc::new(SetClock(AtomicI64::new(T))),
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
        let keys = SharedKeys::new(IssuerKeys::new(issuer).unwrap());
        let metrics = Metrics::new();
        let manager = Manager::new(Parts {
            stores: self.stores(),
            keys: keys.clone(),
            reload: Arc::default(),
            leadership,
            clock: self.clock.clone(),
            metrics: metrics.clone(),
            node: ONLY_NODE.into(),
            times: DelegatedKeyTimes::new(
                Some(LIFETIME.unsigned_abs()),
                Some(AHEAD.unsigned_abs()),
            )
            .unwrap(),
            longest: time::Duration::seconds(LONGEST),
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
        let entries = self.audit.range(0, 1_000).unwrap();
        let of = |e: attenuo_audit::AuditEntry| {
            assert_eq!(e.record.tool, "admin.keys.delegate");
            assert_eq!(e.record.originating_subject, "urn:attenuo:token-keys");
            assert_eq!(e.record.reason, "token_key_certified");
            e.record.arguments_digest
        };
        entries.into_iter().map(of).collect()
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
        let name = match on {
            Table::Rows => "delegated_keys",
            Table::Records => "audit",
        };
        let sql = format!(
            "CREATE TEMP TRIGGER broken BEFORE INSERT ON main.{name} \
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
        listed.retain(|kid| !keys.kids().contains(kid));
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
    certificate.verify(&bed.authority.public_key()).unwrap();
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
    assert_eq!(node.manager.status(), KeyStatus::Ok);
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
        assert_eq!(node.manager.status(), KeyStatus::Ok);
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
    assert_eq!(node.manager.status(), KeyStatus::Failing);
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
    assert_eq!(node.manager.status(), KeyStatus::Ok);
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
    leads.set_serving(None);
    Scope::run(scope, || node.step(ASK));
    assert_eq!(node.listed(), [one.as_str()], "nothing changed in memory");
    assert_eq!(node.signer().unwrap(), one);
    assert_eq!((bed.records().len(), bed.row_kids().len()), (2, 2));
    assert_eq!(
        node.metric("delegated_key_failures_total{step=\"publish\"}"),
        1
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
        assert_eq!(node.manager.status(), KeyStatus::Failing, "{now}");
    }
    let last = node.token().unwrap().token;
    // With no step: the time alone ends it.
    node.clock.0.store(END, Ordering::SeqCst);
    let Err(TokenError::Signer(e)) = node.token() else {
        panic!("a key signed at its end");
    };
    assert_eq!(e.kind, SignerErrorKind::Unavailable);
    assert_eq!(node.manager.status(), KeyStatus::None);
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
    assert_eq!(node.manager.status(), KeyStatus::Ok);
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
    assert_eq!(node.manager.status(), KeyStatus::None);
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
        let raw = self.authority.public_key();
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

/// A new key waits for a keys reload that is under way, and the reload does not wait for the
/// authority.
#[test]
fn a_new_key_goes_in_force_under_the_lock_of_the_keys_reload() {
    let bed = Bed::new();
    let node = Arc::new(bed.start());
    let reload = node.manager.reload_lock_for_tests();
    let (asked, seen) = std::sync::mpsc::channel();
    let held = reload.clone();
    bed.authority.meanwhile(move || {
        // Free while the authority is asked; taken here, as a reload would.
        let guard = held
            .try_lock_owned()
            .expect("no lock while the authority signs");
        asked.send(guard).unwrap();
    });
    let stepping = {
        let node = node.clone();
        std::thread::spawn(move || node.step(ASK))
    };
    let reloading = seen.recv_timeout(Duration::from_secs(30)).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!((bed.records().len(), bed.row_kids().len()), (1, 1));
    drop(reloading);
    stepping.join().unwrap();
    assert_eq!((bed.records().len(), bed.row_kids().len()), (2, 2));
    assert_eq!(node.listed().len(), 2);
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
    assert_eq!(node.manager.status(), KeyStatus::Ok);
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
    assert_eq!(node.manager.status(), KeyStatus::Failing);
    *node.since.lock().unwrap() = Duration::from_secs(102);
    node.step_after(ASK, Duration::from_secs(3));
    assert_eq!(bed.authority.asked(), 1);
    node.step_after(ASK, Duration::from_secs(1));
    assert_eq!(bed.authority.asked(), 2);
    assert_eq!(node.manager.status(), KeyStatus::Ok);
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
    assert_eq!(keeper.status(), KeyStatus::Ok);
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
