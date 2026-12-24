//! The keys of one server over its terms, with the fake key service, key rows in memory and a
//! chain in a SQLite log. The epoch is moved by hand.

use std::sync::atomic::{AtomicU64, Ordering};

use attenuo_audit::seal::KeyPart;
use attenuo_audit::sealed_log::{KEY_RESTORED_TOOL, KEY_UNREACHABLE_TOOL};
use attenuo_audit::{KeyRow, KeyRowPurpose, KeyRowState, SqliteAudit};
use attenuo_kms::testing::ManualClock;
use attenuo_kms::WrapErrorKind;

use super::super::outage::{KeyFault, SETTLED};
use super::super::record_sealer_tests::store;
use super::super::ring::MAKE_BACKOFF;
use super::super::ring_tests::{lines_at, Kek, Rows};
use super::*;

/// What outlives a server.
struct Place {
    kek: Arc<Kek>,
    clock: Arc<ManualClock>,
    rows: Arc<Rows>,
    log: Arc<SqliteAudit>,
    /// Whether a server here makes the store's first keys: for the tests that begin without.
    first_keys: bool,
    /// More of the section of a server here.
    more: &'static str,
    _dir: tempfile::TempDir,
}

/// One server there, at the epoch `at`, which does not lead at 0.
struct Node {
    keys: Encryption,
    at: Arc<AtomicU64>,
}

fn section(more: &str) -> EncryptionSection {
    toml::from_str(&format!("backend = \"file\"\nkey_path = \"/k\"\n{more}")).unwrap()
}

impl Place {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = store(&dir);
        attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
        Self {
            kek: Arc::default(),
            clock: Arc::default(),
            rows: Arc::default(),
            log: Arc::new(SqliteAudit::open(&path).unwrap()),
            first_keys: true,
            more: "",
            _dir: dir,
        }
    }

    fn node(&self, name: &str, epoch: u64) -> Node {
        let keys = Encryption::new(
            &section(self.more),
            self.kek.clone(),
            self.clock.clone(),
            name,
        );
        let keys = keys.unwrap();
        let at = Arc::new(AtomicU64::new(epoch));
        let (now, may) = (at.clone(), at.clone());
        let epochs = Epochs {
            now: Arc::new(move || Some(now.load(Ordering::SeqCst)).filter(|e| *e > 0)),
            may_write: Arc::new(move || match may.load(Ordering::SeqCst) {
                0 => Err(AuditError::LeaderFenced { epoch: None }),
                _ => Ok(()),
            }),
        };
        let log: Weak<dyn ChainKeyRecords> = Arc::downgrade(&self.log) as _;
        let stores = Stores {
            rows: self.rows.clone(),
            log,
            epochs,
            first_keys: self.first_keys,
        };
        keys.keep(stores).unwrap();
        Node { keys, at }
    }

    /// The rows of the keys of `purpose`.
    fn keys(&self, purpose: KeyRowPurpose) -> Vec<KeyRow> {
        let mut rows = self.rows.key_rows(&TenantId::default_tenant()).unwrap();
        rows.retain(|r| r.purpose == purpose);
        rows
    }

    /// The data keys made at `epoch`.
    fn deks(&self, epoch: u64) -> Vec<KeyRow> {
        let mut deks = self.keys(KeyRowPurpose::Dek);
        deks.retain(|r| r.claimed_epoch == Some(epoch));
        deks
    }

    /// Whether every data key made at `epoch`, of which there are some, is retired.
    fn retired(&self, epoch: u64) -> bool {
        let deks = self.deks(epoch);
        assert!(!deks.is_empty(), "no key was made at epoch {epoch}");
        deks.iter().all(|r| r.state == KeyRowState::Retired)
    }
}

impl Node {
    fn lead(&self, epoch: u64) {
        self.at.store(epoch, Ordering::SeqCst);
    }

    fn sealer(&self) -> Arc<dyn TenantSealer> {
        ValueSealing::tenant(&self.keys, &TenantId::default_tenant()).unwrap()
    }

    fn seal(&self, plain: &str) -> String {
        let ready = self.sealer().prepare().unwrap();
        ready.seal(&cell(&default()), plain.as_bytes()).unwrap()
    }

    fn open(&self, text: &str) -> String {
        let plain = self.sealer().open(&cell(&default()), text).unwrap();
        String::from_utf8(plain.to_vec()).unwrap()
    }
}

fn default() -> String {
    TenantId::default_tenant().as_str().to_owned()
}

fn cell(tenant: &str) -> Cell<'_> {
    Cell {
        tenant,
        table: "leases",
        column: "subject",
        row_key: &[KeyPart::Int(1)],
    }
}

/// Each term has keys of its own. The timer retires those of the term before, again at the next
/// run when their rows could not be written, and what they sealed stays readable.
#[test]
fn the_keys_of_the_term_before_are_retired_by_the_timer() {
    let place = Place::new();
    let node = place.node("a", 1);
    let first = node.seal("one");
    node.keys.run();
    assert!(!place.retired(1));
    node.lead(2);
    let second = node.seal("two");
    assert!(!place.deks(2).is_empty());
    assert!(!place.retired(1), "a use writes no row of the term before");
    *place.rows.fail_retires.lock().unwrap() = 100;
    node.keys.run();
    assert!(!place.retired(1));
    *place.rows.fail_retires.lock().unwrap() = 0;
    node.keys.run();
    assert!(place.retired(1) && !place.retired(2));
    assert_eq!(
        (node.open(&first), node.open(&second)),
        ("one".into(), "two".into())
    );
}

/// The keys of the term before lose their place in the cache as the next one begins: what is opened
/// to read pushes them out, and none of those the node seals with.
#[test]
fn the_cache_passes_over_the_keys_of_this_term_alone() {
    let mut place = Place::new();
    place.more = "max_cached_keys = 8\nmax_unwraps_per_request = 5\n";
    let node = place.node("a", 1);
    let first = node.seal("one");
    let before = place.deks(1).remove(0).id;
    node.lead(2);
    node.seal("two");
    let now = place.deks(2).remove(0).id;
    let others: Vec<_> = (0..6).map(|_| place.node("b", 3).seal("theirs")).collect();
    let asked = [&before, &now].map(|id| place.kek.asked_for(id));
    for text in &others {
        node.open(text);
    }
    assert_eq!(node.keys.cached_keys(), 8);
    node.seal("three");
    assert_eq!(node.open(&first), "one");
    assert_eq!(place.kek.asked_for(&now), asked[1]);
    assert_eq!(place.kek.asked_for(&before), asked[0] + 1);
}

/// The timer learns that an outage is over in a process that sealed nothing, and makes no data key
/// to seal with for that. A key service that opens keys and wraps none is still out.
#[test]
fn the_timer_ends_an_outage_and_makes_no_data_key() {
    let mut place = Place::new();
    place.node("a", 1).seal("one");
    place.first_keys = false;
    let node = place.node("a", 2);
    place.kek.fail_all(Some(WrapErrorKind::Unavailable));
    node.keys.check_keys().unwrap();
    assert_eq!(node.keys.state(), KeyState::Down(KeyFault::Unreachable));
    place.kek.fail_all(None);
    let rows = || place.keys(KeyRowPurpose::Dek).len() + place.keys(KeyRowPurpose::Index).len();
    let before = rows();
    for wraps in [false, true] {
        place
            .kek
            .refuse_wrap((!wraps).then_some(WrapErrorKind::CredentialRefused));
        for _ in 0..3 {
            place.clock.advance(SETTLED);
            node.keys.run();
            let up = node.keys.state() == KeyState::Up;
            assert_eq!(up, wraps);
            let calls = place.kek.calls();
            node.keys.run();
            let again = place.kek.calls() > calls;
            assert!(wraps || !again, "a failure holds the next question back");
        }
    }
    let states = place.log.key_states(&TenantId::default_tenant()).unwrap();
    let states: Vec<_> = states.into_iter().map(|r| r.tool).collect();
    assert_eq!(states, [KEY_UNREACHABLE_TOOL, KEY_RESTORED_TOOL]);
    assert_eq!(rows(), before, "no row was made");
    node.seal("two");
    assert_eq!(place.deks(2).len(), 1);
}

/// A node past its lease reads with the keys it has. The timer then drops every key and asks
/// for none; the rows of its last term are retired once it leads again.
#[test]
fn a_node_that_does_not_lead_lets_go_of_its_keys() {
    let place = Place::new();
    let node = place.node("a", 1);
    let text = node.seal("one");
    node.lead(0);
    assert_eq!(node.open(&text), "one");
    assert!(node.keys.cached_keys() > 0);
    let calls = place.kek.calls();
    let stored = place.rows.calls.load(Ordering::SeqCst);
    for _ in 0..2 {
        node.keys.run();
        assert_eq!((node.keys.cached_keys(), place.kek.calls()), (0, calls));
    }
    assert_eq!(
        place.rows.calls.load(Ordering::SeqCst),
        stored,
        "its rows are not touched"
    );
    assert!(node.sealer().open(&cell(&default()), &text).is_err());
    assert!(!place.retired(1));
    node.lead(3);
    node.keys.run();
    assert!(place.retired(1));
    assert_eq!(node.open(&text), "one");
}

/// What the keys did while a node led is not its state once it stands by, and shows again once
/// it leads and asks for them.
#[test]
fn a_node_that_does_not_lead_has_no_state_of_the_keys() {
    let place = Place::new();
    let node = place.node("a", 1);
    node.seal("one");
    place.kek.fail_all(Some(WrapErrorKind::Unavailable));
    place.clock.advance(Duration::from_secs(3600));
    node.keys.run();
    let down = KeyState::Down(KeyFault::Unreachable);
    assert_eq!(node.keys.state(), down);
    node.lead(0);
    node.keys.run();
    // The last call failed, and no key is asked for now: nothing is said to fail either.
    assert_eq!(node.keys.state(), KeyState::Up);
    node.lead(2);
    node.keys.check_keys().unwrap();
    assert_eq!(node.keys.state(), down);
}

/// The KEK is another one when a node leads again: it seals nothing and makes no key.
#[test]
fn a_term_begins_with_the_key_of_the_store_or_without_keys() {
    let place = Place::new();
    let node = place.node("a", 1);
    let text = node.seal("one");
    node.lead(0);
    node.keys.run();
    place.kek.refuse_unwrap(Some(WrapErrorKind::UnwrapRefused));
    node.lead(2);
    let wraps = place.kek.wraps();
    for _ in 0..3 {
        assert!(node
            .sealer()
            .prepare()
            .map(drop)
            .unwrap_err()
            .is_key_unusable());
        assert_eq!(node.keys.state(), KeyState::Down(KeyFault::WrongKey));
        assert!(node.sealer().open(&cell(&default()), &text).is_err());
        node.keys.run();
        place.clock.advance(MAKE_BACKOFF);
    }
    assert!(place.deks(2).is_empty());
    assert_eq!(place.kek.wraps(), wraps);
    let refused = node.keys.check_keys().unwrap_err().to_string();
    assert!(refused.contains("Put the right key there"), "{refused}");
    place.kek.refuse_unwrap(None);
    assert_eq!(node.open(&text), "one");
    node.seal("two");
    assert_eq!(node.keys.state(), KeyState::Up);
}

/// The keys a start is held to are the newest that the chain vouches for, of each purpose: one of
/// the two is enough to know the key service by.
#[test]
fn a_start_is_held_to_the_newest_key_of_each_purpose() {
    for purpose in [KeyRowPurpose::Dek, KeyRowPurpose::Index] {
        let place = Place::new();
        let node = place.node("a", 1);
        node.seal("one");
        place.clock.advance(Duration::from_secs(1));
        node.lead(2);
        node.seal("two");
        place.node("b", 3).keys.check_keys().unwrap();
        let newest = |p| {
            let rows = place.keys(p).into_iter();
            rows.max_by_key(|r| r.created_at).unwrap().id
        };
        let refuse = |id: &str| place.kek.refuse_key(id, WrapErrorKind::UnwrapRefused);
        refuse(&newest(purpose));
        place.node("c", 3).keys.check_keys().unwrap();
        refuse(&newest(KeyRowPurpose::Dek));
        refuse(&newest(KeyRowPurpose::Index));
        let e = place.node("d", 3).keys.check_keys().unwrap_err();
        let named = newest(KeyRowPurpose::Index);
        assert!(e.to_string().contains(&named), "{e:#}");
    }
}

/// A key whose row is gone refuses the start. While the key service cannot be used the start goes
/// on, and the state is that of an outage already; so it is for a key the key service refuses for
/// any other reason than that it did not wrap it.
#[test]
fn a_start_goes_on_over_an_outage_and_not_over_a_missing_row() {
    let place = Place::new();
    place.node("a", 1).seal("one");
    let newest = place.keys(KeyRowPurpose::Dek).remove(0).id;
    for (kind, state) in [
        (WrapErrorKind::Unavailable, KeyFault::Unreachable),
        (WrapErrorKind::KeyDisabled, KeyFault::Withdrawn),
    ] {
        place.kek.fail_all(Some(kind));
        let node = place.node("b", 2);
        assert_eq!(node.keys.state(), KeyState::Up);
        node.keys.check_keys().unwrap();
        assert_eq!(node.keys.state(), KeyState::Down(state));
    }
    place.kek.fail_all(None);
    place.rows.gone.lock().unwrap().insert(newest.clone());
    let e = place.node("c", 2).keys.check_keys().unwrap_err();
    assert!(format!("{e:#}").contains(&newest), "{e:#}");
}

/// What `f` logs at `error`.
fn errors(f: impl FnOnce()) -> Vec<String> {
    lines_at(tracing::Level::ERROR, f)
}

/// A server is let in during an outage, and the newest data key has no row: that is found when
/// the key service is back. It is a fault of its own with one line in the log, it has no record
/// and ends no outage, it is not asked about again and again, and the timer finds the row when it
/// is there again.
#[test]
fn a_changed_store_found_after_the_start_is_told_once_and_is_no_outage() {
    let mut place = Place::new();
    place.node("a", 1).seal("one");
    place.first_keys = false;
    let newest = place.keys(KeyRowPurpose::Dek).remove(0).id;
    let node = place.node("b", 2);
    place.kek.fail_all(Some(WrapErrorKind::Unavailable));
    node.keys.check_keys().unwrap();
    node.keys.run();
    assert_eq!(node.keys.state(), KeyState::Down(KeyFault::Unreachable));

    place.rows.gone.lock().unwrap().insert(newest.clone());
    place.kek.fail_all(None);
    let states = || {
        let states = place.log.key_states(&TenantId::default_tenant()).unwrap();
        states.into_iter().map(|r| r.tool).collect::<Vec<_>>()
    };
    let logged = errors(|| {
        for _ in 0..3 {
            place.clock.advance(Duration::from_secs(60));
            node.keys.run();
            assert_eq!(node.keys.state(), KeyState::Down(KeyFault::StoreChanged));
            let calls = place.rows.calls.load(Ordering::SeqCst);
            let e = node.sealer().prepare().err().unwrap();
            assert!(
                !e.is_key_unusable() && e.to_string().contains(&newest),
                "{e}"
            );
            assert_eq!(place.rows.calls.load(Ordering::SeqCst), calls, "held back");
        }
    });
    assert_eq!(logged.len(), 1, "{logged:#?}");
    assert!(
        logged[0].contains("the newest keys of this store") && logged[0].contains(&newest),
        "{logged:#?}"
    );
    assert_eq!(states(), [KEY_UNREACHABLE_TOOL]);
    assert_eq!(place.kek.wraps(), 2, "the first two keys, and no other");

    place.rows.gone.lock().unwrap().clear();
    place.clock.advance(MAKE_BACKOFF);
    node.keys.run();
    assert_eq!(node.keys.state(), KeyState::Up);
    place.clock.advance(SETTLED);
    node.keys.run();
    assert_eq!(states(), [KEY_UNREACHABLE_TOOL, KEY_RESTORED_TOOL]);
}

/// A start that is given the store's keys is where they work again, for an outage that the chain
/// tells of: its end is due that long after the start, not after the first run of the timer.
#[test]
fn a_start_that_is_given_the_keys_begins_the_end_of_an_outage() {
    let place = Place::new();
    let node = place.node("a", 1);
    node.seal("one");
    let states = || {
        let states = place.log.key_states(&TenantId::default_tenant()).unwrap();
        states.into_iter().map(|r| r.tool).collect::<Vec<_>>()
    };
    place.kek.fail_all(Some(WrapErrorKind::Unavailable));
    place.clock.advance(Duration::from_secs(7 * 24 * 3600));
    node.keys.run();
    assert_eq!(states(), [KEY_UNREACHABLE_TOOL]);
    place.kek.fail_all(None);
    let next = place.node("b", 2);
    next.keys.check_keys().unwrap();
    place.clock.advance(SETTLED);
    next.keys.run();
    assert_eq!(states(), [KEY_UNREACHABLE_TOOL, KEY_RESTORED_TOOL]);
}

/// With no outage before it, the timer goes on asking all the same: a store that was put right is
/// used again with no request.
#[test]
fn the_timer_finds_a_store_that_was_put_right() {
    let mut place = Place::new();
    place.node("a", 1).seal("one");
    place.first_keys = false;
    let newest = place.keys(KeyRowPurpose::Dek).remove(0).id;
    place.rows.gone.lock().unwrap().insert(newest);
    let node = place.node("a", 2);
    assert!(node.sealer().prepare().is_err());
    assert_eq!(node.keys.state(), KeyState::Down(KeyFault::StoreChanged));
    place.rows.gone.lock().unwrap().clear();
    place.clock.advance(MAKE_BACKOFF);
    node.keys.run();
    assert_eq!(node.keys.state(), KeyState::Up);
    assert!(place
        .log
        .key_states(&TenantId::default_tenant())
        .unwrap()
        .is_empty());
}

/// An outage before any key was made has nothing to name in a record: none is written, and none
/// waits.
#[test]
fn an_outage_with_no_key_in_the_chain_is_not_recorded() {
    let place = Place::new();
    let node = place.node("a", 1);
    place.kek.fail_all(Some(WrapErrorKind::Unavailable));
    assert!(node.sealer().prepare().is_err());
    let due = node.keys.0.outages.next_due().map(|d| d.tool);
    assert_eq!(due, Some(KEY_UNREACHABLE_TOOL));
    node.keys.run();
    assert_eq!(node.keys.0.outages.next_due(), None);
    let states = place.log.key_states(&TenantId::default_tenant()).unwrap();
    assert!(states.is_empty());
}

/// The timer runs often enough that a key in use is asked for before the cache lets go of it.
#[test]
fn the_timer_runs_twice_in_the_life_of_a_cached_key() {
    let kek: Arc<Kek> = Arc::default();
    let clock: Arc<ManualClock> = Arc::default();
    for (seconds, period) in [(30, 15), (50, 25), (60, 30), (300, 30)] {
        let section = section(&format!("cache_seconds = {seconds}\n"));
        let keys = Encryption::new(&section, kek.clone(), clock.clone(), "a").unwrap();
        assert_eq!(keys.period(), Duration::from_secs(period));
    }
}

/// The platform's sealer takes cells of the platform alone, and seals them as cells of the
/// tenant whose keys it uses. Any other tenant has a sealer that refuses everything.
#[test]
fn only_the_default_tenant_and_the_platform_have_keys() {
    let place = Place::new();
    let node = place.node("a", 1);
    let platform = ValueSealing::platform(&node.keys).unwrap();
    let of_platform = cell(attenuo_core::tenant::PLATFORM);
    let ready = platform.prepare().unwrap();
    let text = ready.seal(&of_platform, b"one").unwrap();
    assert_eq!(&**platform.open(&of_platform, &text).unwrap(), b"one");
    assert_eq!(node.open(&text), "one");
    let tenant = default();
    let refused = |e: AuditError| {
        let kind = SealingFault::Refused;
        assert!(
            matches!(&e, AuditError::Sealing { kind: k, .. } if *k == kind),
            "{e}"
        );
    };
    refused(ready.seal(&cell(&tenant), b"one").unwrap_err());
    refused(platform.open(&cell(&tenant), &text).unwrap_err());
    let other = TenantId::parse("acme").unwrap();
    let values = ValueSealing::tenant(&node.keys, &other).unwrap();
    refused(values.prepare().err().unwrap());
    refused(values.open(&cell("acme"), &text).unwrap_err());
    let records = RecordSealing::tenant(&node.keys, &other).unwrap();
    refused(records.prepare().err().unwrap());
}
