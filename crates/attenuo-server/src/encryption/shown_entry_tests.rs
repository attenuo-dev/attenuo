//! Tests of the entries an answer shows (`crate::routes::shown_entry`), on both stores. The keys
//! are in memory (`attenuo_audit::record_seal::testing`); the route has tests of its own beside
//! the outage of the whole server (`store_tests`), and the calls a key service gets are counted
//! in `record_sealer_tests`.
//!
//! The Postgres database comes from `ATTENUO_TEST_POSTGRES_URL`, as for
//! `tests/cluster_postgres.rs`: without it those tests print why and pass, unless
//! `ATTENUO_REQUIRE_POSTGRES=1`.

use std::sync::Arc;
use std::time::Instant;

use attenuo_audit::record_seal::testing::{TestRecordSealer, TestRecordSealing};
use attenuo_audit::record_seal::{ChainKeyRecords, RecordSealing};
use attenuo_audit::{
    AuditChainsIn, AuditEntry, AuditError, AuditLog, AuditSink, ChainOptions, EntryFilter,
    KeyRowsIn, Order, SealingFault, SqliteAudit, SqliteLeaseStore, TenantScoped,
};
use attenuo_core::{Decision, DecisionRecord, TenantId};
use serde_json::{json, Value};

use crate::routes::shown_entry::{
    shown_alone, shown_until, KeyReaders, KEY_UNAVAILABLE, OPENED, PAGES_AT_ONCE,
    PAGES_OF_ONE_TENANT, PAGE_TIME,
};

/// The values of `content` that are `Unopened::as_str`, as an answer has them.
pub(super) const KEY_WITHDRAWN: &str = "key_withdrawn";
pub(super) const NOT_OPENED: &str = "not_opened";

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn tenants() -> [TenantId; 2] {
    [TenantId::default_tenant(), TenantId::parse("acme").unwrap()]
}

/// An allowed call of `subject`, which has no header-only form.
fn record(subject: &str) -> DecisionRecord {
    serde_json::from_value(json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "at": "2026-12-09T10:00:00Z",
        "kind": "decision",
        "chain_id": "lease-root",
        "decision": "allow",
        "reason": "policy_allow",
        "originating_subject": subject,
        "agents": ["agent:planner"],
        "chain_depth": 1,
        "chain_digest": "cd",
        "leases": ["lease-root"],
        "server": "github",
        "tool": "create_issue",
        "arguments_digest": "ad"
    }))
    .unwrap()
}

/// A store under test: its log, how its records are sealed from now on, and its key rows.
struct Bed<L> {
    log: Arc<L>,
    rows: Box<dyn KeyRowsIn>,
    seal: fn(&L, Arc<dyn RecordSealing>),
}

impl<L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static> Bed<L> {
    fn view(&self, t: &TenantId) -> TenantScoped<L> {
        TenantScoped::new(t.clone(), self.log.clone())
    }

    /// Append `r` to the chain of `t`: the record as that chain has it.
    fn append(&self, t: &TenantId, r: DecisionRecord) -> DecisionRecord {
        let mut stamped = r.clone();
        if t.is_default() {
            self.log.append(r).unwrap();
        } else {
            self.log.chain_append(t, r, PLAIN).unwrap();
            stamped.tenant = Some(t.to_string());
        }
        stamped
    }

    fn entries(&self, t: &TenantId) -> Vec<AuditEntry> {
        self.view(t)
            .entries_matching(1, 1000, &EntryFilter::default(), Order::Ascending, 1000)
            .unwrap()
    }

    /// Seal the records of both tenants from now on.
    fn turn_on(&self) -> Arc<TestRecordSealing> {
        let log: Arc<dyn ChainKeyRecords> = self.log.clone();
        let sealing = TestRecordSealing::new(&tenants(), &*self.rows, Arc::downgrade(&log));
        (self.seal)(&self.log, sealing.clone());
        sealing
    }
}

/// The entries as a page with a place shows them.
fn shown<L: AuditLog + ?Sized>(log: &L, entries: &[AuditEntry]) -> Result<Vec<Value>, AuditError> {
    let shown = shown_until(log, entries, Some(Instant::now() + PAGE_TIME))?;
    assert_eq!(shown.not_asked, None);
    Ok(shown.entries)
}

/// `shown`, and how often a record was opened for it, or tried to be.
fn asked<L: AuditLog + ?Sized>(
    log: &L,
    sealer: &TestRecordSealer,
    entries: &[AuditEntry],
) -> (Vec<Value>, usize) {
    let before = sealer.opened();
    let shown = shown(log, entries).unwrap();
    assert_eq!(shown.len(), entries.len());
    (shown, sealer.opened() - before)
}

fn contents(shown: &[Value]) -> Vec<Option<&str>> {
    let of = shown.iter().map(|v| v.get("content"));
    of.map(|c| c.map(|c| c.as_str().unwrap())).collect()
}

/// `v` shows `entry` unopened: its clear header, with none of what is sealed.
fn is_header(v: &Value, entry: &AuditEntry) {
    assert!(entry.is_sealed());
    assert_eq!(v["seq"], entry.seq);
    assert_eq!(v["prev_hash"], entry.prev_hash.as_str());
    assert_eq!(v["entry_hash"], entry.entry_hash.as_str());
    let mut header: Value = serde_json::from_str(&entry.envelope().unwrap().to_json()).unwrap();
    for sealed in ["ct", "nonce"] {
        header.as_object_mut().unwrap().remove(sealed).unwrap();
    }
    assert_eq!(v["record"], header);
    assert_eq!(v["record"]["sealed"], "attenuo-sealed-record-v1");
    assert_eq!(v["record"]["decision"], "allow");
    assert_eq!(v["record"]["leases"], json!(["lease-root"]));
    let text = v.to_string();
    for sealed in ["alice", "planner", "github", "create_issue", "\"ct\""] {
        assert!(!text.contains(sealed), "{sealed}: {text}");
    }
}

/// A chain that starts clear and is sealed from its fourth entry on: the clear entries, those
/// of the keys and a header-only denial among them, are shown as they are stored and ask for no
/// key, and each sealed one is shown with the record that was appended.
fn a_page_from_clear_to_sealed<L>(bed: &Bed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let clear = tenants().map(|t| [1, 2, 3].map(|_| bed.append(&t, record("alice"))));
    let sealing = bed.turn_on();
    for (t, clear) in tenants().iter().zip(clear) {
        let (view, sealer) = (bed.view(t), sealing.sealer(t));
        let sealed = ["alice", "bob"].map(|who| bed.append(t, record(who)));
        sealer.go_down(Some(SealingFault::Unavailable));
        let mut denial = record("alice");
        denial.decision = Decision::Deny;
        let denial = bed.append(t, denial);
        sealer.go_down(None);

        let entries = bed.entries(t);
        assert_eq!(entries.len(), 8, "{t}: three, two keys, two, a denial");
        let (shown, opened) = asked(&view, sealer, &entries);
        let some = Some(OPENED);
        let want = [None, None, None, None, None, some, some, None];
        assert_eq!(contents(&shown), want, "{t}");
        assert_eq!(opened, 2, "{t}: each sealed entry once, no clear one");
        for (v, e) in shown.iter().zip(&entries) {
            if !e.is_sealed() {
                assert_eq!(v.to_string(), json!(e).to_string(), "{t}");
            }
            assert_eq!(v["seq"], e.seq);
            assert_eq!(v["prev_hash"], e.prev_hash.as_str());
            assert_eq!(v["entry_hash"], e.entry_hash.as_str());
        }
        for (v, r) in shown
            .iter()
            .zip(&clear)
            .chain(shown[5..].iter().zip(&sealed))
        {
            assert_eq!(v["record"], json!(r), "{t}");
        }
        assert!(entries[7].is_header_only());
        assert_eq!(shown[7]["record"]["id"], denial.id.to_string());
        assert_eq!(shown[7]["record"]["originating_subject"], "");

        // With the keys out, the clear ones are shown as before, and ask for none.
        sealer.go_down(Some(SealingFault::Unavailable));
        let (without, opened) = asked(&view, sealer, &entries[..5]);
        assert_eq!((&without[..], opened), (&shown[..5], 0), "{t}");
        sealer.go_down(None);
    }
}

fn failing(kind: SealingFault) -> AuditError {
    AuditError::Sealing {
        kind,
        detail: "a test".into(),
    }
}

/// What one failed key does to the other sealed entries of its page. Two entries are sealed
/// under one index key and two under another, and the first key asked for fails, once.
fn one_failed_key_on_a_page<L>(bed: &Bed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let sealing = bed.turn_on();
    for t in tenants() {
        let (view, sealer) = (bed.view(&t), sealing.sealer(&t));
        for i in 0..4 {
            if i == 2 {
                sealer.new_index_key();
            }
            bed.append(&t, record("alice"));
        }
        let entries: Vec<_> = bed.entries(&t).split_off(2);
        assert!(entries.iter().all(AuditEntry::is_sealed));
        use SealingFault::{KeyRefused, Refused, Unavailable, Withdrawn};
        for (fault, want, times) in [
            // The key service is not asked again on this page.
            (Unavailable, [KEY_UNAVAILABLE; 4], 1),
            // The refused key is not asked for again, and the other is.
            (Withdrawn, [KEY_WITHDRAWN, KEY_WITHDRAWN, OPENED, OPENED], 3),
            (KeyRefused, [NOT_OPENED, NOT_OPENED, OPENED, OPENED], 3),
            // Nothing is wrong with the key: each other entry is opened.
            (Refused, [NOT_OPENED, OPENED, OPENED, OPENED], 4),
        ] {
            sealer.fail_open(failing(fault));
            let (shown, opened) = asked(&view, sealer, &entries);
            assert_eq!(contents(&shown), want.map(Some), "{t} {fault:?}");
            assert_eq!(opened, times, "{t} {fault:?}");
            for (v, e) in shown.iter().zip(&entries) {
                if v["content"] == OPENED {
                    assert_eq!(v["record"]["originating_subject"], "alice");
                } else {
                    is_header(v, e);
                }
            }
        }
        // The keys work again on the next page.
        let (again, opened) = asked(&view, sealer, &entries);
        assert_eq!((contents(&again), opened), (vec![Some(OPENED); 4], 4));

        // A fault of the store is the error of the whole page.
        sealer.fail_open(AuditError::Storage("the disk is gone".into()));
        let e = shown(&view, &entries).unwrap_err();
        assert!(matches!(e, AuditError::Storage(_)), "{e:?}");
        assert!(shown(&view, &entries[..0]).unwrap().is_empty());
    }
}

/// An entry of another chain is not opened by a view: the keys are those of the view's chain.
fn another_chains_entry_is_not_opened<L>(bed: &Bed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let _sealing = bed.turn_on();
    let [default, acme] = tenants();
    for t in [&default, &acme] {
        bed.append(t, record("alice"));
    }
    for (reader, of) in [(&default, &acme), (&acme, &default)] {
        let entry = bed.entries(of).pop().unwrap();
        let shown = shown(&bed.view(reader), std::slice::from_ref(&entry)).unwrap();
        assert_eq!(shown[0]["content"], NOT_OPENED, "{reader}");
        is_header(&shown[0], &entry);
    }
}

/// The list and a view of one entry are the same to the byte, whatever became of the key.
fn a_view_is_as_the_list<L>(bed: &Bed<L>)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    for t in tenants() {
        bed.append(&t, record("alice"));
    }
    let sealing = bed.turn_on();
    for t in tenants() {
        let (view, sealer) = (bed.view(&t), sealing.sealer(&t));
        bed.append(&t, record("alice"));
        let entries = bed.entries(&t);
        let (clear, sealed) = (&entries[0], entries.last().unwrap());
        assert!(!clear.is_sealed() && sealed.is_sealed());
        use SealingFault::{KeyRefused, Refused, Unavailable, Withdrawn};
        for (fault, content) in [
            (None, OPENED),
            (Some(Unavailable), KEY_UNAVAILABLE),
            (Some(Withdrawn), KEY_WITHDRAWN),
            (Some(KeyRefused), NOT_OPENED),
            (Some(Refused), NOT_OPENED),
        ] {
            let fail = || fault.map(|kind| sealer.fail_open(failing(kind)));
            fail();
            let list = shown(&view, std::slice::from_ref(sealed)).unwrap();
            fail();
            let alone = shown_alone(&view, sealed).unwrap();
            assert_eq!(alone.entry["content"], content, "{t} {fault:?}");
            assert_eq!(
                alone.entry.to_string(),
                list[0].to_string(),
                "{t} {fault:?}"
            );
            assert_eq!(alone.keys_unavailable, content == KEY_UNAVAILABLE);
        }
        let alone = shown_alone(&view, clear).unwrap();
        assert_eq!(alone.entry.to_string(), json!(clear).to_string());
        assert!(!alone.keys_unavailable);
    }
}

fn sqlite(check: impl FnOnce(&Bed<SqliteAudit>)) {
    sqlite_at(|bed, _| check(bed));
}

/// [`sqlite`], with the path of the store.
fn sqlite_at(check: impl FnOnce(&Bed<SqliteAudit>, &std::path::Path)) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
        .unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
    let bed = Bed {
        log: Arc::new(SqliteAudit::open(&path).unwrap()),
        rows: Box::new(SqliteLeaseStore::open(&path).unwrap()),
        seal: |log, sealing| log.set_record_sealing(sealing).unwrap(),
    };
    check(&bed, &path);
}

#[test]
fn a_page_that_crosses_from_clear_to_sealed_is_shown_whole() {
    sqlite(a_page_from_clear_to_sealed);
}

#[test]
fn a_failed_key_hides_what_is_sealed_under_it() {
    sqlite(one_failed_key_on_a_page);
}

#[test]
fn a_view_opens_no_entry_of_another_chain() {
    sqlite(another_chains_entry_is_not_opened);
}

#[test]
fn a_view_of_one_entry_shows_it_as_the_list_does() {
    sqlite(a_view_is_as_the_list);
}

/// A log that was given no keys cannot say whether an entry would open, so it calls none a
/// forgery.
#[test]
fn a_log_without_its_keys_says_nothing_of_an_entry() {
    sqlite_at(|bed, path| {
        let t = TenantId::default_tenant();
        let _sealing = bed.turn_on();
        bed.append(&t, record("alice"));
        let entry = bed.entries(&t).pop().unwrap();
        let keyless = SqliteAudit::open(path).unwrap();
        assert!(!keyless.seals_records());
        let list = shown(&keyless, std::slice::from_ref(&entry)).unwrap();
        let alone = shown_alone(&keyless, &entry).unwrap();
        assert_eq!(list[0]["content"], KEY_UNAVAILABLE);
        is_header(&list[0], &entry);
        assert_eq!((&alone.entry, alone.keys_unavailable), (&list[0], true));
    });
}

/// The bytes of a clear entry, as they were before there were sealed ones.
#[test]
fn a_clear_entry_is_shown_byte_for_byte_as_before() {
    let mut r = record("alice");
    r.id = uuid::Uuid::nil();
    let log = SqliteAudit::open_in_memory().unwrap();
    let entry = log.append(r).unwrap();
    let shown = shown(&log, &[entry]).unwrap();
    let want = concat!(
        r#"{"seq":1,"#,
        r#""prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","#,
        r#""record":{"id":"00000000-0000-0000-0000-000000000000","#,
        r#""at":"2026-12-09T10:00:00Z","kind":"decision","chain_id":"lease-root","#,
        r#""decision":"allow","reason":"policy_allow","originating_subject":"alice","#,
        r#""agents":["agent:planner"],"chain_depth":1,"chain_digest":"cd","#,
        r#""leases":["lease-root"],"server":"github","tool":"create_issue","#,
        r#""arguments_digest":"ad"},"#,
        r#""entry_hash":"8d85bf67552c09db1cf1192526156c628da4f7c2af865f7bf85190f440453812"}"#,
    );
    assert_eq!(shown[0].to_string(), want);
}

/// With tenancy on, the pages of one tenant take two of the four places, so another tenant finds
/// one at once, whatever the first asks for. Without it the one tenant may have all four.
#[tokio::test(start_paused = true)]
async fn the_readers_of_one_tenant_leave_places_for_the_others() {
    let [default, acme] = tenants();
    let globex = TenantId::parse("globex").unwrap();
    let readers = KeyReaders::of_server(true);
    let mut of_acme = Vec::new();
    for _ in 0..PAGES_OF_ONE_TENANT {
        of_acme.push(readers.place(Some(&acme)).await.unwrap());
    }
    // A page of the same tenant that waits takes nothing from the others.
    let (third, theirs) = tokio::join!(readers.place(Some(&acme)), readers.place(Some(&globex)));
    assert!(third.is_none());
    let (theirs, ours) = (
        theirs.unwrap(),
        readers.place(Some(&default)).await.unwrap(),
    );
    assert_eq!(readers.free(), 0);
    assert!(
        readers.place(Some(&default)).await.is_none(),
        "all are taken"
    );
    drop((of_acme.pop(), theirs, ours));
    of_acme.push(readers.place(Some(&acme)).await.unwrap());
    assert!(readers.place(Some(&acme)).await.is_none(), "two again");
    assert_eq!(readers.free(), PAGES_AT_ONCE - 2);
    // Nothing is kept of a tenant whose pages are over.
    drop(of_acme);
    readers.place(Some(&default)).await.unwrap();
    assert_eq!(readers.tenants(), 1);
    // The platform's own chain has a share like a tenant's, and none of a tenant's.
    let mut of_platform = Vec::new();
    for _ in 0..PAGES_OF_ONE_TENANT {
        of_platform.push(readers.place(None).await.unwrap());
    }
    assert!(readers.place(None).await.is_none());
    readers.place(Some(&default)).await.unwrap();

    let readers = KeyReaders::of_server(false);
    let mut all = Vec::new();
    for _ in 0..PAGES_AT_ONCE {
        all.push(readers.place(Some(&default)).await.unwrap());
    }
    assert!(readers.place(Some(&default)).await.is_none());
}

#[cfg(feature = "postgres")]
mod postgres {
    use attenuo_audit::postgres::{lead_for_tests, PostgresLeaseStore};
    use attenuo_audit::{Fence, PasswordSource, PostgresAudit, PostgresConfig};

    use super::*;

    /// A schema of its own, dropped at the end.
    struct Schema {
        config: PostgresConfig,
        admin: PostgresLeaseStore,
    }

    impl Drop for Schema {
        fn drop(&mut self) {
            let drop = format!("DROP SCHEMA {} CASCADE", self.config.schema);
            let _ = self.admin.execute_batch(&drop);
        }
    }

    fn run(test: &str, check: impl FnOnce(&Bed<PostgresAudit>)) {
        let Ok(url) = std::env::var("ATTENUO_TEST_POSTGRES_URL") else {
            let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
            assert!(!required, "ATTENUO_TEST_POSTGRES_URL is not set");
            eprintln!("{test}: skipped, ATTENUO_TEST_POSTGRES_URL is not set");
            return;
        };
        let mut config = PostgresConfig::new(url);
        if std::env::var_os("PGPASSWORD").is_some() {
            config.password = PasswordSource::Env("PGPASSWORD".into());
        }
        config.schema = format!("pgshown_{}", uuid::Uuid::new_v4().simple());
        PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
        let admin = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
        let schema = Schema { config, admin };
        let raise = format!(
            "UPDATE {}.audit_meta SET value = '3' WHERE key = 'min_reader_version'",
            schema.config.schema
        );
        schema.admin.execute_batch(&raise).expect("raise the gate");
        attenuo_audit::read_as_sealed_build_for_tests(&schema.config.schema);
        let fence = lead_for_tests(&schema.config).expect("lead it");
        check(&Bed {
            log: Arc::new(PostgresAudit::open(&schema.config, &fence).expect("open the log")),
            rows: Box::new(PostgresLeaseStore::open(&schema.config, &fence).expect("the rows")),
            seal: |log, sealing| log.set_record_sealing(sealing).unwrap(),
        });
    }

    #[test]
    fn a_page_that_crosses_from_clear_to_sealed_is_shown_whole_on_postgres() {
        run("a_page_that_crosses", a_page_from_clear_to_sealed);
    }

    #[test]
    fn a_failed_key_hides_what_is_sealed_under_it_on_postgres() {
        run("a_failed_key", one_failed_key_on_a_page);
    }

    #[test]
    fn a_view_of_one_entry_shows_it_as_the_list_does_on_postgres() {
        run("a_view_of_one_entry", a_view_is_as_the_list);
    }

    #[test]
    fn a_view_opens_no_entry_of_another_chain_on_postgres() {
        run("a_view", another_chains_entry_is_not_opened);
    }
}
