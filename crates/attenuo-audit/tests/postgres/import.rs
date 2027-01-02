//! `attenuo store import` (plan PR 9, ADR-0037 section 12): a SQLite store, pruned, with
//! approvals, counters, markers and a row in every table, copied into an empty Postgres
//! schema, verified and read back the same; and every refusal before anything is written: a
//! tampered source, a source in use, a target that is not empty, a value Postgres cannot
//! hold, a login that does not own the schema, a schema or record format this build does not
//! run on. An import stopped at any step (a hook error, its connection killed) leaves the
//! target holding only the marker `pending`, which no server opens, with every trigger on; a
//! run again finishes it. A large store is copied within a time bound.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use attenuo_audit::key_history::KEY_HISTORY_SCHEMA;
use attenuo_audit::postgres::{
    import_sqlite, lead_for_tests, ImportError, ImportOptions, ImportReport, ImportStep,
    IMPORT_MARKER_KEY, POSTGRES_SCHEMA_VERSION, READER_VERSION,
};
use attenuo_audit::{
    Approval, ApprovalState, ApprovalStore, AuditChainsIn, AuditExportCursors, AuditLog,
    AuditRetention, AuditSink, ChainOptions, ClusterStore, DelegatedKeyRow, DelegatedKeysIn,
    Durability, ExportSinkSpec, ExportStart, Fence, HopLimit, KeyHistoryIn, KeyHistoryRow,
    LeaderConfig, LeaderLease, LeaderRole, LeaseRegistry, NewNotice, NodeMarker, NoticeOutbox,
    PasswordSource, PostgresAudit, PostgresConfig, PostgresLeaseStore, PruneLimits, ReplayStore,
    RunLabel, RunLimits, RunState, SqliteAudit, SqliteLeaseStore, TenantScoped, WriterFence,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::windows::window_charges;
use attenuo_core::{
    Charge, DecisionRecord, LeaseId, LimitKind, Limits, TenantId, ToolCall, WindowKind,
};
use attenuo_token::Issuer;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::Duration;

use crate::audit::roles_ready;
use crate::audit::{issuer, keys, now, prune_record};
use crate::common::history::{row, tokens_row};
use crate::common::{chain, record, user};
use crate::{base, drop_schema, fresh};

/// Entries before the prune, its boundary (a checkpoint every 10), and entries after it.
const ENTRIES: usize = 300;
const THROUGH: u64 = 200;
const AFTER: usize = 15;

/// A schema migrated and never used: no node led it, so an import may fill it. A handle
/// opened before the import drops it at the end (once an import marked it, no new handle
/// opens it until the import finishes).
pub(crate) struct Target {
    pub(crate) config: PostgresConfig,
    pub(crate) dropper: PostgresLeaseStore,
}

impl Target {
    pub(crate) fn new(base: &PostgresConfig) -> Self {
        let mut config = base.clone();
        config.schema = fresh("pgimport");
        PostgresLeaseStore::migrate(&config).expect("migrate the target");
        let dropper = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
        Self { config, dropper }
    }

    pub(crate) fn text(&self, sql: &str) -> String {
        self.dropper
            .with_raw_tx(|tx| tx.value_text(sql))
            .expect("read the target")
    }

    pub(crate) fn int(&self, sql: &str) -> i64 {
        self.dropper
            .with_raw_tx(|tx| tx.value_i64(sql))
            .expect("read the target")
    }

    /// Run `f` while another session holds what `sql` locks in an open transaction.
    pub(crate) fn while_held<T>(&self, sql: &str, f: impl FnOnce() -> T) -> T {
        self.dropper
            .with_raw_tx(|tx| {
                tx.value_text(sql)?;
                Ok(f())
            })
            .expect("hold the lock")
    }

    pub(crate) fn batch(&self, sql: &str) -> Result<(), attenuo_audit::AuditError> {
        self.dropper.execute_batch(sql)
    }

    /// The marker's state, or `none`.
    pub(crate) fn marker(&self) -> String {
        self.text(&format!(
            "SELECT coalesce((SELECT value::json ->> 'state' FROM audit_meta \
             WHERE key = '{IMPORT_MARKER_KEY}'), 'none')"
        ))
    }

    /// The rows of the tables an import fills, all together.
    pub(crate) fn rows(&self) -> i64 {
        self.int(
            "SELECT (SELECT count(*) FROM audit) + (SELECT count(*) FROM checkpoints) \
             + (SELECT count(*) FROM audit_anchors) + (SELECT count(*) FROM leases) \
             + (SELECT count(*) FROM approvals) + (SELECT count(*) FROM notice_outbox) \
             + (SELECT count(*) FROM audit_export_cursors) \
             + (SELECT count(*) FROM audit_meta WHERE key = 'dpop_max_iat')",
        )
    }

    /// The audit triggers that are off (none, unless something left one off).
    pub(crate) fn triggers_off(&self) -> i64 {
        self.int(
            "SELECT count(*) FROM pg_catalog.pg_trigger t \
             WHERE t.tgrelid IN (SELECT c.oid FROM pg_catalog.pg_class c \
                 WHERE c.relnamespace = to_regnamespace(current_schema())) \
             AND NOT t.tgisinternal AND t.tgenabled NOT IN ('O', 'A')",
        )
    }

    /// The anchor insert trigger is on: an anchor no prune wrote is refused.
    pub(crate) fn assert_anchor_rule_holds(&self) {
        assert_eq!(self.triggers_off(), 0, "a trigger is off");
        let err = self
            .batch(
                "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, \
                 prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, \
                 state, shipped_at) VALUES (999999, repeat('0', 64), 1000000, repeat('0', 64), \
                 NULL, NULL, '2026-10-22T21:00:00Z', 'k', 's', 'done', NULL)",
            )
            .expect_err("a forged anchor is refused");
        assert!(err.to_string().contains("anchor"), "{err}");
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        drop_schema(&self.dropper, &self.config);
    }
}

/// The time each batch of a paced copy lasts at least ([`HeadChecks::paced`]), and the time each
/// may take: two batches together last longer than one may, and a batch that needs no waiting
/// has the whole of its time for its own work.
const PACE_SECONDS: u32 = 3;
pub(crate) const BATCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// What each deferred check of a tenant chain's head saw when it ran: `tenant_audit_head_check`
/// of a [`Target`], made to write it down first and otherwise as the migration made it. The
/// table is in a schema of its own, dropped at the end: an import refuses a table it does not
/// know.
pub(crate) struct HeadChecks<'t> {
    target: &'t Target,
    schema: String,
}

impl<'t> HeadChecks<'t> {
    pub(crate) fn watch(target: &'t Target) -> Self {
        Self::made(target, "")
    }

    /// As [`HeadChecks::watch`], and the check of a moved head waits until the copy's
    /// transaction has lasted [`PACE_SECONDS`] for each batch so far.
    pub(crate) fn paced(target: &'t Target) -> Self {
        let sleep = format!(
            "IF TG_OP = 'UPDATE' THEN PERFORM pg_sleep(greatest(0, {PACE_SECONDS} * \
             (SELECT count(DISTINCT head) FROM {{seen}} WHERE tenant = NEW.tenant) \
             - extract(epoch FROM clock_timestamp() - now()))); END IF;"
        );
        Self::made(target, &sleep)
    }

    fn made(target: &'t Target, then: &str) -> Self {
        let schema = format!("{}_seen", target.config.schema);
        let seen = format!("{schema}.head_checks");
        // `signed`: the checkpoint of the head is in, which is written after the batch.
        let note = format!(
            "BEGIN INSERT INTO {seen} SELECT NEW.tenant, TG_TABLE_NAME, NEW.seq, r.head_seq, \
             EXISTS (SELECT 1 FROM {0}.tenant_checkpoints c \
                     WHERE c.tenant = NEW.tenant AND c.seq = r.head_seq) \
             FROM {0}.tenant_audit_head_row(NEW.tenant) r; {1}",
            target.config.schema,
            then.replace("{seen}", &seen)
        );
        target
            .batch(&format!(
                "CREATE SCHEMA {schema}; \
                 CREATE TABLE {seen} (tenant TEXT, tab TEXT, seq BIGINT, head BIGINT, \
                                      signed BOOLEAN); \
                 DO $do$ DECLARE made TEXT := pg_get_functiondef(\
                     '{0}.tenant_audit_head_check()'::regprocedure); \
                 BEGIN \
                     IF strpos(made, 'BEGIN') = 0 THEN \
                         RAISE EXCEPTION 'no body to change'; \
                     END IF; \
                     EXECUTE overlay(made PLACING $note${note}$note$ \
                                     FROM strpos(made, 'BEGIN') FOR 5); \
                 END $do$;",
                target.config.schema
            ))
            .expect("watch the head checks");
        Self { target, schema }
    }

    /// The batches of `tenant`'s rows as their checks saw them: `<rows> to <head>` for each head
    /// a row was checked at, in order. Rows whose check is left to the commit are all checked at
    /// the last head.
    pub(crate) fn batches(&self, tenant: &str) -> String {
        self.target.text(&format!(
            "SELECT coalesce(string_agg(n || ' to ' || head, ', ' ORDER BY head), '') FROM \
             (SELECT head, count(*) AS n FROM {}.head_checks \
              WHERE tenant = '{tenant}' AND tab = 'tenant_audit' GROUP BY head) b",
            self.schema
        ))
    }

    /// The checks of `tenant`'s chain, of a row or of its head, that ran once the checkpoint of
    /// the head was in: after the batch was over.
    pub(crate) fn late(&self, tenant: &str) -> i64 {
        self.target.int(&format!(
            "SELECT count(*) FROM {}.head_checks WHERE tenant = '{tenant}' AND signed",
            self.schema
        ))
    }
}

impl Drop for HeadChecks<'_> {
    fn drop(&mut self) {
        let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", self.schema);
        if let Err(e) = self.target.batch(&sql) {
            eprintln!("could not drop the test schema {}: {e}", self.schema);
        }
    }
}

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn approval(n: u32) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id("r0"),
        lease: id("r1"),
        call_hash: format!("h{n}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site", "n": n}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("d-gated-{n}"),
        chain: chain("alice", ("r0", "r1")),
        created_at: now(),
        expires_at: now() + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn calls(lease: &str, max: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max,
        usage: false,
    }
}

fn fp(text: &str) -> Fingerprint {
    Fingerprint::of(FingerprintKind::Leaf, text)
}

/// A SQLite store with a row in every table: `entries` entries, pruned through `through`
/// (the deletes done) when it is not 0, a checkpoint every 10, entries after the prune;
/// leases with bindings, subjects, sessions, resources, `cnf`, hop limits; run labels and
/// spans; approvals with gaps in their positions; counters, charges and windows; credential
/// markers; outbox notices; delegated token keys ([`delegated_rows`]); the key history of the
/// default tenant and of the platform ([`history_rows`]); an export cursor; the DPoP marker.
/// Every store is closed on return.
pub(crate) fn populated(dir: &Path, issuer: &Issuer, entries: usize, through: u64) -> PathBuf {
    let path = dir.join("attenuo.db");
    let log = SqliteAudit::open_with(&path, Durability::Normal)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 10);
    for i in 0..entries {
        log.append(record(i)).unwrap();
    }
    if through > 0 {
        let limits = PruneLimits {
            min_age: Duration::days(90),
            sink: None,
            now: now(),
        };
        log.prune_through(through, Some("ab".repeat(32)), &limits, prune_record)
            .unwrap();
        loop {
            let step = log.prune_step(500).unwrap();
            if step.through_seq.is_none() || step.done {
                break;
            }
        }
    }
    for i in 0..AFTER {
        log.append(record(entries + i)).unwrap();
    }
    log.export_register(
        &[ExportSinkSpec {
            name: "siem".into(),
            max_lag_records: Some(10_000),
            start: ExportStart::Beginning,
        }],
        now(),
    )
    .unwrap();
    log.checkpoint_signed(now()).unwrap();
    log.settle_checkpoints().unwrap();
    history_rows(&log, &TenantId::default_tenant());
    history_rows(&log, &TenantId::platform());
    drop(log);

    let store = SqliteLeaseStore::open(&path).unwrap();
    let exp = now() + Duration::hours(1);
    store.register(&id("r0"), None, exp).unwrap();
    for i in 1..30 {
        let parent = id(&format!("r{}", (i - 1) / 3));
        store
            .register(&id(&format!("r{i}")), Some(&parent), exp)
            .unwrap();
    }
    // One lease that has run out against the real clock, for the lapse report.
    store
        .register(
            &id("old"),
            None,
            time::OffsetDateTime::now_utc() - Duration::days(1),
        )
        .unwrap();
    store.bind(&id("r0"), "chain-digest-r0").unwrap();
    store
        .record_originating_user(&id("r0"), "https://idp.example", "alice")
        .unwrap();
    store.record_subject(&id("r4"), "bob").unwrap();
    store
        .record_resources(&id("r0"), &["https://api.example/".to_string()])
        .unwrap();
    store.record_cnf(&id("r0"), None).unwrap();
    store.revoke(&id("r9"), "test", now()).unwrap();
    store
        .record_session(
            "5e55101100000000000000000000000000000000000000000000000000000001",
            "github",
            &id("r0"),
            now(),
        )
        .unwrap();
    store
        .add_label(
            &id("r0"),
            &RunLabel {
                source: "github/read_file".into(),
                decision_id: "d-label".into(),
                seq: 5,
                at: now(),
                left_out: false,
            },
        )
        .unwrap();
    store
        .add_spans(&id("r0"), 6, &[fp("pay xx00evil"), fp("shared value")])
        .unwrap();
    store
        .record_hop_limits(
            &id("r1"),
            &[HopLimit {
                cap: 0,
                server: "banking".into(),
                tool: "send_money".into(),
                limits: Limits::default().with_calls(30),
            }],
        )
        .unwrap();
    for n in 0..12 {
        store
            .charge(&format!("d-{n}"), &[calls("r1", 30)], now())
            .unwrap();
    }
    store.refund("d-3", now()).unwrap();
    let call = ToolCall::new("bank", "send_money", json!({"amount": 5}));
    let windows = window_charges(
        &user("alice"),
        &call,
        Some("amount"),
        &WindowKind::ALL,
        now(),
    );
    store
        .charge_windowed("d-w", &[], &windows, now(), false)
        .unwrap();
    for n in 1..=9 {
        store.create_approval(&approval(n)).unwrap();
    }
    store.remove_approval(&approval(4).id).unwrap();
    store.remove_approval(&approval(9).id).unwrap();
    for n in 1..=6 {
        store
            .outbox_insert(
                NewNotice {
                    event_id: &format!("evt-{n}"),
                    kind: "approval.pending",
                    approval_id: &approval(n).id,
                    body: format!("{{\"n\":{n}}}").as_bytes(),
                },
                now(),
            )
            .unwrap();
    }
    let first = store.outbox_open(1).unwrap()[0].id;
    store.outbox_delivered(first + 1, now()).unwrap();
    store
        .use_all_once(
            &[("iss\njti-1", 4_000_000_000), ("iss\njti-2", 4_000_000_000)],
            1_000,
            100,
        )
        .unwrap();
    store.extend_dpop_max_iat(4_000_000_000).unwrap();
    delegated_rows(&store, issuer, &TenantId::default_tenant());
    store
        .with_connection(|c| {
            c.execute_batch(
                "DELETE FROM leases WHERE id = 'r28';
                 DELETE FROM lease_bindings WHERE id = 'r22';
                 DELETE FROM budget_charges WHERE decision_id = 'd-5';",
            )?;
            Ok(())
        })
        .unwrap();
    path
}

/// Three delegated token keys of `tenant`: one past its time, one withdrawn and one in force at
/// [`now`]. Answers them in that order.
fn delegated_rows(
    store: &SqliteLeaseStore,
    issuer: &Issuer,
    tenant: &TenantId,
) -> [DelegatedKeyRow; 3] {
    let old = now() - Duration::hours(5);
    let mut kids = Vec::new();
    for (from, withdraw) in [(old, false), (now(), true), (now(), false)] {
        let row = crate::common::delegated::row(issuer, tenant, from);
        assert!(store.insert_delegated_key(tenant, &row).unwrap());
        if withdraw {
            assert_eq!(
                store.withdraw_delegated_keys(tenant, now()).unwrap(),
                std::slice::from_ref(&row.kid)
            );
        }
        kids.push(row.kid);
    }
    [0, 1, 2].map(|i| store.delegated_key(tenant, &kids[i]).unwrap().unwrap())
}

/// The key history of `tenant`: a key of a file and one of a service, whose periods end where
/// the next row begins. The clock goes back at the last row.
pub(crate) fn history_rows(log: &SqliteAudit, tenant: &TenantId) -> Vec<KeyHistoryRow> {
    let mut last = row(3, 3);
    last.at -= 100;
    log.add_key_history(tenant, &[row(1, 1), tokens_row(2, 2), last])
        .unwrap();
    log.key_history(tenant).unwrap()
}

/// The bounds of the console's rows in [`console_rows`].
const CONSOLE_LIMITS: attenuo_audit::ConsoleLimits = attenuo_audit::ConsoleLimits {
    idle_seconds: 900,
    touch_every_seconds: 60,
    clock_step_seconds: 60,
    max_sessions: 4,
    max_sessions_per_subject: 2,
};

/// The bounds of the accounts and groups in [`console_rows`].
const CONSOLE_BOUNDS: attenuo_audit::AccountBounds = attenuo_audit::AccountBounds {
    sessions: CONSOLE_LIMITS,
    max_accounts: 10,
    max_groups: 10,
    max_members: 10,
};

/// The provider of [`console_rows`].
const CONSOLE_IDP: &str = "https://idp.example";

/// The settings [`console_rows`] stores.
fn console_join_settings() -> attenuo_audit::JoinSettings {
    attenuo_audit::JoinSettings {
        issuer: CONSOLE_IDP.into(),
        client_id: "attenuo-console".into(),
        join_claim: "oid".into(),
        unknown_accounts: attenuo_audit::UnknownAccounts::Refuse,
    }
}

/// A sign-in in progress, with `n` in its digest.
fn console_sign_in(
    store: &dyn attenuo_audit::ConsoleSessionStore,
    n: u8,
) -> attenuo_audit::ConsoleSignIn {
    attenuo_audit::ConsoleSignIn {
        state_sha256: [n; 32],
        started_at: 1_000,
        counters: store.console_sign_in_counters().unwrap(),
    }
}

/// A session of the person `external_id`, with `n` in its id.
fn console_session(n: u8, external_id: &str) -> attenuo_audit::ConsoleSession {
    attenuo_audit::ConsoleSession {
        id_sha256: [n; 32],
        issuer: CONSOLE_IDP.into(),
        subject: "s".into(),
        display: "S".into(),
        claims: serde_json::Map::new(),
        role: "viewer".into(),
        csrf_sha256: [4; 32],
        auth_time: None,
        acr: None,
        created_at: 1_000,
        last_seen: 1_000,
        expires_at: 9_000,
        external_id: Some(external_id.into()),
        client_id: Some("attenuo-console".into()),
    }
}

/// The console's rows in the SQLite file at `path`: the join settings; the accounts of Ann,
/// Bob (blocked), Cat (blocked by a refused call) and Dan (deleted); a group of all four with
/// an `external_id` and one without members and without one; a sign-in in progress and a
/// session of Ann.
fn console_rows(path: &Path) {
    use attenuo_audit::{
        AccountCreate, AccountUpdate, ConsoleAccountStore, ConsoleSessionStore, GroupCreate,
        NewAccount, NewGroup,
    };
    let store = SqliteLeaseStore::open(path).unwrap();
    store
        .console_apply_join_settings(Some(&console_join_settings()), &CONSOLE_LIMITS, 1_000)
        .unwrap();
    let ids: Vec<String> = ["Ann", "Bob", "Cat", "Dan"]
        .iter()
        .map(|name| {
            let new = NewAccount {
                external_id: format!("ext-{name}"),
                user_name: Some(format!("{name}@Example.com")),
                active: true,
                refused: false,
                seen_last_change: None,
            };
            match store
                .console_create_account(CONSOLE_IDP, &new, &CONSOLE_BOUNDS, 1_000)
                .unwrap()
            {
                AccountCreate::Created { account, .. } => account.id,
                other => panic!("{other:?}"),
            }
        })
        .collect();
    for (display_name, external_id, members) in [
        ("Operators", Some("grp-1"), ids.clone()),
        ("Empty", None, vec![]),
    ] {
        let new = NewGroup {
            display_name: display_name.into(),
            external_id: external_id.map(Into::into),
            members,
            refused: false,
            unread_members: false,
        };
        let made = store
            .console_create_group(CONSOLE_IDP, &new, &CONSOLE_BOUNDS, 1_000)
            .unwrap();
        assert!(matches!(made, GroupCreate::Created { .. }), "{made:?}");
    }
    for (id, refused) in [(&ids[1], false), (&ids[2], true)] {
        let update = AccountUpdate {
            active: vec![false],
            refused,
            atomic: refused,
            ..Default::default()
        };
        store
            .console_update_account(CONSOLE_IDP, id, &update, &CONSOLE_BOUNDS, 1_001)
            .unwrap()
            .expect("the account is there");
    }
    store
        .console_delete_account(CONSOLE_IDP, &ids[3], &CONSOLE_BOUNDS, 1_001)
        .unwrap()
        .expect("the account is there");
    store
        .console_finish_sign_in(
            &console_sign_in(&store, 1),
            &console_session(3, "ext-Ann"),
            None,
            &CONSOLE_LIMITS,
            1_000,
        )
        .unwrap();
}

/// Every account and group `store` has, in one text to compare.
fn console_accounts_of(store: &dyn attenuo_audit::ConsoleAccountStore) -> String {
    let accounts = store
        .console_list_accounts(CONSOLE_IDP, true, 0, 100)
        .unwrap();
    let groups = store.console_list_groups(CONSOLE_IDP, 0, 100).unwrap();
    let members: Vec<_> = groups
        .rows
        .iter()
        .map(|g| store.console_group(CONSOLE_IDP, &g.id).unwrap())
        .collect();
    format!("{accounts:#?} {groups:#?} {members:#?}")
}

pub(crate) fn file_digest(path: &Path) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(std::fs::read(path).unwrap());
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    if let Ok(b) = std::fs::read(PathBuf::from(wal)) {
        h.update(b);
    }
    h.finalize().to_vec()
}

/// Change the SQLite file with a plain connection (a test's tampering).
pub(crate) fn tamper(path: &Path, sql: &str) {
    let c = rusqlite::Connection::open(path).unwrap();
    c.execute_batch(sql).unwrap();
}

/// The opened copy of the sealed log in `testdata/sealed-logs/`, as a file in `dir`.
pub(crate) fn opened_copy(dir: &std::path::Path) -> std::path::PathBuf {
    let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/sealed-logs/opened.jsonl");
    let path = dir.join("opened.jsonl");
    std::fs::copy(golden, &path).unwrap();
    path
}

pub(crate) fn refused(r: Result<ImportReport, ImportError>, code: &str) -> String {
    match r {
        Err(e @ ImportError::Refused { .. }) => {
            assert_eq!(e.code(), Some(code), "{e}");
            e.to_string()
        }
        other => panic!("expected the refusal {code}, got {other:?}"),
    }
}

pub(crate) fn setup(test: &str) -> Option<(PostgresConfig, Issuer, tempfile::TempDir)> {
    let config = base(test)?;
    Some((config, issuer(), tempfile::tempdir().unwrap()))
}

/// Note in the file at `path` that a sink took the newest checkpoint of its log.
fn note_newest_delivered(path: &Path) {
    let log = SqliteAudit::open(path)
        .unwrap()
        .with_delivery_sink("a-sink");
    let cp = log.checkpoints_before(u64::MAX, 1).unwrap().remove(0);
    log.chain_note_delivered(
        &attenuo_core::TenantId::default_tenant(),
        cp.seq,
        &cp.head_hash,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
}

/// A real import refuses an unchanged backup before it writes anything, and says both ways on.
/// A dry run takes it, for the rehearsal. Once an operator had the access kept it is imported:
/// the mark stays behind, and the report says that the leases came over as they were.
#[test]
fn a_backup_is_imported_only_when_its_access_is_kept() {
    let name = "a_backup_is_imported_only_when_its_access_is_kept";
    let Some((config, issuer, dir)) = setup(name) else {
        return;
    };
    let path = populated(dir.path(), &issuer, ENTRIES, THROUGH);
    let copy = dir.path().join("copy.db");
    attenuo_audit::backup(&path, &copy).expect("backup");
    let target = Target::new(&config);
    let import = |dry: bool| {
        let options = ImportOptions::default().dry_run(dry);
        import_sqlite(&copy, &target.config, &keys(&issuer), options)
    };
    let note = |r: &ImportReport| {
        let mut notes = r.not_copied.iter();
        let note = notes.find(|n| n.starts_with("the mark of a backup"));
        note.expect("a line about the mark").to_string()
    };
    let refused = import(false).expect_err("an unchanged backup");
    assert_eq!(refused.code(), Some("restored"), "{refused}");
    let why = refused.to_string();
    assert!(
        why.contains("Start a SQLite server") && why.contains("--keep-access"),
        "{why}"
    );
    assert_eq!(target.int("SELECT count(*) FROM leases"), 0);
    let pending = "SELECT count(*) FROM audit_meta WHERE key = 'import_from_sqlite'";
    assert_eq!(target.int(pending), 0);
    let rehearsal = import(true).expect("a dry run");
    assert!(note(&rehearsal).contains("only a dry run"), "{rehearsal:?}");
    assert!(rehearsal.real_import_is_refused());

    attenuo_audit::backup_mark(&copy, attenuo_audit::BackupMarkAsk::KeepAccess).expect("keep");
    let rehearsal = import(true).expect("a dry run of a kept file");
    assert!(!rehearsal.real_import_is_refused());
    let report = import(false).expect("import");
    assert!(note(&report).contains("copied as they are"), "{report:?}");
    assert!(!report.real_import_is_refused());
    assert!(target.int("SELECT count(*) FROM leases") > 0);
    let mark = attenuo_audit::BACKUP_MARK_KEY;
    let kept = format!("SELECT count(*) FROM audit_meta WHERE key = '{mark}'");
    assert_eq!(target.int(&kept), 0);
}

/// The plan's round trip: a pruned store with approvals, counters and markers is copied,
/// verifies on Postgres with the same report, every table's digest matches, and the copy is
/// a working store: a node leads it, its log verifies and takes the next entry, a new
/// approval and notice get numbers past the source's. The source file is not changed by a
/// byte, and the marker says what was imported. An import again into it is refused.
#[test]
fn a_pruned_store_round_trips() {
    let Some((config, issuer, dir)) = setup("a_pruned_store_round_trips") else {
        return;
    };
    let path = populated(dir.path(), &issuer, ENTRIES, THROUGH);
    console_rows(&path);
    note_newest_delivered(&path);
    let before = file_digest(&path);
    let source_report = {
        let log = SqliteAudit::open(&path).unwrap();
        log.verify_chain_signed(&keys(&issuer)).unwrap()
    };
    let target = Target::new(&config);
    let report = import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default().batch_rows(7),
    )
    .expect("import");
    assert_eq!(file_digest(&path), before, "the source is not changed");
    assert!(report.verify.ok);
    assert_eq!(report.verify, source_report);
    assert_eq!(report.pruned_through, Some(THROUGH));
    assert_eq!(report.schema_version, POSTGRES_SCHEMA_VERSION);
    assert_eq!(report.dpop_max_iat.as_deref(), Some("4000000000"));
    let head = report.head.clone().expect("a head");
    // Every table the import copies holds rows, but for the connections of users, which are sealed
    // and so are in no store without keys: `import_keys` has them.
    assert_eq!(report.tables.len(), 30, "{:?}", report.tables);
    for t in &report.tables {
        let sealed_only = t.table == "user_connections";
        assert_eq!(t.rows == 0, sealed_only, "rows of {}: {}", t.table, t.rows);
    }
    // r9 and its one child left (r28 was deleted).
    assert_eq!(report.leases.revoked, 2);
    assert_eq!(report.leases.expired, 1);
    assert_eq!(target.marker(), "done");
    assert_eq!(
        target.text(&format!(
            "SELECT value::json ->> 'source_head_hash' FROM audit_meta \
             WHERE key = '{IMPORT_MARKER_KEY}'"
        )),
        head.1
    );
    target.assert_anchor_rule_holds();
    // The console's sessions are not copied: operators sign in again.
    let t = "console_sessions";
    assert_eq!(target.int(&format!("SELECT count(*) FROM {t}")), 0);
    assert!(!report.tables.iter().any(|d| d.table == t));
    assert!(
        report
            .not_copied
            .iter()
            .any(|n| n.contains("console_sessions")),
        "{:?}",
        report.not_copied
    );
    // Nor is the note of what the source's sink took: a delivery on Postgres is a signed row.
    assert_eq!(target.int("SELECT count(*) FROM checkpoint_deliveries"), 0);
    assert!(!report.tables.iter().any(|d| d.table == "sink_notes"));
    assert!(
        report.not_copied.iter().any(|n| n.contains("sink_notes")),
        "{:?}",
        report.not_copied
    );

    // A node leads it; the log reads back as the source's and takes the next entry.
    let fence = lead_for_tests(&target.config).expect("a node leads the imported schema");
    let pg = PostgresAudit::open(&target.config, &fence).expect("open the log");
    let src = SqliteAudit::open(&path).unwrap();
    assert_eq!(
        pg.verify_chain_signed(&keys(&issuer)).unwrap(),
        source_report
    );
    assert_eq!(
        pg.first_retained_seq().unwrap(),
        src.first_retained_seq().unwrap()
    );
    assert_eq!(pg.newest_anchor().unwrap(), src.newest_anchor().unwrap());
    assert_eq!(
        pg.range(0, 1_000_000).unwrap(),
        src.range(0, 1_000_000).unwrap()
    );
    assert_eq!(pg.export_cursors().unwrap(), src.export_cursors().unwrap());
    let next = pg.append(record(10_000)).unwrap();
    assert_eq!(next.seq, head.0 + 1);
    assert!(pg.verify_chain_signed(&keys(&issuer)).unwrap().ok);

    let store = PostgresLeaseStore::open(&target.config, &fence).unwrap();
    let sstore = SqliteLeaseStore::open(&path).unwrap();
    let t = time::OffsetDateTime::now_utc();
    for lease in ["r0", "r1", "r4", "r9", "r28", "old"] {
        let l = id(lease);
        let read = |s: &dyn ServerReads| {
            format!(
                "{:?} {:?} {:?} {:?} {:?} {:?}",
                s.is_active(&l, t),
                s.binding(&l),
                s.subject(&l),
                s.originating_user(&l),
                s.resources(&l),
                s.lease_cnf(&l)
            )
        };
        assert_eq!(read(&store), read(&sstore), "{lease}");
    }
    assert_eq!(
        format!("{:?}", store.approvals(None, None, None, 100).unwrap()),
        format!("{:?}", sstore.approvals(None, None, None, 100).unwrap())
    );
    assert_eq!(
        store.dpop_max_iat().unwrap(),
        sstore.dpop_max_iat().unwrap()
    );
    console_accounts_came_over(&store, &sstore);
    let tenant = TenantId::default_tenant();
    let in_force = |s: &dyn DelegatedKeysIn| s.delegated_keys_in_force(&tenant, now()).unwrap();
    assert_eq!(in_force(&store), in_force(&sstore));
    assert_eq!(in_force(&store).len(), 1);
    for t in [&tenant, &TenantId::platform()] {
        let history = pg.key_history(t).unwrap();
        assert_eq!(history, src.key_history(t).unwrap(), "{t}");
        assert_eq!(history.len(), 3, "{t}");
        assert!(history.iter().all(|r| r.epoch.is_none()), "{t}");
    }
    // Numbers given out after the import follow the source's, gaps included.
    store.create_approval(&approval(20)).unwrap();
    assert_eq!(
        target.int(&format!(
            "SELECT position FROM approvals WHERE id = '{}'",
            approval(20).id
        )),
        10
    );
    store
        .outbox_insert(
            NewNotice {
                event_id: "evt-after",
                kind: "approval.pending",
                approval_id: &approval(20).id,
                body: b"{}",
            },
            now(),
        )
        .unwrap();
    assert_eq!(
        target.int("SELECT max(id) FROM notice_outbox WHERE event_id = 'evt-after'"),
        7
    );
    drop((store, sstore, pg, src));

    // An import into a schema that holds an import is refused.
    let again = import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    );
    refused(again, "not_empty");
}

/// The accounts, the groups and the change counter are the source's: a blocked person stays
/// blocked, the settings are known (so the first start signs nobody out), and the counter goes
/// on from where it was, so that the next sign-out is above every one before the import.
fn console_accounts_came_over(store: &PostgresLeaseStore, source: &SqliteLeaseStore) {
    use attenuo_audit::{
        AccountRule, AccountUpdate, ConsoleAccountStore, ConsoleSessionStore, SessionPut,
        UnknownAccounts,
    };
    let all = console_accounts_of(source);
    assert_eq!(console_accounts_of(store), all);
    for part in ["Ann@Example.com", "held: true", "Inactive", "Operators"] {
        assert!(all.contains(part), "the source has {part}: {all}");
    }
    assert_eq!(
        store
            .console_apply_join_settings(Some(&console_join_settings()), &CONSOLE_LIMITS, 1_002)
            .unwrap(),
        None,
        "the settings are the stored ones"
    );
    for (n, person, allowed) in [
        (11, "ext-Ann", true),
        (12, "ext-Bob", false),
        (13, "ext-Cat", false),
        (14, "ext-Dan", false),
    ] {
        let rule = AccountRule {
            external_id: person,
            unknown: UnknownAccounts::Allow,
        };
        let put = store
            .console_finish_sign_in(
                &console_sign_in(store, n),
                &console_session(n, person),
                Some(&rule),
                &CONSOLE_LIMITS,
                1_002,
            )
            .unwrap();
        if allowed {
            assert!(matches!(put, SessionPut::Created { .. }), "{put:?}");
        } else {
            assert_eq!(put, SessionPut::AccountInactive, "{person}");
        }
    }
    let accounts = store
        .console_list_accounts(CONSOLE_IDP, true, 0, 100)
        .unwrap()
        .rows;
    let highest = accounts.iter().map(|a| a.last_change).max().unwrap();
    assert!(highest >= 2, "{accounts:?}");
    let ann = accounts
        .iter()
        .find(|a| a.external_id == "ext-Ann")
        .expect("Ann came over");
    let done = store
        .console_update_account(
            CONSOLE_IDP,
            &ann.id,
            &AccountUpdate {
                active: vec![false],
                ..Default::default()
            },
            &CONSOLE_BOUNDS,
            1_003,
        )
        .unwrap()
        .expect("the account is there");
    assert_eq!(done.sessions, 1);
    assert!(
        done.after.last_change > highest,
        "the counter goes on: {done:?}"
    );
}

/// A file with rows of a second tenant under the same names as the default tenant's (the same
/// session digest and server, the same user's windows, the same tool's charges): every row
/// is copied with its `tenant`, the digests match, and on Postgres each tenant's handle reads
/// its own rows and not the other's (ADR-0039 section 7, plan PR 3b).
#[test]
fn another_tenant_keeps_its_rows_and_its_tenant() {
    import_another_tenant("another_tenant_keeps_its_rows_and_its_tenant", None);
}

/// The same import with row-level security in force (schema 13): run by a role that acts
/// as the schema's owner (a member of it, as the migration login is the owner) but is not a
/// superuser and has no `BYPASSRLS`, which the forced policies hold. The copy writes each
/// tenant's rows under that tenant's setting and reads every row back in platform scope;
/// the handles that read the copy run as that role too (plan PR 4).
#[test]
fn another_tenant_imports_under_row_level_security() {
    let test = "another_tenant_imports_under_row_level_security";
    let Some(config) = base(test) else {
        return;
    };
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!("{test}: skipped, it makes a role; set ATTENUO_TEST_POSTGRES_THROWAWAY=1");
        return;
    }
    let probe = Target::new(&config);
    let role = crate::row_security::owner_member_role(&probe.dropper);
    import_another_tenant(test, Some(role));
}

/// [`another_tenant_keeps_its_rows_and_its_tenant`], the import and the reads run as `role`
/// when one is given.
fn import_another_tenant(test: &str, role: Option<&str>) {
    let Some((config, issuer, dir)) = setup(test) else {
        return;
    };
    let path = populated(dir.path(), &issuer, 40, 0);
    let team = TenantId::parse("team-a").unwrap();
    let session = "5e55101100000000000000000000000000000000000000000000000000000001";
    let call = ToolCall::new("bank", "send_money", json!({"amount": 5}));
    let windows = window_charges(
        &user("alice"),
        &call,
        Some("amount"),
        &WindowKind::ALL,
        now(),
    );
    let theirs_approval = Approval {
        id: "00000000-0000-4000-8000-0000000000aa".into(),
        chain_id: id("a0"),
        lease: id("a1"),
        ..approval(1)
    };
    {
        let raw = Arc::new(SqliteLeaseStore::open(&path).unwrap());
        let a = TenantScoped::new(team.clone(), raw);
        let exp = now() + Duration::hours(1);
        a.register(&id("a0"), None, exp).unwrap();
        a.register(&id("a1"), Some(&id("a0")), exp).unwrap();
        a.bind(&id("a0"), "chain-digest-a0").unwrap();
        a.record_originating_user(&id("a0"), "https://idp.example", "alice")
            .unwrap();
        a.record_resources(&id("a0"), &["https://api.example/".to_string()])
            .unwrap();
        a.record_cnf(&id("a0"), None).unwrap();
        assert!(a
            .record_session(session, "github", &id("a0"), now())
            .unwrap());
        a.add_label(
            &id("a0"),
            &RunLabel {
                source: "github/read_file".into(),
                decision_id: "d-label".into(),
                seq: 5,
                at: now(),
                left_out: false,
            },
        )
        .unwrap();
        a.add_spans(&id("a0"), 6, &[fp("shared value")]).unwrap();
        a.record_hop_limits(&id("a1"), &[]).unwrap();
        for n in 0..3 {
            a.charge(&format!("d-{n}"), &[calls("a1", 30)], now())
                .unwrap();
        }
        a.charge_windowed("d-w", &[], &windows, now(), false)
            .unwrap();
        a.create_approval(&theirs_approval).unwrap();
    }
    let theirs_keys = delegated_rows(&SqliteLeaseStore::open(&path).unwrap(), &issuer, &team);
    let theirs_history = history_rows(&SqliteAudit::open(&path).unwrap(), &team);
    let target = Target::new(&config);
    let mut as_role = target.config.clone();
    as_role.session_role = role.map(str::to_owned);
    if role.is_some() {
        let rls: i64 = PostgresLeaseStore::open(&as_role, &Fence::new())
            .unwrap()
            .with_raw_tx(|tx| tx.value_i64("SELECT count(*) WHERE row_security_active('leases')"))
            .unwrap();
        assert_eq!(rls, 1, "row-level security holds the import's role");
    }
    let report = import_sqlite(
        &path,
        &as_role,
        &keys(&issuer),
        ImportOptions::default().batch_rows(5),
    )
    .expect("import");
    assert!(report.verify.ok);
    // Every table with a `tenant` holds the second tenant's rows, as the file did.
    for (table, n) in [
        ("leases", 2),
        ("lease_bindings", 1),
        ("lease_subjects", 1),
        ("lease_sessions", 1),
        ("lease_resources", 1),
        ("lease_cnf", 1),
        ("hop_limits", 1),
        ("run_labels", 1),
        ("run_spans", 1),
        ("run_span_counts", 1),
        ("approvals", 1),
        ("budget_counters", 1),
        ("budget_charges", 3),
        ("delegated_keys", 3),
        ("key_history", 3),
    ] {
        assert_eq!(
            target.int(&format!(
                "SELECT count(*) FROM {table} WHERE tenant = 'team-a'"
            )),
            n,
            "{table}"
        );
    }
    assert_eq!(
        target.int("SELECT count(*) FROM user_windows WHERE tenant = 'team-a'"),
        target.int("SELECT count(*) FROM user_windows WHERE tenant = 'default'"),
    );
    assert!(target.int("SELECT count(*) FROM user_window_charges WHERE tenant = 'team-a'") > 0);

    // Each tenant's handle reads its own rows only.
    let fence = lead_for_tests(&target.config).unwrap();
    let raw = Arc::new(PostgresLeaseStore::open(&as_role, &fence).unwrap());
    // Its delegated token keys are there as they were, and only for it: the one in force, the
    // withdrawn one with its mark, and the one past its time.
    for key in &theirs_keys {
        assert_eq!(
            raw.delegated_key(&team, &key.kid).unwrap().as_ref(),
            Some(key)
        );
        let mine = raw.delegated_key(&TenantId::default_tenant(), &key.kid);
        assert_eq!(mine.unwrap(), None);
    }
    assert_eq!(
        raw.delegated_keys_in_force(&team, now()).unwrap(),
        theirs_keys[2..]
    );
    let log = PostgresAudit::open(&as_role, &fence).unwrap();
    assert_eq!(log.key_history(&team).unwrap(), theirs_history);
    drop(log);
    let theirs = TenantScoped::new(team, raw.clone());
    let mine = TenantScoped::new(TenantId::default_tenant(), raw);
    let t = time::OffsetDateTime::now_utc();
    assert!(theirs.is_active(&id("a0"), t).unwrap());
    assert!(!mine.is_active(&id("a0"), t).unwrap());
    assert!(!theirs.is_active(&id("r0"), t).unwrap());
    assert_eq!(
        theirs.binding(&id("a0")).unwrap().as_deref(),
        Some("chain-digest-a0")
    );
    let chains = |s: &dyn RunState| -> Vec<String> {
        s.sessions(session)
            .unwrap()
            .into_iter()
            .map(|b| b.chain_id.0)
            .collect()
    };
    assert_eq!(chains(&theirs), ["a0"]);
    assert_eq!(chains(&mine), ["r0"]);
    assert_eq!(theirs.budget_used(&[calls("a1", 30)]).unwrap(), [3]);
    assert_eq!(mine.budget_used(&[calls("a1", 30)]).unwrap(), [0]);
    assert_eq!(
        theirs.window_used(&windows).unwrap(),
        mine.window_used(&windows).unwrap()
    );
    assert!(theirs.window_used(&windows).unwrap().iter().all(|&n| n > 0));
    let ids = |s: &dyn ApprovalStore| -> Vec<String> {
        s.approvals(None, None, None, 100)
            .unwrap()
            .into_iter()
            .map(|(_, a)| a.id)
            .collect()
    };
    assert_eq!(ids(&theirs), std::slice::from_ref(&theirs_approval.id));
    assert!(!ids(&mine).contains(&theirs_approval.id));
    assert_eq!(ids(&mine).len(), 7);
}

/// A store that never pruned copies too: the verify starts at genesis.
#[test]
fn an_unpruned_store_round_trips() {
    let Some((config, issuer, dir)) = setup("an_unpruned_store_round_trips") else {
        return;
    };
    let path = populated(dir.path(), &issuer, 40, 0);
    let target = Target::new(&config);
    let report = import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    )
    .expect("import");
    assert!(report.verify.ok);
    assert_eq!(report.pruned_through, None);
    assert_eq!(report.verify.entries, 40 + AFTER as u64);
    let fence = lead_for_tests(&target.config).unwrap();
    let pg = PostgresAudit::open(&target.config, &fence).unwrap();
    assert!(pg.verify_chain_signed(&keys(&issuer)).unwrap().ok);
}

/// What a store shows of a tenant's secret file is the same from every handle on it, and an
/// import brings it: a store in SQLite and the schema it was copied into show the same.
#[test]
fn an_import_keeps_what_is_shown_of_a_secret_file() {
    let Some((config, issuer, dir)) = setup("an_import_keeps_what_is_shown_of_a_secret_file")
    else {
        return;
    };
    let shown = |s: &dyn attenuo_audit::AuditTenancy| {
        let tenant = TenantId::parse("acme").unwrap();
        s.tenant_file_key()
            .unwrap()
            .shown(&tenant, "token", &[7; 32])
    };
    let of_target = |config: &PostgresConfig| {
        let handles = [(); 2].map(|()| PostgresAudit::open(config, &Fence::new()).unwrap());
        let [a, b] = handles.each_ref().map(|h| shown(h));
        assert_eq!(a, b);
        a
    };
    let path = populated(dir.path(), &issuer, 40, 0);
    let source = shown(&SqliteAudit::open(&path).unwrap());
    let target = Target::new(&config);
    assert_ne!(of_target(&target.config), source);
    import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    )
    .expect("import");
    assert_eq!(of_target(&target.config), source);
}

/// A dry run does every step and check, and leaves the target as it was: no row, no marker;
/// a real import into it follows.
#[test]
fn a_dry_run_changes_nothing() {
    let Some((config, issuer, dir)) = setup("a_dry_run_changes_nothing") else {
        return;
    };
    let path = populated(dir.path(), &issuer, 60, 30);
    let target = Target::new(&config);
    let report = import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default().dry_run(true),
    )
    .expect("dry run");
    assert!(report.dry_run && report.verify.ok);
    assert_eq!(target.rows(), 0);
    assert_eq!(target.marker(), "none");
    assert_eq!(target.triggers_off(), 0);
    // Nor the sequences, which a `setval` moves outside the transaction (finding D4).
    for (table, column) in [("approvals", "position"), ("notice_outbox", "id")] {
        assert_eq!(
            target.int(&format!(
                "SELECT nextval(pg_get_serial_sequence('{table}', '{column}'))"
            )),
            1,
            "{table}.{column} moved"
        );
    }
    import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    )
    .expect("the import after a dry run");
}

/// Finding D3: the leases are read for the report before the copy commits, so a failure to
/// read them fails a copy that committed nothing (unfinished, the marker `pending`), and never
/// an import that is done.
#[test]
fn a_failed_lease_read_fails_the_copy_before_its_commit() {
    let Some((config, issuer, dir)) = setup("a_failed_lease_read_fails_the_copy_before_its_commit")
    else {
        return;
    };
    let path = populated(dir.path(), &issuer, 60, 30);
    let target = Target::new(&config);
    let err = import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default().fail_lease_read(),
    )
    .expect_err("the lease read fails");
    assert!(matches!(err, ImportError::Unfinished(_)), "{err}");
    assert_eq!(target.rows(), 0);
    assert_eq!(target.marker(), "pending");
}

/// A source that does not verify is refused before anything is written: an entry changed, a
/// checkpoint's signature changed, an anchor changed, or the keys given are not the
/// signer's.
#[test]
fn a_tampered_source_is_refused() {
    let Some((config, issuer, dir)) = setup("a_tampered_source_is_refused") else {
        return;
    };
    let clean = populated(dir.path(), &issuer, 60, 30);
    let target = Target::new(&config);
    for (n, change) in [
        "UPDATE audit SET reason = 'policy_allow_edited' WHERE seq = 40",
        "UPDATE checkpoints SET signature = 'AAAA' || substr(signature, 5) \
         WHERE seq = (SELECT max(seq) FROM checkpoints)",
        "UPDATE audit_anchors SET at = '2026-10-23T00:00:00Z'",
    ]
    .iter()
    .enumerate()
    {
        let copy = dir.path().join(format!("tampered-{n}.db"));
        std::fs::copy(&clean, &copy).unwrap();
        tamper(&copy, change);
        let why = refused(
            import_sqlite(
                &copy,
                &target.config,
                &keys(&issuer),
                ImportOptions::default(),
            ),
            "source_unverified",
        );
        assert!(why.contains("nothing was written"), "{why}");
        assert_eq!(target.rows(), 0, "{change}");
        assert_eq!(target.marker(), "none", "{change}");
    }
    // The right file, the wrong keys.
    refused(
        import_sqlite(
            &clean,
            &target.config,
            &keys(&issuer_other()),
            ImportOptions::default(),
        ),
        "source_unverified",
    );
    assert_eq!(target.marker(), "none");
}

fn issuer_other() -> Issuer {
    issuer()
}

/// An entry after the last checkpoint timed far ahead of the clock (finding D7) is refused
/// before anything is written: no checkpoint vouches for its time. One a little ahead, within
/// the bound, is copied.
#[test]
fn an_unsigned_entry_timed_far_ahead_is_refused() {
    let Some((config, issuer, dir)) = setup("an_unsigned_entry_timed_far_ahead_is_refused") else {
        return;
    };
    let file = populated(dir.path(), &issuer, 30, 0);
    let ahead = |path: &Path, by: Duration| {
        let log = SqliteAudit::open_with(path, Durability::Normal).unwrap();
        let mut r = record(1_000);
        r.at = time::OffsetDateTime::now_utc() + by;
        log.append(r).unwrap();
    };
    let far = dir.path().join("far.db");
    std::fs::copy(&file, &far).unwrap();
    ahead(&far, Duration::days(3));
    let target = Target::new(&config);
    let why = refused(
        import_sqlite(
            &far,
            &target.config,
            &keys(&issuer),
            ImportOptions::default(),
        ),
        "tail_ahead",
    );
    assert!(why.contains("no checkpoint signs it"), "{why}");
    assert_eq!(target.marker(), "none");

    ahead(&file, Duration::minutes(2));
    let report = import_sqlite(
        &file,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    )
    .expect("an entry a little ahead is copied");
    assert_eq!(report.verify.unsigned_tail, 1);
}

/// A file that holds a tenant's audit chain (schema 14, ADR-0039 section 6) but no tenancy
/// marker is refused, whichever of the chain tables holds the row: a start refuses such a
/// store (`tenant_rows_without_tenancy`), and rows of a chain `chain_meta` does not list are
/// refused before that (`bad_value`). A store with tenancy on is copied chain by chain
/// (`import_chains.rs`).
#[test]
fn a_source_with_a_tenant_chain_is_refused() {
    let Some((config, issuer, dir)) = setup("a_source_with_a_tenant_chain_is_refused") else {
        return;
    };
    let clean = populated(dir.path(), &issuer, 30, 0);
    let chained = dir.path().join("chained.db");
    std::fs::copy(&clean, &chained).unwrap();
    {
        let log = SqliteAudit::open_with(&chained, Durability::Normal)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 10);
        let tenant = TenantId::parse("chain-a").unwrap();
        let opts = ChainOptions {
            slack: false,
            synced: false,
        };
        log.chain_append(&tenant, record(0), opts).unwrap();
        log.chain_append(&tenant, record(1), opts).unwrap();
        log.chain_checkpoint_signed(&tenant, now()).unwrap();
    }
    let target = Target::new(&config);
    let try_copy = |name: &str, keep: Option<&str>, code: &str| -> String {
        let copy = dir.path().join(name);
        std::fs::copy(&chained, &copy).unwrap();
        if let Some(keep) = keep {
            // Only `keep` holds rows: the guards that refuse a delete are dropped first.
            let c = rusqlite::Connection::open(&copy).unwrap();
            let triggers: Vec<String> = c
                .prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name IN \
                     ('chain_meta', 'tenant_audit', 'tenant_checkpoints', 'tenant_audit_anchors')",
                )
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            for t in triggers {
                c.execute_batch(&format!("DROP TRIGGER \"{t}\"")).unwrap();
            }
            if keep == "tenant_audit_anchors" {
                c.execute_batch(
                    "INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, \
                     prune_seq, prune_entry_hash, at, kid, signature, state) VALUES \
                     ('chain-a', 1, 'h', 3, 'p', '2026-01-01T00:00:00Z', 'k', 's', 'done')",
                )
                .unwrap();
            }
            for table in [
                "chain_meta",
                "tenant_audit",
                "tenant_checkpoints",
                "tenant_audit_anchors",
            ] {
                if table != keep {
                    c.execute_batch(&format!("DELETE FROM {table}")).unwrap();
                }
            }
            let left: i64 = c
                .query_row(&format!("SELECT count(*) FROM {keep}"), [], |r| r.get(0))
                .unwrap();
            assert!(left > 0, "{keep}");
        }
        let why = refused(
            import_sqlite(
                &copy,
                &target.config,
                &keys(&issuer),
                ImportOptions::default(),
            ),
            code,
        );
        assert_eq!(target.marker(), "none");
        why
    };
    let try_copy = |name: &str, keep: Option<&str>| -> String {
        let code = match keep {
            None | Some("chain_meta") => "tenant_rows_without_tenancy",
            Some(_) => "bad_value",
        };
        try_copy(name, keep, code)
    };
    let why = try_copy("chain.db", None);
    assert!(why.contains("tenancy marker"), "{why}");
    for table in [
        "chain_meta",
        "tenant_audit",
        "tenant_checkpoints",
        "tenant_audit_anchors",
    ] {
        let why = try_copy(&format!("{table}.db"), Some(table));
        if table != "chain_meta" {
            assert!(why.contains(table), "{why}");
        }
    }
    // The file without its tenant chain imports.
    import_sqlite(
        &clean,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    )
    .expect("the default chain alone imports");
}

/// A source written with customer-held encryption keys (schema 21) is refused, as this
/// version does not import them: a key row, a sealing time, a forget marker, a connection of a
/// user, a cursor whose blind key is wrapped. An `entry_hash_sealed` other than the one schema 21
/// writes, or none, is a schema this build does not know. Nothing is written; the file without
/// them imports.
#[test]
fn a_source_with_encryption_rows_is_refused() {
    let Some((config, issuer, dir)) = setup("a_source_with_encryption_rows_is_refused") else {
        return;
    };
    let clean = populated(dir.path(), &issuer, 30, 0);
    let target = Target::new(&config);
    let try_copy = |name: &str, change: &str, code: &str| -> String {
        let copy = dir.path().join(name);
        std::fs::copy(&clean, &copy).unwrap();
        tamper(&copy, change);
        let why = refused(
            import_sqlite(
                &copy,
                &target.config,
                &keys(&issuer),
                ImportOptions::default(),
            ),
            code,
        );
        assert_eq!(target.marker(), "none");
        why
    };
    for (table, row) in [
        (
            "encryption_keys",
            "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
             kek_version, wrapped, commitment, state, created_at) VALUES ('default', 'd1', \
             'dek', 'file', 'r', 1, x'00', printf('%064d', 0), 'active', \
             '2026-01-01T00:00:00Z')",
        ),
        (
            "encryption_state",
            "INSERT INTO encryption_state (tenant, values_sealed_at) \
             VALUES ('default', '2026-01-01T00:00:00Z')",
        ),
        (
            "encryption_forget",
            "INSERT INTO encryption_forget (tenant, generation) VALUES ('acme', 1)",
        ),
        (
            "user_connections",
            &crate::common::connections::insert_sql(&[]),
        ),
    ] {
        let why = try_copy(&format!("{table}.db"), row, "encryption");
        assert!(why.contains(table), "{why}");
    }
    let why = try_copy(
        "wrapped-cursor.db",
        "INSERT INTO audit_export_cursors (name, delivered_seq, created_at, \
         blind_key_wrapped) VALUES ('c', 0, '2026-01-01T00:00:00Z', x'00')",
        "encryption",
    );
    assert!(why.contains("blind key is wrapped"), "{why}");
    let why = try_copy(
        "sealed-meta.db",
        "UPDATE audit_meta SET value = 'attenuo-audit-entry-v9' \
         WHERE key = 'entry_hash_sealed'",
        "unknown_schema",
    );
    assert!(why.contains("entry_hash_sealed"), "{why}");
    let why = try_copy(
        "no-sealed-meta.db",
        "DELETE FROM audit_meta WHERE key = 'entry_hash_sealed'",
        "unknown_schema",
    );
    assert!(why.contains("entry_hash_sealed"), "{why}");
    // A cursor whose blind key is clear is copied as before.
    let clear = dir.path().join("clear-cursor.db");
    std::fs::copy(&clean, &clear).unwrap();
    tamper(
        &clear,
        "INSERT INTO audit_export_cursors (name, delivered_seq, created_at, blind_key) \
         VALUES ('c', 0, '2026-01-01T00:00:00Z', zeroblob(32))",
    );
    import_sqlite(
        &clear,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    )
    .expect("a file without customer-held keys imports");
}

/// The source's own refusals: a file a server holds, one with a table or an `audit_meta` key
/// this build does not know, one at another schema version, one with a single-writer latch
/// marker, one that is not a database.
#[test]
fn a_source_this_build_cannot_read_is_refused() {
    let Some((config, issuer, dir)) = setup("a_source_this_build_cannot_read_is_refused") else {
        return;
    };
    let clean = populated(dir.path(), &issuer, 30, 0);
    console_rows(&clean);
    let target = Target::new(&config);
    let try_copy = |name: &str, change: Option<&str>, code: &str| -> String {
        let copy = dir.path().join(name);
        std::fs::copy(&clean, &copy).unwrap();
        if let Some(sql) = change {
            tamper(&copy, sql);
        }
        let why = refused(
            import_sqlite(
                &copy,
                &target.config,
                &keys(&issuer),
                ImportOptions::default(),
            ),
            code,
        );
        assert_eq!(target.marker(), "none");
        why
    };
    try_copy(
        "extra-table.db",
        Some("CREATE TABLE extra (x TEXT)"),
        "unknown_schema",
    );
    try_copy(
        "extra-column.db",
        Some("ALTER TABLE leases ADD COLUMN extra TEXT"),
        "unknown_schema",
    );
    try_copy(
        "extra-meta.db",
        Some("INSERT INTO audit_meta (key, value) VALUES ('something_new', '1')"),
        "unknown_schema",
    );
    try_copy(
        "version.db",
        Some("PRAGMA user_version = 99"),
        "schema_version",
    );
    // A file of an older version is refused until it is migrated.
    try_copy(
        "version-before.db",
        Some(&format!(
            "{}; PRAGMA user_version = {}",
            attenuo_audit::sqlite::undo_user_connections_sql(),
            attenuo_audit::SCHEMA_VERSION - 1
        )),
        "schema_version",
    );
    // A `tenant` that is not a tenant name (schema 11, ADR-0039): no server writes one, so
    // the file is refused, with the table. A file with rows of another tenant copies
    // (`another_tenant_keeps_its_rows_and_its_tenant`).
    for (name, table, tenant) in [
        ("tenant-lease.db", "leases", "Team A"),
        ("tenant-session.db", "lease_sessions", ""),
        ("tenant-window.db", "user_windows", "-x"),
    ] {
        let why = try_copy(
            name,
            Some(&format!("UPDATE {table} SET tenant = '{tenant}'")),
            "bad_value",
        );
        assert!(why.contains(table) && why.contains("tenant"), "{why}");
    }
    // The tenancy markers against the file: the marker with the record format gate below
    // the tenancy records' (the command that writes it raises the gate with it), a tenant's
    // name or an import marker in a file with no tenancy marker or no imported chain.
    let why = try_copy(
        "tenancy.db",
        Some("INSERT INTO audit_meta (key, value) VALUES ('tenancy', '{}')"),
        "tenancy_marker_mismatch",
    );
    assert!(why.contains("min_reader_version"), "{why}");
    try_copy(
        "tenancy-and-names.db",
        Some(
            "INSERT INTO audit_meta (key, value) VALUES ('tenancy', '{}'); \
             INSERT INTO tenant_names VALUES ('acme', 'served', '2026-01-01T00:00:00Z', NULL)",
        ),
        "tenancy_marker_mismatch",
    );
    let why = try_copy(
        "names.db",
        Some("INSERT INTO tenant_names VALUES ('acme', 'served', '2026-01-01T00:00:00Z', NULL)"),
        "tenant_rows_without_tenancy",
    );
    assert!(why.contains("tenant_names"), "{why}");
    let why = try_copy(
        "tenant-import.db",
        Some("INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', '{}')"),
        "tenant_import_mismatch",
    );
    assert!(why.contains("tenant_import:acme"), "{why}");
    // The record format gate of the file: above this build's reader, missing, or not a
    // version (the last two with the file's guards dropped, as only a hand edit can).
    let why = try_copy(
        "reader-newer.db",
        Some(&format!(
            "UPDATE audit_meta SET value = '{}' WHERE key = 'min_reader_version'",
            READER_VERSION + 1
        )),
        "unknown_schema",
    );
    assert!(why.contains("min_reader_version"), "{why}");
    try_copy(
        "reader-missing.db",
        Some(
            "DROP TRIGGER audit_meta_markers_delete; \
             DELETE FROM audit_meta WHERE key = 'min_reader_version'",
        ),
        "unknown_schema",
    );
    try_copy(
        "reader-junk.db",
        Some(
            "DROP TRIGGER audit_meta_markers_update; \
             UPDATE audit_meta SET value = 'one' WHERE key = 'min_reader_version'",
        ),
        "bad_value",
    );
    // A record past the file's format gate: a source whose `min_reader_version` is 1 but
    // holds a record of format 2 (built by hand: the record appended while the file said 2,
    // then the value lowered with its guard dropped). Its chain verifies; the record is
    // refused, and nothing reaches the target.
    {
        let copy = dir.path().join("format-2-record.db");
        std::fs::copy(&clean, &copy).unwrap();
        tamper(
            &copy,
            "UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'",
        );
        {
            let log = SqliteAudit::open(&copy).unwrap();
            let mut r = record(90);
            r.access = Some(attenuo_core::AccessInfo {
                tenant: "acme".into(),
                reason: "support case".into(),
                expires_at: now(),
                tenant_record_id: uuid::Uuid::from_u128(1),
                platform_record_id: uuid::Uuid::from_u128(2),
            });
            log.append(r).unwrap();
        }
        tamper(
            &copy,
            "DROP TRIGGER audit_meta_markers_update; \
             UPDATE audit_meta SET value = '1' WHERE key = 'min_reader_version'",
        );
        let why = refused(
            import_sqlite(
                &copy,
                &target.config,
                &keys(&issuer),
                ImportOptions::default(),
            ),
            "bad_value",
        );
        assert!(
            why.contains("format 2") && why.contains("min_reader_version 1"),
            "{why}"
        );
        assert_eq!(target.marker(), "none");
    }
    try_copy(
        "latched.db",
        Some("INSERT INTO audit_meta (key, value) VALUES ('single_writer_latch', '{}')"),
        "latched",
    );
    try_copy(
        "restored.db",
        Some("INSERT INTO audit_meta (key, value) VALUES ('backup_copy', '{\"access\":\"end\",\"by_operator\":true}')"),
        "restored",
    );
    try_copy(
        "real.db",
        Some("UPDATE run_labels SET seq = 2.5"),
        "bad_value",
    );
    let why = try_copy(
        "cursor.db",
        Some("UPDATE audit_export_cursors SET delivered_seq = 999999"),
        "bad_value",
    );
    assert!(
        why.contains("audit_export_cursors") && why.contains("siem"),
        "{why}"
    );
    // Values a `CHECK` of the Postgres tables refuses: refused before the marker, with the
    // table, row and column, and not at their insert in the copy (finding D6).
    // A value a Postgres CHECK refuses: SQLite has the same CHECKs, so the file is changed
    // with them off, as an older or hand-edited file could hold it.
    for (name, sql, column) in [
        (
            "dropped.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE audit_export_cursors SET dropped_total = -1",
            "dropped_total",
        ),
        (
            "lag.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE audit_export_cursors SET max_lag_records = -5",
            "max_lag_records",
        ),
        (
            "blind.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE audit_export_cursors SET blind_key = x'00'",
            "blind_key",
        ),
        ("spans.db", "PRAGMA ignore_check_constraints = ON; UPDATE run_span_counts SET spans = 0", "spans"),
        (
            "account-state.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_accounts SET state = 'paused'",
            "state",
        ),
        (
            "account-held.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_accounts SET held = 2",
            "held",
        ),
        (
            "account-change.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_accounts SET last_change = -1",
            "last_change",
        ),
        (
            "group-incomplete.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_groups SET incomplete = 7",
            "incomplete",
        ),
        (
            "scim-id.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_scim_state SET id = 2",
            "id",
        ),
        (
            "scim-counter.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_scim_state SET change_counter = -1",
            "change_counter",
        ),
        (
            "scim-everyone.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_scim_state SET unknown_change = -1",
            "unknown_change",
        ),
        (
            "scim-unknown.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_scim_state SET unknown_accounts = 'maybe'",
            "unknown_accounts",
        ),
        (
            "scim-settings.db",
            "PRAGMA ignore_check_constraints = ON; UPDATE console_scim_state SET join_claim = NULL",
            "join_claim",
        ),
    ] {
        let why = try_copy(name, Some(sql), "bad_value");
        assert!(why.contains(column), "{why}");
    }
    // A delegated token key whose certificate says something else than its columns, one of
    // another tenant's certificate, and values its checks refuse: refused before the marker,
    // with the table and the key. The copy is changed past its triggers.
    let update = |change: &str| {
        format!(
            "PRAGMA ignore_check_constraints = ON; DROP TRIGGER delegated_keys_update; \
             UPDATE delegated_keys SET {change}"
        )
    };
    for (name, change, why_not) in [
        ("key-tenant.db", "tenant = 'acme'", "another tenant"),
        (
            "key-until.db",
            "verify_until = verify_until + 1",
            "another verify_until",
        ),
        ("key-epoch.db", "epoch = -1", "epoch"),
        ("key-time.db", "created_at = 'yesterday'", "delegated_keys"),
        ("key-mark.db", "withdrawn_at = 'today'", "delegated_keys"),
    ] {
        let why = try_copy(name, Some(&update(change)), "bad_value");
        assert!(
            why.contains("delegated_keys") && why.contains(why_not),
            "{name}: {why}"
        );
    }
    // A row of the key history that no read of the copy would take, and a history that is not
    // whole. The guards of the copy are dropped with the table's checks off.
    let update = |change: &str| {
        format!(
            "PRAGMA ignore_check_constraints = ON; DROP TRIGGER key_history_no_update; \
             DROP TRIGGER key_history_no_delete; {change}"
        )
    };
    for (name, change, why_not) in [
        (
            "history-kid.db",
            "UPDATE key_history SET kid = 'k' WHERE n = 2",
            "public key of another",
        ),
        (
            "history-event.db",
            "UPDATE key_history SET event = 'audit_paused' WHERE n = 1",
            "a newer version wrote it",
        ),
        (
            "history-epoch.db",
            "UPDATE key_history SET epoch = -1 WHERE n = 1",
            "epoch",
        ),
        (
            "history-known.db",
            "UPDATE key_history SET first_known = 7 WHERE n = 1",
            "first_known",
        ),
        (
            "history-file.db",
            "UPDATE key_history SET event = 'audit_dropped' WHERE n = 1",
            "a key file has no",
        ),
        (
            "history-tenant.db",
            "UPDATE key_history SET tenant = 'Team A' WHERE tenant = 'platform'",
            "not a tenant name",
        ),
        (
            "history-gap.db",
            "DELETE FROM key_history WHERE tenant = 'platform' AND n = 2",
            "has no row 2",
        ),
        (
            "history-start.db",
            "DELETE FROM key_history WHERE tenant = 'default' AND n = 1",
            "has no row 1",
        ),
    ] {
        let why = try_copy(name, Some(&update(change)), "bad_value");
        assert!(
            why.contains("key_history") && why.contains(why_not),
            "{name}: {why}"
        );
    }
    // The platform is a tenant of the key history alone.
    let why = try_copy(
        "platform-lease.db",
        Some(
            "PRAGMA ignore_check_constraints = ON; \
             UPDATE leases SET tenant = 'platform'",
        ),
        "bad_value",
    );
    assert!(
        why.contains("table leases holds a tenant that is not a tenant name"),
        "{why}"
    );
    let junk = dir.path().join("junk.db");
    std::fs::write(&junk, vec![7u8; 8192]).unwrap();
    refused(
        import_sqlite(
            &junk,
            &target.config,
            &keys(&issuer),
            ImportOptions::default(),
        ),
        "not_attenuo",
    );
    // A file a server holds (its single-writer fence).
    let held = WriterFence::acquire(&clean).unwrap();
    refused(
        import_sqlite(
            &clean,
            &target.config,
            &keys(&issuer),
            ImportOptions::default(),
        ),
        "in_use",
    );
    drop(held);
    assert_eq!(target.rows(), 0);
}

/// A source file of an older schema version, from before the connections of users, the key
/// history, the delegated token keys or the accounts of console operators, is refused with both
/// versions and is not changed: the import never migrates a source. Once a server of this version
/// (here its store) has opened the file, it copies, with what it held.
#[test]
fn a_source_of_the_version_before_is_refused_until_it_is_migrated() {
    let test = "a_source_of_the_version_before_is_refused_until_it_is_migrated";
    for (version, undo, has_accounts) in [
        (
            KEY_HISTORY_SCHEMA - 1,
            attenuo_audit::sqlite::undo_key_history_sql(),
            true,
        ),
        (
            attenuo_audit::SCHEMA_VERSION - 1,
            attenuo_audit::sqlite::undo_user_connections_sql(),
            true,
        ),
        (22, attenuo_audit::sqlite::undo_delegated_keys_sql(), true),
        (
            21,
            attenuo_audit::sqlite::undo_console_accounts_sql(),
            false,
        ),
    ] {
        let Some((config, issuer, dir)) = setup(test) else {
            return;
        };
        let path = populated(dir.path(), &issuer, 30, 0);
        console_rows(&path);
        tamper(&path, &format!("{undo} PRAGMA user_version = {version};"));
        let before = file_digest(&path);
        let target = Target::new(&config);
        let import = || {
            import_sqlite(
                &path,
                &target.config,
                &keys(&issuer),
                ImportOptions::default(),
            )
        };
        let why = refused(import(), "schema_version");
        assert!(
            why.contains(&version.to_string())
                && why.contains(&format!("version {} only", attenuo_audit::SCHEMA_VERSION)),
            "{why}"
        );
        assert_eq!(file_digest(&path), before, "the source is not migrated");
        assert_eq!((target.marker().as_str(), target.rows()), ("none", 0));

        let store = SqliteLeaseStore::open(&path).unwrap();
        assert_eq!(store.schema().migrated_from, Some(version));
        drop(store);
        let report = import().expect("the migrated file copies");
        let copied = |t: &str| {
            let found = report.tables.iter().find(|d| d.table == t);
            found.map(|d| d.rows).expect(t)
        };
        let history_kept = if version < KEY_HISTORY_SCHEMA { 0 } else { 6 };
        assert_eq!(copied("key_history"), history_kept, "{version}");
        let keys_kept = if version < 23 { 0 } else { 3 };
        assert_eq!(copied("delegated_keys"), keys_kept, "{version}");
        assert_eq!(copied("user_connections"), 0);
        for t in ["console_accounts", "console_groups", "console_scim_state"] {
            assert_eq!(copied(t) > 0, has_accounts, "{version} {t}");
        }
        assert_eq!(target.marker(), "done");
    }
}

/// An opened copy of a log is no store to import: it is refused by its own code, and the answer
/// says what the file is.
#[test]
fn an_opened_copy_is_refused_as_what_it_is() {
    let Some((config, issuer, dir)) = setup("an_opened_copy_is_refused_as_what_it_is") else {
        return;
    };
    let target = Target::new(&config);
    let import = import_sqlite(
        &opened_copy(dir.path()),
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    );
    let why = refused(import, "opened_copy");
    assert!(why.contains("is an opened copy of an audit log"), "{why}");
    assert_eq!(target.marker(), "none");
}

/// A NUL byte in a text column, or a record holding U+0000, is refused with its table and
/// key before anything is written (Postgres text cannot hold it).
#[test]
fn a_nul_is_refused_with_its_table_and_key() {
    let Some((config, issuer, dir)) = setup("a_nul_is_refused_with_its_table_and_key") else {
        return;
    };
    let clean = populated(dir.path(), &issuer, 30, 0);
    let target = Target::new(&config);
    let copy = dir.path().join("nul.db");
    std::fs::copy(&clean, &copy).unwrap();
    tamper(
        &copy,
        "UPDATE lease_bindings SET binding = 'a' || char(0) || 'b' WHERE id = 'r0'",
    );
    let why = refused(
        import_sqlite(
            &copy,
            &target.config,
            &keys(&issuer),
            ImportOptions::default(),
        ),
        "bad_value",
    );
    assert!(
        why.contains("lease_bindings") && why.contains("r0"),
        "{why}"
    );
    assert_eq!(target.marker(), "none");

    // A record holding U+0000, in a column (`reason`) or only in the record's text (its
    // `upstream_credential`): SQLite hashed and kept it, Postgres cannot.
    for (column, edit) in [
        (
            "reason",
            (|r| r.reason = "a\u{0}b".into()) as fn(&mut DecisionRecord),
        ),
        ("U+0000", |r| r.upstream_credential = Some("c\u{0}x".into())),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attenuo.db");
        {
            let log = SqliteAudit::open(&path)
                .unwrap()
                .with_checkpointing(issuer.detached_signer(), 10);
            for i in 0..5 {
                log.append(record(i)).unwrap();
            }
            let mut r = record(5);
            edit(&mut r);
            log.append(r).unwrap();
            log.checkpoint_signed(now()).unwrap();
            log.settle_checkpoints().unwrap();
            // The lease store's tables, made by opening it.
            drop(SqliteLeaseStore::open(&path).unwrap());
        }
        let why = refused(
            import_sqlite(
                &path,
                &target.config,
                &keys(&issuer),
                ImportOptions::default(),
            ),
            "bad_value",
        );
        assert!(why.contains("audit row 6") && why.contains(column), "{why}");
        assert_eq!(target.marker(), "none");
        assert_eq!(target.rows(), 0);
    }
}

/// A target that is not empty is refused: a node led it, a lease, a session, an account, a
/// group, a member or a change counter is in it, an entry is in it, an import finished in it; so is one with a table this build does not know.
#[test]
fn a_target_that_is_not_empty_is_refused() {
    let Some((config, issuer, dir)) = setup("a_target_that_is_not_empty_is_refused") else {
        return;
    };
    let path = populated(dir.path(), &issuer, 30, 0);
    let import =
        |t: &Target| import_sqlite(&path, &t.config, &keys(&issuer), ImportOptions::default());

    let led = Target::new(&config);
    lead_for_tests(&led.config).unwrap();
    let why = refused(import(&led), "not_empty");
    assert!(why.contains("a node led it"), "{why}");

    let leased = Target::new(&config);
    leased
        .batch(
            "INSERT INTO leases (id, parent, expires_at) \
             VALUES ('x', NULL, '2030-01-01T00:00:00Z')",
        )
        .unwrap();
    let why = refused(import(&leased), "not_empty");
    assert!(why.contains("leases"), "{why}");

    let signed_in = Target::new(&config);
    signed_in
        .batch(
            "INSERT INTO console_sessions (id_sha256, issuer, subject, display, claims, role, \
             csrf_sha256, auth_time, acr, created_at, last_seen, expires_at) VALUES \
             (decode(repeat('01', 32), 'hex'), 'https://idp.example', 's', 'S', '{}', \
             'viewer', decode(repeat('02', 32), 'hex'), NULL, NULL, 1, 1, 2)",
        )
        .unwrap();
    let why = refused(import(&signed_in), "not_empty");
    assert!(why.contains("console_sessions"), "{why}");

    let keyed = Target::new(&config);
    keyed
        .batch(&crate::common::delegated::insert_sql(&[]))
        .unwrap();
    let why = refused(import(&keyed), "not_empty");
    assert!(why.contains("delegated_keys"), "{why}");

    let known = Target::new(&config);
    known
        .batch(&crate::common::history::insert_sql(true, &[]))
        .unwrap();
    let why = refused(import(&known), "not_empty");
    assert!(why.contains("key_history"), "{why}");

    let connected = Target::new(&config);
    connected
        .batch(&crate::common::connections::insert_sql(&[]))
        .unwrap();
    let why = refused(import(&connected), "not_empty");
    assert!(why.contains("user_connections"), "{why}");

    for (table, insert) in [
        (
            "cluster_in_force_entries",
            // The guard takes a row at the leader's epoch only, and no node ever led here.
            "ALTER TABLE cluster_in_force_entries DISABLE TRIGGER USER; \
             INSERT INTO cluster_in_force_entries VALUES ('tenant:a', 'd', 1, 1); \
             ALTER TABLE cluster_in_force_entries ENABLE TRIGGER USER",
        ),
        (
            "console_accounts",
            "INSERT INTO console_accounts (id, issuer, external_id, user_name, user_name_key, \
             state, created_at, updated_at) VALUES ('a', 'i', 'e', 'n', 'n', 'active', 1, 1)",
        ),
        (
            "console_groups",
            "INSERT INTO console_groups (id, issuer, display_name, display_name_key, \
             created_at, updated_at) VALUES ('g', 'i', 'n', 'n', 1, 1)",
        ),
        (
            "console_group_members",
            "INSERT INTO console_group_members (group_id, account_id) VALUES ('g', 'a')",
        ),
        (
            "console_scim_state",
            "INSERT INTO console_scim_state (id, change_counter) VALUES (1, 3)",
        ),
    ] {
        let with_accounts = Target::new(&config);
        with_accounts.batch(insert).unwrap();
        let why = refused(import(&with_accounts), "not_empty");
        assert!(why.contains(table), "{why}");
    }

    let logged = Target::new(&config);
    {
        let fence = lead_for_tests(&logged.config).unwrap();
        PostgresAudit::open(&logged.config, &fence)
            .unwrap()
            .append(record(0))
            .unwrap();
    }
    let why = refused(import(&logged), "not_empty");
    assert!(why.contains("audit"), "{why}");

    let odd = Target::new(&config);
    odd.batch("CREATE TABLE extra (x TEXT)").unwrap();
    refused(import(&odd), "unknown_schema");

    let mut bare = config.clone();
    bare.schema = fresh("pgbare");
    refused(
        import_sqlite(&path, &bare, &keys(&issuer), ImportOptions::default()),
        "schema_version",
    );
    for t in [&led, &leased, &signed_in, &keyed, &connected, &logged, &odd] {
        assert_ne!(t.marker(), "pending");
    }
}

/// An import stopped at each step, by an error there or by its connection killed, leaves the
/// target with the marker `pending` and nothing else, every trigger on; no server opens it
/// and no node takes it over; a run again finishes it.
#[test]
fn an_interrupted_import_is_marked_and_a_run_again_finishes_it() {
    const TEST: &str = "an_interrupted_import_is_marked_and_a_run_again_finishes_it";
    let Some((config, issuer, dir)) = setup(TEST) else {
        return;
    };
    let path = populated(dir.path(), &issuer, 80, 40);
    // A handle on another schema, to kill the import's connection from the hook.
    let killer = Arc::new(Mutex::new(Target::new(&config)));
    let steps: Vec<(StepMatch, bool)> = vec![
        (|s| s == ImportStep::Marked, false),
        (|s| s == ImportStep::BudgetKeys, false),
        (|s| matches!(s, ImportStep::AuditBatch(n) if n >= 10), false),
        (|s| matches!(s, ImportStep::AuditBatch(n) if n >= 10), true),
        (|s| s == ImportStep::Checkpoints, false),
        (|s| s == ImportStep::AnchorTriggerOff, false),
        (|s| s == ImportStep::AnchorTriggerOff, true),
        (|s| s == ImportStep::LeaseTables, true),
        (|s| s == ImportStep::Verified, false),
    ];
    for (n, (at, kill)) in steps.into_iter().enumerate() {
        let target = Target::new(&config);
        let k = Arc::clone(&killer);
        let options = ImportOptions::default()
            .batch_rows(5)
            .on_step(move |step, pid| {
                if !at(step) {
                    return Ok(());
                }
                if kill {
                    k.lock()
                        .unwrap()
                        .batch(&format!("SELECT pg_terminate_backend({pid})"))
                        .map_err(|e| e.to_string())?;
                    return Ok(());
                }
                Err(format!("stopped at {step:?}"))
            });
        let err = import_sqlite(&path, &target.config, &keys(&issuer), options)
            .expect_err("the import was stopped");
        assert!(
            matches!(err, ImportError::Unfinished(_)),
            "case {n}: {err:?}"
        );
        assert_eq!(target.marker(), "pending", "case {n}");
        assert_eq!(target.rows(), 0, "case {n}");
        target.assert_anchor_rule_holds();
        // No server opens it, no node takes it over.
        let err = PostgresLeaseStore::open(&target.config, &Fence::new()).unwrap_err();
        assert!(
            err.to_string().contains("did not finish"),
            "case {n}: {err}"
        );
        for err in [
            PostgresAudit::open(&target.config, &Fence::new()).map(drop),
            ClusterStore::open(&target.config, &Fence::new(), "node-b").map(drop),
        ] {
            let err = err.unwrap_err();
            assert!(
                err.to_string().contains("did not finish"),
                "case {n}: {err}"
            );
        }
        // A run again starts over and finishes.
        let report = import_sqlite(
            &path,
            &target.config,
            &keys(&issuer),
            ImportOptions::default(),
        )
        .unwrap_or_else(|e| panic!("case {n}: the run again: {e}"));
        assert!(report.verify.ok);
        assert_eq!(target.marker(), "done");
        target.assert_anchor_rule_holds();
        let fence = lead_for_tests(&target.config).unwrap();
        assert!(
            PostgresAudit::open(&target.config, &fence)
                .unwrap()
                .verify_chain_signed(&keys(&issuer))
                .unwrap()
                .ok
        );
    }
}

/// What the copy's check catches, each from a step's hook: a row another connection commits
/// into a table the copy filled (the copy runs at read committed, so its read-back sees it)
/// is `copy_differs`; a write to the SQLite file during the copy is `source_changed`. Either
/// way nothing of the copy is kept and the schema keeps the marker `pending`.
#[test]
fn a_copy_that_differs_or_a_source_that_changed_is_not_kept() {
    const TEST: &str = "a_copy_that_differs_or_a_source_that_changed_is_not_kept";
    let Some((config, issuer, dir)) = setup(TEST) else {
        return;
    };
    let path = populated(dir.path(), &issuer, 40, 0);

    let target = Arc::new(Target::new(&config));
    let t = Arc::clone(&target);
    let options = ImportOptions::default().on_step(move |step, _| {
        if step == ImportStep::LeaseTables {
            t.batch("INSERT INTO hop_limits (lease, limits) VALUES ('planted', '[]')")
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    });
    let err = import_sqlite(&path, &target.config, &keys(&issuer), options).unwrap_err();
    assert!(matches!(err, ImportError::Unfinished(_)), "{err:?}");
    assert_eq!(err.code(), Some("copy_differs"), "{err}");
    assert!(err.to_string().contains("hop_limits"), "{err}");
    assert_eq!(target.marker(), "pending");
    assert_eq!(target.rows(), 0);

    let target = Target::new(&config);
    let file = path.clone();
    let options = ImportOptions::default().on_step(move |step, _| {
        if step == ImportStep::LeaseTables {
            let c = rusqlite::Connection::open(&file).map_err(|e| e.to_string())?;
            c.execute_batch("UPDATE lease_bindings SET binding = 'changed' WHERE id = 'r0'")
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    });
    let err = import_sqlite(&path, &target.config, &keys(&issuer), options).unwrap_err();
    assert!(matches!(err, ImportError::Unfinished(_)), "{err:?}");
    assert_eq!(err.code(), Some("source_changed"), "{err}");
    assert_eq!(target.marker(), "pending");
    assert_eq!(target.rows(), 0);
}

/// Two imports into one schema at once: the second waits for the first's `migrate` lock
/// (held from the copy's check to its commit), then finds the schema holds an import and is
/// refused, writing nothing. The first one's copy is whole.
#[test]
fn a_second_import_at_the_same_time_waits_and_is_refused() {
    const TEST: &str = "a_second_import_at_the_same_time_waits_and_is_refused";
    let Some((config, issuer, dir)) = setup(TEST) else {
        return;
    };
    let path = populated(dir.path(), &issuer, 40, 0);
    // A copy of the file: the first import holds the file's own lock (`in_use`).
    let other = dir.path().join("other.db");
    std::fs::copy(&path, &other).unwrap();
    let target = Arc::new(Target::new(&config));
    type Second = std::thread::JoinHandle<Result<ImportReport, ImportError>>;
    let second: Arc<Mutex<Option<Second>>> = Arc::default();
    let (t, s2, p2, ks) = (target.clone(), second.clone(), other, keys(&issuer));
    let options = ImportOptions::default().on_step(move |step, _| {
        if step == ImportStep::BudgetKeys {
            let (c, p, k) = (t.config.clone(), p2.clone(), ks.clone());
            *s2.lock().unwrap() = Some(std::thread::spawn(move || {
                import_sqlite(&p, &c, &k, ImportOptions::default())
            }));
            // The second import waits on the advisory lock this copy holds.
            let end = Instant::now() + std::time::Duration::from_secs(30);
            while t.int(
                "SELECT count(*) FROM pg_catalog.pg_locks \
                 WHERE locktype = 'advisory' AND NOT granted",
            ) == 0
            {
                if Instant::now() > end {
                    return Err("the second import did not wait".into());
                }
                std::thread::yield_now();
            }
        }
        Ok(())
    });
    import_sqlite(&path, &target.config, &keys(&issuer), options).expect("the first import");
    let handle = second
        .lock()
        .unwrap()
        .take()
        .expect("the second import ran");
    let why = refused(handle.join().unwrap(), "not_empty");
    assert!(why.contains("an import finished"), "{why}");
    assert_eq!(target.marker(), "done");
    assert!(target.rows() > 0);
}

/// A node that tries to take the lease while the copy runs does not get it: the copy holds
/// rows the takeover writes, and the takeover gives up at its timeout. After the copy a node
/// opened before it still refuses to lead (the budget keys changed).
#[test]
fn a_takeover_during_the_copy_does_not_get_the_lease() {
    const TEST: &str = "a_takeover_during_the_copy_does_not_get_the_lease";
    let Some((config, issuer, dir)) = setup(TEST) else {
        return;
    };
    let path = populated(dir.path(), &issuer, 40, 0);
    let target = Target::new(&config);
    let mut lease_config = target.config.clone();
    lease_config.lock_timeout = std::time::Duration::from_millis(200);
    let lease = Arc::new(Mutex::new(
        LeaderLease::new(&lease_config, LeaderConfig::new("standby")).unwrap(),
    ));
    let fence = lease.lock().unwrap().fence();
    let node = lease.lock().unwrap().node_id().to_owned();
    let cluster = ClusterStore::open(&target.config, &fence, &node).unwrap();
    let during: Arc<Mutex<Option<String>>> = Arc::default();
    let (l, d) = (lease.clone(), during.clone());
    let options = ImportOptions::default().on_step(move |step, _| {
        if step == ImportStep::LeaseTables {
            let got = l.lock().unwrap().try_take_over();
            *d.lock().unwrap() = Some(format!("{got:?}"));
        }
        Ok(())
    });
    import_sqlite(&path, &target.config, &keys(&issuer), options).expect("the import");
    let during = during.lock().unwrap().clone().expect("the hook ran");
    assert!(
        during.starts_with("Err"),
        "a takeover during the copy: {during}"
    );
    assert_eq!(target.marker(), "done");
    assert_eq!(target.int("SELECT epoch FROM cluster_epoch"), 0);
    // After it the lease is free, but this node's keys are not the imported ones.
    let LeaderRole::Leader { epoch } = lease.lock().unwrap().try_take_over().unwrap() else {
        panic!("the lease is free");
    };
    fence.pin_for_tests(epoch);
    let err = cluster.check_versions().unwrap_err();
    assert!(err.to_string().contains("budget"), "{err}");
}

/// A node that opened its stores before an import marked the schema (a standby waiting on
/// the empty schema) does not take it over while the import is unfinished: the takeover's
/// version check refuses it.
#[test]
fn a_waiting_node_does_not_take_over_an_unfinished_import() {
    const TEST: &str = "a_waiting_node_does_not_take_over_an_unfinished_import";
    let Some((config, _issuer, _dir)) = setup(TEST) else {
        return;
    };
    let target = Target::new(&config);
    let mut lease = LeaderLease::new(&target.config, LeaderConfig::new("standby")).unwrap();
    let fence = lease.fence();
    let cluster = ClusterStore::open(&target.config, &fence, lease.node_id()).unwrap();
    target
        .batch(&format!(
            "INSERT INTO audit_meta (key, value) \
             VALUES ('{IMPORT_MARKER_KEY}', '{{\"state\":\"pending\"}}')"
        ))
        .unwrap();
    let LeaderRole::Leader { epoch } = lease.try_take_over().unwrap() else {
        panic!("the lease is free");
    };
    fence.pin_for_tests(epoch);
    let err = cluster.check_versions().unwrap_err();
    assert!(err.to_string().contains("did not finish"), "{err}");
}

/// A node that opened its stores before an import replaced the budget keys does not lead with
/// the old ones (finding D1): the takeover's version check reads `budget_meta` again and
/// refuses, so caps, run limits and windows do not start again at 0 under keys nobody else
/// uses. A node opened afterwards passes.
#[test]
fn a_node_opened_before_the_budget_keys_changed_does_not_lead() {
    const TEST: &str = "a_node_opened_before_the_budget_keys_changed_does_not_lead";
    let Some((config, _issuer, _dir)) = setup(TEST) else {
        return;
    };
    let target = Target::new(&config);
    let mut lease = LeaderLease::new(&target.config, LeaderConfig::new("standby")).unwrap();
    let fence = lease.fence();
    let cluster = ClusterStore::open(&target.config, &fence, lease.node_id()).unwrap();
    let LeaderRole::Leader { epoch } = lease.try_take_over().unwrap() else {
        panic!("the lease is free");
    };
    fence.pin_for_tests(epoch);
    cluster.check_versions().unwrap();
    // What an import does to the keys: each replaced by the source's.
    target
        .batch("UPDATE budget_meta SET value = md5(value) || md5(value) WHERE key = 'value_key'")
        .unwrap();
    let err = cluster.check_versions().unwrap_err();
    assert!(err.to_string().contains("budget keys"), "{err}");
    let fresh = ClusterStore::open(&target.config, &fence, lease.node_id()).unwrap();
    fresh.check_versions().unwrap();
}

/// The takeover compares `budget_meta` with the keys of the stores that charge with them
/// (the lease store, the audit log's change units), not with the cluster store's own, which a
/// node opens first (finding D1, the window between the opens). Keys replaced after the lease
/// store opened but before the cluster store did are refused; keys replaced after the
/// cluster store opened but before the lease store did are the ones the node charges with.
#[test]
fn the_takeover_compares_the_keys_the_charging_stores_read() {
    const TEST: &str = "the_takeover_compares_the_keys_the_charging_stores_read";
    let Some((config, _issuer, _dir)) = setup(TEST) else {
        return;
    };
    let target = Target::new(&config);
    let mut lease = LeaderLease::new(&target.config, LeaderConfig::new("standby")).unwrap();
    let fence = lease.fence();
    let LeaderRole::Leader { epoch } = lease.try_take_over().unwrap() else {
        panic!("the lease is free");
    };
    fence.pin_for_tests(epoch);
    let replace = || {
        target
            .batch(
                "UPDATE budget_meta SET value = md5(value) || md5(value) WHERE key = 'value_key'",
            )
            .unwrap();
    };
    // The lease store read the old keys, the cluster store the new ones.
    let leases = PostgresLeaseStore::open(&target.config, &fence).unwrap();
    replace();
    let cluster = ClusterStore::open(&target.config, &fence, lease.node_id())
        .unwrap()
        .with_lease_store(&leases);
    let err = cluster.check_versions().unwrap_err();
    assert!(err.to_string().contains("budget keys"), "{err}");
    // The audit log's units charge too: its keys count as well.
    let audit = std::sync::Arc::new(PostgresAudit::open(&target.config, &fence).unwrap());
    let fresh_leases = PostgresLeaseStore::open(&target.config, &fence).unwrap();
    let cluster = ClusterStore::open(&target.config, &fence, lease.node_id())
        .unwrap()
        .with_lease_store(&fresh_leases)
        .with_records(std::sync::Arc::clone(&audit));
    cluster.check_versions().unwrap();
    // The cluster store read the old keys, the lease store and the log the new ones: the
    // node charges with the keys in force, and leads.
    let early = ClusterStore::open(&target.config, &fence, lease.node_id()).unwrap();
    replace();
    let leases = PostgresLeaseStore::open(&target.config, &fence).unwrap();
    let audit = std::sync::Arc::new(PostgresAudit::open(&target.config, &fence).unwrap());
    let early = early.with_lease_store(&leases).with_records(audit);
    early.check_versions().unwrap();
    // A log opened before the change is refused, though the lease store is current.
    let stale_log = std::sync::Arc::new(PostgresAudit::open(&target.config, &fence).unwrap());
    replace();
    let leases = PostgresLeaseStore::open(&target.config, &fence).unwrap();
    let cluster = ClusterStore::open(&target.config, &fence, lease.node_id())
        .unwrap()
        .with_lease_store(&leases)
        .with_records(stale_log);
    let err = cluster.check_versions().unwrap_err();
    assert!(err.to_string().contains("budget keys"), "{err}");
}

/// Which step a case stops at.
type StepMatch = fn(ImportStep) -> bool;

/// A login that is not a member of the schema's owner (the runtime login) is refused before
/// the marker is written.
#[test]
fn the_runtime_login_cannot_import() {
    const TEST: &str = "the_runtime_login_cannot_import";
    let Some((config, issuer, dir)) = setup(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let path = populated(dir.path(), &issuer, 20, 0);
    let target = Target::new(&config);
    let login = fresh("rt");
    let secret = fresh("pw");
    target
        .batch(&format!(
            "CREATE ROLE {login} LOGIN PASSWORD '{secret}' IN ROLE attenuo_runtime"
        ))
        .unwrap();
    let file = dir.path().join("pw");
    crate::write_secret(&file, &format!("{secret}\n"));
    let mut runtime = target.config.clone();
    runtime.url = runtime_url(&config.url, &login);
    runtime.password = PasswordSource::File(file);
    let r = import_sqlite(&path, &runtime, &keys(&issuer), ImportOptions::default());
    let _ = target.batch(&format!("DROP ROLE {login}"));
    refused(r, "not_owner");
    assert_eq!(target.marker(), "none");
}

/// `url` with its user replaced by `user`.
fn runtime_url(url: &str, user: &str) -> String {
    let (scheme, rest) = url.split_once("://").expect("a URL");
    let rest = rest.split_once('@').map_or(rest, |(_, r)| r);
    format!("{scheme}://{user}@{rest}")
}

/// The version gates: a schema past this build's `compatible_from` or with a
/// `min_reader_version` above its reader version is refused by the import, by a server and
/// by a takeover; `activate-format` raises `min_reader_version` only within this build's
/// reader version, never lowers it.
#[test]
fn the_version_gates() {
    let Some((config, issuer, dir)) = setup("the_version_gates") else {
        return;
    };
    let path = populated(dir.path(), &issuer, 20, 0);
    let target = Target::new(&config);
    let import = || {
        import_sqlite(
            &path,
            &target.config,
            &keys(&issuer),
            ImportOptions::default(),
        )
    };

    // activate-format: 0 and above this build's reader version are refused, the version the
    // schema has changes nothing. (The version tenancy needs is the enable command's: a schema
    // without its marker is refused it, `the_format_tenancy_needs_is_activated_by_the_command_alone`.)
    for bad in [0, READER_VERSION + 1] {
        let err = PostgresLeaseStore::activate_format(&target.config, bad).unwrap_err();
        assert!(err.to_string().contains("activates a format"), "{err}");
    }
    let first = attenuo_core::RECORD_FORMAT_FIRST;
    let same = PostgresLeaseStore::activate_format(&target.config, first).unwrap();
    assert_eq!((same.before, same.after), (first, first));
    // Not on a schema whose import did not finish.
    target
        .batch(&format!(
            "INSERT INTO audit_meta (key, value) \
             VALUES ('{IMPORT_MARKER_KEY}', '{{\"state\":\"pending\"}}')"
        ))
        .unwrap();
    let err = PostgresLeaseStore::activate_format(&target.config, first).unwrap_err();
    assert!(err.to_string().contains("did not finish"), "{err}");
    target
        .batch(&format!(
            "UPDATE audit_meta SET value = '{{\"state\":\"done\"}}' \
             WHERE key = '{IMPORT_MARKER_KEY}'"
        ))
        .unwrap();

    // A later schema step this build cannot run on.
    target
        .batch(&format!(
            "INSERT INTO schema_migrations (version, compatible_from, description) \
             VALUES ({v}, {v}, 'a later step')",
            v = POSTGRES_SCHEMA_VERSION + 1
        ))
        .unwrap();
    refused(import(), "schema_version");
    assert!(matches!(
        PostgresLeaseStore::open(&target.config, &Fence::new()),
        Err(attenuo_audit::AuditError::SchemaTooNew { .. })
    ));
    assert!(matches!(
        PostgresLeaseStore::activate_format(&target.config, first),
        Err(attenuo_audit::AuditError::SchemaTooNew { .. })
    ));
    target
        .batch(&format!(
            "DELETE FROM schema_migrations WHERE version > {POSTGRES_SCHEMA_VERSION}"
        ))
        .unwrap();

    // A record format above this build's reader version (as a newer build activates it).
    // A node leads and has its cluster store open before the version is raised (once it is
    // raised, a take-over and the open of that store are refused).
    let fence = lead_for_tests(&target.config).unwrap();
    let node = ClusterStore::open(&target.config, &fence, "node-b").unwrap();
    node.check_versions().unwrap();
    target
        .batch(&format!(
            "UPDATE audit_meta SET value = '{}' WHERE key = 'min_reader_version'",
            READER_VERSION + 1
        ))
        .unwrap();
    let err = import().unwrap_err();
    assert!(err.to_string().contains("min_reader_version"), "{err}");
    let err = PostgresAudit::open(&target.config, &Fence::new()).unwrap_err();
    assert!(err.to_string().contains("min_reader_version"), "{err}");
    let err = PostgresLeaseStore::open(&target.config, &Fence::new())
        .map(|_| ())
        .unwrap_err();
    assert!(err.to_string().contains("min_reader_version"), "{err}");
    let err = PostgresLeaseStore::activate_format(&target.config, READER_VERSION).unwrap_err();
    assert!(err.to_string().contains("min_reader_version"), "{err}");
    assert_eq!(target.marker(), "done", "the import did not touch it");
    // That node checks again before it writes anything, and is refused.
    let err = node.check_versions().unwrap_err();
    assert!(err.to_string().contains("min_reader_version"), "{err}");
}

/// A source whose `min_reader_version` is 2 and that holds a record of format 2, imported by
/// this build, which reads format 2: the target's value is raised before any audit
/// row is copied, so the record format gate of the target's `audit` takes the record, and the
/// copy ends with the target at 2 and the record as it was. A build that reads format 1
/// refuses the same file.
#[test]
fn a_source_at_reader_version_2_is_copied_with_its_records() {
    let Some((config, issuer, dir)) =
        setup("a_source_at_reader_version_2_is_copied_with_its_records")
    else {
        return;
    };
    let path = populated(dir.path(), &issuer, 30, 0);
    tamper(
        &path,
        "UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'",
    );
    let mut r = record(91);
    r.access = Some(attenuo_core::AccessInfo {
        tenant: "acme".into(),
        reason: "support case".into(),
        expires_at: now(),
        tenant_record_id: uuid::Uuid::from_u128(1),
        platform_record_id: uuid::Uuid::from_u128(2),
    });
    let seq = {
        let log = SqliteAudit::open(&path).unwrap();
        log.append(r.clone()).unwrap().seq
    };
    let target = Target::new(&config);
    refused(
        import_sqlite(
            &path,
            &target.config,
            &keys(&issuer),
            ImportOptions::default().reading_for_tests(attenuo_core::RECORD_FORMAT_FIRST),
        ),
        "unknown_schema",
    );
    assert_eq!(target.marker(), "none");
    import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(target.marker(), "done");
    assert_eq!(
        target.text("SELECT value FROM audit_meta WHERE key = 'min_reader_version'"),
        "2"
    );
    let json = target.text(&format!("SELECT record_json FROM audit WHERE seq = {seq}"));
    let copied: attenuo_core::DecisionRecord = serde_json::from_str(&json).unwrap();
    assert_eq!(copied, r);
}

/// Tens of thousands of audit rows copy within a bound, a batch at a time; the time and the
/// rows are printed for the record.
#[test]
fn a_large_store_copies_in_bounded_time() {
    let Some((config, issuer, dir)) = setup("a_large_store_copies_in_bounded_time") else {
        return;
    };
    let entries = 40_000;
    let built = Instant::now();
    let path = populated(dir.path(), &issuer, entries, 0);
    let built = built.elapsed();
    let target = Target::new(&config);
    let started = Instant::now();
    let report = import_sqlite(
        &path,
        &target.config,
        &keys(&issuer),
        ImportOptions::default(),
    )
    .expect("import");
    let took = started.elapsed();
    let rss = peak_rss_kib();
    eprintln!(
        "large store: {} entries, {} bytes on disk, {} bytes copied; built in {built:?}; \
         import (verify, copy, check) in {took:?}, copy and check {} ms; peak RSS {rss:?} KiB",
        report.verify.entries, report.source_bytes, report.bytes_copied, report.copy_millis
    );
    assert_eq!(report.verify.entries, (entries + AFTER) as u64);
    assert!(
        took < std::time::Duration::from_secs(300),
        "the import of {entries} entries took {took:?}"
    );
}

/// The process's peak resident set (`VmHWM`), on Linux.
fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
}

/// The lease reads the round trip compares.
trait ServerReads: LeaseRegistry {}
impl<T: LeaseRegistry> ServerReads for T {}

/// The copy's `COMMIT` whose answer is not clear (plan PR 10): the answer lost after the
/// commit, or the commit back with the not-replicated warning (a synchronous standby did not
/// confirm it). The copy is in the target then, and the import must not say it holds only the
/// `pending` marker (which would send the operator to run it again, into a target now
/// refused as not empty, or to start a server believing nothing was copied): it says the
/// commit was not confirmed and that the copy is there. A connection lost before the
/// `COMMIT` was sent leaves only the marker, and says so, as before.
#[test]
fn an_import_whose_commit_is_not_confirmed_says_what_the_target_holds() {
    use attenuo_audit::postgres::CommitFault;
    const TEST: &str = "an_import_whose_commit_is_not_confirmed_says_what_the_target_holds";
    let Some((config, issuer, dir)) = setup(TEST) else {
        return;
    };
    let path = populated(dir.path(), &issuer, 40, 0);
    for fault in [CommitFault::ErrorAfterCommit, CommitFault::NotReplicated] {
        let target = Target::new(&config);
        let options = ImportOptions::default().fail_commit(fault);
        let err = import_sqlite(&path, &target.config, &keys(&issuer), options).unwrap_err();
        assert!(
            matches!(
                err,
                ImportError::NotConfirmed {
                    committed: Some(true),
                    ..
                }
            ),
            "{fault:?}: {err:?}"
        );
        assert!(err.to_string().contains("committed"), "{err}");
        assert_eq!(target.marker(), "done", "{fault:?}");
        assert!(target.rows() > 0, "{fault:?}");
    }
    let target = Target::new(&config);
    let options = ImportOptions::default().fail_commit(CommitFault::LostBeforeCommit);
    let err = import_sqlite(&path, &target.config, &keys(&issuer), options).unwrap_err();
    assert!(matches!(err, ImportError::Unfinished(_)), "{err:?}");
    assert_eq!(target.marker(), "pending");
    assert_eq!(target.rows(), 0);
}

/// A copy's `COMMIT` that did not answer in time may still run on the server (one that waits
/// for a synchronous standby that is down): its marker reads `pending` to other sessions until
/// it ends, and it may still commit. The import says the outcome is open (exit 4), not that the
/// target holds only the marker (exit 3, "run it again"), which a later commit would make wrong.
#[test]
fn an_import_whose_commit_is_still_open_is_not_reported_unfinished() {
    const TEST: &str = "an_import_whose_commit_is_still_open_is_not_reported_unfinished";
    let Some((config, issuer, dir)) = setup(TEST) else {
        return;
    };
    let path = populated(dir.path(), &issuer, 10, 0);
    let target = Target::new(&config);
    let options = ImportOptions::default().hold_commit();
    let err = import_sqlite(&path, &target.config, &keys(&issuer), options).unwrap_err();
    assert!(
        matches!(
            err,
            ImportError::NotConfirmed {
                committed: None,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("may still commit"), "{err}");
    // The held transaction ended with the import's connection: nothing was copied.
    assert_eq!(target.marker(), "pending");
    assert_eq!(target.rows(), 0);
}
