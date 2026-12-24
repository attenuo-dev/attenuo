//! `attenuo store enable-encryption` on a Postgres schema ([`PostgresEncryptionStep`]): its
//! checks, its two writes, and who is kept out while it runs. The key ring between the two
//! writes is `attenuo-server`'s; here its rows are made by hand (`common/enabling.rs`).

use std::sync::Arc;

use attenuo_audit::postgres::{migrate_lock_id_for_tests, PostgresEncryptionStep};
use attenuo_audit::value_seal::testing::{TestSealer, TestSealing};
use attenuo_audit::{
    enable_encryption_record, AuditSink as _, EnableCommandError, EncryptionState, KeyRowPurpose,
    KeyRowsIn as _, LeaderConfig, LeaderLease, LeaderRole, PostgresAudit, PostgresLeaseStore,
    RunLimits as _,
};
use attenuo_core::{Charge, DecisionRecord, LeaseId, LimitKind};

use crate::audit::{pending_sql, roles_ready};
use crate::common::enabling::{key_row, HMAC_KEYS};
use crate::common::{dt, record, t0};
use crate::enable::{refused, Stopped};
use crate::{base, Schema};

fn step_record() -> DecisionRecord {
    let id = uuid::Uuid::new_v4();
    enable_encryption_record("ops", "file", "kek", id, t0()).unwrap()
}

/// The key rows as the ring makes them, through a handle on the step's own lease.
fn key_rows(db: &Stopped, step: &PostgresEncryptionStep) {
    attenuo_audit::read_as_sealed_build_for_tests(&db.config.schema);
    let rows = PostgresLeaseStore::open_for_key_rows(&db.config, &step.fence().unwrap()).unwrap();
    for (id, purpose) in [
        ("ix-1", KeyRowPurpose::Index),
        ("dek-1", KeyRowPurpose::Dek),
    ] {
        assert!(rows.insert_key_row(&dt(), &key_row(id, purpose)).unwrap());
    }
}

/// Every row the step may write, as text.
fn all(db: &Stopped) -> String {
    let count = |t: &str| db.text(&format!("SELECT count(*)::text FROM {t}")).unwrap();
    [
        db.state(),
        clear_keys(db).join(","),
        count("audit_pending"),
        count("encryption_keys"),
        db.text("SELECT epoch::text FROM cluster_epoch").unwrap(),
    ]
    .join("|")
}

fn clear_keys(db: &Stopped) -> Vec<String> {
    HMAC_KEYS
        .iter()
        .map(|k| {
            db.text(&format!("SELECT value FROM budget_meta WHERE key = '{k}'"))
                .unwrap()
        })
        .collect()
}

/// A pending row, as a node that stopped before it drained it left it.
fn pending(db: &Stopped, r: &DecisionRecord) {
    raw(db, &pending_sql(r, false));
}

/// Run `text` in the schema with no trigger and no rule in its way.
fn raw(db: &Stopped, text: &str) {
    db.dropper
        .execute_batch(&format!(
            "SET search_path TO {}; SET attenuo.tenant = 'default'; \
             SET session_replication_role = replica; {text}; \
             RESET session_replication_role; RESET attenuo.tenant; RESET search_path",
            db.config.schema
        ))
        .unwrap();
}

/// Whether a node takes the lease now.
fn a_node_leads(db: &Stopped) -> bool {
    let mut lease = LeaderLease::new(&db.config, LeaderConfig::new("n2")).unwrap();
    let leads = matches!(lease.try_take_over().unwrap(), LeaderRole::Leader { .. });
    lease.step_down().unwrap();
    leads
}

#[test]
fn enable_encryption_step_writes_its_record_and_then_its_sealed_keys_once() {
    let test = "enable_encryption_step_writes_its_record_and_then_its_sealed_keys_once";
    let Some(base) = base(test) else { return };
    let db = Stopped::new(&base, 3);
    pending(&db, &record(3));
    let (before, clear) = (all(&db), clear_keys(&db));
    let sealing = Arc::new(TestSealing::default());
    let sealer = sealing.sealer("default");

    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    assert_eq!(step.state(), Some(EncryptionState::NotEnabled));
    step.passed().unwrap();
    let codes: Vec<_> = step.checks().iter().map(|c| c.code).collect();
    assert_eq!(
        codes,
        [
            "schema_not_current",
            "import_pending",
            "tenancy",
            "console_accounts",
            "run_limit_keys",
            "pending_records",
            "prune_unfinished",
            "chain_broken"
        ]
    );
    drop(step);
    assert_eq!(all(&db), before, "the checks write nothing");

    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    // The keys do not go before the record, nor before the key rows.
    assert!(step.seal_hmac_keys(&sealer).is_err());
    assert!(step.record(record(1)).is_err());
    assert!(step.record(step_record()).unwrap());
    assert!(step.seal_hmac_keys(&sealer).is_err());
    assert!(!step.record(step_record()).unwrap());
    assert_eq!(clear_keys(&db), clear);
    // The pending record went before the step's.
    let tools = "SELECT string_agg(seq || ':' || tool, ',' ORDER BY seq) FROM audit WHERE seq > 3";
    let log = db.text(tools).unwrap();
    assert!(
        log.starts_with("4:") && log.ends_with(",5:encryption.enable"),
        "{log}"
    );
    assert_eq!(
        db.text("SELECT count(*)::text FROM audit_pending").unwrap(),
        "0"
    );
    drop(step);

    // A run after one that stopped goes on from what is stored.
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    assert_eq!(step.state(), Some(EncryptionState::Unfinished));
    assert!(!step.record(step_record()).unwrap());
    key_rows(&db, &step);
    assert!(step.seal_hmac_keys(&sealer).unwrap());
    assert!(!step.seal_hmac_keys(&sealer).unwrap());
    drop(step);
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    assert_eq!(step.state(), Some(EncryptionState::Enabled));
    drop(step);
    let gate = "SELECT value FROM audit_meta WHERE key = 'min_reader_version'";
    assert_eq!(db.text(gate).as_deref(), Some("3"));

    // The keys are the ones from before: a store given the sealing counts on.
    let fence = attenuo_audit::postgres::lead_for_tests(&db.config).unwrap();
    let store = PostgresLeaseStore::open_sealed(&db.config, &fence, sealing).unwrap();
    let probe = Charge::probe(LeaseId::new("run"), 0, LimitKind::Calls, None, 1);
    assert_eq!(store.budget_used(&[probe]).unwrap(), [0]);
    let log = PostgresAudit::open(&db.config, &fence).unwrap();
    assert!(log.verify_chain().unwrap().ok);
}

/// The version is raised and never lowered.
#[test]
fn enable_encryption_step_never_lowers_the_reader_version() {
    let Some(base) = base("enable_encryption_step_never_lowers_the_reader_version") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    raw(
        &db,
        "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'",
    );
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    assert_eq!(step.state(), Some(EncryptionState::NotEnabled));
    assert!(step.record(step_record()).unwrap());
}

#[test]
fn enable_encryption_step_lists_a_check_that_refuses_and_writes_nothing() {
    let test = "enable_encryption_step_lists_a_check_that_refuses_and_writes_nothing";
    let Some(base) = base(test) else { return };
    let anchor = |state: &str| {
        format!(
            "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
             previous_through_seq, archive_sha256, at, kid, signature, state, shipped_at) \
             SELECT 1, a.entry_hash, 3, b.entry_hash, NULL, NULL, '2026-01-01T00:00:00Z', 'k', \
             's', '{state}', NULL FROM audit a, audit b WHERE a.seq = 1 AND b.seq = 3"
        )
    };
    let twice = "INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
                 SELECT record_id, record_json, false, 'now' FROM audit WHERE seq = 2";
    let mut other = pending_sql(&record(7), false);
    other.push_str("; UPDATE audit_pending SET record_id = 'another'");
    for (want, sql) in [
        ("import_pending", "INSERT INTO audit_meta (key, value) VALUES ('import_from_sqlite', 'pending')".to_owned()),
        ("tenancy", "INSERT INTO audit_meta (key, value) VALUES ('tenancy', 'x')".to_owned()),
        ("tenancy", "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq) VALUES ('acme', 2, 1)".to_owned()),
        ("console_accounts", "INSERT INTO console_group_members (group_id, account_id) VALUES ('g', 'a')".to_owned()),
        ("pending_records", "INSERT INTO audit_pending (record_id, record_json, slack, created_at) VALUES ('x', '{}', false, 'now')".to_owned()),
        ("pending_records", twice.to_owned()),
        ("pending_records", other),
        ("prune_unfinished", format!("{}; DELETE FROM audit WHERE seq = 1", anchor("deleting"))),
        ("run_limit_keys", "UPDATE budget_meta SET value = 'x' WHERE key = 'user_key'".to_owned()),
        ("chain_broken", "UPDATE audit SET prev_hash = entry_hash WHERE seq = 2".to_owned()),
        ("chain_broken", "DELETE FROM audit WHERE seq = 3".to_owned()),
        ("schema_not_current", "DELETE FROM schema_migrations WHERE version > 20".to_owned()),
    ] {
        let db = Stopped::new(&base, 3);
        raw(&db, &sql);
        let before = all(&db);
        let step = PostgresEncryptionStep::begin(&db.config).unwrap();
        let refusals = step.checks().iter().filter(|c| c.refused.is_some());
        assert_eq!(refusals.map(|c| c.code).collect::<Vec<_>>(), [want], "{sql}");
        assert_eq!(refused(step.passed().unwrap_err()), want);
        assert_eq!(refused(step.record(step_record()).unwrap_err()), want);
        assert_eq!(refused(step.fence().unwrap_err()), want);
        let sealed = step.seal_hmac_keys(&TestSealer::new("default"));
        assert_eq!(refused(sealed.unwrap_err()), want);
        drop(step);
        assert_eq!(all(&db), before, "{sql}");
    }
}

/// A pending record of a store whose step began, and one written after the checks: neither is
/// left out of the log silently.
#[test]
fn enable_encryption_step_leaves_no_pending_record() {
    let Some(base) = base("enable_encryption_step_leaves_no_pending_record") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    pending(&db, &record(3));
    assert!(step.record(step_record()).unwrap());
    assert_eq!(db.text("SELECT max(seq)::text FROM audit").unwrap(), "3");
    drop(step);
    pending(&db, &record(4));
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    assert_eq!(refused(step.passed().unwrap_err()), "pending_records");
    drop(step);

    let db = Stopped::new(&base, 1);
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    raw(&db, "INSERT INTO audit_pending (record_id, record_json, slack, created_at) VALUES ('x', '{}', false, 'now')");
    let e = step.record(step_record()).unwrap_err();
    assert_eq!(refused(e), "pending_records");
    assert_eq!(db.text("SELECT max(seq)::text FROM audit").unwrap(), "1");
}

/// More pending records than one append drains.
#[test]
fn enable_encryption_step_drains_every_pending_record() {
    let Some(base) = base("enable_encryption_step_drains_every_pending_record") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    let rows: Vec<String> = (10..310).map(|i| pending_sql(&record(i), false)).collect();
    raw(&db, &rows.join("; "));
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    step.passed().unwrap();
    assert!(step.record(step_record()).unwrap());
    assert_eq!(db.text("SELECT max(seq)::text FROM audit").unwrap(), "302");
    assert_eq!(
        db.text("SELECT count(*)::text FROM audit_pending").unwrap(),
        "0"
    );
}

#[test]
fn enable_encryption_step_refuses_while_a_node_leads_and_leads_itself() {
    let test = "enable_encryption_step_refuses_while_a_node_leads_and_leads_itself";
    let Some(base) = base(test) else { return };
    let schema = Schema::new(base.clone());
    let e = PostgresEncryptionStep::begin(&schema.config).unwrap_err();
    assert_eq!(refused(e), "in_use");
    drop(schema);

    let db = Stopped::new(&base, 2);
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    let e = PostgresEncryptionStep::begin(&db.config).unwrap_err();
    assert_eq!(refused(e), "in_use");
    // The checks alone keep no node out; the first write does, until the step is dropped.
    step.fence().unwrap();
    assert!(!a_node_leads(&db));
    // Longer than the lease: it is renewed.
    std::thread::sleep(std::time::Duration::from_secs(17));
    assert!(!a_node_leads(&db));
    assert!(step.record(step_record()).unwrap());
    drop(step);
    assert!(a_node_leads(&db));
    let id = migrate_lock_id_for_tests(&db.config.schema);
    let free = format!("SELECT pg_try_advisory_xact_lock({id})::text");
    assert_eq!(
        db.dropper.with_raw_tx(|tx| tx.value_text(&free)).unwrap(),
        "true"
    );
}

/// A node that led between the checks and the first write: what was checked is not what is
/// there.
#[test]
fn enable_encryption_step_refuses_a_store_a_node_wrote_after_the_checks() {
    let test = "enable_encryption_step_refuses_a_store_a_node_wrote_after_the_checks";
    let Some(base) = base(test) else { return };
    let db = Stopped::new(&base, 2);
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    assert!(a_node_leads(&db));
    let e = step.record(step_record()).unwrap_err();
    assert!(e.to_string().contains("after it was checked"), "{e}");
    assert_eq!(refused(e), "in_use");
    // The same node's last commit, found by the log's head when the epoch says nothing.
    drop(step);
    for sql in [
        "UPDATE audit_head SET entry_hash = 'x'",
        "DELETE FROM audit WHERE seq = 1",
        "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
         previous_through_seq, archive_sha256, at, kid, signature, state, shipped_at) VALUES \
         (1, 'x', 2, 'x', NULL, NULL, '2026-01-01T00:00:00Z', 'k', 's', 'deleting', NULL)",
    ] {
        let db = Stopped::new(&base, 2);
        let step = PostgresEncryptionStep::begin(&db.config).unwrap();
        raw(&db, sql);
        let e = step.record(step_record()).unwrap_err();
        assert_eq!(refused(e), "in_use", "{sql}");
        assert_eq!(db.text("SELECT max(seq)::text FROM audit").unwrap(), "2");
    }
}

#[test]
fn enable_encryption_step_needs_the_owners_login() {
    let test = "enable_encryption_step_needs_the_owners_login";
    let Some(base) = base(test) else { return };
    if !roles_ready(test, &base) {
        return;
    }
    let db = Stopped::new(&base, 1);
    let mut runtime = db.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    let e = PostgresEncryptionStep::begin(&runtime).unwrap_err();
    assert_eq!(refused(e), "not_owner");
    PostgresEncryptionStep::begin(&db.config)
        .unwrap()
        .passed()
        .unwrap();
}

/// A key that would not be read back is not sealed. A commit that fails is not confirmed, and
/// the next run finds what is there.
#[test]
fn enable_encryption_step_seals_run_limit_keys_only_and_tells_a_failed_commit() {
    let test = "enable_encryption_step_seals_run_limit_keys_only_and_tells_a_failed_commit";
    let Some(base) = base(test) else { return };
    let db = Stopped::new(&base, 1);
    db.dropper
        .execute_batch(&format!(
            "CREATE FUNCTION {0}.fail_commit() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'the commit fails'; END $$; \
             CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON {0}.audit \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {0}.fail_commit()",
            db.config.schema
        ))
        .unwrap();
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    let e = step.record(step_record()).unwrap_err();
    assert!(matches!(e, EnableCommandError::NotConfirmed(_)), "{e}");
    drop(step);
    db.dropper
        .execute_batch(&format!(
            "DROP TRIGGER fail_commit ON {}.audit",
            db.config.schema
        ))
        .unwrap();
    let step = PostgresEncryptionStep::begin(&db.config).unwrap();
    assert_eq!(step.state(), Some(EncryptionState::NotEnabled));
    assert!(step.record(step_record()).unwrap());
    key_rows(&db, &step);
    raw(
        &db,
        "UPDATE budget_meta SET value = 'abc' WHERE key = 'span_key'",
    );
    let e = step
        .seal_hmac_keys(&TestSealer::new("default"))
        .unwrap_err();
    assert_eq!(refused(e), "run_limit_keys");
}
