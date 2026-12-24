//! `attenuo store enable-tenancy` on a Postgres schema: the checks, the dry run that writes
//! nothing, the marker the owner writes in one transaction with `min_reader_version`, the
//! refusal while a node leads, the runtime role, which the guard keeps from the marker and the
//! command refuses, a commit that fails, and `activate-format`, which leaves the format tenancy
//! needs to this command.

use attenuo_audit::postgres::privileges::check_backend_pid;
use attenuo_audit::postgres::{enable_tenancy, enable_tenancy_between_for_tests};
use attenuo_audit::{
    AuditError, AuditSink as _, AuditTenancy as _, EnableCommand, EnableCommandError, EnableReport,
    Fence, LeaderConfig, LeaderLease, LeaderRole, PostgresAudit, PostgresConfig,
    PostgresLeaseStore, TenancyMarker, TenancyState,
};

use crate::audit::{as_role, roles_ready};
use crate::common::record;
use crate::privileges::{the_pooler, PGBOUNCER_ENV, REQUIRE_PGBOUNCER_ENV};
use crate::{base, drop_schema, fresh, Schema};

fn ask(dry_run: bool) -> EnableCommand {
    EnableCommand {
        operator: "ops".into(),
        dry_run,
        at: crate::t0(),
    }
}

pub(crate) fn refused(e: EnableCommandError) -> &'static str {
    match e {
        EnableCommandError::Refused { code, .. } => code,
        other => panic!("not a refusal: {other}"),
    }
}

/// A migrated schema with `n` records, whose node stepped down: no lease is live.
pub(crate) struct Stopped {
    pub(crate) config: PostgresConfig,
    pub(crate) dropper: PostgresLeaseStore,
}

impl Stopped {
    pub(crate) fn new(base: &PostgresConfig, n: usize) -> Self {
        Self::with(base, n, false)
    }

    /// As [`Stopped::new`], with a record in the tenant `acme`'s chain when `tenant`.
    fn with(base: &PostgresConfig, n: usize, tenant: bool) -> Self {
        let mut config = base.clone();
        config.schema = fresh("pgenable");
        PostgresLeaseStore::migrate(&config).unwrap();
        let dropper = PostgresLeaseStore::open(&config, &Fence::new()).unwrap();
        let mut lease = LeaderLease::new(&config, LeaderConfig::new("n1")).unwrap();
        let LeaderRole::Leader { .. } = lease.try_take_over().unwrap() else {
            panic!("not leading a fresh schema");
        };
        let log = PostgresAudit::open(&config, &lease.fence()).unwrap();
        for i in 0..n {
            log.append(record(i)).unwrap();
        }
        if tenant {
            let acme = attenuo_core::TenantId::parse("acme").unwrap();
            attenuo_audit::AuditChainsIn::chain_append(
                &log,
                &acme,
                record(n),
                attenuo_audit::ChainOptions::default(),
            )
            .unwrap();
        }
        drop(log);
        lease.step_down().unwrap();
        Self { config, dropper }
    }

    pub(crate) fn text(&self, sql: &str) -> Option<String> {
        self.dropper
            .with_raw_tx(|tx| tx.value_text(&format!("SELECT COALESCE(({sql}), '<none>')")))
            .map(|v| (v != "<none>").then_some(v))
            .unwrap()
    }

    /// What the command may change: every `audit_meta` row and the audit table's digest.
    pub(crate) fn state(&self) -> String {
        self.text(
            "SELECT string_agg(key || '=' || value, ',' ORDER BY key) FROM audit_meta \
             WHERE key <> 'dpop_max_iat'",
        )
        .unwrap()
            + &self
                .text("SELECT md5(string_agg(entry_hash, ',' ORDER BY seq)) FROM audit")
                .unwrap_or_default()
    }
}

impl Drop for Stopped {
    fn drop(&mut self) {
        drop_schema(&self.dropper, &self.config);
    }
}

#[test]
fn the_owner_marks_a_stopped_schema_once() {
    let Some(base) = base("the_owner_marks_a_stopped_schema_once") else {
        return;
    };
    let db = Stopped::new(&base, 4);
    let before = db.state();
    assert_eq!(
        enable_tenancy(&db.config, &ask(true)).unwrap(),
        EnableReport::DryRun
    );
    assert_eq!(db.state(), before, "a dry run writes nothing");
    let EnableReport::Marked(marker) = enable_tenancy(&db.config, &ask(false)).unwrap() else {
        panic!("not marked");
    };
    let text = db
        .text("SELECT value FROM audit_meta WHERE key = 'tenancy'")
        .unwrap();
    assert_eq!(TenancyMarker::parse(&text).unwrap(), marker);
    assert_eq!(
        db.text("SELECT value FROM audit_meta WHERE key = 'min_reader_version'")
            .as_deref(),
        Some("2")
    );
    // The shipped reader refuses the schema; a build that reads the tenancy records reads it
    // as pending.
    let fence = attenuo_audit::postgres::lead_for_tests(&db.config).unwrap();
    let Err(shipped) = PostgresAudit::open(&db.config, &fence) else {
        panic!("the shipped reader opened a marked schema");
    };
    assert!(
        shipped.to_string().contains("min_reader_version"),
        "{shipped}"
    );
    attenuo_audit::read_as_tenancy_build_for_tests(&db.config.schema);
    let log = PostgresAudit::open(&db.config, &fence).unwrap();
    let TenancyState::Pending(p) = log.tenancy_state().unwrap() else {
        panic!("not pending");
    };
    assert_eq!(p.marker, marker);
    drop(log);
    // A node leads: refused, even to report.
    let e = enable_tenancy(&db.config, &ask(true)).unwrap_err();
    assert_eq!(refused(e), "in_use");
}

/// The mark takes the default chain's head as the store's reads do (`audit_head`), which the
/// server's first record names. The two reads cannot differ on a schema the command marks:
/// no commit leaves a row above the head, and a row planted there past the guards fails the
/// command's check of the default chain, so nothing is marked.
#[test]
fn a_row_above_the_head_is_never_marked() {
    let Some(base) = base("a_row_above_the_head_is_never_marked") else {
        return;
    };
    let db = Stopped::new(&base, 3);
    let above = format!(
        "SET LOCAL session_replication_role = replica; {}",
        crate::audit::forged_row(
            4,
            "(SELECT entry_hash FROM audit WHERE seq = 3)",
            "above-the-head",
            r#"{"id":"above-the-head"}"#,
            "(SELECT epoch FROM audit WHERE seq = 3)",
        )
    );
    db.dropper.with_raw_tx(|tx| tx.batch(&above)).unwrap();
    assert_eq!(
        db.text(
            "SELECT max(seq)::text || '/' || (SELECT seq FROM audit_head WHERE id = 1) FROM audit"
        )
        .as_deref(),
        Some("4/3")
    );
    let before = db.state();
    let e = enable_tenancy(&db.config, &ask(false)).unwrap_err();
    assert_eq!(refused(e), "chain_broken");
    assert_eq!(db.state(), before, "a refused command writes nothing");
}

/// The record of the digests in force the marker names is the newest there is at the
/// command's commit: a record being written when the command begins is waited for (the
/// command locks `cluster_in_force` against inserts before it takes its snapshot) and named,
/// never one before it.
#[test]
fn the_mark_names_a_record_committed_while_the_command_waits() {
    let Some(base) = base("the_mark_names_a_record_committed_while_the_command_waits") else {
        return;
    };
    let db = Stopped::new(&base, 2);
    let insert = |seq: u32| {
        format!(
            "SET LOCAL session_replication_role = replica; INSERT INTO cluster_in_force \
             (epoch, seq, node_id, digests, kid, signature, recorded_at) VALUES \
             (1, {seq}, 'n1', '{{}}', 'k', 's', now());"
        )
    };
    db.dropper.with_raw_tx(|tx| tx.batch(&insert(1))).unwrap();
    // A second session inserts the next record and holds its transaction open.
    let holder = PostgresLeaseStore::open(&db.config, &Fence::new()).unwrap();
    let (inserted_tx, inserted) = std::sync::mpsc::channel();
    let (commit_tx, commit) = std::sync::mpsc::channel::<()>();
    let second = insert(2);
    let holding = std::thread::spawn(move || {
        holder
            .with_raw_tx(|tx| {
                tx.batch(&second)?;
                inserted_tx.send(()).unwrap();
                commit.recv().unwrap();
                Ok(())
            })
            .unwrap();
    });
    inserted.recv().unwrap();
    let config = db.config.clone();
    let command = std::thread::spawn(move || enable_tenancy(&config, &ask(false)));
    // Until the command finished, or waits for the lock on the table.
    let waiting = format!(
        "SELECT count(*)::text FROM pg_locks l JOIN pg_class c ON c.oid = l.relation \
         WHERE c.relname = 'cluster_in_force' AND c.relnamespace = '{}'::regnamespace \
         AND NOT l.granted",
        db.config.schema
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !command.is_finished()
        && db.text(&waiting).as_deref() == Some("0")
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    commit_tx.send(()).unwrap();
    holding.join().unwrap();
    command.join().unwrap().expect("enabled");
    let marker = TenancyMarker::parse(
        &db.text("SELECT value FROM audit_meta WHERE key = 'tenancy'")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        marker.pre_enable_in_force,
        Some(attenuo_audit::InForceMark { epoch: 1, seq: 2 })
    );
}

#[test]
fn the_command_refuses_while_a_node_leads() {
    let Some(base) = base("the_command_refuses_while_a_node_leads") else {
        return;
    };
    let schema = Schema::new(base);
    for dry_run in [true, false] {
        let e = enable_tenancy(&schema.config, &ask(dry_run)).unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert_eq!(refused(e), "in_use");
    }
    let marker: i64 = schema
        .admin
        .with_raw_tx(|tx| {
            tx.value_text("SELECT count(*)::text FROM audit_meta WHERE key = 'tenancy'")
        })
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(marker, 0);
}

/// A schema that was never migrated is not current; a tenant chain without a marker is
/// refused.
#[test]
fn the_command_refuses_what_it_cannot_enable() {
    let Some(base) = base("the_command_refuses_what_it_cannot_enable") else {
        return;
    };
    let mut missing = base.clone();
    missing.schema = fresh("pgnone");
    for dry_run in [true, false] {
        let e = enable_tenancy(&missing, &ask(dry_run)).unwrap_err();
        assert_eq!(refused(e), "schema_not_current");
    }

    // An older schema, which has no table of the cluster's digests yet for the lock to take
    // (such a one cannot be made by the migration here: it checks the later steps' guards).
    let old = Stopped::new(&base, 1);
    old.dropper
        .execute_batch(&format!(
            "DROP TABLE {0}.cluster_in_force CASCADE; \
             DELETE FROM {0}.schema_migrations WHERE version > 1",
            old.config.schema
        ))
        .unwrap();
    for dry_run in [true, false] {
        match enable_tenancy(&old.config, &ask(dry_run)).unwrap_err() {
            EnableCommandError::Refused { code, detail } => {
                assert_eq!(code, "schema_not_current");
                assert!(detail.contains("at version 1,"), "{detail}");
            }
            other => panic!("not a refusal: {other}"),
        }
    }

    let db = Stopped::with(&base, 1, true);
    for dry_run in [true, false] {
        let e = enable_tenancy(&db.config, &ask(dry_run)).unwrap_err();
        assert_eq!(refused(e), "tenant_rows");
    }
    let bad = EnableCommand {
        operator: "Not Allowed".into(),
        ..ask(false)
    };
    assert_eq!(
        refused(enable_tenancy(&db.config, &bad).unwrap_err()),
        "operator_invalid"
    );
}

/// The runtime role cannot write the marker or raise `min_reader_version`: the guard keeps
/// both to the owner, so a server's store never turns tenancy on.
#[test]
fn the_runtime_role_cannot_write_the_marker() {
    let Some(base) = base("the_runtime_role_cannot_write_the_marker") else {
        return;
    };
    if !roles_ready("the_runtime_role_cannot_write_the_marker", &base) {
        return;
    }
    // Migrated with the roles there, so the grants are made.
    let schema = Schema::new(base);
    let text = TenancyMarker::new("ops", crate::t0()).unwrap().to_text();
    let marker = as_role(
        &schema,
        "attenuo_runtime",
        &format!(
            "INSERT INTO audit_meta (key, value) VALUES ('tenancy', '{}')",
            text.replace('\'', "''")
        ),
    )
    .unwrap_err();
    assert!(
        marker
            .to_string()
            .contains("written only by the schema's owner"),
        "{marker}"
    );
    let raise = as_role(
        &schema,
        "attenuo_runtime",
        "UPDATE audit_meta SET value = '2' WHERE key = 'min_reader_version'",
    )
    .unwrap_err();
    assert!(
        raise.to_string().contains("changed by a migration"),
        "{raise}"
    );
    // The store opened as the runtime role: refused, nothing written.
    let mut runtime = schema.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    let log = PostgresAudit::open(&runtime, &schema.fence).unwrap();
    let marker = TenancyMarker::new("ops", crate::t0()).unwrap();
    assert!(log.enable_mark(&marker).is_err());
    assert_eq!(log.tenancy_state().unwrap(), TenancyState::NotEnabled);
}

/// A login that is not a member of the tables' owner is refused by name, on a dry run too,
/// which would otherwise pass where the real run fails; nothing is written, and the session's
/// lock is free again.
#[test]
fn the_command_refuses_a_login_that_does_not_own_the_schema() {
    let Some(base) = base("the_command_refuses_a_login_that_does_not_own_the_schema") else {
        return;
    };
    if !roles_ready(
        "the_command_refuses_a_login_that_does_not_own_the_schema",
        &base,
    ) {
        return;
    }
    let db = Stopped::new(&base, 2);
    let before = db.state();
    let mut runtime = db.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    for dry_run in [true, false] {
        let e = enable_tenancy(&runtime, &ask(dry_run)).unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert!(e.to_string().contains("attenuo_runtime"), "{e}");
        assert_eq!(refused(e), "not_owner");
    }
    assert_eq!(db.state(), before);
    assert!(matches!(
        enable_tenancy(&db.config, &ask(false)).unwrap(),
        EnableReport::Marked(_)
    ));
}

/// A login that may become the owner but does not have its rights as it is (a member that does
/// not inherit them), and one that may not use the schema and so finds no table in it, are both
/// `not_owner`: neither passes a dry run whose real run the database refuses, and neither is
/// told to migrate a schema that is current.
#[test]
fn the_command_refuses_a_login_without_the_owners_rights() {
    let test = "the_command_refuses_a_login_without_the_owners_rights";
    let Some(base) = base(test) else {
        return;
    };
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!("{test}: skipped, it makes roles; set ATTENUO_TEST_POSTGRES_THROWAWAY=1");
        return;
    }
    let db = Stopped::new(&base, 1);
    let before = db.state();
    let schema = &db.config.schema;
    let [member, stranger] = [fresh("member"), fresh("stranger")];
    db.dropper
        .execute_batch(&format!(
            "CREATE ROLE {member} NOINHERIT; CREATE ROLE {stranger}; \
             GRANT USAGE ON SCHEMA {schema} TO {member}; \
             DO $$ BEGIN EXECUTE format('GRANT %I TO {member}', current_user); END $$"
        ))
        .unwrap();
    let mut out = Vec::new();
    for role in [&member, &stranger] {
        let mut config = db.config.clone();
        config.session_role = Some(role.clone());
        for dry_run in [true, false] {
            out.push((role, enable_tenancy(&config, &ask(dry_run))));
        }
    }
    db.dropper
        .execute_batch(&format!(
            "REVOKE USAGE ON SCHEMA {schema} FROM {member}; DROP ROLE {member}, {stranger}"
        ))
        .unwrap();
    for (role, e) in out {
        let e = e.unwrap_err();
        assert!(e.to_string().contains(role.as_str()), "{e}");
        assert_eq!(refused(e), "not_owner");
    }
    assert_eq!(db.state(), before);
}

/// The commit fails: the command says so (exit code 4) and names no outcome. Run again it
/// reads what the schema holds, here no marker, and marks it.
#[test]
fn a_commit_that_fails_is_not_confirmed() {
    let Some(base) = base("a_commit_that_fails_is_not_confirmed") else {
        return;
    };
    let db = Stopped::new(&base, 2);
    let before = db.state();
    // A deferred trigger runs at the commit, after every statement passed.
    db.dropper
        .execute_batch(&format!(
            "CREATE FUNCTION {0}.fail_commit() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'the commit fails'; END $$; \
             CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON {0}.audit_meta \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {0}.fail_commit()",
            db.config.schema
        ))
        .unwrap();
    let e = enable_tenancy(&db.config, &ask(false)).unwrap_err();
    assert_eq!(e.exit_code(), 4, "{e}");
    assert!(matches!(e, EnableCommandError::NotConfirmed(_)), "{e}");
    assert_eq!(db.state(), before);
    db.dropper
        .execute_batch(&format!(
            "DROP TRIGGER fail_commit ON {}.audit_meta",
            db.config.schema
        ))
        .unwrap();
    assert!(matches!(
        enable_tenancy(&db.config, &ask(false)).unwrap(),
        EnableReport::Marked(_)
    ));
}

/// `activate-format 2` on a schema without the tenancy marker is refused, in a build that
/// reads format 2, and names the command that activates it; format 1 is no change. Once the
/// command marked the schema, 2 is no change.
#[test]
fn the_format_tenancy_needs_is_activated_by_the_command_alone() {
    let Some(base) = base("the_format_tenancy_needs_is_activated_by_the_command_alone") else {
        return;
    };
    let db = Stopped::new(&base, 2);
    // This build does not read format 2: refused before the schema is asked.
    let e = PostgresLeaseStore::activate_format(&db.config, 2).unwrap_err();
    assert!(e.to_string().contains("activates a format from 1"), "{e}");
    attenuo_audit::read_as_tenancy_build_for_tests(&db.config.schema);
    let before = db.state();
    let e = PostgresLeaseStore::activate_format(&db.config, 2).unwrap_err();
    assert!(
        e.to_string().contains("`attenuo store enable-tenancy`"),
        "{e}"
    );
    assert_eq!(db.state(), before);
    let same = PostgresLeaseStore::activate_format(&db.config, 1).unwrap();
    assert_eq!((same.before, same.after), (1, 1));
    assert_eq!(db.state(), before);
    // A schema someone raised past this build's command: still refused.
    db.dropper
        .execute_batch(&format!(
            "UPDATE {}.audit_meta SET value = '2' WHERE key = 'min_reader_version'",
            db.config.schema
        ))
        .unwrap();
    let e = PostgresLeaseStore::activate_format(&db.config, 2).unwrap_err();
    assert!(e.to_string().contains("no tenancy marker"), "{e}");
    let EnableReport::Marked(marker) = enable_tenancy(&db.config, &ask(false)).unwrap() else {
        panic!("not marked");
    };
    assert_eq!(marker.reader_before, 2);
    let same = PostgresLeaseStore::activate_format(&db.config, 2).unwrap();
    assert_eq!((same.before, same.after), (2, 2));
}

/// The command's transaction sets what its commit needs, whatever the login's defaults are: it
/// waits for the standby, the warning that it did not comes through, and no limit on a whole
/// transaction (Postgres 17 and later) ends a long walk.
#[test]
fn the_logins_own_settings_do_not_reach_the_commit() {
    let Some(base) = base("the_logins_own_settings_do_not_reach_the_commit") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    db.dropper
        .execute_batch(&format!(
            "CREATE FUNCTION {0}.settings() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN IF current_setting('synchronous_commit') <> 'on' \
             OR current_setting('client_min_messages') <> 'warning' \
             OR COALESCE(current_setting('transaction_timeout', true), '0') <> '0' \
             THEN RAISE EXCEPTION 'the login''s settings'; END IF; RETURN NULL; END $$; \
             CREATE TRIGGER settings AFTER INSERT ON {0}.audit_meta \
             FOR EACH ROW EXECUTE FUNCTION {0}.settings()",
            db.config.schema
        ))
        .unwrap();
    let defaults = "SET synchronous_commit = off; SET client_min_messages = error; \
                    DO $$ BEGIN IF current_setting('server_version_num')::int >= 170000 \
                    THEN SET transaction_timeout = '30s'; END IF; END $$";
    assert!(matches!(
        enable_tenancy_between_for_tests(&db.config, &ask(false), defaults).unwrap(),
        EnableReport::Marked(_)
    ));
}

/// A statement of the command may take longer than a call of a running store may: the walk of a
/// long log and its commit do.
#[test]
fn a_statement_may_outlast_the_stores_own_limit() {
    let Some(base) = base("a_statement_may_outlast_the_stores_own_limit") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    db.dropper
        .execute_batch(&format!(
            "CREATE FUNCTION {0}.slow() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_sleep(1.5); RETURN NULL; END $$; \
             CREATE TRIGGER slow AFTER INSERT ON {0}.audit_meta \
             FOR EACH ROW EXECUTE FUNCTION {0}.slow()",
            db.config.schema
        ))
        .unwrap();
    let mut config = db.config.clone();
    config.statement_timeout = std::time::Duration::from_secs(1);
    assert!(matches!(
        enable_tenancy(&config, &ask(false)).unwrap(),
        EnableReport::Marked(_)
    ));
}

/// What a pooler that changes or resets the server session leaves the command with, without a
/// pooler: the session's lock is gone when the transaction begins, so it is refused, even when
/// the lock is free; the session's search path is gone, and the transaction still reads and
/// marks this schema.
#[test]
fn a_session_changed_before_the_transaction_is_told() {
    let Some(base) = base("a_session_changed_before_the_transaction_is_told") else {
        return;
    };
    let db = Stopped::new(&base, 2);
    let before = db.state();
    for dry_run in [true, false] {
        let e = enable_tenancy_between_for_tests(
            &db.config,
            &ask(dry_run),
            "SELECT pg_advisory_unlock_all()",
        );
        assert_eq!(refused(e.unwrap_err()), "session_moved");
        assert_eq!(db.state(), before);
    }
    let path = "SET search_path TO pg_catalog";
    assert_eq!(
        enable_tenancy_between_for_tests(&db.config, &ask(true), path).unwrap(),
        EnableReport::DryRun
    );
    assert!(matches!(
        enable_tenancy_between_for_tests(&db.config, &ask(false), path).unwrap(),
        EnableReport::Marked(_)
    ));
    assert!(db.state().contains("tenancy="));
}

/// The default chain is walked from the anchor of the newest finished prune. A newer anchor
/// that is still deleting hides no row: while its rows are there they are walked, so a broken
/// row below it is found; once some are gone, the refusal says that a prune did not finish.
/// Rows gone with no such anchor are a broken chain.
#[test]
fn an_unfinished_prune_neither_hides_a_row_nor_reads_as_a_broken_chain() {
    let Some(base) = base("an_unfinished_prune_neither_hides_a_row_nor_reads_as_a_broken_chain")
    else {
        return;
    };
    let db = Stopped::new(&base, 7);
    let sql = |text: &str| {
        db.dropper
            .execute_batch(&format!(
                "SET session_replication_role = replica; {}; \
                 SET session_replication_role = origin",
                text.replace("{s}", &db.config.schema)
            ))
            .unwrap();
    };
    let both = |want: Option<&str>| {
        // The dry run first: once a real run marks the store, nothing is checked again.
        for dry_run in [true, false] {
            match (enable_tenancy(&db.config, &ask(dry_run)), want) {
                (Err(e), Some(code)) => assert_eq!(refused(e), code),
                (Ok(EnableReport::DryRun), None) if dry_run => return,
                other => panic!("{other:?}"),
            }
        }
    };
    let anchor = |through: u64, state: &str| {
        sql(&format!(
            "INSERT INTO {{s}}.audit_anchors (through_seq, through_hash, prune_seq, \
             prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
             shipped_at) SELECT {through}, a.entry_hash, {0}, b.entry_hash, NULL, NULL, \
             '2026-01-01T00:00:00Z', 'some-kid', 'some', '{state}', NULL \
             FROM {{s}}.audit a, {{s}}.audit b WHERE a.seq = {through} AND b.seq = {0}",
            through + 2
        ));
    };
    // Written, nothing deleted yet: every row is walked.
    anchor(4, "deleting");
    both(None);
    // A broken row below it is found.
    sql("CREATE TABLE {s}.kept AS SELECT * FROM {s}.audit; \
         UPDATE {s}.audit SET prev_hash = entry_hash WHERE seq = 2");
    both(Some("chain_broken"));
    sql("UPDATE {s}.audit a SET prev_hash = k.prev_hash FROM {s}.kept k WHERE k.seq = a.seq");
    both(None);
    // Some of its rows are gone, then all of them.
    for gone in [2, 4] {
        sql(&format!("DELETE FROM {{s}}.audit WHERE seq <= {gone}"));
        both(Some("prune_unfinished"));
    }
    // The prune that began is the oldest one that did not finish, whatever row was added after.
    anchor(5, "deleting");
    let e = enable_tenancy(&db.config, &ask(true)).unwrap_err();
    assert!(e.to_string().contains("through seq 4 "), "{e}");
    sql("DELETE FROM {s}.audit_anchors WHERE through_seq = 5");
    // One row more than it covers: no prune did that.
    sql("DELETE FROM {s}.audit WHERE seq = 5");
    both(Some("chain_broken"));
    sql("INSERT INTO {s}.audit SELECT * FROM {s}.kept WHERE seq = 5");
    // Finished: the walk starts after it. A newer one that is not finished moves nothing.
    sql("UPDATE {s}.audit_anchors SET state = 'done'");
    both(None);
    anchor(5, "deleting");
    both(None);
    sql("UPDATE {s}.audit SET prev_hash = entry_hash WHERE seq = 5");
    both(Some("chain_broken"));
    sql("UPDATE {s}.audit a SET prev_hash = k.prev_hash FROM {s}.kept k WHERE k.seq = a.seq");
    both(None);
    // The newest row is gone: what is left links up, and does not end at the head.
    sql("DELETE FROM {s}.audit WHERE seq = 7");
    both(Some("chain_broken"));
    sql("INSERT INTO {s}.audit SELECT * FROM {s}.kept WHERE seq = 7");
    both(None);
    // The same gap with no anchor at all.
    sql("DELETE FROM {s}.audit_anchors");
    both(Some("chain_broken"));
}

/// Through a pooler in transaction mode the command's statements reach more than one server
/// session: it is refused `session_moved` and writes nothing, never judged on what another
/// session saw. Other clients keep the pooler's sessions changing hands. A run whose
/// statements all reached one session is an ordinary run, so dry runs are repeated until six are
/// refused, each on a schema of its own: a refused run can leave its lock with the pooler. A
/// real run follows each: it marks the schema or writes nothing.
#[test]
fn a_pooler_in_transaction_mode_is_refused() {
    let test = "a_pooler_in_transaction_mode_is_refused";
    let Some(base) = base(test) else {
        return;
    };
    let Some(pooled) = pooled_in_transaction_mode(test) else {
        return;
    };
    let _pooler = the_pooler();
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        // Ends the other clients also when an assertion below fails.
        let _busy = Busy(&done);
        for _ in 0..3 {
            let c = pooled(&base);
            let done = &done;
            s.spawn(move || {
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    // Whatever it answers, it holds a session of the pooler for a while.
                    let _ = check_backend_pid(&c);
                }
            });
        }
        let mut moved = 0;
        let refused = |e: EnableCommandError| match e {
            EnableCommandError::Refused { code, detail } => (code, detail),
            other => panic!("not a refusal: {other}"),
        };
        for _ in 0..60 {
            let db = Stopped::new(&base, 1);
            let before = db.state();
            let out = enable_tenancy(&pooled(&db.config), &ask(true));
            assert_eq!(db.state(), before);
            if let Err(e) = out {
                let (code, detail) = refused(e);
                assert_eq!(code, "session_moved", "{detail}");
                assert!(detail.contains("RECONNECT"), "{detail}");
                moved += 1;
            }
            match enable_tenancy(&pooled(&db.config), &ask(false)) {
                Ok(EnableReport::Marked(_)) => assert!(db.state().contains("tenancy=")),
                Ok(other) => panic!("{other:?}"),
                Err(e) => {
                    let (code, detail) = refused(e);
                    // `in_use`: the dry run left its lock with the pooler.
                    assert!(["session_moved", "in_use"].contains(&code), "{detail}");
                    assert_eq!(db.state(), before);
                }
            }
            if moved == 6 {
                return;
            }
        }
        panic!("only {moved} runs of 60 reached a second server session");
    });
}

/// A config through the pooler in transaction mode, from the config of a direct connection.
/// `None`, and said, when no pooler is given and none is required.
pub(crate) fn pooled_in_transaction_mode(
    test: &str,
) -> Option<impl Fn(&PostgresConfig) -> PostgresConfig> {
    let Ok(url) = std::env::var(PGBOUNCER_ENV) else {
        let required = std::env::var(REQUIRE_PGBOUNCER_ENV).is_ok_and(|v| v == "1");
        assert!(
            !required,
            "{REQUIRE_PGBOUNCER_ENV}=1 but {PGBOUNCER_ENV} is not set"
        );
        eprintln!("{test}: skipped, {PGBOUNCER_ENV} is not set");
        return None;
    };
    Some(move |config: &PostgresConfig| {
        let mut c = config.clone();
        c.url.clone_from(&url);
        // PgBouncer listens on loopback without TLS here.
        c.tls = attenuo_audit::TlsSetting::Disable;
        c
    })
}

/// Tells the other clients of the pooler to stop, when it is dropped.
pub(crate) struct Busy<'a>(pub(crate) &'a std::sync::atomic::AtomicBool);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Another session holds the migration's lock: the command refuses as `in_use`, even to
/// report, and writes nothing; once the lock is free it marks the schema.
#[test]
fn the_command_refuses_while_the_migration_lock_is_held() {
    let Some(base) = base("the_command_refuses_while_the_migration_lock_is_held") else {
        return;
    };
    let db = Stopped::new(&base, 2);
    let before = db.state();
    let id = attenuo_audit::postgres::migrate_lock_id_for_tests(&db.config.schema);
    let refusals = db
        .dropper
        .with_raw_tx(|tx| {
            let got = tx.value_text(&format!("SELECT pg_try_advisory_xact_lock({id})::text"))?;
            assert_eq!(got, "true");
            Ok([true, false].map(|dry_run| enable_tenancy(&db.config, &ask(dry_run))))
        })
        .unwrap();
    for e in refusals {
        let e = e.unwrap_err();
        // Not only a node to stop: another command, or a pooler that kept the lock.
        assert!(e.to_string().contains("RECONNECT"), "{e}");
        assert_eq!(refused(e), "in_use");
    }
    assert_eq!(db.state(), before, "nothing written while the lock is held");
    let EnableReport::Marked(marker) = enable_tenancy(&db.config, &ask(false)).unwrap() else {
        panic!("not marked once the lock is free");
    };
    // The command freed its own session's lock: another session takes it.
    let free = db
        .dropper
        .with_raw_tx(|tx| tx.value_text(&format!("SELECT pg_try_advisory_xact_lock({id})::text")))
        .unwrap();
    assert_eq!(free, "true");
    // The marker says what `min_reader_version` was before the command raised it.
    assert_eq!(marker.reader_before, 1);
    let text = db
        .text("SELECT value FROM audit_meta WHERE key = 'tenancy'")
        .unwrap();
    assert_eq!(TenancyMarker::parse(&text).unwrap().reader_before, 1);
}

/// `(lock_timeout, statement_timeout)` of a config in milliseconds for a wait of the tenant
/// import: the lock's timeout the shorter one, then the statement's. The statements of both
/// commands have a budget of their own, whatever the config says of the statement's, so the
/// lock's own timeout (`55P03`) ends the wait with either.
pub(crate) const WAITS: [(u64, u64); 2] = [(300, 5_000), (5_000, 300)];

/// How a wait of the command for a lock is ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitEnds {
    /// By the lock's own timeout (`55P03`), with a statement timeout in the config that is
    /// shorter and that the command does not take.
    ByTheLock,
    /// As a statement's timeout ends it (`57014`): the statement is cancelled once it waits.
    ByTheStatement,
}

/// What the command answers when `hold` is held by another session past its wait, which ends as
/// `ends` says.
fn held_past_the_wait(
    db: &Stopped,
    hold: &str,
    dry_run: bool,
    ends: WaitEnds,
) -> EnableCommandError {
    let long = std::time::Duration::from_secs(120);
    let mut patient = db.config.clone();
    patient.idle_in_transaction_timeout = long;
    patient.transaction_timeout = long;
    patient.io_timeout = long;
    let holder = PostgresLeaseStore::open(&patient, &Fence::new()).unwrap();
    let mut config = db.config.clone();
    config.statement_timeout = std::time::Duration::from_millis(100);
    config.lock_timeout = match ends {
        WaitEnds::ByTheLock => std::time::Duration::from_millis(600),
        WaitEnds::ByTheStatement => std::time::Duration::from_secs(50),
    };
    holder
        .with_raw_tx(|tx| {
            tx.batch(hold)?;
            Ok(std::thread::scope(|s| {
                let run = s.spawn(|| enable_tenancy(&config, &ask(dry_run)));
                if ends == WaitEnds::ByTheStatement {
                    cancel(
                        db,
                        "cardinality(pg_blocking_pids(a.pid)) > 0 \
                         AND (a.query LIKE '%cluster_in_force IN SHARE%' \
                         OR a.query LIKE '%FROM cluster_lease%')",
                        || run.is_finished(),
                    );
                }
                run.join().unwrap()
            }))
        })
        .unwrap()
        .expect_err("it waits for the lock")
}

/// Cancel the statement of a session that holds or awaits a lock on a table of `db`'s schema and
/// of which `which` is true, once there is one.
fn cancel(db: &Stopped, which: &str, done: impl Fn() -> bool) {
    let sql = format!(
        "SELECT count(pg_cancel_backend(a.pid))::text FROM pg_stat_activity a WHERE {which} \
         AND a.pid <> pg_backend_pid() AND EXISTS (SELECT 1 FROM pg_locks l JOIN pg_class c \
         ON c.oid = l.relation WHERE l.pid = a.pid AND c.relnamespace = '{}'::regnamespace)",
        db.config.schema
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(40);
    while db.text(&sql).as_deref() == Some("0") {
        assert!(!done(), "the command did not wait");
        assert!(std::time::Instant::now() < deadline, "nothing to cancel");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Another session that holds the digests in force (`cluster_in_force`) or the lease's row past
/// the wait: the command answers `in_use`, whichever of the two timeouts the wait ends as, and
/// marks nothing. Once it is free the command goes through.
#[test]
fn a_lock_wait_that_times_out_is_in_use() {
    let Some(base) = base("a_lock_wait_that_times_out_is_in_use") else {
        return;
    };
    for hold in [
        "LOCK TABLE cluster_in_force IN ROW EXCLUSIVE MODE",
        "SELECT 1 FROM cluster_lease WHERE id = 1 FOR UPDATE",
    ] {
        let db = Stopped::new(&base, 2);
        let before = db.state();
        for ends in [WaitEnds::ByTheLock, WaitEnds::ByTheStatement] {
            let e = held_past_the_wait(&db, hold, false, ends);
            assert_eq!(e.exit_code(), 2, "{hold}, {ends:?}: {e}");
            let text = e.to_string();
            assert!(
                text.contains("still holds") && text.contains("nothing was changed"),
                "{hold}, {ends:?}: {text}"
            );
            assert_eq!(refused(e), "in_use");
            assert_eq!(db.state(), before, "{hold}: nothing is marked");
        }
        let EnableReport::Marked(_) = enable_tenancy(&db.config, &ask(false)).unwrap() else {
            panic!("{hold}: not marked once it is free");
        };
    }
}

/// A dry run asks for no lock on the lease's row. When its plain read of it is too slow, the
/// answer is the statement's own error, not that another session holds the lease.
#[test]
fn a_slow_read_of_a_dry_run_is_not_a_held_lease() {
    let Some(base) = base("a_slow_read_of_a_dry_run_is_not_a_held_lease") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    lease_as_a_view(&db, "pg_sleep(50)");
    let e = std::thread::scope(|s| {
        let run = s.spawn(|| enable_tenancy(&db.config, &ask(true)));
        cancel(&db, "a.wait_event = 'PgSleep'", || run.is_finished());
        run.join().unwrap()
    })
    .unwrap_err();
    assert!(matches!(e, EnableCommandError::Failed(_)), "{e:?}");
    let text = e.to_string();
    assert!(text.contains("canceling statement"), "{text}");
    assert!(!text.contains("still holds"), "{text}");
}

/// The lease of `db` is a view of its table that calls `what` for its row.
fn lease_as_a_view(db: &Stopped, what: &str) {
    db.dropper
        .with_raw_tx(|tx| {
            tx.batch(&format!(
                "ALTER TABLE cluster_lease RENAME TO cluster_lease_away; \
                 CREATE VIEW cluster_lease AS SELECT l.* FROM cluster_lease_away l, \
                 LATERAL (SELECT {what}) s"
            ))
        })
        .unwrap();
}

/// A dry run's read of the lease waits only for a session that holds the whole table. The
/// lock's own timeout ends that wait (`55P03`), since the statement has the command's longer
/// budget whatever the config says: the answer is `in_use`. A statement that is cancelled
/// (`57014`), which a slow read gives too, stays the statement's error.
#[test]
fn a_dry_run_that_waits_for_the_whole_lease_table_is_in_use() {
    let Some(base) = base("a_dry_run_that_waits_for_the_whole_lease_table_is_in_use") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    let hold = "LOCK TABLE cluster_lease IN ACCESS EXCLUSIVE MODE";
    let e = held_past_the_wait(&db, hold, true, WaitEnds::ByTheLock);
    let text = e.to_string();
    assert!(text.contains("still holds"), "{text}");
    assert_eq!(refused(e), "in_use");
    let e = held_past_the_wait(&db, hold, true, WaitEnds::ByTheStatement);
    assert!(matches!(e, EnableCommandError::Failed(_)), "{e:?}");
    assert!(e.to_string().contains("canceling statement"), "{e}");
}

/// A pooler's sign on the read of the lease, whose errors are looked at for a lock not granted,
/// is still a session that moved, on a dry run and on a run that writes.
#[test]
fn a_poolers_sign_on_the_read_of_the_lease_is_a_session_that_moved() {
    let test = "a_poolers_sign_on_the_read_of_the_lease_is_a_session_that_moved";
    let Some(base) = base(test) else {
        return;
    };
    for sqlstate in ["26000", "42P05"] {
        let db = Stopped::new(&base, 1);
        db.dropper
            .with_raw_tx(|tx| {
                tx.batch(&format!(
                    "CREATE FUNCTION moved() RETURNS int LANGUAGE plpgsql AS $f$ BEGIN \
                     RAISE EXCEPTION 'the statement' USING ERRCODE = '{sqlstate}'; END $f$"
                ))
            })
            .unwrap();
        lease_as_a_view(&db, "moved()");
        let before = db.state();
        for dry_run in [true, false] {
            let e = enable_tenancy(&db.config, &ask(dry_run)).unwrap_err();
            assert_eq!(refused(e), "session_moved", "{sqlstate}, {dry_run}");
        }
        assert_eq!(db.state(), before);
    }
}

/// With the default timeouts, 5 s each, which of the two ends a wait for one lock in the store's
/// own transactions: the statement's (`57014`), whose timer starts first. In the two offline
/// commands, whose statements have a longer budget, the lock's own does.
#[test]
fn with_the_default_timeouts_a_lock_wait_ends_as_the_statements() {
    let Some(base) = base("with_the_default_timeouts_a_lock_wait_ends_as_the_statements") else {
        return;
    };
    let db = Stopped::new(&base, 1);
    assert_eq!(db.config.lock_timeout, db.config.statement_timeout);
    // The holder's own transaction may idle for longer than the wait.
    let long = std::time::Duration::from_secs(30);
    let mut patient = db.config.clone();
    patient.idle_in_transaction_timeout = long;
    patient.transaction_timeout = long;
    patient.io_timeout = long;
    let holder = PostgresLeaseStore::open(&patient, &Fence::new()).unwrap();
    let waits = |sql: &str, hold: &str| {
        holder
            .with_raw_tx(|tx| {
                tx.batch(hold)?;
                Ok(db.dropper.with_raw_tx(|other| other.batch(sql)))
            })
            .unwrap()
            .unwrap_err()
    };
    for (sql, hold) in [
        (
            "LOCK TABLE cluster_in_force IN SHARE MODE",
            "LOCK TABLE cluster_in_force IN ROW EXCLUSIVE MODE",
        ),
        (
            "SELECT 1 FROM cluster_lease WHERE id = 1 FOR UPDATE",
            "SELECT 1 FROM cluster_lease WHERE id = 1 FOR UPDATE",
        ),
    ] {
        let e = waits(sql, hold);
        let AuditError::Database(source) = &e else {
            panic!("{sql}: {e:?}");
        };
        let server = source
            .downcast_ref::<attenuo_audit::postgres::ServerError>()
            .unwrap_or_else(|| panic!("{sql}: {e}"));
        assert_eq!(server.code(), "57014", "{sql}: {e}");
    }
}

/// An error of the two statements that is not a wait stays an error of the command, with the
/// database's text in it escaped.
#[test]
fn another_error_of_the_command_is_not_in_use() {
    let Some(base) = base("another_error_of_the_command_is_not_in_use") else {
        return;
    };
    for table in ["cluster_in_force", "cluster_lease"] {
        let db = Stopped::new(&base, 1);
        // Once the command has looked for its tables and before its transaction begins.
        let away = format!("ALTER TABLE {table} RENAME TO away");
        let e = enable_tenancy_between_for_tests(&db.config, &ask(false), &away).unwrap_err();
        assert!(matches!(e, EnableCommandError::Failed(_)), "{table}: {e:?}");
        assert_eq!(e.exit_code(), 1);
    }
    let db = Stopped::new(&base, 1);
    db.dropper
        .with_raw_tx(|tx| {
            tx.batch(
                "CREATE FUNCTION planted() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN \
                 RAISE EXCEPTION 'gone\u{1b}[2J \u{202e}wrong\u{2028}way'; END $f$; \
                 CREATE TRIGGER planted BEFORE INSERT ON audit_meta FOR EACH ROW \
                 WHEN (NEW.key = 'tenancy') EXECUTE FUNCTION planted();",
            )
        })
        .unwrap();
    let e = enable_tenancy(&db.config, &ask(false)).unwrap_err();
    assert!(matches!(e, EnableCommandError::Failed(_)), "{e:?}");
    assert!(
        e.to_string()
            .contains("gone\\u{1b}[2J \\u{202e}wrong\\u{2028}way"),
        "{e}"
    );
}

/// Another session keeps the leader lease's row locked past `lock_timeout` (a node taking
/// over): a real run refuses as `in_use`, not with an error of the database, and writes nothing.
/// A dry run takes no lock and reads the lease as it is.
#[test]
fn the_command_refuses_while_the_leases_row_is_locked() {
    let Some(base) = base("the_command_refuses_while_the_leases_row_is_locked") else {
        return;
    };
    let db = Stopped::new(&base, 2);
    let before = db.state();
    let mut config = db.config.clone();
    config.lock_timeout = std::time::Duration::from_millis(300);
    let (real, dry) = db
        .dropper
        .with_raw_tx(|tx| {
            tx.value_text("SELECT id::text FROM cluster_lease WHERE id = 1 FOR UPDATE")?;
            Ok((
                enable_tenancy(&config, &ask(false)),
                enable_tenancy(&config, &ask(true)),
            ))
        })
        .unwrap();
    let e = real.unwrap_err();
    assert_eq!(e.exit_code(), 2, "{e}");
    assert_eq!(refused(e), "in_use");
    assert_eq!(dry.unwrap(), EnableReport::DryRun);
    assert_eq!(db.state(), before);
    assert!(matches!(
        enable_tenancy(&config, &ask(false)).unwrap(),
        EnableReport::Marked(_)
    ));
}

/// On a pending schema the runtime role can append the platform chain's first record before
/// the server does. A record that names a default head the default chain does not hold is
/// refused by every read of the state.
#[test]
fn a_first_record_the_runtime_role_plants_is_checked() {
    let Some(base) = base("a_first_record_the_runtime_role_plants_is_checked") else {
        return;
    };
    if !roles_ready("a_first_record_the_runtime_role_plants_is_checked", &base) {
        return;
    }
    let db = Stopped::new(&base, 3);
    let EnableReport::Marked(marker) = enable_tenancy(&db.config, &ask(false)).unwrap() else {
        panic!("not marked");
    };
    let fence = attenuo_audit::postgres::lead_for_tests(&db.config).unwrap();
    attenuo_audit::read_as_tenancy_build_for_tests(&db.config.schema);
    let mut runtime = db.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    let log = PostgresAudit::open(&runtime, &fence).unwrap();
    let head = attenuo_audit::AuditLog::entry_at(&log, 3)
        .unwrap()
        .unwrap()
        .entry_hash;
    let mut forged = head.clone();
    forged.replace_range(0..1, if head.starts_with('0') { "1" } else { "0" });
    let info = attenuo_core::TenancyInfo {
        step: attenuo_core::TenancyStep::PlatformStart,
        platform_genesis: attenuo_audit::chain::genesis_v2(attenuo_core::tenant::PLATFORM),
        platform_kid: "planted-kid".into(),
        default_head_seq: Some(3),
        default_head_hash: Some(forged),
        platform_first_hash: None,
        marker: attenuo_audit::enable::marker_digest(&marker.to_text()),
    };
    let record = attenuo_audit::enable::enable_record(
        &marker,
        marker.platform_record_id,
        info,
        time::OffsetDateTime::now_utc(),
    );
    // The runtime role may write the platform chain: the append is taken.
    attenuo_audit::AuditChainsIn::chain_append(
        &log,
        &attenuo_core::TenantId::platform(),
        record,
        attenuo_audit::ChainOptions::default(),
    )
    .unwrap();
    let Err(attenuo_audit::AuditError::Tenancy { code, .. }) = log.tenancy_state() else {
        panic!("a planted first record was read as the server's");
    };
    assert_eq!(code, attenuo_audit::enable::TENANCY_RECORDS_MISMATCH);
}

/// The audit layer itself takes an ordinary record on the empty platform chain of a pending
/// store, from the runtime role as from any writer; only the next read of the store's state
/// refuses it, since the chain's first record is not the one the marker names. No node starts
/// or takes over on the store after that. So keeping such a record out is the server's job:
/// it appends nothing to the platform chain before the step that finishes turning tenancy on.
#[test]
fn an_ordinary_record_on_a_pending_platform_chain_is_taken_and_then_refused() {
    let name = "an_ordinary_record_on_a_pending_platform_chain_is_taken_and_then_refused";
    let Some(base) = base(name) else {
        return;
    };
    if !roles_ready(name, &base) {
        return;
    }
    let db = Stopped::new(&base, 3);
    let EnableReport::Marked(_) = enable_tenancy(&db.config, &ask(false)).unwrap() else {
        panic!("not marked");
    };
    let fence = attenuo_audit::postgres::lead_for_tests(&db.config).unwrap();
    attenuo_audit::read_as_tenancy_build_for_tests(&db.config.schema);
    let mut runtime = db.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    let log = PostgresAudit::open(&runtime, &fence).unwrap();
    assert_eq!(log.tenancy_state().unwrap().as_str(), "pending");
    attenuo_audit::AuditChainsIn::chain_append(
        &log,
        &attenuo_core::TenantId::platform(),
        record(1),
        attenuo_audit::ChainOptions::default(),
    )
    .expect("the audit layer takes the record");
    let Err(attenuo_audit::AuditError::Tenancy { code, .. }) = log.tenancy_state() else {
        panic!("an ordinary first record of the platform chain was taken as the step's");
    };
    assert_eq!(code, attenuo_audit::enable::TENANCY_RECORDS_MISMATCH);
}

/// A first record the runtime role writes in the server's form, with an anchor of the default
/// chain it plants past the head that record names, leaves the store pending: the rows after
/// that head are kept, so the anchor row is no prune and does not stand for the default
/// chain's record, which the server then writes.
#[test]
fn an_anchor_the_runtime_role_plants_does_not_stand_for_the_default_record() {
    planted_anchor_leaves_pending(
        "an_anchor_the_runtime_role_plants_does_not_stand_for_the_default_record",
        false,
    );
}

/// As above, with a gap after the head the first record names: the runtime role moves the
/// head past a seq no row holds and writes the next row on it, which the guards let through
/// (the head is checked against the top row only). The rows after that head are then "gone"
/// with no prune, so the anchor must be one a prune left (marked done, or signed) to stand
/// for the default chain's record; a planted one is passed over and the store stays pending.
#[test]
fn a_gap_and_an_anchor_the_runtime_role_plants_do_not_stand_for_the_default_record() {
    planted_anchor_leaves_pending(
        "a_gap_and_an_anchor_the_runtime_role_plants_do_not_stand_for_the_default_record",
        true,
    );
}

fn planted_anchor_leaves_pending(test: &str, gap: bool) {
    let Some(base) = base(test) else {
        return;
    };
    if !roles_ready(test, &base) {
        return;
    }
    let db = Stopped::new(&base, 3);
    let EnableReport::Marked(marker) = enable_tenancy(&db.config, &ask(false)).unwrap() else {
        panic!("not marked");
    };
    let fence = attenuo_audit::postgres::lead_for_tests(&db.config).unwrap();
    attenuo_audit::read_as_tenancy_build_for_tests(&db.config.schema);
    let mut runtime = db.config.clone();
    runtime.session_role = Some("attenuo_runtime".into());
    let log = PostgresAudit::open(&runtime, &fence).unwrap();
    let head = attenuo_audit::AuditLog::entry_at(&log, 3)
        .unwrap()
        .unwrap()
        .entry_hash;
    let info = attenuo_core::TenancyInfo {
        step: attenuo_core::TenancyStep::PlatformStart,
        platform_genesis: attenuo_audit::chain::genesis_v2(attenuo_core::tenant::PLATFORM),
        platform_kid: "planted-kid".into(),
        default_head_seq: Some(3),
        default_head_hash: Some(head),
        platform_first_hash: None,
        marker: attenuo_audit::enable::marker_digest(&marker.to_text()),
    };
    let record = attenuo_audit::enable::enable_record(
        &marker,
        marker.platform_record_id,
        info,
        time::OffsetDateTime::now_utc(),
    );
    attenuo_audit::AuditChainsIn::chain_append(
        &log,
        &attenuo_core::TenantId::platform(),
        record,
        attenuo_audit::ChainOptions::default(),
    )
    .unwrap();
    let pending = |log: &PostgresAudit| match log.tenancy_state() {
        Ok(TenancyState::Pending(p)) => assert!(p.platform_done && !p.default_done),
        other => panic!("not pending with the first record done: {other:?}"),
    };
    pending(&log);
    // Rows 4, 5 and 6 (with `gap`, the head moved to 4 with no row there, and rows 5 and 6 on
    // it), a checkpoint row at 5 and an anchor through 5 whose prune record is 6, all in one
    // transaction as the runtime role: what the guards ask for. A checkpoint names a row that
    // is there, so the gap is below the anchor.
    let row = |seq: u64, prev: &str| {
        let id = format!("planted-{seq}");
        crate::audit::forged_row(
            seq,
            prev,
            &id,
            &format!(r#"{{"id":"{id}"}}"#),
            "cluster_epoch_locked()",
        )
    };
    let hash_of = |seq: u64| format!("(SELECT entry_hash FROM audit WHERE seq = {seq})");
    let (first, at_4) = if gap {
        // A hash no row holds, made here so that no hash-shaped text is written down.
        let at_4 = "repeat('ab', 32)".to_string();
        (
            format!(
                "UPDATE audit_head SET seq = 4, entry_hash = {at_4}, \
                 epoch = cluster_epoch_locked() WHERE id = 1"
            ),
            at_4,
        )
    } else {
        (row(4, &hash_of(3)), hash_of(4))
    };
    let plant = format!(
        "SET LOCAL ROLE attenuo_runtime; {first}; {}; {}; \
         UPDATE audit_head SET seq = 6, entry_hash = {}, epoch = cluster_epoch_locked() \
         WHERE id = 1; \
         INSERT INTO checkpoints (seq, head_hash, at, kid, signature) SELECT 5, {}, \
         '2026-01-01T00:00:00Z', 'planted-kid', 'planted'; \
         INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
         previous_through_seq, archive_sha256, at, kid, signature, state, shipped_at) \
         SELECT 5, {}, 6, {}, NULL, NULL, '2026-01-01T00:00:00Z', 'planted-kid', 'planted', \
         'deleting', NULL",
        row(5, &at_4),
        row(6, &hash_of(5)),
        hash_of(6),
        hash_of(5),
        hash_of(5),
        hash_of(6),
    );
    let admin = PostgresLeaseStore::open(&db.config, &fence).unwrap();
    admin.with_write_tx(|_, tx| tx.batch(&plant)).unwrap();
    // The anchor is taken by the guards, and is past the head the first record names; with
    // `gap`, row 4 is not there and rows 5 and 6 are.
    let check = format!(
        "DO $c$ BEGIN IF NOT EXISTS (SELECT 1 FROM audit_anchors WHERE through_seq = 5) \
         THEN RAISE EXCEPTION 'no anchor'; END IF; \
         IF {gap} = EXISTS (SELECT 1 FROM audit WHERE seq = 4) \
         OR (SELECT count(*) FROM audit WHERE seq IN (5, 6)) <> 2 \
         THEN RAISE EXCEPTION 'not the rows planted'; END IF; END $c$"
    );
    admin.with_write_tx(|_, tx| tx.batch(&check)).unwrap();
    pending(&log);
}
