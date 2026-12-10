//! `attenuo store enable-tenancy` on a Postgres schema: the checks, the dry run that writes
//! nothing, the marker the owner writes in one transaction with `min_reader_version`, the
//! refusal while a node leads, and the runtime role, which the guard keeps from the marker.

use attenuo_audit::postgres::enable_tenancy;
use attenuo_audit::{
    AuditSink as _, AuditTenancy as _, EnableCommand, EnableCommandError, EnableReport, Fence,
    LeaderConfig, LeaderLease, LeaderRole, PostgresAudit, PostgresConfig, PostgresLeaseStore,
    TenancyMarker, TenancyState,
};

use crate::audit::{as_role, roles_ready};
use crate::common::record;
use crate::{base, drop_schema, fresh, Schema};

fn ask(dry_run: bool) -> EnableCommand {
    EnableCommand {
        operator: "ops".into(),
        dry_run,
        at: crate::t0(),
    }
}

fn refused(e: EnableCommandError) -> &'static str {
    match e {
        EnableCommandError::Refused { code, .. } => code,
        other => panic!("not a refusal: {other}"),
    }
}

/// A migrated schema with `n` records, whose node stepped down: no lease is live.
struct Stopped {
    config: PostgresConfig,
    dropper: PostgresLeaseStore,
}

impl Stopped {
    fn new(base: &PostgresConfig, n: usize) -> Self {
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

    fn text(&self, sql: &str) -> Option<String> {
        self.dropper
            .with_raw_tx(|tx| tx.value_text(&format!("SELECT COALESCE(({sql}), '<none>')")))
            .map(|v| (v != "<none>").then_some(v))
            .unwrap()
    }

    /// What the command may change: every `audit_meta` row and the audit table's digest.
    fn state(&self) -> String {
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
    let e = enable_tenancy(&missing, &ask(true)).unwrap_err();
    assert_eq!(refused(e), "schema_not_current");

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
        assert_eq!(refused(e.unwrap_err()), "in_use");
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
    let forged = if head.starts_with('0') {
        format!("1{}", &head[1..])
    } else {
        format!("0{}", &head[1..])
    };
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
