//! Each tenant's notifiers and export sinks on Postgres (ADR-0039 sections 6 and 7; schema
//! 17), past row-level security: as the superuser of the tests, whom no policy hides a row
//! from, every statement of the outbox and of a tenant chain's export cursors answers and
//! changes the rows of its own tenant only, though another tenant and the default tenant hold
//! rows of the same shape. Under row-level security the policy would hide a statement that
//! lost its tenant filter; here nothing does. The conformance cases run the same under
//! row-level security.
//!
//! And migration 17 from a populated schema at version 16: every notice is kept as the
//! default tenant's, without a rewrite of the outbox.

use attenuo_audit::{
    AuditChainsIn, AuditExportCursors, AuditSink, ChainOptions, ExportProgress, ExportSinkSpec,
    ExportStart, NewNotice, NoticeOutboxIn, PostgresLeaseStore,
};
use attenuo_core::TenantId;
use time::Duration;

use crate::common::record;
use crate::{base, drop_schema, fresh, t0, Schema};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn t(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

fn notice<'a>(event: &'a str, kind: &'a str) -> NewNotice<'a> {
    NewNotice {
        event_id: event,
        kind,
        approval_id: "about",
        body: b"{}",
    }
}

/// The open notices of `tenant`, by event id, oldest first.
fn open(store: &PostgresLeaseStore, tenant: &TenantId) -> Vec<String> {
    store
        .outbox_open_between_of(tenant, "approval.", 0, i64::MAX, 100)
        .unwrap()
        .into_iter()
        .map(|n| n.event_id)
        .collect()
}

/// Every statement of the outbox, as the superuser: what one tenant reads, counts, settles,
/// retries and prunes is its own rows only.
#[test]
fn a_tenants_notices_past_row_security_are_its_own_only() {
    let Some(config) = base("a_tenants_notices_past_row_security_are_its_own_only") else {
        return;
    };
    let schema = Schema::new(config);
    let store = &schema.admin;
    let (a, b, d) = (t("acme"), t("beta"), TenantId::default_tenant());
    let mut rows = Vec::new();
    // Beta's and the default tenant's first, so that a statement that left its tenant finds
    // theirs.
    for (tenant, event) in [
        (&b, "b-1"),
        (&d, "d-1"),
        (&a, "a-1"),
        (&b, "b-2"),
        (&a, "a-2"),
    ] {
        rows.push(
            store
                .outbox_insert(tenant, notice(event, "approval.pending"), t0())
                .unwrap()
                .unwrap(),
        );
    }
    let (b1, d1, a1, b2, a2) = (rows[0], rows[1], rows[2], rows[3], rows[4]);
    assert_eq!(open(store, &a), ["a-1", "a-2"]);
    assert_eq!(open(store, &b), ["b-1", "b-2"]);
    assert_eq!(open(store, &d), ["d-1"]);
    assert_eq!(store.outbox_open_count_of(&a, "approval.").unwrap(), 2);
    assert_eq!(store.outbox_open_count_of(&d, "approval.").unwrap(), 1);
    assert_eq!(
        store.outbox_last_open_id_of(&a, "approval.").unwrap(),
        Some(a2)
    );
    assert_eq!(
        store.outbox_last_open_id_of(&d, "approval.").unwrap(),
        Some(d1)
    );
    assert_eq!(
        store
            .outbox_open_between_of(&a, "approval.", a1, i64::MAX, 100)
            .unwrap()
            .len(),
        1,
        "after A's first row, A's second only"
    );
    // Acme's statements on the others' rows change nothing.
    for theirs in [b1, d1, b2] {
        assert!(!store.outbox_delivered(&a, theirs, t0()).unwrap());
        assert!(!store.outbox_given_up(&a, theirs, 3, t0()).unwrap());
        store
            .outbox_retry(&a, theirs, 7, t0() + Duration::seconds(5))
            .unwrap();
    }
    for tenant in [&b, &d] {
        let all = store
            .outbox_open_between_of(tenant, "approval.", 0, i64::MAX, 100)
            .unwrap();
        assert!(all.iter().all(|n| n.attempts == 0), "{all:?}");
    }
    assert_eq!(open(store, &b), ["b-1", "b-2"]);
    assert_eq!(open(store, &d), ["d-1"]);
    // The others' settled rows are theirs to prune.
    assert!(store.outbox_delivered(&b, b1, t0()).unwrap());
    assert!(store.outbox_delivered(&d, d1, t0()).unwrap());
    let later = t0() + Duration::hours(1);
    assert_eq!(store.outbox_prune_of(&a, "approval.", later).unwrap(), 0);
    assert_eq!(store.outbox_prune_of(&b, "approval.", later).unwrap(), 1);
    assert_eq!(store.outbox_prune_of(&d, "approval.", later).unwrap(), 1);
    assert_eq!(open(store, &a), ["a-1", "a-2"]);
    assert_eq!(open(store, &b), ["b-2"]);
}

/// The export cursors of a tenant chain, as the superuser: registering, reading, marking,
/// committing and holding a prune act on the tenant's own cursor rows and against its own
/// chain's head, never another tenant's or the default chain's.
#[test]
fn a_tenants_export_cursors_past_row_security_are_its_own_only() {
    let Some(config) = base("a_tenants_export_cursors_past_row_security_are_its_own_only") else {
        return;
    };
    let schema = Schema::new(config);
    let log = crate::audit::signed(&schema, &crate::audit::issuer(), 100);
    let (a, b) = (t("acme"), t("beta"));
    for i in 0..3 {
        log.chain_append(&b, record(i), PLAIN).unwrap();
        log.append(record(i)).unwrap();
    }
    for i in 0..5 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    let spec = ExportSinkSpec {
        name: "siem".into(),
        max_lag_records: None,
        start: ExportStart::Now,
    };
    let ca = log.chain_export_cursors(&a).unwrap();
    let cb = log.chain_export_cursors(&b).unwrap();
    // Beta and the default chain first.
    assert_eq!(
        cb.export_register(std::slice::from_ref(&spec), t0())
            .unwrap()[0]
            .delivered_seq,
        3
    );
    assert_eq!(
        log.export_register(std::slice::from_ref(&spec), t0())
            .unwrap()[0]
            .delivered_seq,
        3
    );
    let ra = ca
        .export_register(
            &[ExportSinkSpec {
                start: ExportStart::Beginning,
                ..spec.clone()
            }],
            t0(),
        )
        .unwrap();
    assert_eq!((ra.len(), ra[0].delivered_seq), (1, 0));
    assert_eq!(ca.export_cursors().unwrap().len(), 1);
    assert_eq!(ca.export_head().unwrap(), 5);
    assert_eq!(cb.export_head().unwrap(), 3);
    // A's cursor moves within A's chain, and past beta's head.
    let hash = |seq: u64| log.chain_range(&a, seq, 1).unwrap()[0].entry_hash.clone();
    ca.export_mark_inflight("siem", 4).unwrap();
    assert_eq!(
        cb.export_cursor("siem").unwrap().unwrap().inflight_through,
        None
    );
    let moved = ca
        .export_commit(
            "siem",
            &ExportProgress {
                after: 0,
                through: 4,
                through_hash: hash(4),
                last_sent: Some(4),
            },
            t0(),
        )
        .unwrap();
    assert_eq!(moved.delivered_seq, 4);
    assert_eq!(cb.export_cursor("siem").unwrap().unwrap().delivered_seq, 3);
    assert_eq!(log.export_cursor("siem").unwrap().unwrap().delivered_seq, 3);
    // Beta cannot commit past its own head, though A's is further.
    let past = cb.export_commit(
        "siem",
        &ExportProgress {
            after: 3,
            through: 4,
            through_hash: hash(4),
            last_sent: Some(4),
        },
        t0(),
    );
    assert!(past.is_err(), "{past:?}");
    assert_eq!(cb.export_cursor("siem").unwrap().unwrap().delivered_seq, 3);
    // Each chain's prune is held by its own cursor.
    assert_eq!(ca.export_prune_hold().unwrap().map(|h| h.0), Some(4));
    assert_eq!(cb.export_prune_hold().unwrap().map(|h| h.0), Some(3));
    // A new set of A's sinks marks only A's other rows inactive.
    ca.export_register(&[], t0()).unwrap();
    assert!(!ca.export_cursor("siem").unwrap().unwrap().active);
    assert!(cb.export_cursor("siem").unwrap().unwrap().active);
    assert!(log.export_cursor("siem").unwrap().unwrap().active);
}

/// A schema at version 16 with notices in the outbox, open and settled: migration 17 keeps
/// every row as the default tenant's, rewrites no table it changes, and adds the empty table
/// of the tenants' export cursors, both under row-level security.
#[test]
fn migration_17_keeps_every_notice_and_rewrites_no_table() {
    let Some(base) = base("migration_17_keeps_every_notice_and_rewrites_no_table") else {
        return;
    };
    let schema = Schema::new(base.clone());
    let mut config = base;
    config.schema = fresh("pgnotify");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 16).unwrap();
    assert_eq!(at.version, 16);
    let s = config.schema.clone();
    let admin = &schema.admin;
    admin
        .execute_batch(&format!(
            "SET search_path TO {s};
             SELECT pg_catalog.set_config('attenuo.scope', 'platform', false);
             INSERT INTO notice_outbox (event_id, kind, approval_id, body, created_at) \
                 SELECT 'event-' || g, 'approval.pending', 'about-' || g, \
                 decode('00', 'hex'), 0 FROM generate_series(1, 5000) g;
             UPDATE notice_outbox SET delivered_at = 1 WHERE id % 2 = 0;
             RESET search_path;"
        ))
        .unwrap();
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let filenode = || {
        int(&format!(
            "SELECT pg_relation_filenode('{s}.notice_outbox')::bigint"
        ))
    };
    let before = filenode();
    let done = PostgresLeaseStore::migrate_to_for_tests(&config, 17).unwrap();
    assert_eq!((done.version, done.migrated_from), (17, Some(16)));
    assert_eq!(filenode(), before, "migration 17 rewrote the outbox");
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.notice_outbox WHERE tenant = 'default'"
        )),
        5000
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.notice_outbox WHERE delivered_at IS NULL"
        )),
        2500
    );
    assert_eq!(
        int(&format!("SELECT count(*) FROM {s}.tenant_export_cursors")),
        0
    );
    for table in ["notice_outbox", "tenant_export_cursors"] {
        assert_eq!(
            int(&format!(
                "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = '{s}' AND c.relname = '{table}' \
                 AND c.relrowsecurity AND c.relforcerowsecurity"
            )),
            1,
            "{table} is under row-level security"
        );
    }
    // The notices read as the default tenant's, and as no other tenant's, once the schema
    // is current (a store opens only then).
    PostgresLeaseStore::migrate(&config).unwrap();
    let store = PostgresLeaseStore::open(
        &config,
        &attenuo_audit::postgres::lead_for_tests(&config).unwrap(),
    )
    .unwrap();
    assert_eq!(
        store
            .outbox_open_count_of(&TenantId::default_tenant(), "approval.")
            .unwrap(),
        2500
    );
    assert_eq!(
        store.outbox_open_count_of(&t("acme"), "approval.").unwrap(),
        0
    );
    drop(store);
    drop_schema(admin, &config);
}

/// A schema at version 17 with rows in `audit_meta` (and the large tables next to it):
/// migration 18 replaces the guard of `audit_meta`, adds the empty `tenant_names` (with its
/// guard and its platform policy) and the format gate of both audit chains, and rewrites no
/// table; `min_reader_version` stays 1, every key keeps its value, and the new
/// guard holds the markers.
#[test]
fn migration_18_adds_the_tenant_names_and_rewrites_no_table() {
    let Some(base) = base("migration_18_adds_the_tenant_names_and_rewrites_no_table") else {
        return;
    };
    let schema = Schema::new(base.clone());
    let mut config = base;
    config.schema = fresh("pgnames");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 17).unwrap();
    assert_eq!(at.version, 17);
    let s = config.schema.clone();
    let admin = &schema.admin;
    admin
        .execute_batch(&format!(
            "SET search_path TO {s};
             SELECT pg_catalog.set_config('attenuo.scope', 'platform', false);
             INSERT INTO audit_meta (key, value) VALUES ('dpop_max_iat', '7');
             INSERT INTO notice_outbox (event_id, kind, approval_id, body, created_at) \
                 SELECT 'event-' || g, 'approval.pending', 'about-' || g, \
                 decode('00', 'hex'), 0 FROM generate_series(1, 2000) g;
             INSERT INTO leases (id, parent, expires_at) \
                 SELECT 'l' || g, NULL, '2030-01-01T00:00:00Z' FROM generate_series(1, 2000) g;
             RESET search_path;"
        ))
        .unwrap();
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let text = |sql: &str| admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
    let meta = || {
        text(&format!(
            "SELECT string_agg(key || '=' || value, ',' ORDER BY key) FROM {s}.audit_meta"
        ))
    };
    let tables = [
        "audit_meta",
        "audit",
        "audit_head",
        "notice_outbox",
        "leases",
    ];
    let filenodes = || -> Vec<i64> {
        tables
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let before = filenodes();
    let meta_before = meta();
    assert!(
        meta_before.contains("min_reader_version=1"),
        "{meta_before}"
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_class WHERE oid = to_regclass('{s}.tenant_names')"
        )),
        0
    );
    let done = PostgresLeaseStore::migrate_to_for_tests(&config, 18).unwrap();
    assert_eq!((done.version, done.migrated_from), (18, Some(17)));
    assert_eq!(filenodes(), before, "migration 18 rewrote a table");
    assert_eq!(meta(), meta_before);
    assert_eq!(int(&format!("SELECT count(*) FROM {s}.tenant_names")), 0);
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_trigger t WHERE NOT t.tgisinternal AND t.tgname IN \
             ('tenant_names_guard', 'tenant_names_no_delete', 'tenant_names_no_truncate') \
             AND t.tgrelid = '{s}.tenant_names'::regclass"
        )),
        3
    );
    // The format gate on both audit chains.
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_trigger t WHERE NOT t.tgisinternal AND \
             ((t.tgname = 'audit_format_gate' AND t.tgrelid = '{s}.audit'::regclass) OR \
              (t.tgname = 'tenant_audit_format_gate' \
               AND t.tgrelid = '{s}.tenant_audit'::regclass))"
        )),
        2
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_class c WHERE c.oid = '{s}.tenant_names'::regclass \
             AND c.relrowsecurity AND c.relforcerowsecurity"
        )),
        1,
        "tenant_names is a platform table, read and written in platform scope only"
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_policy WHERE polrelid = '{s}.tenant_names'::regclass"
        )),
        1
    );
    // The replaced guard holds a marker once written.
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.audit_meta (key, value) VALUES ('tenancy', '{{}}')"
        ))
        .unwrap();
    let err = admin
        .execute_batch(&format!(
            "UPDATE {s}.audit_meta SET value = 'x' WHERE key = 'tenancy'"
        ))
        .unwrap_err()
        .to_string();
    assert!(err.contains("never changed"), "{err}");
    // Migrated on to the build's version, the store opens with its expected triggers.
    PostgresLeaseStore::migrate(&config).unwrap();
    let store = PostgresLeaseStore::open(
        &config,
        &attenuo_audit::postgres::lead_for_tests(&config).unwrap(),
    )
    .unwrap();
    drop(store);
    drop_schema(admin, &config);
}
