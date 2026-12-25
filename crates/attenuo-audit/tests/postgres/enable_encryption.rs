//! Turning customer-held keys on for a Postgres schema (ADR-0040 section 8): the state each
//! write of the step leaves (`common/enabling.rs`).

use std::sync::Arc;

use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::{
    AuditLog, AuditRetention, AuditSink, ClusterStore, EncryptionState, PostgresAudit,
    PostgresLeaseStore, PruneLimits,
};

use crate::audit::{issuer, prune_record, signed, sql};
use crate::common::enabling::{
    a_raised_gate_alone_is_not_the_step, a_sealed_entry_is_looked_for_after_the_steps_record,
    rows_no_step_leaves_are_refused, sealed_keys_need_a_sealing,
    the_state_follows_the_writes_of_the_step, Raw,
};
use crate::common::record;
use crate::tenant_chain::ready;
use crate::Schema;

fn on_schema(test: &str, check: impl FnOnce(&Schema, &Raw<'_>, &PostgresAudit)) {
    let Some(schema) = ready(test) else {
        return;
    };
    let log = signed(&schema, &issuer(), 1);
    let raw = Raw {
        log: &log,
        rows: &schema.admin,
        state: &|| log.encryption_state(),
        sql: &|text| sql(&schema, text).unwrap(),
        budget_meta: &|| {
            let of = |name: &str| {
                let text = format!("SELECT value FROM budget_meta WHERE key = '{name}'");
                schema
                    .admin
                    .with_write_tx(|_, tx| tx.value_text(&text))
                    .unwrap()
            };
            crate::common::enabling::HMAC_KEYS
                .iter()
                .map(|name| ((*name).to_owned(), of(name)))
                .collect()
        },
    };
    check(&schema, &raw, &log);
}

#[test]
fn enable_encryption_state_is_read_back_after_every_write() {
    on_schema(
        "enable_encryption_state_is_read_back_after_every_write",
        |_, s, _| the_state_follows_the_writes_of_the_step(s),
    );
}

#[test]
fn enable_encryption_rows_the_step_never_leaves_are_not_a_state() {
    on_schema(
        "enable_encryption_rows_the_step_never_leaves_are_not_a_state",
        |_, s, _| rows_no_step_leaves_are_refused(s),
    );
}

#[test]
fn enable_encryption_is_not_a_raised_reader_version() {
    on_schema(
        "enable_encryption_is_not_a_raised_reader_version",
        |_, s, _| a_raised_gate_alone_is_not_the_step(s),
    );
}

#[test]
fn enable_encryption_searches_no_row_before_the_record() {
    on_schema(
        "enable_encryption_searches_no_row_before_the_record",
        |schema, s, _| {
            // The table refuses a change of a row but in this mode.
            let sql = |text: &str| {
                sql(
                    schema,
                    &format!(
                        "SET LOCAL session_replication_role = replica; {text}; \
                         SET LOCAL session_replication_role = origin"
                    ),
                )
                .unwrap()
            };
            a_sealed_entry_is_looked_for_after_the_steps_record(&Raw { sql: &sql, ..*s });
        },
    );
}

/// The record of the step pruned from the chain still counts, by an anchor the log trusts. One
/// that was only planted does not.
#[test]
fn enable_encryption_record_pruned_still_counts() {
    on_schema(
        "enable_encryption_record_pruned_still_counts",
        |schema, s, log| {
            the_state_follows_the_writes_of_the_step(s);
            for i in 1..4 {
                log.append(record(i)).unwrap();
                log.settle_checkpoints().unwrap();
            }
            let limits = PruneLimits {
                min_age: time::Duration::ZERO,
                sink: None,
                now: time::OffsetDateTime::now_utc(),
            };
            log.prune_through_expecting(3, None, &Default::default(), &limits, &prune_record)
                .unwrap();
            while !log.prune_step(100).unwrap().done {}
            s.is(EncryptionState::Enabled);
            // The same anchor, neither done nor signed by a key of the log.
            sql(
                schema,
                "ALTER TABLE audit_anchors DISABLE TRIGGER USER; \
                 UPDATE audit_anchors SET state = 'deleting', signature = 'AAAA'; \
                 ALTER TABLE audit_anchors ENABLE TRIGGER USER",
            )
            .unwrap();
            assert!((s.state)().is_err());
        },
    );
}

#[test]
fn enable_encryption_sealed_keys_need_a_sealing() {
    on_schema(
        "enable_encryption_sealed_keys_need_a_sealing",
        |schema, s, _| {
            let (config, fence) = (&schema.config, &schema.fence);
            attenuo_audit::read_as_sealed_build_for_tests(&config.schema);
            sealed_keys_need_a_sealing(s, &|| PostgresLeaseStore::open(config, fence), &|| {
                PostgresLeaseStore::open_for_key_rows(config, fence)
            });
            assert!(signed(schema, &issuer(), 1).verify_chain().unwrap().ok);
        },
    );
}

/// The stores of one node must charge under the keys that stand in the store. The check asks no
/// key service, so it takes sealed ones up as they are: a node that has not opened its keys goes
/// on with them, and one that has opens the new ones first and holds them to its own. Once they
/// were found to be others, the check refuses the node until its own are back.
#[test]
fn enable_encryption_a_node_with_other_run_limit_keys_is_refused() {
    on_schema(
        "enable_encryption_a_node_with_other_run_limit_keys_is_refused",
        |schema, s, _| {
            let (config, fence) = (&schema.config, &schema.fence);
            attenuo_audit::read_as_sealed_build_for_tests(&config.schema);
            let clear = (s.budget_meta)();
            s.record();
            s.keys();
            let sealing = Arc::new(TestSealing::default());
            let sealer = sealing.sealer("default");
            s.seal(&sealer);
            let leases = PostgresLeaseStore::open_sealed(config, fence, sealing.clone()).unwrap();
            let log = Arc::new(signed(schema, &issuer(), 1));
            let cluster = ClusterStore::open(config, fence, "node-1")
                .unwrap()
                .with_lease_store(&leases)
                .with_records(log);
            let keys = leases.run_limit_keys();
            let check = || {
                sealing.on_call(|_, _| panic!("a key was asked for"));
                let checked = cluster.check_versions();
                sealing.no_hook();
                checked.map_err(|e| e.to_string())
            };
            let put = |name: &str, key: &str| s.set(name, &sealer.hmac_key(name, key));
            check().unwrap();
            for name in crate::common::enabling::HMAC_KEYS {
                put(name, &clear[name]);
                check().unwrap();
            }
            keys.open(sealing.clone()).unwrap();
            for name in crate::common::enabling::HMAC_KEYS {
                // The same key, sealed again.
                put(name, &clear[name]);
                assert!(keys.are_open());
                check().unwrap();
                assert!(!keys.are_open() && !keys.were_replaced());
                keys.open(sealing.clone()).unwrap();
                assert!(keys.are_open());
                // Another key.
                let own = (s.budget_meta)()[name].clone();
                put(name, &"cd".repeat(32));
                check().unwrap();
                let e = keys.open(sealing.clone()).unwrap_err().to_string();
                let others = "are not the ones this node read";
                assert!(e.contains(others), "{e}");
                assert!(keys.were_replaced());
                for _ in 0..2 {
                    let e = check().unwrap_err();
                    assert!(e.contains(others), "{e}");
                }
                s.set(name, &own);
                check().unwrap();
                keys.open(sealing.clone()).unwrap();
            }
        },
    );
}
