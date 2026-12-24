//! Turning customer-held keys on for a Postgres schema (ADR-0040 section 8): the state each
//! write of the step leaves (`common/enabling.rs`).

use std::sync::Arc;

use attenuo_audit::value_seal::testing::{TestSealer, TestSealing};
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

/// The stores of one node must have read the same keys. Sealed ones are compared as they are
/// stored, so no key service is asked: the same rows agree, and other ones do not, also when
/// they hold the same keys sealed again.
#[test]
fn enable_encryption_a_node_compares_sealed_keys_as_they_are_stored() {
    on_schema(
        "enable_encryption_a_node_compares_sealed_keys_as_they_are_stored",
        |schema, s, _| {
            let (config, fence) = (&schema.config, &schema.fence);
            attenuo_audit::read_as_sealed_build_for_tests(&config.schema);
            let clear = (s.budget_meta)();
            s.record();
            s.keys();
            s.seal(&TestSealer::new("default"));
            let sealing = Arc::new(TestSealing::default());
            sealing.on_call(|_, _| panic!("a key was asked for"));
            let leases = PostgresLeaseStore::open_sealed(config, fence, sealing).unwrap();
            let log = Arc::new(signed(schema, &issuer(), 1));
            let cluster = ClusterStore::open(config, fence, "node-1")
                .unwrap()
                .with_lease_store(&leases)
                .with_records(log);
            cluster.check_versions().unwrap();
            for name in crate::common::enabling::HMAC_KEYS {
                let before = (s.budget_meta)()[name].clone();
                s.set(
                    name,
                    &TestSealer::new("default").hmac_key(name, &clear[name]),
                );
                let e = cluster.check_versions().unwrap_err().to_string();
                assert!(e.contains("are not the ones this node read"), "{e}");
                s.set(name, &before);
                cluster.check_versions().unwrap();
            }
        },
    );
}
