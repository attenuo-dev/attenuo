//! A record with members this version does not know, in the rows of a Postgres store: the
//! signed verify names it, and every other reader refuses the row.

use attenuo_audit::{AuditChainsIn, AuditEntry, AuditError, AuditLog, AuditSink};
use attenuo_core::TenantId;
use serde_json::json;

use crate::audit::{log, setup, sql};
use crate::common::record;
use crate::newer::{issuer, keys, Log};
use crate::tenant_chain::PLAIN;

/// SQL that puts the rows of `log` in the place of what the chain holds, with the triggers off,
/// as only a superuser can, and moves its head over them.
fn rows_sql(tenant: Option<&str>, log: &Log) -> String {
    let (prefix, column, value, of) = match tenant {
        None => ("", "", String::new(), String::new()),
        Some(t) => (
            "tenant_",
            "tenant, ",
            format!("'{t}', "),
            format!(" WHERE tenant = '{t}'"),
        ),
    };
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let list = |v: serde_json::Result<String>| q(&v.unwrap());
    let mut out = format!(
        "SET LOCAL session_replication_role = replica; DELETE FROM {prefix}audit{of}; \
         DELETE FROM {prefix}checkpoints{of}; "
    );
    for v in &log.entries {
        let e: AuditEntry = serde_json::from_value(v.clone()).unwrap();
        let r = &e.record;
        out += &format!(
            "INSERT INTO {prefix}audit ({column}seq, prev_hash, entry_hash, record_id, at, \
             decision, reason, originating_subject, agents, chain_depth, chain_digest, leases, \
             server, tool, arguments_digest, session_id, policy_ids, record_json, kind, \
             chain_id, epoch) VALUES ({value}{}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, \
             {}, {}, {}, {}, {}, {}, {}, 1); ",
            e.seq,
            q(&e.prev_hash),
            q(&e.entry_hash),
            q(&r.id.to_string()),
            q(v["record"]["at"].as_str().unwrap()),
            q(r.decision.as_str()),
            q(&r.reason),
            q(&r.originating_subject),
            list(serde_json::to_string(&r.agents)),
            r.chain_depth,
            q(&r.chain_digest),
            list(serde_json::to_string(&r.leases)),
            q(&r.server),
            q(&r.tool),
            q(&r.arguments_digest),
            r.session_id.as_deref().map_or("NULL".into(), q),
            list(serde_json::to_string(&r.policy_ids)),
            q(&e.stored_json()),
            q(r.kind.as_str()),
            r.chain_id.as_deref().map_or("NULL".into(), q),
        );
    }
    for c in &log.checkpoints {
        let text = |m: &str| q(c[m].as_str().unwrap());
        out += &format!(
            "INSERT INTO {prefix}checkpoints ({column}seq, head_hash, at, kid, signature) VALUES \
             ({value}{}, {}, {}, {}, {}); ",
            c["seq"],
            text("head_hash"),
            text("at"),
            text("kid"),
            text("signature")
        );
    }
    let last = log.entries.len() as u64;
    let heads = if tenant.is_some() {
        "tenant_audit_heads"
    } else {
        "audit_head"
    };
    out + &format!(
        "UPDATE {heads} SET seq = {last}, entry_hash = {}{of}",
        q(&log.hash_at(last))
    )
}

fn with_newer(tenant: &TenantId, signed: &[u64], i: &attenuo_token::Issuer) -> Log {
    Log::of(tenant, 1100, signed, i, |seq, r| {
        if seq == 3 || seq == 1050 {
            r["of_later"] = json!({ "a": 1 });
        }
    })
}

#[test]
fn a_postgres_store_verifies_past_it_and_refuses_it_elsewhere() {
    let Some(schema) = setup("a_postgres_store_verifies_past_it_and_refuses_it_elsewhere") else {
        return;
    };
    let i = issuer();
    let s = log(&schema);
    s.append(record(0)).unwrap();
    let default = TenantId::default_tenant();
    let newer = with_newer(&default, &[2, 1100], &i);
    sql(&schema, &rows_sql(None, &newer)).unwrap();
    let r = s.verify_chain_signed(&keys(&i)).unwrap();
    assert!(!r.ok && r.only_newer(), "{r:?}");
    assert_eq!(r.newer_records.unwrap().entries, 2);
    assert_eq!(s.verify_chain().unwrap().first_bad_seq, Some(3));
    assert!(matches!(
        s.range(3, 1),
        Err(AuditError::Corrupt { seq: 3, .. })
    ));
    // No checkpoint covers the second one.
    let newer = with_newer(&default, &[1000], &i);
    sql(&schema, &rows_sql(None, &newer)).unwrap();
    let r = s.verify_chain_signed(&keys(&i)).unwrap();
    assert_eq!(r.first_bad_seq, Some(1050));
    assert!(!r.only_newer());
}

#[test]
fn a_tenants_chain_on_postgres_is_read_the_same_way() {
    let Some(schema) = setup("a_tenants_chain_on_postgres_is_read_the_same_way") else {
        return;
    };
    let i = issuer();
    let s = log(&schema);
    let acme = TenantId::parse("acme").unwrap();
    s.chain_append(&acme, record(0), PLAIN).unwrap();
    let newer = with_newer(&acme, &[1100], &i);
    sql(&schema, &rows_sql(Some("acme"), &newer)).unwrap();
    let r = s.chain_verify_signed(&acme, &keys(&i)).unwrap();
    assert!(!r.ok && r.only_newer(), "{r:?}");
    assert_eq!(s.chain_verify(&acme).unwrap().first_bad_seq, Some(3));
}
