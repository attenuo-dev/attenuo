//! Rows of a SQLite store put in with plain SQL, for the entries that no store would write.

use attenuo_audit::AuditEntry;
use rusqlite::{params, Connection};

/// Put `e` into the table of the default chain, or of `tenant`'s, with every column as a store writes it.
pub fn insert(c: &Connection, tenant: Option<&str>, e: &AuditEntry) -> rusqlite::Result<usize> {
    let r = &e.record;
    let stored: serde_json::Value = serde_json::from_str(&e.stored_json()).unwrap();
    let at = stored["at"].as_str().unwrap();
    let policy_ids = if e.is_sealed() {
        String::new()
    } else {
        serde_json::to_string(&r.policy_ids).unwrap()
    };
    let (table, columns, value) = match tenant {
        None => ("audit", "", String::new()),
        Some(t) => ("tenant_audit", "tenant, ", format!("'{t}', ")),
    };
    c.execute(
        &format!(
            "INSERT INTO {table} ({columns}seq, prev_hash, entry_hash, at, decision, reason, \
             originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
             arguments_digest, session_id, policy_ids, record_json, kind, chain_id) \
             VALUES ({value}?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, \
             ?16, ?17, ?18, ?19)"
        ),
        params![
            e.seq as i64,
            e.prev_hash,
            e.entry_hash,
            at,
            r.decision.as_str(),
            r.reason,
            r.originating_subject,
            serde_json::to_string(&r.agents).unwrap(),
            r.chain_depth as i64,
            r.chain_digest,
            serde_json::to_string(&r.leases).unwrap(),
            r.server,
            r.tool,
            r.arguments_digest,
            r.session_id,
            policy_ids,
            e.stored_json(),
            r.kind.as_str(),
            r.chain_id,
        ],
    )
}
