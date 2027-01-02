//! Every piece of SQL in the code of the SQLite and Postgres stores that names a lease-store
//! table also names `tenant` (ADR-0039, plan PR 3 and 3b), so that a statement cannot read or
//! change another tenant's rows by leaving the filter out. [`NO_TENANT`] and
//! [`PG_NO_TENANT`] list the few statements that work across every tenant on purpose, each
//! with the reason.
//!
//! The sources are `attenuo-audit/src/sqlite.rs` and `attenuo-audit/src/sqlite/`, and
//! `attenuo-audit/src/postgres.rs` (if there is one) and `attenuo-audit/src/postgres/`,
//! without test code (see `tests/source_scan/mod.rs`) and without `migrations.rs` and
//! `schema.rs`, which make the tables. A literal is SQL that names a table when `FROM`,
//! `JOIN`, `INTO` or `UPDATE` (any case) is followed by the name of a table of [`TABLES`], or
//! by `{` (a table name filled in at run time). Each such literal must hold the word `tenant`,
//! or contain the snippet of exactly one entry of the store's list in that file; each entry
//! must be found exactly once.
//!
//! What it cannot see: a word `tenant` that is in the literal but does not filter (a column
//! list only); a statement split over several literals (each is checked alone). That a filter
//! is right, not only present, is the job of the conformance cases
//! (`tests/conformance/cases/tenants.rs`, and every case run a second time for another
//! tenant).

mod source_scan;

use source_scan::{ident_byte, lex, literals, workspace_sources};

/// The lease-store tables that hold a `tenant` column (`lease_prune_state` and
/// `lease_prune_runs` on Postgres only, where the lease-prune sweep state is kept in the
/// database), the tables of the tenants' audit chains (schema 14; `tenant_audit_heads` on
/// Postgres only), the pending records (schema 15, Postgres only), and the tables of the
/// customer-held keys (schema 21).
const TABLES: &[&str] = &[
    "leases",
    "lease_bindings",
    "lease_subjects",
    "lease_resources",
    "lease_cnf",
    "hop_limits",
    "run_labels",
    "run_spans",
    "run_span_counts",
    "approvals",
    "budget_counters",
    "budget_charges",
    "user_windows",
    "user_window_charges",
    "lease_sessions",
    "lease_prune_state",
    "lease_prune_runs",
    "chain_meta",
    "tenant_audit",
    "tenant_audit_heads",
    "tenant_checkpoints",
    "tenant_audit_anchors",
    "audit_pending",
    "encryption_keys",
    "encryption_state",
    "encryption_forget",
    "encryption_replaced",
    "delegated_keys",
    "sink_notes",
    "key_history",
    "user_connections",
];

/// Tables that hold no `tenant` column on purpose, and so are not in [`TABLES`]: `(table, why)`.
/// A statement on one of them is not checked here.
const PLATFORM_TABLES: &[(&str, &str)] = &[
    (
        "console_used_sign_ins",
        "the marks of used console sign-ins (ADR-0050): console operators are platform operators \
         (a role mapping's scope is `platform` or absent), so a sign-in belongs to no tenant",
    ),
    (
        "console_sessions",
        "console sessions (schema 12): the same; tenant-scoped console roles are a later item",
    ),
    (
        "console_accounts",
        "the accounts of console operators (schema 22): they belong to the console's one \
         provider, and each statement names the issuer",
    ),
    (
        "console_groups",
        "the groups of those accounts (schema 22): the same",
    ),
    (
        "console_group_members",
        "which account is in which of those groups (schema 22): the same",
    ),
    (
        "console_scim_state",
        "the change counter of those accounts, the cancel counter of the sign-ins and the settings that tie a sign-in to one \
         (schema 22): one row for the store",
    ),
];

/// `(file under crates, snippet, why it needs no tenant)`.
const NO_TENANT: &[(&str, &str, &str)] = &[
    (
        "attenuo-audit/src/sqlite/restored.rs",
        "UPDATE leases SET revoked_at = ?1 WHERE revoked_at IS NULL",
        "the start of a server on a restored backup: it ends the access of every tenant, before \
         it serves any",
    ),
    (
        "attenuo-audit/src/sqlite/restored.rs",
        "DELETE FROM run_spans",
        "the same: what a revocation deletes, for the leases of every tenant",
    ),
    (
        "attenuo-audit/src/sqlite/restored.rs",
        "DELETE FROM run_span_counts",
        "the same: what a revocation deletes, for the leases of every tenant",
    ),
    (
        "attenuo-audit/src/sqlite/restored.rs",
        "DELETE FROM budget_counters WHERE kind IN (?1, ?2, ?3)",
        "the same: what a revocation deletes, for the leases of every tenant",
    ),
    (
        "attenuo-audit/src/sqlite/restored.rs",
        "DELETE FROM budget_charges WHERE kind IN (?1, ?2, ?3)",
        "the same: what a revocation deletes, for the leases of every tenant",
    ),
    (
        "attenuo-audit/src/sqlite/restored.rs",
        "DELETE FROM user_connections",
        "the same start: it ends the sign-ins of every tenant's users at tools",
    ),
    (
        "attenuo-audit/src/sqlite/approvals.rs",
        "SELECT count(*) FROM (SELECT 1 FROM approvals WHERE chain_id = ?1 LIMIT ?2)",
        "how many approvals a run has, up to a cap, which only chooses how its listing is read: \
         the index on the run does not hold the tenant, and naming it would read each row from \
         the table; the statements that read the rows name the tenant, and no caller sees the \
         count",
    ),
    (
        "attenuo-audit/src/sqlite/approvals.rs",
        "SELECT min(position) FROM (SELECT position FROM approvals",
        "where a slice of the approvals listing ends: a slice is a number of rows of the table, \
         whoever's they are, so that its cost is bounded. It gives one position, which only \
         bounds the next statement, and that one names the tenant; no caller sees it",
    ),
    (
        "attenuo-audit/src/sqlite/enable_encryption.rs",
        "SELECT 1 FROM encryption_keys LIMIT 1",
        "how far turning customer-held keys on came: a key row of any tenant is a trace of the \
         step; it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/encryption_rows.rs",
        "SELECT EXISTS (SELECT 1 FROM {table})",
        "whether one of the console's account tables has a row: they have no tenant column \
         (the table's name is filled in from a fixed list of them)",
    ),
    (
        "attenuo-audit/src/sqlite/enable.rs",
        "SELECT EXISTS (SELECT 1 FROM chain_meta LIMIT 1)",
        "the store's tenancy state: whether any tenant chain exists, whatever its tenant, so \
         that tenant rows without a tenancy marker are refused; it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/enable.rs",
        "OR EXISTS (SELECT 1 FROM tenant_audit)",
        "the enable command's write: the same check again inside the transaction that writes \
         the marker, over every tenant's chain rows; it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/enable.rs",
        "SELECT EXISTS (SELECT 1 FROM tenant_audit)",
        "the enable command's checks: a store with any tenant chain row, of any tenant, is \
         refused (`tenant_rows`); it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/enable_encryption.rs",
        "SELECT 1 FROM chain_meta LIMIT 1",
        "the checks before encryption is turned on: a store with a tenant chain, of any tenant, \
         is refused (`tenancy`); it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/enable_encryption.rs",
        "SELECT 1 FROM tenant_audit LIMIT 1",
        "the same check, for a tenant's chain rows",
    ),
    (
        "attenuo-audit/src/sqlite/signer.rs",
        "SELECT EXISTS (SELECT 1 FROM chain_meta)",
        "the signer's pass: whether the store holds any tenant chain at all, so that a store \
         with the default chain only skips the tenants' part of the pass; it reads no row",
    ),
    (
        "attenuo-audit/src/sqlite/leases.rs",
        "SELECT EXISTS (SELECT 1 FROM run_span_counts)",
        "a check of the whole table for the `testing` hook that reports whether any run has \
         a span count; it reads no row's data and serves no tenant",
    ),
    (
        "attenuo-audit/src/sqlite/retention.rs",
        "FROM leases l WHERE l.parent IS NULL",
        "audit retention: the oldest audit record any live top lease still needs. The audit \
         chain is shared by every tenant, so the floor must count the leases of every tenant",
    ),
    (
        "attenuo-audit/src/sqlite/compact.rs",
        "SELECT * FROM {} ORDER BY {}",
        "`attenuo audit compact`: the copy of every table, row for row, into the new file. It \
         copies the whole file, every tenant's rows with their `tenant`",
    ),
    (
        "attenuo-audit/src/sqlite/compact.rs",
        "SELECT {alias}, * FROM {} ORDER BY {alias}",
        "`attenuo audit compact`: the same copy, for a table read with its rowid",
    ),
    (
        "attenuo-audit/src/sqlite/backup.rs",
        "SELECT {column} FROM {table} WHERE {} AND seq = ?2",
        "`attenuo audit backup`: one value at a seq of one chain; the filter put in is \
         `tenant = ?1` for a tenant's chain (`ChainRows::own`), and the default chain's tables \
         have no such column",
    ),
    (
        "attenuo-audit/src/sqlite/backup.rs",
        "SELECT COALESCE(MAX(seq), 0) FROM {} WHERE {}",
        "`attenuo audit backup`: the head of one chain, with the same filter",
    ),
    (
        "attenuo-audit/src/sqlite/backup.rs",
        "SELECT through_seq, through_hash, prune_seq, prune_entry_hash, previous_through_seq",
        "`attenuo audit backup`: the prune anchors of one chain, with the same filter",
    ),
    (
        "attenuo-audit/src/sqlite/backup.rs",
        "SELECT seq, head_hash FROM {} WHERE {} AND seq >= ?2",
        "`attenuo audit backup`: the checkpoints of one chain, with the same filter",
    ),
    (
        "attenuo-audit/src/sqlite/import_source.rs",
        "SELECT EXISTS (SELECT 1 FROM {})",
        "`attenuo store import`: the check that a file with no tenancy marker holds no row \
         of the tenants' export cursors or names, of any tenant; it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/import_source.rs",
        "SELECT EXISTS (SELECT 1 FROM {} GROUP BY {} HAVING count(*) > 1)",
        "`attenuo store import`: the check that no tenant table of the file holds two rows of \
         one key, the tenant part of the key, across every tenant; it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/import_source.rs",
        "SELECT EXISTS (SELECT 1 FROM {} WHERE length(CAST({} AS BLOB)) > ?1)",
        "`attenuo store import`: the check that no value of a column is larger than the \
         import reads, of any tenant, before the tenancy judge reads the chain tables' rows \
         whole and before the checks of the tenant tables read tenants back; it reads no \
         row's data",
    ),
    (
        "attenuo-audit/src/sqlite/import_source.rs",
        "SELECT count(*) FROM {}",
        "`attenuo store import`: the rows each tenant table of the file holds, every tenant's, \
         to compare with the rows the copy takes; it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/import_source.rs",
        "SELECT {} FROM {} {filter} ORDER BY {}",
        "`attenuo store import`: reads every row of the file for the copy to Postgres, every \
         tenant's rows with their `tenant` (a column of the copy like any other)",
    ),
    (
        "attenuo-audit/src/sqlite/import_source.rs",
        "SELECT EXISTS (SELECT 1 FROM {}{filter})",
        "`attenuo store import`: the check that the file holds no key row, sealing time or \
         forget marker of any tenant, and no wrapped blind key (schema 21), which this version \
         does not import; it reads no row's data",
    ),
    (
        "attenuo-audit/src/sqlite/tenant_import.rs",
        "SELECT kid FROM checkpoints UNION SELECT kid FROM audit_anchors",
        "`attenuo tenant import`: every key id that signed a row of any chain of the target, \
         every tenant's, so that a source key that serves another chain is refused \
         (`key_shared`); it reads the key ids only",
    ),
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "DELETE FROM run_span_counts",
        "the repair at open of rows that are not well formed (a count that is not a positive \
         integer); it runs before any tenant is served and is right for every tenant",
    ),
];

/// `(file under crates, snippet, why it needs no tenant)`, for the Postgres store.
const PG_NO_TENANT: &[(&str, &str, &str)] = &[
    (
        "attenuo-audit/src/postgres/enable_encryption.rs",
        "OR EXISTS (SELECT 1 FROM tenant_audit), ",
        "the checks of `attenuo store enable-encryption`: whether the store holds a tenant's \
         chain, whatever its tenant, or any pending record; it reads no row's data",
    ),
    (
        "attenuo-audit/src/postgres/enable_encryption.rs",
        "SELECT EXISTS (SELECT 1 FROM audit_pending)",
        "its first write: that no pending record of any tenant is left once the default \
         tenant's were moved into the log; it reads no row's data",
    ),
    (
        "attenuo-audit/src/postgres/trust.rs",
        "SELECT kid FROM checkpoints UNION SELECT kid FROM audit_anchors",
        "`attenuo tenant import`: every key id that signed a row of any chain of the target, \
         every tenant's, so that a source key that serves another chain is refused \
         (`key_shared`); it reads the key ids only",
    ),
    (
        "attenuo-audit/src/postgres/enable.rs",
        "SELECT EXISTS (SELECT 1 FROM chain_meta LIMIT 1)",
        "the store's tenancy state: whether any tenant chain exists, whatever its tenant, so \
         that tenant rows without a tenancy marker are refused; it reads no row's data",
    ),
    (
        "attenuo-audit/src/postgres/enable.rs",
        "OR EXISTS (SELECT 1 FROM tenant_audit)",
        "the enable command's write: the same check again inside the transaction that writes \
         the marker, over every tenant's chain rows; it reads no row's data",
    ),
    (
        "attenuo-audit/src/postgres/enable.rs",
        "SELECT EXISTS (SELECT 1 FROM tenant_audit)",
        "the enable command's checks: a store with any tenant chain row, of any tenant, is \
         refused (`tenant_rows`); it reads no row's data",
    ),
    (
        "attenuo-audit/src/postgres/retention.rs",
        "FROM leases l WHERE l.parent IS NULL",
        "audit retention: the oldest audit record any live top lease still needs. The audit \
         chain is shared by every tenant, so the floor must count the leases of every tenant",
    ),
    (
        "attenuo-audit/src/postgres/import.rs",
        "INSERT INTO {} ({}){} SELECT {} FROM unnest({})",
        "`attenuo store import`: the copy of every row of the file into an empty schema, every \
         tenant's rows with their `tenant` (a column of the copy like any other)",
    ),
    (
        "attenuo-audit/src/postgres/import.rs",
        "CURSOR FOR SELECT {} FROM {} ORDER BY {}",
        "`attenuo store import`: the digest of every copied table read back, every tenant's \
         rows, to compare with the digest of the file",
    ),
    (
        "attenuo-audit/src/postgres/import.rs",
        "CASE WHEN EXISTS (SELECT 1 FROM leases) THEN 'leases' END",
        "`attenuo store import`: the check that the target schema is empty, for every tenant",
    ),
    (
        "attenuo-audit/src/postgres/import.rs",
        "NOT EXISTS (SELECT 1 FROM lease_prune_state WHERE cursor IS NOT NULL OR sweep IS NOT NULL)",
        "`attenuo store import`: the check that no tenant's lease-prune sweep has begun in \
         the target schema",
    ),
    (
        "attenuo-audit/src/postgres/import.rs",
        "SELECT max(position) FROM approvals",
        "`attenuo store import`: the identity of `approvals.position` set past the largest \
         position copied; positions are numbered across every tenant",
    ),
    (
        "attenuo-audit/src/postgres/import.rs",
        "SELECT max(position) FROM user_connections",
        "`attenuo store import`: the identity of `user_connections.position` set past the \
         largest position copied; one identity numbers the sign-ins of every tenant",
    ),
    (
        "attenuo-audit/src/postgres/tls.rs",
        "cannot read a private key from {}",
        "an error message, not SQL: the word `from` is followed by a file name filled in at \
         run time",
    ),
];

/// The SQLite store's sources, as `(path under crates, text)`.
fn sqlite_sources() -> Vec<(String, String)> {
    workspace_sources()
        .into_iter()
        .filter(|(name, _)| {
            (name == "attenuo-audit/src/sqlite.rs" || name.starts_with("attenuo-audit/src/sqlite/"))
                && !name.ends_with("/migrations.rs")
                && !name.ends_with("/schema.rs")
        })
        .collect()
}

/// The Postgres store's sources, as `(path under crates, text)`.
fn postgres_sources() -> Vec<(String, String)> {
    workspace_sources()
        .into_iter()
        .filter(|(name, _)| {
            (name == "attenuo-audit/src/postgres.rs"
                || name.starts_with("attenuo-audit/src/postgres/"))
                && !name.ends_with("/migrations.rs")
                && !name.ends_with("/schema.rs")
        })
        .collect()
}

/// Whether the word `w` starts at `at` in `lower`, as a whole word.
fn word_at(lower: &str, at: usize, w: &str) -> bool {
    let b = lower.as_bytes();
    lower[at..].starts_with(w)
        && (at == 0 || !ident_byte(b[at - 1]))
        && b.get(at + w.len()).is_none_or(|&c| !ident_byte(c))
}

/// Whether `s` is SQL that names a table of [`TABLES`] (or one filled in at run time).
fn names_table(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let words = ["from", "join", "into", "update"];
    lower.char_indices().any(|(at, _)| {
        words.iter().any(|w| {
            if !word_at(&lower, at, w) {
                return false;
            }
            let rest = lower[at + w.len()..].trim_start();
            // A quoted name, as written in the literal: `"name"` or `\"name\"`.
            let rest = rest.strip_prefix('\\').unwrap_or(rest);
            let rest = rest.strip_prefix('"').unwrap_or(rest);
            let at_rest = lower.len() - rest.len();
            rest.starts_with('{') || TABLES.iter().any(|t| word_at(&lower, at_rest, t))
        })
    })
}

fn names_tenant(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower
        .match_indices("tenant")
        .any(|(at, _)| word_at(&lower, at, "tenant"))
}

/// The problems: literals that name a table but not `tenant` and are not listed, and entries
/// found other than once.
fn check(found: &[(String, usize, String)], known: &[(&str, &str, &str)]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut used = vec![0usize; known.len()];
    for (file, line, s) in found {
        if names_tenant(s) {
            continue;
        }
        let hits: Vec<usize> = known
            .iter()
            .enumerate()
            .filter(|(_, (f, snippet, _))| f == file && s.contains(snippet))
            .map(|(k, _)| k)
            .collect();
        match hits.as_slice() {
            [k] => used[*k] += 1,
            [] => problems.push(format!(
                "{file}:{line}: SQL that names a lease-store table but not `tenant`: {s:?}. \
                 Filter it on the tenant of the handle, or, if it must work across every \
                 tenant, list it in NO_TENANT with the reason"
            )),
            _ => problems.push(format!(
                "{file}:{line}: more than one entry of NO_TENANT matches {s:?}"
            )),
        }
    }
    for (k, (file, snippet, _)) in known.iter().enumerate() {
        if used[k] != 1 {
            problems.push(format!(
                "{file}: the entry {snippet:?} was found {} times, not once",
                used[k]
            ));
        }
    }
    problems
}

#[test]
fn every_sqlite_statement_on_a_lease_store_table_names_the_tenant() {
    let files = sqlite_sources();
    for must in [
        "attenuo-audit/src/sqlite/leases.rs",
        "attenuo-audit/src/sqlite/budgets.rs",
        "attenuo-audit/src/sqlite/approvals.rs",
        "attenuo-audit/src/sqlite/span_counts.rs",
        "attenuo-audit/src/sqlite/retention.rs",
    ] {
        assert!(files.iter().any(|(n, _)| n == must), "no source {must}");
    }
    let found = literals(&files, names_table).unwrap();
    let problems = check(&found, NO_TENANT);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let with_tenant = found.iter().filter(|f| names_tenant(&f.2)).count();
    // A floor, so that a scan that stops finding the SQL fails: 93 statements name the
    // tenant when this was written.
    assert!(
        with_tenant >= 90,
        "found only {with_tenant} statements that name the tenant ({} in all)",
        found.len()
    );
    println!(
        "{} statements on lease-store tables; {with_tenant} name the tenant, {} are listed",
        found.len(),
        found.len() - with_tenant
    );
}

#[test]
fn every_postgres_statement_on_a_lease_store_table_names_the_tenant() {
    let files = postgres_sources();
    for must in [
        "attenuo-audit/src/postgres/leases.rs",
        "attenuo-audit/src/postgres/budgets.rs",
        "attenuo-audit/src/postgres/approvals.rs",
        "attenuo-audit/src/postgres/recorded.rs",
        "attenuo-audit/src/postgres/retention.rs",
    ] {
        assert!(files.iter().any(|(n, _)| n == must), "no source {must}");
    }
    let found = literals(&files, names_table).unwrap();
    let problems = check(&found, PG_NO_TENANT);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let with_tenant = found.iter().filter(|f| names_tenant(&f.2)).count();
    // A floor, so that a scan that stops finding the SQL fails: 112 statements name the
    // tenant when this was written.
    assert!(
        with_tenant >= 108,
        "found only {with_tenant} statements that name the tenant ({} in all)",
        found.len()
    );
    println!(
        "{} statements on lease-store tables; {with_tenant} name the tenant, {} are listed",
        found.len(),
        found.len() - with_tenant
    );
}

/// Whether `s` holds `ON CONFLICT ... DO UPDATE` (any case, any spacing).
fn updates_on_conflict(s: &str) -> bool {
    let words: Vec<String> = s
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    words.contains(&"conflict".to_string()) && words.windows(2).any(|w| w == ["do", "update"])
}

/// No statement of the Postgres store on a tenant table is an `INSERT ... ON CONFLICT ... DO
/// UPDATE` (plan PR 4). Under row-level security such a statement checks the row it meets
/// against the policy, and on some Postgres versions (17 in CI) before its own `WHERE`, so a
/// row of another tenant raised `42501` where the store must answer `HeldByOtherTenant`.
/// Every upsert there is `Tx::upsert`: `ON CONFLICT ... DO NOTHING`, then an `UPDATE` that
/// names the tenant, neither of which meets a row the policy hides.
#[test]
fn no_postgres_upsert_on_a_tenant_table_updates_on_conflict() {
    assert!(updates_on_conflict(
        "INSERT INTO leases (id) VALUES ($1) on conflict (id)\n do  UPDATE SET x = 1"
    ));
    assert!(!updates_on_conflict(
        "INSERT INTO leases (id) VALUES ($1) ON CONFLICT (id) DO NOTHING"
    ));
    assert!(!updates_on_conflict(
        "UPDATE leases SET x = 1 WHERE tenant = $1"
    ));
    let files = postgres_sources();
    let found = literals(&files, |s| names_table(s) && updates_on_conflict(s)).unwrap();
    assert!(
        found.is_empty(),
        "upserts on tenant tables with DO UPDATE (use Tx::upsert): {found:?}"
    );
    // A floor, so that a scan that stops finding them fails: 7 upserts go through
    // `Tx::upsert` when this was written, each with its insert and its update.
    let nothing = literals(&files, |s| {
        names_table(s) && s.to_ascii_lowercase().contains("do nothing")
    })
    .unwrap();
    assert!(
        nothing.len() >= 7,
        "found only {} DO NOTHING inserts",
        nothing.len()
    );
}

/// The code of the Postgres store that names platform scope, the row-level security scope
/// that reads every tenant's rows (ADR-0039 section 7; plan PR 4): `(file under crates, word,
/// times, why)`. Comments and strings do not count. Anything else that names it fails
/// [`platform_scope_is_named_only_where_listed`].
const PLATFORM_SCOPE: &[(&str, &str, usize, &str)] = &[
    (
        "attenuo-audit/src/postgres/chain_key_reads.rs",
        "platform_snapshot",
        1,
        "what up to 256 tenant chains need to be given their keys, with no fence because a \
         standby and a node taking over give them too: each chain's form, the names of the \
         keys of its imported section, its stored key ceilings, and the newest checkpoint and \
         anchor that name each key under one. Each row is read for the chain asked for, by its \
         tenant, a signature is checked for that chain, and no row is written",
    ),
    (
        "attenuo-audit/src/postgres/deliveries/owed.rs",
        "platform_fenced_snapshot",
        1,
        "what up to 256 tenant chains at once may still owe the checkpoint sink: the form, the \
         newest checkpoint, the newest anchor and the newest delivery of each. Each row is put \
         with its chain by the tenant it names, a signature is checked for that chain, and no \
         row is written",
    ),
    (
        "attenuo-audit/src/postgres/deliveries.rs",
        "platform_snapshot",
        4,
        "what the full rollback check reads of up to 256 tenant chains at once, with no fence \
         because a standby and a node taking over run it: the newest delivery of each, and in \
         one snapshot each chain's head, row and checkpoint at its reference, newest anchor \
         and newest delivery. Each row is put with its chain by the tenant it names, a \
         signature is checked for that chain, and no row is written. And the names of the \
         chains whose newest deliveries the plan of a keys reload reads, to find the keys that \
         signed them. And the hash of one entry of each of up to 256 chains that the node has \
         no key of, from its row or its newest anchor, found by the tenant it names: it is \
         compared with the checkpoint the sink holds of that chain",
    ),
    (
        "attenuo-audit/src/postgres/enable.rs",
        "Scope::Platform",
        1,
        "the transactions of an offline command. `store enable-tenancy`: it checks that no \
         tenant chain of any tenant exists and writes the marker in `audit_meta`; it writes no \
         tenant table. `store enable-encryption`: the same check, and it writes the default \
         chain, `audit_meta` and `budget_meta`. `tenant import`: it checks that no tenant's row \
         holds the new tenant's name, a key id or an id of the copy, every tenant's rows; it \
         writes the new tenant's rows under that tenant's setting, which platform scope does \
         not replace",
    ),
    (
        "attenuo-audit/src/postgres/enable.rs",
        "platform_snapshot",
        2,
        "the store's tenancy state: the marker, whether any tenant chain exists, the imported \
         chains, and the platform chain's first record and anchor, read in one snapshot. And \
         the two records of one import (the named tenant's first own row and the platform \
         chain's twin), read in one snapshot with no fence because a node that does not lead \
         judges an import too",
    ),
    (
        "attenuo-audit/src/postgres/enable.rs",
        "platform_write_with",
        1,
        "`enable_mark`, the store's write of the marker: it checks that no tenant chain of \
         any tenant exists and writes `audit_meta` only; it writes no tenant table",
    ),
    (
        "attenuo-audit/src/postgres/enable_encryption.rs",
        "Scope::Platform",
        1,
        "`attenuo store enable-encryption`: back in the platform scope of its transaction after \
         the default tenant's pending records were moved in that tenant's own; it reads the \
         state again there and writes the default chain, `audit_meta` and `budget_meta`",
    ),
    (
        "attenuo-audit/src/postgres/enable_encryption.rs",
        "platform_snapshot",
        1,
        "how far turning customer-held keys on came: whether a key row of any tenant exists, the \
         default tenant's key ids, the platform chain's record and the HMAC keys, read in one \
         snapshot with no fence, because a node that does not lead reads it too",
    ),
    (
        "attenuo-audit/src/postgres/encryption_rows.rs",
        "platform_snapshot",
        1,
        "whether anything in the store is or was sealed: the first tenant with a row in one of \
         the three key tables, whoever it is, read with no fence because a node that does not \
         lead refuses to start over a sealed store too; it reads the tenant's name only",
    ),
    (
        "attenuo-audit/src/postgres/import.rs",
        "Scope::Platform",
        1,
        "`attenuo store import`: its transactions check that the target is empty and read the \
         copy back for its digest, every tenant's rows; it writes each tenant's rows under \
         that tenant's setting, which platform scope does not replace",
    ),
    (
        "attenuo-audit/src/postgres/key_history.rs",
        "platform_snapshot",
        1,
        "whether a retained checkpoint or an anchor names a key, for the default tenant: over \
         every chain without a key of its own, as the store's signing kids are counted, read \
         with no fence because a standby asks at start-up too; the rows are read through \
         `trust.rs` only",
    ),
    (
        "attenuo-audit/src/postgres/key_rows.rs",
        "platform_fenced_snapshot",
        1,
        "the time since when every value of the platform is sealed (`encryption_state`), for \
         the console's sessions, which are platform rows: the statement names the platform's \
         row alone, and no tenant's row is read or written",
    ),
    (
        "attenuo-audit/src/postgres/mod.rs",
        "Scope::Platform",
        5,
        "the scope's four methods below (that of a write with a time of its own is called at a \
         takeover only, by `restored.rs`), and a test hook built only with the `testing` feature",
    ),
    (
        "attenuo-audit/src/postgres/mod.rs",
        "platform_fenced_snapshot",
        1,
        "its definition",
    ),
    (
        "attenuo-audit/src/postgres/mod.rs",
        "platform_snapshot",
        1,
        "its definition",
    ),
    (
        "attenuo-audit/src/postgres/mod.rs",
        "platform_write_with",
        2,
        "its definition, and that of `platform_write_within`, whose name begins with it",
    ),
    (
        "attenuo-audit/src/postgres/names.rs",
        "Scope::Platform",
        2,
        "the retire of a tenant's name: `tenant_names` is reached only in the platform scope \
         (forced row-level security), so the retire sets it for its one update of the name, \
         then that tenant's own scope for the update of its export cursors, then the scope \
         it was given back; and the store's own retire, which is given the platform scope",
    ),
    (
        "attenuo-audit/src/postgres/names.rs",
        "platform_snapshot",
        1,
        "the read of `tenant_names` (every tenant's name and its state, no other table), made \
         by any node with no fence so a standby refuses a retired name too",
    ),
    (
        "attenuo-audit/src/postgres/names.rs",
        "platform_write_with",
        3,
        "the insert of a served name (`tenant_names` only); the retire of a name, whose \
         update of the tenant's export cursors runs in that tenant's own scope (`retire_in`); \
         and the locked read of one name's row (`tenant_names` only), which is rolled back",
    ),
    (
        "attenuo-audit/src/postgres/restored.rs",
        "Scope::Platform",
        1,
        "the end of the sign-ins that were written in another place: the name of the next tenant \
         that has any is read there, and its rows are deleted in that tenant's own scope",
    ),
    (
        "attenuo-audit/src/postgres/restored.rs",
        "platform_write_with",
        1,
        "that end, with its own time limit (`platform_write_within`): it writes `audit_meta`, and \
         the sign-ins of each tenant in that tenant's own scope",
    ),
    (
        "attenuo-audit/src/postgres/retention.rs",
        "platform_fenced_snapshot",
        2,
        "the audit prune's plan and its first step read the retention floor, the first \
         record any live top lease of any tenant still needs: the chain is shared",
    ),
    (
        "attenuo-audit/src/postgres/retention.rs",
        "platform_write_with",
        1,
        "the audit prune's write, which checks the same floor again before it deletes audit \
         rows; it writes no tenant table",
    ),
    (
        "attenuo-audit/src/postgres/signer/settled.rs",
        "platform_fenced_snapshot",
        1,
        "what up to 256 tenants' chains whose head moved owe the signer: their forms \
         (`chain_meta`), their newest checkpoint and anchor, read through `trust.rs`, and the \
         rows this handle wrote (`tenant_audit`), each by its tenant's name. It only finds the \
         chains that owe nothing; the others are read in a snapshot of their tenant",
    ),
    (
        "attenuo-audit/src/postgres/signer.rs",
        "platform_snapshot",
        1,
        "the drain timer lists the tenants whose pending records wait (`audit_pending`'s \
         `tenant` only); each tenant's rows are then drained in a transaction of that tenant",
    ),
    (
        "attenuo-audit/src/postgres/tenant_chain.rs",
        "platform_fenced_snapshot",
        2,
        "the list of every tenant's chain and its head (`chain_meta`, `tenant_audit_heads`), \
         read by the one signer that serves every chain and by the timer that checkpoints \
         every chain whose head moved; checkpoint rows are read there through `trust.rs` only. \
         And which of up to 256 tenants have an administrative record of a tool: their names \
         only, each tenant's records are then read in a snapshot of that tenant",
    ),
    (
        "attenuo-audit/src/postgres/tenant_chain.rs",
        "platform_snapshot",
        2,
        "the store's signing kids, which cover every chain the store's signer signed: the \
         same list of chains, read with no fence because a standby checks the signing keys \
         at start-up too; the kids are read through `trust.rs` only. And the names of the \
         tenant chains (`chain_meta`, `tenant_audit_heads`), read with no fence by the full \
         rollback check, which a standby and a node taking over run",
    ),
];

/// Platform scope is named only where [`PLATFORM_SCOPE`] lists it, as many times as listed:
/// a new caller of it is a new path that reads every tenant's rows, and must be listed with
/// its reason.
#[test]
fn platform_scope_is_named_only_where_listed() {
    let words = [
        "Scope::Platform",
        "platform_fenced_snapshot",
        "platform_snapshot",
        "platform_write_with",
    ];
    let mut found = Vec::new();
    for (name, text) in postgres_sources() {
        let code = String::from_utf8(lex(&text).unwrap().code).unwrap();
        for w in words {
            let n = code.matches(w).count();
            if n > 0 {
                found.push((name.clone(), w, n));
            }
        }
    }
    let want: Vec<(String, &str, usize)> = PLATFORM_SCOPE
        .iter()
        .map(|(f, w, n, why)| {
            assert!(!why.is_empty());
            ((*f).to_owned(), *w, *n)
        })
        .collect();
    assert_eq!(found, want);
}

// ---------------------------------------------------------------------------------------
// Self-tests.

fn scan(text: &str) -> Vec<(String, usize, String)> {
    literals(&[("a.rs".to_string(), text.to_string())], names_table).unwrap()
}

#[test]
fn the_scan_finds_table_sql_and_only_that() {
    let text = r####"
const A: &str = "SELECT id FROM leases WHERE id = ?1";
const B: &str = "delete from LEASE_SESSIONS where session = ?1";
const C: &str = "INSERT INTO \"budget_counters\" (key) VALUES (?1)";
const D: &str = "UPDATE hop_limits SET n = 1";
const E: &str = "SELECT 1 FROM audit WHERE seq = ?1";
const F: &str = "SELECT x FROM leases_old";
const G: &str = "DELETE FROM {table} WHERE id = ?1";
const H: &str = "leases";
const I: &str = "SELECT a FROM t JOIN run_spans s ON s.chain_id = t.id";
"####;
    let found: Vec<String> = scan(text).into_iter().map(|f| f.2).collect();
    assert_eq!(
        found,
        [
            "SELECT id FROM leases WHERE id = ?1",
            "delete from LEASE_SESSIONS where session = ?1",
            r#"INSERT INTO \"budget_counters\" (key) VALUES (?1)"#,
            "UPDATE hop_limits SET n = 1",
            "DELETE FROM {table} WHERE id = ?1",
            "SELECT a FROM t JOIN run_spans s ON s.chain_id = t.id",
        ]
    );
}

#[test]
fn a_statement_without_the_tenant_fails_and_a_listed_one_passes() {
    let known = &[("a.rs", "FROM leases l WHERE l.parent IS NULL", "why")];
    let ok = scan(
        "const A: &str = \"SELECT id FROM leases WHERE tenant = ?2 AND id = ?1\";\n\
         const B: &str = \"SELECT MIN(x) FROM leases l WHERE l.parent IS NULL\";",
    );
    assert!(check(&ok, known).is_empty());
    // The filter left out of one statement.
    let bad = scan(
        "const A: &str = \"SELECT id FROM leases WHERE id = ?1\";\n\
         const B: &str = \"SELECT MIN(x) FROM leases l WHERE l.parent IS NULL\";",
    );
    let p = check(&bad, known);
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(
        p[0].starts_with("a.rs:1") && p[0].contains("not `tenant`"),
        "{p:?}"
    );
    // A word that only holds `tenant` is not the word.
    let near = scan("const A: &str = \"SELECT tenants FROM leases WHERE id = ?1\";");
    assert_eq!(check(&near, &[]).len(), 1);
    // The listed one gone: the entry is stale.
    let p = check(&[], known);
    assert!(p[0].contains("found 0 times"), "{p:?}");
}

#[test]
fn the_scan_reads_the_sqlite_store_only() {
    let names: Vec<String> = sqlite_sources().into_iter().map(|f| f.0).collect();
    assert!(names.iter().any(|n| n == "attenuo-audit/src/sqlite.rs"));
    assert!(!names.iter().any(|n| n.ends_with("sqlite/migrations.rs")));
    assert!(!names.iter().any(|n| n.ends_with("sqlite/schema.rs")));
    assert!(!names.iter().any(|n| n.contains("/postgres")));
}

#[test]
fn the_postgres_scan_reads_the_postgres_store_only() {
    let names: Vec<String> = postgres_sources().into_iter().map(|f| f.0).collect();
    assert!(names
        .iter()
        .any(|n| n == "attenuo-audit/src/postgres/mod.rs"));
    assert!(names
        .iter()
        .any(|n| n == "attenuo-audit/src/postgres/import.rs"));
    assert!(!names.iter().any(|n| n.ends_with("postgres/migrations.rs")));
    assert!(!names.iter().any(|n| n.contains("/sqlite")));
}

/// The platform tables are not lease-store tables: a statement on one is not reported, and
/// none of them is in [`TABLES`].
#[test]
fn platform_tables_are_left_out_on_purpose() {
    for (table, why) in PLATFORM_TABLES {
        assert!(!why.is_empty());
        assert!(!TABLES.contains(table), "{table}");
        assert!(!names_table(&format!(
            "DELETE FROM {table} WHERE id_sha256 = $1"
        )));
    }
}
