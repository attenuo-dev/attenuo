//! The chains other than the default in `attenuo store import` (the tenancy design, section
//! 4.3): each tenant's chain and the platform chain, their export cursors, the names tenants
//! were served under, and the tenancy markers, copied in the import's one transaction.
//!
//! **Keys.** Each chain is verified under its own keys ([`ChainKeys`]): `<tenant>.json` or
//! `platform.json`, and for a chain imported into a tenant (version 1) the source store's keys
//! too, `<tenant>.source.json`, which count for the imported section only
//! ([`CheckpointKeys::as_source`]). The keys are the operator's, given out of band: nothing in
//! the file names the keys it is verified under. The source store's keys must also be the
//! ones the chain's import marker names (`source_jwks`, `tenant_import_mismatch`), as a
//! server reads them from there. A chain without its keys is refused
//! (`keys_missing`), and so is a key given for two chains, the default chain included
//! (`key_shared`): no key serves two chains, and a source store's key given for two chains
//! could vouch for one chain's imported section copied into the other.
//!
//! **Signed.** The verify of a chain with no checkpoint passes on the hash chain alone, which
//! anyone who writes the file can make. A chain that keeps rows and no signed checkpoint is
//! refused (`chain_unsigned`), and so are the tenancy records the state rests on when nothing
//! signs them (`tenancy_records_unsigned`): the platform chain's first record (at seq 1) past
//! its chain's newest checkpoint, which only a checkpoint at seq 0 leaves; and the default
//! chain's record past both its chain's newest checkpoint and its newest anchor's boundary.
//! A default chain's record at or below that boundary is a row the prune left under its
//! anchor: neither verified nor copied, as any such row of the default chain. Entries after
//! a chain's newest checkpoint (its unsigned tail) are copied, as the default chain's are,
//! and reported: a tenant's chain whose only checkpoint is at seq 0 passes, all its rows its
//! tail.
//! A file with the `tenancy` marker and nothing else (no platform record, no chain) is
//! judged `pending`, and no signature is checked: there is none to check.
//!
//! **The copy of a chain.** Under its tenant's row-level security setting: its `chain_meta`
//! row; the anchors of its imported section, through the anchor guard (the owner's branch for
//! imported anchors, before any row); its head, where `tenant_audit_head_start` starts it; the
//! head moved to its newest anchor's boundary (a pruned chain); its retained rows a batch at a
//! time, the head moved after each batch and the deferred head checks run at once, each
//! checkpoint written as soon as the head reaches it (the first row of a tenant's own after an
//! imported section needs the checkpoint of the imported head); and last the chain's own
//! anchors, with the anchor insert trigger off for that insert only, as the default chain's
//! (`with_trigger_off`). Rows are copied as stored, at epoch 0, through every other trigger.
//!
//! **The check.** In the same transaction, read back: each table's digest, each chain's head
//! and its signed verify under the same keys (the same report as the source's), the markers,
//! and the tenancy state judged from the copy as a start judges it (the same as the source's).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use time::OffsetDateTime;

use super::{
    format_check, get, insert_sql, pg_digest, refuse, row_check, tail_check, with_trigger_off,
    AnchorTrigger, Batch, ImportError, ImportOptions, ImportStep, TableSpec, AUDIT, TABLES,
};
use crate::checkpoint::{
    verify_with_checkpoints_in, Checkpoint, CheckpointKeys, CheckpointTrust, SignedVerifyReport,
    Start,
};
use crate::error::AuditError;
use crate::postgres::pool::Deadline;
use crate::postgres::Tx;
use crate::prune::StoredAnchor;
use crate::sqlite::import_source::{Source, SourceChain};
use crate::store_copy::digest::{Digester, TableDigest, Value};

/// The largest JWK Set file read.
const JWKS_FILE_MAX: u64 = 1024 * 1024;

/// The suffix of a source store's keys file: `<tenant>.source.json`.
const SOURCE_SUFFIX: &str = ".source";

/// The keys of each chain other than the default, for an import of a store with tenant chains
/// (module docs): a chain's own keys by its name, and a source store's keys of an imported
/// chain. Only the public keys are held; a JWK Set that holds a private key is refused.
#[derive(Debug, Clone, Default)]
pub struct ChainKeys {
    own: BTreeMap<String, CheckpointKeys>,
    source: BTreeMap<String, CheckpointKeys>,
}

impl ChainKeys {
    /// No keys: an import of a store with no chain other than the default.
    pub fn new() -> Self {
        Self::default()
    }

    /// The JWK Sets of a directory: `<tenant>.json` and `platform.json`, each a chain's own
    /// keys (retired ones too), and `<tenant>.source.json`, the source store's keys of an
    /// imported chain. Every other `.json` file is refused, so a misspelt name is not passed
    /// over; files of other names are ignored.
    ///
    /// # Errors
    ///
    /// [`ImportError::Refused`] `jwks_invalid` for a file that does not read, is too large, is
    /// not a JWK Set of Ed25519 keys, or has a name that is not a chain's; `jwks_private` for
    /// one that holds a private key.
    pub fn from_dir(dir: &Path) -> Result<Self, ImportError> {
        let invalid = |what: String| refuse("jwks_invalid", what);
        let entries = std::fs::read_dir(dir)
            .map_err(|e| invalid(format!("cannot read {}: {}", dir.display(), e.kind())))?;
        let mut names: Vec<String> = Vec::new();
        for entry in entries {
            let entry = entry
                .map_err(|e| invalid(format!("cannot read {}: {}", dir.display(), e.kind())))?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.ends_with(".json") {
                names.push(name);
            }
        }
        names.sort();
        let mut keys = Self::new();
        for name in names {
            let path = dir.join(&name);
            let meta = std::fs::metadata(&path)
                .map_err(|e| invalid(format!("cannot read {}: {}", path.display(), e.kind())))?;
            if !meta.is_file() || meta.len() > JWKS_FILE_MAX {
                return Err(invalid(format!(
                    "{} is not a file of at most {JWKS_FILE_MAX} bytes",
                    path.display()
                )));
            }
            let text = std::fs::read_to_string(&path)
                .map_err(|e| invalid(format!("cannot read {}: {}", path.display(), e.kind())))?;
            let jwks: serde_json::Value = serde_json::from_str(&text)
                .map_err(|_| invalid(format!("{} is not JSON", path.display())))?;
            let stem = &name[..name.len() - ".json".len()];
            match stem.strip_suffix(SOURCE_SUFFIX) {
                Some(chain) => keys.add_source(chain, &jwks),
                None => keys.add(stem, &jwks),
            }
            .map_err(|e| match e {
                ImportError::Refused { code, detail } => ImportError::Refused {
                    code,
                    detail: format!("{}: {detail}", path.display()),
                },
                other => other,
            })?;
        }
        Ok(keys)
    }

    /// `jwks` as the own keys of the chain `chain` (a tenant's name, or `platform`).
    ///
    /// # Errors
    ///
    /// As [`ChainKeys::from_dir`].
    pub fn add(&mut self, chain: &str, jwks: &serde_json::Value) -> Result<(), ImportError> {
        let keys = parse_jwks(chain, jwks)?;
        self.own.insert(chain.to_owned(), keys);
        Ok(())
    }

    /// `jwks` as the source store's keys of the imported chain of the tenant `chain`: they
    /// count for its imported section only. The platform chain is never imported.
    ///
    /// # Errors
    ///
    /// As [`ChainKeys::from_dir`].
    pub fn add_source(&mut self, chain: &str, jwks: &serde_json::Value) -> Result<(), ImportError> {
        if chain == attenuo_core::tenant::PLATFORM {
            return Err(refuse(
                "jwks_invalid",
                "the platform chain is never imported: it has no source store's keys",
            ));
        }
        let keys = parse_jwks(chain, jwks)?;
        self.source.insert(chain.to_owned(), keys);
        Ok(())
    }
}

/// `jwks` as keys of the chain `chain`, refused when the name is not a chain's, when it holds
/// a private key, or when it holds no Ed25519 key.
fn parse_jwks(chain: &str, jwks: &serde_json::Value) -> Result<CheckpointKeys, ImportError> {
    crate::sqlite::import_source::is_chain_name(chain).map_err(|e| {
        refuse(
            "jwks_invalid",
            format!("{chain:?} is not a chain's name: {e}"),
        )
    })?;
    let private = jwks
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|l| l.iter().any(|k| k.get("d").is_some()));
    if private {
        return Err(refuse(
            "jwks_private",
            format!(
                "the keys of {chain} hold a private key: give the public keys only (the JWK Set \
                 the server publishes)"
            ),
        ));
    }
    let keys = CheckpointKeys::from_jwks(jwks)
        .map_err(|e| refuse("jwks_invalid", format!("the keys of {chain}: {e}")))?;
    if keys.is_empty() {
        return Err(refuse(
            "jwks_invalid",
            format!("the keys of {chain} hold no Ed25519 key"),
        ));
    }
    Ok(keys)
}

/// What the import did for one chain other than the default.
#[derive(Debug, Clone, Serialize)]
pub struct ChainReport {
    /// The chain's tenant (`platform` for the platform chain).
    pub tenant: String,
    /// 2 for a chain started in the store, 1 for a chain imported into a tenant.
    pub genesis_version: i64,
    /// The last seq pruned before the chain was imported into the tenant (0 for none).
    pub base_seq: u64,
    /// The first seq of the tenant's own records.
    pub v2_from_seq: u64,
    /// The newest entry's seq and hash, the same on both sides (`None` when it keeps none).
    pub head: Option<(u64, String)>,
    /// The newest anchor's boundary, for a pruned chain.
    pub pruned_through: Option<u64>,
    /// The signed verify of the copy under the chain's keys (the same as the source's).
    pub verify: SignedVerifyReport,
}

/// A chain of the source, verified under its keys before anything is written.
pub(super) struct Plan {
    /// Its index in [`Source::chains`].
    index: usize,
    keys: CheckpointKeys,
    report: SignedVerifyReport,
    head: Option<(u64, String)>,
}

impl Plan {
    /// The seq of the chain's head once copied: its newest row, or its floor.
    fn head_seq(&self, c: &SourceChain) -> u64 {
        self.head.as_ref().map_or(c.floor, |h| h.0)
    }
}

/// The keys of the chain `c`: its own, and for an imported chain the source store's, marked
/// as such, which must be the ones its import marker names (`source_jwks`): the marker is
/// what a server reads them from once the store is on Postgres.
fn keys_for(
    c: &SourceChain,
    given: &ChainKeys,
    markers: &[(String, String)],
) -> Result<CheckpointKeys, ImportError> {
    let name = c.tenant.as_str();
    let missing = |file: String| {
        refuse(
            "keys_missing",
            format!(
                "the chain of {name} has no keys given: put its JWK Set in the keys directory \
                 as {file}"
            ),
        )
    };
    let own = given
        .own
        .get(name)
        .ok_or_else(|| missing(format!("{name}.json")))?;
    if !c.chain.meta().is_imported() {
        return Ok(own.clone());
    }
    let source = given.source.get(name).ok_or_else(|| {
        missing(format!(
            "{name}{SOURCE_SUFFIX}.json (the source store's keys)"
        ))
    })?;
    let key = format!(
        "{}{name}",
        crate::sqlite::import_source::IMPORT_MARKER_PREFIX
    );
    let named = markers
        .iter()
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| serde_json::from_str::<serde_json::Value>(v).ok())
        .and_then(|v| v.get("source_jwks").cloned())
        .and_then(|jwks| parse_jwks(name, &jwks).ok());
    let entries = |k: &CheckpointKeys| -> BTreeMap<String, Vec<u8>> {
        k.entries()
            .map(|(kid, key)| (kid.to_owned(), key.to_vec()))
            .collect()
    };
    if named.as_ref().map(entries) != Some(entries(source)) {
        return Err(refuse(
            crate::sqlite::import_source::TENANT_IMPORT_MISMATCH,
            format!(
                "the import marker of {name} does not name, as its source_jwks, the public keys \
                 of {name}{SOURCE_SUFFIX}.json: the keys a server trusts for the imported \
                 section are the marker's, so they must be the ones the import verifies it \
                 under"
            ),
        ));
    }
    Ok(CheckpointTrust::of_keys(own)
        .with_source_keys(source)
        .uncapped_keys())
}

/// Refuse a key given for two chains (module docs): the default chain's `keys`, each chain's
/// own, each imported chain's source store's.
fn refuse_shared(
    default: &CheckpointKeys,
    chains: &[SourceChain],
    given: &ChainKeys,
) -> Result<(), ImportError> {
    let mut holders: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for kid in default.kids() {
        holders
            .entry(kid)
            .or_default()
            .insert("the default chain".into());
    }
    for c in chains {
        let name = c.tenant.as_str();
        for (set, what) in [
            (&given.own, "its own"),
            (&given.source, "the source store's"),
        ] {
            if let Some(keys) = set.get(name) {
                for kid in keys.kids() {
                    holders
                        .entry(kid)
                        .or_default()
                        .insert(format!("{name} ({what})"));
                }
            }
        }
    }
    if let Some((kid, by)) = holders.iter().find(|(_, by)| by.len() > 1) {
        return Err(refuse(
            "key_shared",
            format!(
                "the key {kid} is given for more than one chain ({}): no key serves two chains",
                by.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    Ok(())
}

/// Refusal: a chain other than the default that keeps rows and no signed checkpoint.
const CHAIN_UNSIGNED: &str = "chain_unsigned";

/// Refusal: a tenancy record the store's state rests on that no checkpoint or anchor of its
/// chain covers.
const TENANCY_RECORDS_UNSIGNED: &str = "tenancy_records_unsigned";

/// Every chain of the source verified under its keys, before anything is written (module
/// docs): each one signed, and the tenancy records covered by a signature of their chain.
/// `default_report` is the default chain's verify.
pub(super) fn verify(
    source: &Source,
    default: &CheckpointKeys,
    default_report: &SignedVerifyReport,
    given: &ChainKeys,
) -> Result<Vec<Plan>, ImportError> {
    let (p1, e) = source.tenancy_records;
    // `E` is covered by a checkpoint of the default chain. At or below its newest anchor's
    // boundary it is a row the prune left under the anchor, which the copy neither verifies
    // nor takes, as any row of the default chain there.
    if let Some(e) = e {
        let covered = default_report
            .last_signed_seq
            .unwrap_or(0)
            .max(source.floor);
        if e > covered {
            return Err(refuse(
                TENANCY_RECORDS_UNSIGNED,
                format!(
                    "the default chain's tenancy record, at seq {e}, is past its newest \
                     signature (seq {covered}): nothing signs the record the tenancy state rests \
                     on. Start the server on the file until it signs a checkpoint past it, stop \
                     it, then import"
                ),
            ));
        }
    }
    if source.chains.is_empty() {
        return Ok(Vec::new());
    }
    refuse_shared(default, &source.chains, given)?;
    let mut plans = Vec::with_capacity(source.chains.len());
    for (index, c) in source.chains.iter().enumerate() {
        let keys = keys_for(c, given, &source.import_markers)?;
        let report = source.verify_chain(c, &keys)?;
        if !report.ok {
            let unknown: BTreeSet<&str> = report
                .bad_checkpoints
                .iter()
                .map(|b| b.reason.as_str())
                .chain(report.bad_anchors.iter().map(|b| b.reason.as_str()))
                .filter_map(|r| r.strip_prefix("unknown signing key "))
                .map(|k| k.trim_matches('`'))
                .collect();
            if !unknown.is_empty() {
                return Err(refuse(
                    "keys_missing",
                    format!(
                        "the chain of {} is signed by keys its JWK Set lacks: {}",
                        c.tenant,
                        unknown.into_iter().collect::<Vec<_>>().join(", ")
                    ),
                ));
            }
            let mut why = Vec::new();
            if let Some(seq) = report.first_bad_seq {
                why.push(format!("the hash chain breaks at seq {seq}"));
            }
            for b in report.bad_checkpoints.iter().take(5) {
                why.push(format!("checkpoint {}: {}", b.seq, b.reason));
            }
            for b in report.bad_anchors.iter().take(5) {
                why.push(format!("anchor through {}: {}", b.through_seq, b.reason));
            }
            return Err(refuse(
                "source_unverified",
                format!(
                    "the chain of {} does not verify with its keys ({}); nothing was written",
                    c.tenant,
                    why.join("; ")
                ),
            ));
        }
        let head = source.chain_head(c)?;
        if head.is_some() && report.last_signed_seq.is_none() {
            return Err(refuse(
                CHAIN_UNSIGNED,
                format!(
                    "the chain of {} keeps {} entries and no signed checkpoint: its verify rests \
                     on the hash chain alone, which a writer of the file can make. Start the \
                     server on the file until it signs a checkpoint of the chain, stop it, then \
                     import",
                    c.tenant, report.entries
                ),
            ));
        }
        // `P1` is the platform chain's, at seq 1 (the judge holds it there), so its chain has
        // no anchor (a row at or below an anchor's boundary is refused when the file is
        // read): only a checkpoint covers it. Short of one at seq 1 or later, the chain's
        // newest is at seq 0, signing nothing but its genesis.
        if let Some(p1) = p1.filter(|_| c.tenant.as_str() == attenuo_core::tenant::PLATFORM) {
            let covered = report.last_signed_seq.unwrap_or(0);
            if p1 > covered {
                return Err(refuse(
                    TENANCY_RECORDS_UNSIGNED,
                    format!(
                        "the platform chain's first record, at seq {p1}, is past its newest \
                         signature (seq {covered}): nothing signs the record the tenancy state \
                         rests on. Start the server on the file until it signs a checkpoint past \
                         it, stop it, then import"
                    ),
                ));
            }
        }
        plans.push(Plan {
            index,
            keys,
            report,
            head,
        });
    }
    Ok(plans)
}

/// [`super::prescan`] for the chains: every row the copy will write, read once before anything
/// is written, held to what the Postgres store refuses (a record holding U+0000, a record of a
/// format above the file's gate, an unsigned entry timed far ahead, an export cursor past its
/// chain's head, a name's time that is not an instant Postgres holds).
pub(super) fn prescan(
    source: &Source,
    plans: &[Plan],
    now: OffsetDateTime,
) -> Result<(), ImportError> {
    let mut heads: BTreeMap<&str, u64> = BTreeMap::new();
    let mut rows: u64 = 0;
    for p in plans {
        let c = &source.chains[p.index];
        heads.insert(c.tenant.as_str(), p.head_seq(c));
        let head = p.head_seq(c);
        source
            .chain_rows(c, |values| {
                rows += 1;
                let row = &values[1..];
                row_check(&AUDIT, row, head)?;
                tail_check(row, p.report.last_signed_seq, now)?;
                format_check(row, source.min_reader_version)
            })
            .map_err(|e| match e {
                ImportError::Refused { code, detail } => ImportError::Refused {
                    code,
                    detail: format!("the chain of {}: {detail}", c.tenant),
                },
                other => other,
            })?;
    }
    let cursors = cursor_spec();
    let mut cursor_rows: u64 = 0;
    source.rows(&super::TENANT_EXPORT_CURSORS, |values| {
        cursor_rows += 1;
        let tenant = text(&values[0]);
        row_check(
            cursors,
            &values[1..],
            heads.get(tenant.as_str()).copied().unwrap_or(0),
        )
    })?;
    let mut name_rows: u64 = 0;
    source.rows(&super::TENANT_NAMES, |values| {
        name_rows += 1;
        let state = text(&values[1]);
        if state != "served" && state != "retired" {
            return Err(refuse(
                "bad_value",
                format!(
                    "tenant_names {:?}: state {:?} is not served or retired, which the Postgres \
                     store refuses",
                    text(&values[0]),
                    state.chars().take(16).collect::<String>()
                ),
            ));
        }
        if changed_at_form(&text(&values[2])).is_none() {
            return Err(refuse(
                "bad_value",
                format!(
                    "tenant_names {:?}: changed_at is not an RFC 3339 time to the microsecond",
                    text(&values[0])
                ),
            ));
        }
        Ok(())
    })?;
    // Every row of each tenant table is one the copy takes: the rows read here, and the
    // checkpoints and anchors each chain read, are all the table holds.
    let read = |f: fn(&SourceChain) -> usize| -> u64 {
        plans
            .iter()
            .map(|p| f(&source.chains[p.index]) as u64)
            .sum()
    };
    for (spec, taken) in [
        (&super::CHAIN_META, plans.len() as u64),
        (&super::TENANT_AUDIT, rows),
        (&super::TENANT_CHECKPOINTS, read(|c| c.checkpoints.len())),
        (&super::TENANT_ANCHORS, read(|c| c.anchors.len())),
        (&super::TENANT_EXPORT_CURSORS, cursor_rows),
        (&super::TENANT_NAMES, name_rows),
    ] {
        let held = source.count(spec)?;
        if held != taken {
            return Err(refuse(
                "bad_value",
                format!(
                    "table {} holds {held} rows, of which the copy would take {taken}: a row the \
                     import does not read would be left behind",
                    spec.name
                ),
            ));
        }
    }
    Ok(())
}

/// `audit_export_cursors`, whose checks a tenant's cursor (without its tenant) is held to.
fn cursor_spec() -> &'static TableSpec {
    TABLES
        .iter()
        .find(|t| t.name == "audit_export_cursors")
        .expect("TABLES has the export cursors")
}

fn text(v: &Value) -> String {
    match v {
        Value::Text(t) => t.clone(),
        _ => String::new(),
    }
}

/// A name's `changed_at` in the one form both sides digest: UTC, to the microsecond. `None`
/// for a text that is not an RFC 3339 time, or names a part of a microsecond.
pub(super) fn changed_at_form(at: &str) -> Option<String> {
    let t = OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).ok()?;
    if t.nanosecond() % 1000 != 0 {
        return None;
    }
    let t = t.to_offset(time::UtcOffset::UTC);
    if !(1..=9999).contains(&t.year()) {
        return None;
    }
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.microsecond()
    ))
}

/// The insert of a chain's rows: its tenant, the record id from the record, the epoch given
/// (0).
const TENANT_AUDIT_INSERT: &str = "INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, \
     record_id, at, decision, reason, originating_subject, agents, chain_depth, chain_digest, \
     leases, server, tool, arguments_digest, session_id, policy_ids, record_json, kind, chain_id, \
     epoch) \
     SELECT $21, u.seq, u.prev_hash, u.entry_hash, u.record_json::json ->> 'id', u.at, \
     u.decision, u.reason, u.originating_subject, u.agents, u.chain_depth, u.chain_digest, \
     u.leases, u.server, u.tool, u.arguments_digest, u.session_id, u.policy_ids, u.record_json, \
     u.kind, u.chain_id, $20 FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], \
     $5::text[], $6::text[], $7::text[], $8::text[], $9::bigint[], $10::text[], $11::text[], \
     $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], \
     $19::text[]) WITH ORDINALITY AS u(seq, prev_hash, entry_hash, at, decision, reason, \
     originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
     arguments_digest, session_id, policy_ids, record_json, kind, chain_id, import_ordinal) \
     ORDER BY import_ordinal";

/// The insert of a chain's `chain_meta` row (Postgres computes its genesis).
const CHAIN_META_INSERT: &str = "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, \
     base_seq) VALUES ($1, ($2::bigint)::integer, $3, $4)";

/// The insert of a chain's head where `tenant_audit_head_start` starts it, at epoch 0.
const HEAD_INSERT: &str = "INSERT INTO tenant_audit_heads (tenant, seq, entry_hash, epoch) \
     VALUES ($1, $2, $3, 0)";

/// A chain's head moved forward.
const HEAD_MOVE: &str = "UPDATE tenant_audit_heads SET seq = $2, entry_hash = $3 \
     WHERE tenant = $1";

/// The deferred head checks of the tenant tables, run at once and deferred again.
const HEAD_CHECKS_NOW: &str =
    "SET CONSTRAINTS tenant_audit_head_covers, tenant_audit_heads_name_the_top IMMEDIATE; \
     SET CONSTRAINTS tenant_audit_head_covers, tenant_audit_heads_name_the_top DEFERRED";

/// The insert of a tenant's name; Postgres reads the RFC 3339 text as its instant.
const NAME_INSERT: &str = "INSERT INTO tenant_names (tenant, state, changed_at, record_id) \
     VALUES ($1, $2, $3::text::timestamptz, $4)";

/// The insert of a tenancy marker (the owner's only, `audit_meta_guard`).
const MARKER_INSERT: &str = "INSERT INTO audit_meta (key, value) VALUES ($1, $2)";

/// The writes of one batch of a chain's rows, and of the checkpoints its new head reaches.
struct ChainWriter<'p> {
    tenant: &'p str,
    budget: Duration,
    /// The checkpoints not written yet, oldest first.
    pending: std::collections::VecDeque<&'p Checkpoint>,
}

impl ChainWriter<'_> {
    /// Write `batch`, move the head to `last`, run the head checks, then every checkpoint the
    /// head now reaches.
    fn flush(
        &mut self,
        tx: &mut Tx<'_>,
        batch: &mut Batch,
        last: &Option<(i64, String)>,
        bytes: &mut u64,
    ) -> Result<(), ImportError> {
        if batch.rows > 0 {
            let epoch: i64 = 0;
            let tenant = self.tenant.to_owned();
            let mut params = batch.params();
            params.push(&epoch);
            params.push(&tenant);
            tx.deadline = Deadline::after(self.budget);
            tx.execute(TENANT_AUDIT_INSERT, &params).map_err(|e| {
                ImportError::from(AuditError::Storage(format!(
                    "the rows of {} through seq {}: {e}",
                    self.tenant,
                    last.as_ref().map_or(0, |l| l.0)
                )))
            })?;
            if let Some((seq, hash)) = last {
                tx.execute(HEAD_MOVE, &[&tenant, seq, hash])?;
            }
            tx.batch(HEAD_CHECKS_NOW)?;
            *bytes += batch.bytes as u64;
            *batch = Batch::new(&AUDIT);
        }
        let head = last.as_ref().map_or(0, |l| u64::try_from(l.0).unwrap_or(0));
        self.checkpoints_through(tx, head, bytes)
    }

    /// Every pending checkpoint at or below `head`.
    fn checkpoints_through(
        &mut self,
        tx: &mut Tx<'_>,
        head: u64,
        bytes: &mut u64,
    ) -> Result<(), ImportError> {
        let insert = insert_sql(&super::TENANT_CHECKPOINTS);
        let mut batch = Batch::new(&super::TENANT_CHECKPOINTS);
        while self.pending.front().is_some_and(|c| c.seq <= head) {
            let c = self.pending.pop_front().expect("a front checkpoint");
            batch.push(checkpoint_values(self.tenant, c));
        }
        if batch.rows > 0 {
            tx.deadline = Deadline::after(self.budget);
            tx.execute(insert, &batch.params()).map_err(|e| {
                ImportError::from(AuditError::Storage(format!(
                    "a checkpoint of {}: {e}",
                    self.tenant
                )))
            })?;
            *bytes += batch.bytes as u64;
        }
        Ok(())
    }
}

fn int(n: u64) -> Value {
    Value::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn opt_text(t: &Option<String>) -> Value {
    t.clone().map_or(Value::Null, Value::Text)
}

/// A checkpoint of `tenant` as the columns of `tenant_checkpoints`.
fn checkpoint_values(tenant: &str, c: &Checkpoint) -> Vec<Value> {
    vec![
        Value::Text(tenant.to_owned()),
        int(c.seq),
        Value::Text(c.head_hash.clone()),
        Value::Text(c.at.clone()),
        Value::Text(c.kid.clone()),
        Value::Text(c.signature.clone()),
    ]
}

/// An anchor of `tenant` as the columns of `tenant_audit_anchors`.
fn anchor_values(tenant: &str, s: &StoredAnchor) -> Vec<Value> {
    let a = &s.anchor;
    vec![
        Value::Text(tenant.to_owned()),
        int(a.through_seq),
        Value::Text(a.through_hash.clone()),
        int(a.prune_seq),
        Value::Text(a.prune_entry_hash.clone()),
        a.previous_through_seq.map_or(Value::Null, int),
        opt_text(&a.archive_sha256),
        Value::Text(a.at.clone()),
        Value::Text(a.kid.clone()),
        Value::Text(a.signature.clone()),
        Value::Text(s.state.as_str().to_owned()),
        opt_text(&s.shipped_at),
    ]
}

/// `chain_meta` as both sides digest it: without the genesis hash, which Postgres computes.
fn meta_values(c: &SourceChain) -> Vec<Value> {
    let m = c.chain.meta();
    vec![
        Value::Text(c.tenant.as_str().to_owned()),
        Value::Int(m.genesis_version()),
        int(m.v2_from_seq()),
        int(m.base_seq()),
    ]
}

/// Insert `anchors` of `tenant`, one statement each.
fn insert_anchors(
    tx: &mut Tx<'_>,
    tenant: &str,
    anchors: &[&StoredAnchor],
    budget: Duration,
    bytes: &mut u64,
) -> Result<(), ImportError> {
    let insert = insert_sql(&super::TENANT_ANCHORS);
    for a in anchors {
        let mut batch = Batch::new(&super::TENANT_ANCHORS);
        batch.push(anchor_values(tenant, a));
        tx.deadline = Deadline::after(budget);
        tx.execute(insert, &batch.params()).map_err(|e| {
            ImportError::from(AuditError::Storage(format!(
                "the anchor of {tenant} through seq {}: {e}",
                a.anchor.through_seq
            )))
        })?;
        *bytes += batch.bytes as u64;
    }
    Ok(())
}

/// Set the tenant whose rows the transaction writes (row-level security).
fn as_tenant(tx: &mut Tx<'_>, tenant: &str) -> Result<(), AuditError> {
    tx.query("SELECT set_config('attenuo.tenant', $1, true)", &[&tenant])?;
    Ok(())
}

/// Copy every chain of `plans`, then the tenants' export cursors and names (module docs).
/// Pushes the digests of the tenant tables to `digests`.
#[allow(clippy::too_many_arguments)]
pub(super) fn copy(
    source: &Source,
    plans: &[Plan],
    tx: &mut Tx<'_>,
    max_rows: usize,
    bytes: &mut u64,
    budget: Duration,
    pid: i32,
    options: &mut ImportOptions,
    digests: &mut Vec<TableDigest>,
) -> Result<(), ImportError> {
    // A file without the tenancy marker holds no row of these tables (the source refused
    // one that did), and the target held none: nothing to copy, nor to report.
    if source.tenancy_marker.is_none() {
        debug_assert!(plans.is_empty());
        return Ok(());
    }
    let mut meta_digest = Digester::new(super::CHAIN_META.name);
    let mut rows_digest = Digester::new(super::TENANT_AUDIT.name);
    let mut checkpoints_digest = Digester::new(super::TENANT_CHECKPOINTS.name);
    let mut anchors_digest = Digester::new(super::TENANT_ANCHORS.name);
    for p in plans {
        let c = &source.chains[p.index];
        let tenant = c.tenant.as_str();
        let meta = c.chain.meta();
        as_tenant(tx, tenant)?;
        tx.deadline = Deadline::after(budget);
        let version = meta.genesis_version();
        let (v2_from, base) = (
            i64::try_from(meta.v2_from_seq()).unwrap_or(i64::MAX),
            i64::try_from(meta.base_seq()).unwrap_or(i64::MAX),
        );
        tx.execute(CHAIN_META_INSERT, &[&tenant, &version, &v2_from, &base])?;
        meta_digest.row(&meta_values(c));
        // The imported section's anchors, through the guard, before the head and any row.
        let (imported, own) = c.split_anchors();
        insert_anchors(tx, tenant, &imported, budget, bytes)?;
        let (start_seq, start_hash) = c.start();
        let start = i64::try_from(start_seq).unwrap_or(i64::MAX);
        tx.execute(HEAD_INSERT, &[&tenant, &start, &start_hash])?;
        if c.floor > start_seq {
            let floor = i64::try_from(c.floor).unwrap_or(i64::MAX);
            tx.execute(HEAD_MOVE, &[&tenant, &floor, &c.floor_hash])?;
        }
        let mut writer = ChainWriter {
            tenant,
            budget,
            pending: c.checkpoints.iter().collect(),
        };
        let floor_head = Some((
            i64::try_from(c.floor).unwrap_or(i64::MAX),
            c.floor_hash.clone(),
        ));
        writer.checkpoints_through(tx, c.floor, bytes)?;
        let imported_chain = meta.is_imported();
        let mut batch = Batch::new(&AUDIT);
        let mut last: Option<(i64, String)> = None;
        source.chain_rows(c, |values| {
            let row: Vec<Value> = values[1..].to_vec();
            let (Value::Int(seq), Value::Text(hash)) = (&row[0], &row[2]) else {
                unreachable!("typed by the spec");
            };
            let seq = *seq;
            // The tenant's first own row needs the checkpoint of the imported head first.
            let first_own = imported_chain && u64::try_from(seq).ok() == Some(meta.v2_from_seq());
            if first_own || batch.full(max_rows) {
                writer.flush(tx, &mut batch, &last, bytes)?;
            }
            last = Some((seq, hash.clone()));
            rows_digest.row(&values);
            batch.push(row);
            Ok(())
        })?;
        writer.flush(tx, &mut batch, &last, bytes)?;
        let copied_head = last
            .clone()
            .or(floor_head)
            .map(|(s, h)| (u64::try_from(s).unwrap_or(0), h));
        let want = p.head.clone().unwrap_or((c.floor, c.floor_hash.clone()));
        if copied_head.as_ref() != Some(&want) || !writer.pending.is_empty() {
            return Err(refuse(
                "source_changed",
                format!(
                    "the rows of {tenant} copied do not end at the head the verify read, or a \
                     checkpoint is past it"
                ),
            ));
        }
        for cp in &c.checkpoints {
            checkpoints_digest.row(&checkpoint_values(tenant, cp));
        }
        // The chain's own anchors, with the anchor insert trigger off for that insert only,
        // and only for a chain that has some.
        if !own.is_empty() {
            with_trigger_off(tx, budget, AnchorTrigger::Tenant, |tx| {
                insert_anchors(tx, tenant, &own, budget, bytes)?;
                options.step(ImportStep::TenantAnchorTriggerOff, pid)
            })?;
        }
        for a in &c.anchors {
            anchors_digest.row(&anchor_values(tenant, a));
        }
    }
    as_tenant(tx, "")?;
    digests.push(meta_digest.finish());
    digests.push(rows_digest.finish());
    digests.push(checkpoints_digest.finish());
    digests.push(anchors_digest.finish());
    // The export cursors, each under its tenant's setting (a cursor's trigger reads its
    // chain's head), then the names, in the platform scope the transaction has.
    digests.push(super::copy_table(
        source,
        &super::TENANT_EXPORT_CURSORS,
        tx,
        max_rows,
        bytes,
        budget,
        0,
    )?);
    let mut names = Digester::new(super::TENANT_NAMES.name);
    source.rows(&super::TENANT_NAMES, |v| {
        let form = changed_at_form(&text(&v[2])).ok_or_else(|| {
            refuse(
                "bad_value",
                "tenant_names: a changed_at is not an RFC 3339 time to the microsecond",
            )
        })?;
        let record_id: Option<String> = match &v[3] {
            Value::Text(t) => Some(t.clone()),
            _ => None,
        };
        tx.deadline = Deadline::after(budget);
        tx.execute(
            NAME_INSERT,
            &[&text(&v[0]), &text(&v[1]), &text(&v[2]), &record_id],
        )?;
        names.row(&[v[0].clone(), v[1].clone(), Value::Text(form), v[3].clone()]);
        *bytes += v.iter().map(|v| v.size() as u64).sum::<u64>();
        Ok(())
    })?;
    digests.push(names.finish());
    options.step(ImportStep::TenantChains, pid)?;
    Ok(())
}

/// The tenancy markers, copied as stored, last: `tenancy` and each `tenant_import:<tenant>`.
pub(super) fn copy_markers(source: &Source, tx: &mut Tx<'_>) -> Result<Vec<String>, ImportError> {
    let mut keys = Vec::new();
    if let Some(marker) = &source.tenancy_marker {
        tx.execute(MARKER_INSERT, &[&crate::enable::TENANCY_MARKER_KEY, marker])?;
        keys.push(crate::enable::TENANCY_MARKER_KEY.to_owned());
    }
    for (key, value) in &source.import_markers {
        tx.execute(MARKER_INSERT, &[key, value])?;
        keys.push(key.clone());
    }
    Ok(keys)
}

/// The digest of `chain_meta` as Postgres holds it.
const META_READ: &str = "SELECT tenant, genesis_version::bigint, v2_from_seq, base_seq \
     FROM chain_meta ORDER BY tenant COLLATE \"C\"";

/// The names as Postgres holds them, `changed_at` in [`changed_at_form`].
const NAMES_READ: &str = "SELECT tenant, state, to_char(changed_at AT TIME ZONE 'UTC', \
     'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), record_id FROM tenant_names \
     ORDER BY tenant COLLATE \"C\"";

/// The markers as Postgres holds them.
const MARKERS_READ: &str = "SELECT key, value FROM audit_meta WHERE key = 'tenancy' \
     OR left(key, 14) = 'tenant_import:' ORDER BY key COLLATE \"C\"";

/// The head of a chain.
const HEAD_READ: &str = "SELECT seq, entry_hash FROM tenant_audit_heads WHERE tenant = $1";

/// The check after the copy (module docs), in the copy's transaction. The reports of the
/// chains, read back.
pub(super) fn check(
    tx: &mut Tx<'_>,
    source: &Source,
    plans: &[Plan],
    digests: &[TableDigest],
    default_keys: &CheckpointKeys,
    budget: Duration,
) -> Result<Vec<ChainReport>, ImportError> {
    if source.tenancy_marker.is_none() {
        return Ok(Vec::new());
    }
    let differ = |what: String| {
        refuse(
            "copy_differs",
            format!("the copy read back from Postgres differs from the source: {what}"),
        )
    };
    let compare = |pg: TableDigest| -> Result<(), ImportError> {
        let src = digests
            .iter()
            .find(|d| d.table == pg.table)
            .expect("every table was digested");
        if &pg != src {
            return Err(differ(format!(
                "table {}: {} rows, digest {} (the source: {} rows, digest {})",
                pg.table, pg.rows, pg.sha256, src.rows, src.sha256
            )));
        }
        Ok(())
    };
    tx.deadline = Deadline::after(budget);
    let mut d = Digester::new(super::CHAIN_META.name);
    for r in tx.query(META_READ, &[])? {
        d.row(&[
            Value::Text(get(&r, 0)?),
            Value::Int(get(&r, 1)?),
            Value::Int(get(&r, 2)?),
            Value::Int(get(&r, 3)?),
        ]);
    }
    compare(d.finish())?;
    for spec in [&super::TENANT_AUDIT, &super::TENANT_EXPORT_CURSORS] {
        compare(pg_digest(tx, spec, budget)?)?;
    }
    // The checkpoints and anchors of each chain, read through the one reader of those tables
    // (`trust.rs`), unverified, in the order the copy digested them.
    let mut checkpoints_digest = Digester::new(super::TENANT_CHECKPOINTS.name);
    let mut anchors_digest = Digester::new(super::TENANT_ANCHORS.name);
    let mut read_back = Vec::with_capacity(plans.len());
    for p in plans {
        let c = &source.chains[p.index];
        tx.deadline = Deadline::after(budget);
        let (checkpoints, anchors) = crate::postgres::trust::tenant_rows_for_verify(tx, &c.chain)?;
        let checkpoints: Vec<Checkpoint> =
            checkpoints.into_iter().map(|c| c.for_verify()).collect();
        let anchors: Vec<StoredAnchor> = anchors.into_iter().map(|a| a.for_verify()).collect();
        for cp in &checkpoints {
            checkpoints_digest.row(&checkpoint_values(c.tenant.as_str(), cp));
        }
        for a in &anchors {
            anchors_digest.row(&anchor_values(c.tenant.as_str(), a));
        }
        read_back.push((checkpoints, anchors));
    }
    compare(checkpoints_digest.finish())?;
    compare(anchors_digest.finish())?;
    let mut d = Digester::new(super::TENANT_NAMES.name);
    for r in tx.query(NAMES_READ, &[])? {
        d.row(&[
            Value::Text(get(&r, 0)?),
            Value::Text(get(&r, 1)?),
            Value::Text(get(&r, 2)?),
            get::<Option<String>>(&r, 3)?.map_or(Value::Null, Value::Text),
        ]);
    }
    compare(d.finish())?;
    // No count of the heads: a head needs its chain's `chain_meta` row (a foreign key), the
    // digest above holds those rows to the source's chains, and the head of each is read
    // below. Each chain: its head, and its signed verify read back under the same keys. The digests
    // above already hold every row, checkpoint and anchor to the source's; the verify read
    // back is kept beside them as a second, independent check of what a server will read.
    let mut reports = Vec::with_capacity(plans.len());
    for (p, (checkpoints, anchors)) in plans.iter().zip(read_back) {
        let c = &source.chains[p.index];
        let tenant = c.tenant.as_str().to_owned();
        let row = tx.query_one(HEAD_READ, &[&tenant])?;
        let (seq, hash): (i64, String) = (get(&row, 0)?, get(&row, 1)?);
        let want = p.head.clone().unwrap_or((c.floor, c.floor_hash.clone()));
        if u64::try_from(seq).ok() != Some(want.0) || hash != want.1 {
            return Err(differ(format!(
                "the head of {tenant} is seq {seq}, hash {hash}; the source's is seq {}, hash {}",
                want.0, want.1
            )));
        }
        let report = verify_read_back(tx, c, &checkpoints, &anchors, &p.keys, budget)?;
        let same = report.ok
            && report.entries == p.report.entries
            && report.last_signed_seq == p.report.last_signed_seq
            && report.unsigned_tail == p.report.unsigned_tail
            && report.pruned_through == p.report.pruned_through
            && report.checkpoints == p.report.checkpoints
            && report.anchors == p.report.anchors;
        if !same {
            return Err(differ(format!(
                "the signed verify of {tenant}: ok {}, {} entries, {} checkpoint rows, {} anchors, \
                 newest signed seq {:?} (the source: {} entries, {} checkpoint rows, {} \
                 anchors, newest signed seq {:?})",
                report.ok,
                report.entries,
                report.checkpoints,
                report.anchors,
                report.last_signed_seq,
                p.report.entries,
                p.report.checkpoints,
                p.report.anchors,
                p.report.last_signed_seq
            )));
        }
        let meta = c.chain.meta();
        reports.push(ChainReport {
            tenant,
            genesis_version: meta.genesis_version(),
            base_seq: meta.base_seq(),
            v2_from_seq: meta.v2_from_seq(),
            head: p.head.clone(),
            pruned_through: c.anchors.last().map(|a| a.anchor.through_seq),
            verify: report,
        });
    }
    // The markers, as stored.
    let mut want: Vec<(String, String)> = source.import_markers.clone();
    if let Some(m) = &source.tenancy_marker {
        want.push((crate::enable::TENANCY_MARKER_KEY.to_owned(), m.clone()));
    }
    want.sort();
    let mut found: Vec<(String, String)> = Vec::new();
    for r in tx.query(MARKERS_READ, &[])? {
        found.push((get(&r, 0)?, get(&r, 1)?));
    }
    if found != want {
        return Err(differ("the tenancy markers".into()));
    }
    // The tenancy state, judged from the copy as a start judges it: the same as the source's.
    if let Some(state) = &source.tenancy {
        let trust = crate::postgres::trust::Trust::default();
        for (kid, key) in default_keys.entries() {
            trust.add(kid.to_owned(), key.to_vec());
        }
        let facts = crate::postgres::enable::facts_in(tx, &trust)?;
        let copied = crate::enable::judge(&facts)
            .map_err(|e| differ(format!("the tenancy state of the copy does not judge: {e}")))?;
        if !same_state(state, &copied) {
            return Err(differ(format!(
                "the tenancy state: {} (the source: {})",
                copied.as_str(),
                state.as_str()
            )));
        }
    }
    Ok(reports)
}

/// Whether two judged states are one: the same state, marker and progress.
fn same_state(a: &crate::enable::TenancyState, b: &crate::enable::TenancyState) -> bool {
    match (a.progress(), b.progress()) {
        (None, None) => a.as_number() == b.as_number(),
        (Some(x), Some(y)) => {
            a.as_number() == b.as_number()
                && x.marker_digest == y.marker_digest
                && x.platform_done == y.platform_done
                && x.default_done == y.default_done
                && x.platform_record == y.platform_record
        }
        _ => false,
    }
}

/// The signed verify of the chain `c` as Postgres holds it, read back in the copy's
/// transaction, under `keys`.
fn verify_read_back(
    tx: &mut Tx<'_>,
    c: &SourceChain,
    checkpoints: &[Checkpoint],
    anchors: &[StoredAnchor],
    keys: &CheckpointKeys,
    budget: Duration,
) -> Result<SignedVerifyReport, ImportError> {
    let tenant = c.tenant.as_str().to_owned();
    let cell = std::cell::RefCell::new(tx);
    let entries = |after: u64| super::pg_entries_in(&cell, Some(tenant.as_str()), after, budget);
    Ok(if anchors.is_empty() {
        verify_with_checkpoints_in(&c.chain, entries(0), checkpoints, keys, Start::Genesis)?
    } else {
        crate::chain_engine::verify_pruned_in(
            &c.chain,
            |after| entries(after.unwrap_or(0)),
            checkpoints,
            anchors,
            keys,
        )?
    })
}

#[cfg(test)]
mod tests {
    use super::changed_at_form;

    /// A name's time is digested in one form on both sides: UTC, to the microsecond. A text
    /// that is not an RFC 3339 time, or names a part of a microsecond, has no form.
    #[test]
    fn a_names_time_has_one_form() {
        assert_eq!(
            changed_at_form("2026-06-01T12:00:00.123456+02:00").as_deref(),
            Some("2026-06-01T10:00:00.123456Z")
        );
        assert_eq!(
            changed_at_form("2026-06-01T10:00:00Z").as_deref(),
            Some("2026-06-01T10:00:00.000000Z")
        );
        for bad in [
            "yesterday",
            "2026-06-01T12:00:00",
            "2026-06-01T12:00:00.1234567Z",
            "",
        ] {
            assert_eq!(changed_at_form(bad), None, "{bad}");
        }
    }
}
