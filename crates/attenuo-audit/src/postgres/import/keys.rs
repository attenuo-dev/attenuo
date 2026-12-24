//! The customer-held encryption keys of the source (ADR-0040, plan PR 8): the check of every
//! key before anything is written, and the copy of the three tables that hold them.
//!
//! Sealed records and sealed values go over as stored: the import opens none, seals none and
//! hashes none again. What makes them readable on the other side is their key, so the import
//! proves that the target will have every one of them, before the target gets its marker (and
//! in a dry run too):
//!
//! 1. Every row of the three tables is of the form both stores write.
//! 2. Every key a retained sealed record or a stored sealed value names has a row, of the
//!    purpose it is used for (`key_row_missing`), and a clear key record in the retained part
//!    of its tenant's chain (`key_record_missing`).
//! 3. Every key the retained chain has a record of has a row too (`key_row_missing`), with the
//!    commitment of that record, and two records of one key say the same
//!    (`key_record_mismatch`). A lookup by tag goes through every index key the chain names, so
//!    a row less makes all of them fail, not only those of rows under that key.
//! 4. Every row's key unwraps with the KEK of the target's `[encryption]` section and is the
//!    key the row's commitment names, by the [`KeyCheck`] the caller gives (`kek_mismatch`,
//!    `key_not_unwrapped`, `key_commitment_mismatch`, `kek_unavailable`). With no `[encryption]`
//!    in the target's config the source is refused (`encryption_not_configured`).
//!
//! Check 2 reads every stored value, and refuses (`bad_value`) one that a server would refuse
//! whatever its keys are, by the reader's own code (`value_seal::data_keys_of_row`): a broken
//! envelope, a clear value where every value is sealed, a tag that does not fit its carrier. A
//! clear entry of the chain that names a key record's tool and is no key record is refused too:
//! a server finds no key of that purpose in such a chain.
//!
//! **What is held while the key service is asked** (check 4, the last one). Nothing of the
//! target: it is not connected to yet. Of the source, its read snapshot and the single-writer
//! fence ([`Source`]), so that what was checked is what is copied: until the import ends no
//! server starts on the file. No statement is open: the key rows are in memory before the first
//! call, at most [`MAX_KEY_BYTES`] of them. The calls are made one after another and have one
//! deadline together ([`budget`]), since a service that takes seconds for each of a thousand
//! keys answers every one in time and would keep the old server down for hours.
//!
//! Point 3 and point 4 are both needed. A key row is hashed into no chain, so who can write the
//! file and use the KEK can put another key there, with its own right commitment: only the
//! chain's record tells.
//!
//! **A row whose key has no record in the retained chain** is a key that was never used. A key
//! seals nothing before its record is in the chain, and a prune writes the records it would
//! drop again first (`record_seal::keys_only_through`), so no retained part of a chain has lost
//! one. Such a row is a spare, or a key of a process that stopped before it used it. It is
//! copied, after check 4: there is nothing in the chain to hold it to. When something is sealed
//! under it, check 2 refuses.
//!
//! **States.** A row is `spare`, `active` or `retired`; each still holds its wrapped key, and
//! all are checked. No row says that its key was destroyed: a shred deletes the rows, and what
//! they sealed stays in the chain. The import refuses a source with sealed records or key
//! records of such a tenant (`key_row_missing`). The audit triggers of Postgres take no sealed
//! row without its key either. SQLite has no shred yet; the one that brings it has to say here
//! what a shredded tenant looks like.
//!
//! **The triggers.** `audit_chain_check` and `tenant_audit_chain_check` take a sealed row only
//! under a key row of its tenant that the transaction can lock. So the key rows go in before
//! any audit row, and the default chain's rows are written in the scope of `default`, as the
//! store writes them. `encryption_forget_guard` lets a forget marker start at 1 only and move
//! up by one. A marker at 1 goes through the guard. For the markers past 1 the trigger is off
//! for their insert, by [`super::with_trigger_off`], as for the anchors. The other way is to
//! insert 1 and move up one at a time: it changes no trigger, but it runs as many updates as
//! the file says, and the file may say 2^63. The table's `CHECK` stays in force, the rows were
//! checked here, the digest is read back, and every trigger is checked on before the commit.
//! The marker must keep its number: a node that compares it to the one it last saw would miss a
//! shred if it went back.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use attenuo_core::{DecisionRecord, EncryptionInfo, RecordKind, TenantId};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::super::pool::Deadline;
use super::super::Tx;
use super::{copy_table, insert_sql, with_trigger_off, Batch, GuardOff};
use crate::error::AuditError;
use crate::key_check::{KeyCheck, KeyRefusal};
use crate::key_rows::{KeyRow, KeyRowPurpose, KeyRowState};
use crate::sealed_log::{DEK_CREATED_TOOL, KEY_RECORD_TOOLS};
use crate::sqlite::import_source::{key_tenant, Source};
use crate::store_copy::digest::{Digester, TableDigest, Value};
use crate::store_copy::{refuse, ImportError, TableSpec, ENCRYPTION_SPECS, TABLES};

const KEYS: &TableSpec = &ENCRYPTION_SPECS[0];
const STATE: &TableSpec = &ENCRYPTION_SPECS[1];
const FORGET: &TableSpec = &ENCRYPTION_SPECS[2];

/// The key rows the import takes, in bytes of memory: a row has a bounded size
/// ([`KeyRow::check`]) and their number has none. Some 250,000 rows of the usual size, about
/// 30 years of one tenant whose data key is replaced every hour.
const MAX_KEY_BYTES: usize = 256 * 1024 * 1024;

/// What a key row takes in memory beside its values, about.
const ROW_BYTES: usize = 512;

/// The time that checking `keys` keys with the key service may take: 10 minutes, long enough
/// for a service that is away for a moment or slow for a few keys, and 100 ms more for each key.
/// A service in order answers in a few milliseconds, and in less than those 100 ms from another
/// region, so a store is not refused for having many keys. A service on average slower than that
/// ends the check.
fn budget(keys: usize) -> Duration {
    let each = Duration::from_millis(100);
    Duration::from_secs(600) + each.saturating_mul(u32::try_from(keys).unwrap_or(u32::MAX))
}

/// The keys of one tenant, by id.
#[derive(Default)]
struct TenantKeys {
    /// The rows: what each key is for, and its commitment.
    rows: BTreeMap<String, (KeyRowPurpose, String)>,
    /// The key records of the retained chain.
    records: BTreeMap<String, (KeyRowPurpose, EncryptionInfo)>,
    /// The keys something is sealed under, each with the first place that names it.
    used: BTreeMap<(String, KeyRowPurpose), String>,
    /// `values_sealed_at` is set.
    values_sealed: bool,
}

type ByTenant = BTreeMap<String, TenantKeys>;

fn name_of(purpose: KeyRowPurpose) -> &'static str {
    match purpose {
        KeyRowPurpose::Dek => "data key",
        KeyRowPurpose::Index => "index key",
    }
}

fn bad(table: &str, tenant: &str, why: impl std::fmt::Display) -> ImportError {
    let tenant: String = tenant.chars().take(64).collect();
    refuse(
        "bad_value",
        format!(
            "table {table} of tenant {tenant:?}: {why}; this store cannot be imported as it is"
        ),
    )
}

/// `text`, when it is a time both stores take: RFC 3339 with capital letters, at most nine
/// digits of a second, no leap second, not the year 0, an offset below 16 hours. The checks of
/// the Postgres tables are the same, so a time that passes does not stop the copy halfway.
fn stored_time(text: &str) -> Option<OffsetDateTime> {
    let b = text.as_bytes();
    let fraction = b
        .get(19..)?
        .strip_prefix(b".")
        .map_or(0, |f| f.iter().take_while(|c| c.is_ascii_digit()).count());
    let form = b.get(10) == Some(&b'T')
        && !text.contains('z')
        && fraction <= 9
        && b.get(17..19)? < b"60".as_slice();
    let at = OffsetDateTime::parse(text, &Rfc3339).ok()?;
    let offset = at.offset().whole_seconds().unsigned_abs();
    (form && at.year() > 0 && offset < 16 * 3600).then_some(at)
}

fn text(v: &Value) -> &str {
    match v {
        Value::Text(t) => t,
        _ => "",
    }
}

fn opt_text(v: &Value) -> Option<String> {
    match v {
        Value::Text(t) => Some(t.clone()),
        _ => None,
    }
}

/// The tenant and the key row of one row of `encryption_keys`, in the order of its spec.
fn key_row(values: &[Value]) -> Result<(TenantId, KeyRow), ImportError> {
    let name = text(&values[0]);
    let refused = |why: String| bad(KEYS.name, name, why);
    let tenant = key_tenant(name).map_err(|e| refused(format!("not a tenant's name: {e}")))?;
    let time = |v: &Value| {
        stored_time(text(v)).ok_or_else(|| refused("a time that is not one the stores keep".into()))
    };
    let form = |e: AuditError| refused(e.to_string());
    let row = KeyRow {
        id: text(&values[1]).to_owned(),
        purpose: KeyRowPurpose::parse(text(&values[2])).map_err(form)?,
        kek_backend: text(&values[3]).to_owned(),
        kek_ref: text(&values[4]).to_owned(),
        kek_version: match values[5] {
            Value::Int(v) => u32::try_from(v).ok(),
            _ => None,
        }
        .ok_or_else(|| refused("a KEK version out of range".into()))?,
        wrapped: match &values[6] {
            Value::Blob(b) => b.clone(),
            _ => Vec::new(),
        },
        commitment: text(&values[7]).to_owned(),
        state: KeyRowState::parse(text(&values[8])).map_err(form)?,
        claimed_by: opt_text(&values[9]),
        claimed_epoch: match values[10] {
            Value::Int(e) => {
                Some(u64::try_from(e).map_err(|_| refused("a negative epoch".into()))?)
            }
            _ => None,
        },
        created_at: time(&values[11])?,
        retired_at: match &values[12] {
            Value::Null => None,
            v => Some(time(v)?),
        },
    };
    row.check().map_err(form)?;
    Ok((tenant, row))
}

/// How many keys the source has.
pub(super) fn count(source: &Source) -> Result<u64, ImportError> {
    if source.encryption_rows {
        source.count(KEYS)
    } else {
        Ok(0)
    }
}

/// The keys of the source, against its own chains and values and against the target's KEK
/// (module docs). Called before the target is connected to. `notice` gets the line for the
/// operator before the first key is asked for.
pub(super) fn check(
    source: &Source,
    kek: Option<&dyn KeyCheck>,
    notice: &dyn Fn(&str),
) -> Result<(), ImportError> {
    if !source.is_encrypted() {
        return Ok(());
    }
    if source.encryption_rows && kek.is_none() {
        return Err(refuse(
            "encryption_not_configured",
            "the file was written with customer-held encryption keys, and the target's config \
             has no [encryption] section: nothing could open what is sealed. Give the config \
             with the KEK that the file's keys are wrapped under",
        ));
    }
    let (mut keys, rows) = rows_of(source, MAX_KEY_BYTES)?;
    records_of(source, None, source.floor, &mut keys)?;
    for c in &source.chains {
        records_of(source, Some(c.tenant.as_str()), c.floor, &mut keys)?;
    }
    values_of(source, &mut keys)?;
    for (tenant, k) in &keys {
        agree(tenant, k)?;
    }
    // Last, the KEK: a file that is refused for what it holds costs the key service nothing.
    match kek {
        Some(kek) if !rows.is_empty() => ask(kek, &rows, budget(rows.len()), notice),
        _ => Ok(()),
    }
}

/// Check 4 of the module docs, for all of `rows` within `budget`. It has no part of the source:
/// no statement of it can be open meanwhile.
fn ask(
    kek: &dyn KeyCheck,
    rows: &[(TenantId, KeyRow)],
    budget: Duration,
    notice: &dyn Fn(&str),
) -> Result<(), ImportError> {
    let of = rows.len();
    notice(&format!(
        "checking the source's encryption keys with the target's key service (keys: {of}, at \
         most {} minutes); nothing is written before that, and no server can start on the source \
         until the import ends",
        budget.as_millis().div_ceil(60_000)
    ));
    let deadline = Instant::now() + budget;
    let slow = |done: usize| {
        refuse(
            "kek_unavailable",
            format!(
                "the target's key service is slow: {done} of {of} keys were checked in the {} \
                 seconds the check has; import again when it answers faster",
                budget.as_secs()
            ),
        )
    };
    for (done, (tenant, row)) in rows.iter().enumerate() {
        if Instant::now() >= deadline {
            return Err(slow(done));
        }
        let Err(e) = kek.check(tenant, row, deadline) else {
            continue;
        };
        let (code, more) = match e {
            KeyRefusal::OtherKek { .. } => ("kek_mismatch", String::new()),
            KeyRefusal::NotUnwrapped { .. } => ("key_not_unwrapped", String::new()),
            KeyRefusal::OtherKey => ("key_commitment_mismatch", String::new()),
            // The call was cut short by the end of the whole check, not by its own.
            KeyRefusal::Unavailable { .. } if Instant::now() >= deadline => {
                return Err(slow(done));
            }
            KeyRefusal::Unavailable { .. } => (
                "kek_unavailable",
                format!("; {done} of {of} keys were checked"),
            ),
        };
        return Err(refuse(
            code,
            format!(
                "the {} `{}` of tenant {tenant} {e}{more}",
                name_of(row.purpose),
                row.id
            ),
        ));
    }
    Ok(())
}

/// The rows of the three tables, each checked, and the key rows, `most` bytes of them at most.
#[allow(clippy::type_complexity)]
fn rows_of(
    source: &Source,
    most: usize,
) -> Result<(ByTenant, Vec<(TenantId, KeyRow)>), ImportError> {
    let mut keys = ByTenant::new();
    let (mut rows, mut bytes) = (Vec::new(), 0);
    source.rows(KEYS, |values| {
        bytes += ROW_BYTES + values.iter().map(Value::size).sum::<usize>();
        if bytes > most {
            return Err(refuse(
                "too_many_keys",
                format!(
                    "table {} holds more than the {most} bytes of keys this import checks: more \
                     than {} rows",
                    KEYS.name,
                    rows.len()
                ),
            ));
        }
        let (tenant, row) = key_row(&values)?;
        let of = keys.entry(tenant.as_str().to_owned()).or_default();
        of.rows
            .insert(row.id.clone(), (row.purpose, row.commitment.clone()));
        rows.push((tenant, row));
        Ok(())
    })?;
    source.rows(STATE, |values| {
        let name = text(&values[0]);
        key_tenant(name).map_err(|e| bad(STATE.name, name, e))?;
        if let Value::Text(at) = &values[1] {
            if stored_time(at).is_none() {
                return Err(bad(STATE.name, name, "values_sealed_at is not a time"));
            }
            keys.entry(name.to_owned()).or_default().values_sealed = true;
        }
        Ok(())
    })?;
    source.rows(FORGET, |values| {
        let name = text(&values[0]);
        key_tenant(name).map_err(|e| bad(FORGET.name, name, e))?;
        match values[1] {
            Value::Int(n) if n >= 1 => Ok(()),
            _ => Err(bad(FORGET.name, name, "a generation below 1")),
        }
    })?;
    Ok((keys, rows))
}

/// Whether a server that looks for the key records of a chain reads the clear record `r`: the
/// condition of `key_entries` in `sqlite/opening.rs` and `postgres/opening.rs`.
fn names_a_key_tool(r: &DecisionRecord) -> bool {
    r.kind == RecordKind::Admin
        && r.chain_id.is_none()
        && KEY_RECORD_TOOLS.contains(&r.tool.as_str())
}

/// The key records of a chain past `floor`, and the keys its sealed records name.
fn records_of(
    source: &Source,
    chain: Option<&str>,
    floor: u64,
    keys: &mut ByTenant,
) -> Result<(), ImportError> {
    let tenant = chain.unwrap_or(attenuo_core::tenant::DEFAULT_TENANT);
    for entry in source.entries_in(chain, floor) {
        let entry = entry?;
        if let Some(envelope) = entry.envelope() {
            let header = envelope.header();
            let of = keys.entry(tenant.to_owned()).or_default();
            for (id, purpose) in [
                (&header.dek, KeyRowPurpose::Dek),
                (&header.ix, KeyRowPurpose::Index),
            ] {
                of.used
                    .entry((id.clone(), purpose))
                    .or_insert_with(|| format!("the sealed record at seq {}", entry.seq));
            }
        } else if names_a_key_tool(&entry.record) {
            let seq = entry.seq;
            // By the code a server reads them with, which finds no key at all in a chain that
            // holds one that is no key record.
            let of = key_tenant(tenant).map_err(|e| bad("chain_meta", tenant, e))?;
            let record = crate::record_seal::key_records_of(&of, vec![entry])
                .map_err(|e| {
                    refuse(
                        "bad_value",
                        format!(
                            "the audit chain of tenant {tenant}: {e}; a server finds no key in \
                             such a chain, so this store cannot be imported as it is"
                        ),
                    )
                })?
                .pop();
            let Some((info, tool)) = record.and_then(|r| Some((r.encryption?, r.tool))) else {
                continue;
            };
            let purpose = if tool == DEK_CREATED_TOOL {
                KeyRowPurpose::Dek
            } else {
                KeyRowPurpose::Index
            };
            let of = keys.entry(tenant.to_owned()).or_default();
            let id = info.key_id.clone();
            let same = of
                .records
                .get(&id)
                .is_none_or(|first| *first == (purpose, info.clone()));
            if !same {
                return Err(refuse(
                    "key_record_mismatch",
                    format!(
                        "the key `{id}` of tenant {tenant} has two records in the audit chain \
                         that disagree (the second at seq {seq})"
                    ),
                ));
            }
            of.records.insert(id, (purpose, info));
        }
    }
    Ok(())
}

/// The data keys the sealed values of the copied tables name.
fn values_of(source: &Source, keys: &mut ByTenant) -> Result<(), ImportError> {
    for spec in TABLES {
        let sealed = crate::value_seal::SEALED_COLUMNS
            .iter()
            .any(|c| c.table == spec.name);
        let Some(tenant_at) = spec.columns.iter().position(|(c, _)| *c == "tenant") else {
            continue;
        };
        if !sealed {
            continue;
        }
        source.rows(spec, |values| {
            let tenant = text(&values[tenant_at]);
            let cell = |column: &str| {
                let i = spec.columns.iter().position(|(c, _)| *c == column)?;
                match &values[i] {
                    Value::Text(t) => Some(t.as_bytes()),
                    Value::Blob(b) => Some(b.as_slice()),
                    _ => None,
                }
            };
            let values_sealed = keys.get(tenant).is_some_and(|k| k.values_sealed);
            let named = crate::value_seal::data_keys_of_row(spec.name, cell, values_sealed)
                .map_err(|e| bad(spec.name, tenant, e))?;
            for (column, id) in named {
                keys.entry(tenant.to_owned())
                    .or_default()
                    .used
                    .entry((id, KeyRowPurpose::Dek))
                    .or_insert_with(|| format!("a sealed value of {column}"));
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Checks 2 and 3 of the module docs, for one tenant.
fn agree(tenant: &str, k: &TenantKeys) -> Result<(), ImportError> {
    for ((id, purpose), place) in &k.used {
        let of_purpose = |found: Option<KeyRowPurpose>| found == Some(*purpose);
        let what = name_of(*purpose);
        if !of_purpose(k.rows.get(id).map(|r| r.0)) {
            return Err(refuse(
                "key_row_missing",
                format!(
                    "{place} is under the {what} `{id}` of tenant {tenant}, which has no row in \
                     encryption_keys: nothing can open it"
                ),
            ));
        }
        if !of_purpose(k.records.get(id).map(|r| r.0)) {
            return Err(refuse(
                "key_record_missing",
                format!(
                    "{place} is under the {what} `{id}` of tenant {tenant}, which has no record \
                     in the retained audit chain: a server writes the record first, and opens \
                     nothing under a key without one"
                ),
            ));
        }
    }
    for (id, (purpose, info)) in &k.records {
        let what = name_of(*purpose);
        let Some((_, commitment)) = k.rows.get(id).filter(|r| r.0 == *purpose) else {
            return Err(refuse(
                "key_row_missing",
                format!(
                    "the audit chain of tenant {tenant} has a record of the {what} `{id}`, which \
                     has no row in encryption_keys: what is sealed under it cannot be opened"
                ),
            ));
        };
        if *commitment != info.commitment {
            return Err(refuse(
                "key_commitment_mismatch",
                format!(
                    "the row of the {what} `{id}` of tenant {tenant} has another commitment than \
                     the key's record in the audit chain: the row is not the key that was taken \
                     into use"
                ),
            ));
        }
    }
    Ok(())
}

/// Copy the three tables, before any audit row (module docs).
pub(super) fn copy(
    source: &Source,
    tx: &mut Tx<'_>,
    max_rows: usize,
    bytes: &mut u64,
    budget: Duration,
) -> Result<Vec<TableDigest>, ImportError> {
    let mut digests = Vec::new();
    for spec in [KEYS, STATE] {
        digests.push(copy_table(source, spec, tx, max_rows, bytes, budget, 0)?);
    }
    let mut digest = Digester::new(FORGET.name);
    let (mut first, mut later) = (Vec::new(), Vec::new());
    source.rows(FORGET, |values| {
        digest.row(&values);
        *bytes += values.iter().map(|v| v.size() as u64).sum::<u64>();
        if values[1] == Value::Int(1) {
            first.push(values);
        } else {
            later.push(values);
        }
        Ok(())
    })?;
    insert_forget(tx, first, budget)?;
    if !later.is_empty() {
        with_trigger_off(tx, budget, GuardOff::Forget, |tx| {
            insert_forget(tx, later, budget)
        })?;
    }
    digests.push(digest.finish());
    Ok(digests)
}

/// Insert forget markers, each in its tenant's scope.
fn insert_forget(
    tx: &mut Tx<'_>,
    rows: Vec<Vec<Value>>,
    budget: Duration,
) -> Result<(), ImportError> {
    for values in rows {
        let tenant = text(&values[0]).to_owned();
        let mut batch = Batch::new(FORGET);
        batch.push(values);
        tx.deadline = Deadline::after(budget);
        tx.query("SELECT set_config('attenuo.tenant', $1, true)", &[&tenant])?;
        tx.execute(insert_sql(FORGET), &batch.params())
            .map_err(|e| AuditError::Storage(format!("table {}: {e}", FORGET.name)))?;
    }
    tx.query("SELECT set_config('attenuo.tenant', '', true)", &[])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::key_rows::KeyRowsIn as _;

    fn row(id: &str) -> KeyRow {
        KeyRow {
            id: id.into(),
            purpose: KeyRowPurpose::Dek,
            kek_backend: "file".into(),
            kek_ref: "keys/kek".into(),
            kek_version: 1,
            wrapped: vec![7; 60],
            commitment: "0".repeat(64),
            state: KeyRowState::Active,
            claimed_by: None,
            claimed_epoch: None,
            created_at: OffsetDateTime::UNIX_EPOCH,
            retired_at: None,
        }
    }

    /// A key service that takes `each` for a call, and answers after its deadline as one that
    /// does not answer.
    struct Slow {
        each: Duration,
        asked: AtomicUsize,
    }

    impl KeyCheck for Slow {
        fn check(&self, _: &TenantId, _: &KeyRow, by: Instant) -> Result<(), KeyRefusal> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.each.min(by.saturating_duration_since(Instant::now())));
            if Instant::now() < by {
                Ok(())
            } else {
                Err(KeyRefusal::Unavailable { cause: "timeout" })
            }
        }
    }

    /// Every call answers within its own time, and the check ends all the same, with how far it
    /// came.
    #[test]
    fn a_slow_key_service_ends_the_check() {
        let rows: Vec<_> = (0..1000)
            .map(|i| (TenantId::default_tenant(), row(&format!("dek-{i}"))))
            .collect();
        let slow = Slow {
            each: Duration::from_millis(50),
            asked: AtomicUsize::new(0),
        };
        let start = Instant::now();
        let e = ask(&slow, &rows, Duration::from_millis(400), &|_| ()).unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(10), "not ended");
        assert_eq!(e.code(), Some("kek_unavailable"), "{e}");
        let asked = slow.asked.load(Ordering::SeqCst);
        assert!((1..=9).contains(&asked), "{asked} calls");
        let text = e.to_string();
        // The last call was cut short, or it ended with the time and none came after it.
        let far = [asked - 1, asked].map(|n| format!(" is slow: {n} of 1000 keys were checked"));
        assert!(far.iter().any(|f| text.contains(f)), "{asked}: {text}");

        // A service that does not answer one key ends it there, and that is not called slow.
        struct Down;
        impl KeyCheck for Down {
            fn check(&self, _: &TenantId, row: &KeyRow, _: Instant) -> Result<(), KeyRefusal> {
                match row.id.as_str() {
                    "dek-3" => Err(KeyRefusal::Unavailable { cause: "timeout" }),
                    _ => Ok(()),
                }
            }
        }
        let e = ask(&Down, &rows, budget(rows.len()), &|_| ()).unwrap_err();
        assert_eq!(e.code(), Some("kek_unavailable"), "{e}");
        let text = e.to_string();
        assert!(
            text.contains("the data key `dek-3` of tenant default"),
            "{text}"
        );
        assert!(text.contains("(`timeout`); 3 of 1000 keys"), "{text}");
        assert!(!text.contains("slow"), "{text}");
    }

    /// The key rows are held in memory, up to a bound.
    #[test]
    fn more_key_rows_than_the_import_holds_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.sqlite");
        drop(crate::SqliteAudit::open(&path).unwrap());
        let store = crate::SqliteLeaseStore::open(&path).unwrap();
        for id in ["dek-1", "dek-2", "dek-3"] {
            store
                .insert_key_row(&TenantId::default_tenant(), &row(id))
                .unwrap();
        }
        drop(store);
        let source = Source::open_with_keys(&path, crate::SEALED_READER_VERSION).unwrap();
        let (_, rows) = rows_of(&source, MAX_KEY_BYTES).unwrap();
        assert_eq!(rows.len(), 3);
        let e = rows_of(&source, 3 * ROW_BYTES).map(|_| ()).unwrap_err();
        assert_eq!(e.code(), Some("too_many_keys"), "{e}");
        assert!(e.to_string().contains("more than 2 rows"), "{e}");
    }

    /// The times both stores keep, and near ones that a parser takes and the Postgres tables
    /// refuse.
    #[test]
    fn a_stored_time_is_one_the_target_takes() {
        for ok in [
            "2026-12-23T10:00:00Z",
            "2026-12-23T10:00:00.123456789Z",
            "2026-12-23T23:59:59.5+15:59",
            "0001-01-02T00:00:00-01:30",
        ] {
            assert!(stored_time(ok).is_some(), "{ok}");
        }
        for no in [
            "",
            "2026-12-23",
            "2026-12-23t10:00:00Z",
            "2026-12-23T10:00:00z",
            "2026-12-23 10:00:00Z",
            "2026-12-23T10:00:00.1234567891Z",
            "2026-02-30T10:00:00Z",
            "2016-12-31T23:59:60Z",
            "0000-12-23T10:00:00Z",
            "2026-12-23T10:00:00+16:00",
        ] {
            assert!(stored_time(no).is_none(), "{no}");
        }
    }
}
