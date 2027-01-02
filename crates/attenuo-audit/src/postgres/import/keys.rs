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
//!    in the target's config the source is refused (`encryption_not_configured`). It runs last.
//! 5. Turning encryption on was finished for the source (`encryption_unfinished`), by the rule a
//!    server goes by at its start (`enable_encryption::judge`). In a store where it was not,
//!    only `attenuo store enable-encryption` can say what is left to do, and it runs on the
//!    source. This check runs before check 4 and after the ones that name a key.
//!
//! The three run-limit keys of `budget_meta` are values too, sealed for the platform under a
//! data key of the default tenant: check 2 holds them to that key, and they are copied as
//! stored. All three are sealed or none is (`Source::sealed_run_limit_keys`).
//!
//! Check 2 reads every stored value, and refuses (`bad_value`) one that a server would refuse
//! whatever its keys are, by the reader's own code (`value_seal::data_keys_of_row`): a broken
//! envelope, a clear value where every value is sealed, a tag that does not fit its carrier. A
//! clear entry of the chain that names a key record's tool and is no key record is refused too:
//! a server finds no key of that purpose in such a chain.
//!
//! **What is held while the key service is asked** (check 4, which runs last). Nothing of the
//! target: it is not connected to yet. Of the source, its read snapshot and the single-writer
//! fence ([`Source`]), so that what was checked is what is copied: until the import ends no
//! server starts on the file. No statement is open: the key rows are in memory before the first
//! call. The calls are made one after another and have one deadline together ([`budget`]),
//! since a service that takes seconds for each of a thousand keys answers every one in time and
//! would keep the old server down for hours.
//!
//! **What is kept in memory.** The rows of the three tables, at most [`MAX_KEY_BYTES`] of them
//! together. The check keeps nothing else that grows with the file: what the chains and the
//! values say of a key is kept beside its row ([`Key`]), and a name of a key without a row is
//! refused where it is met.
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
//!
//! **The connections of users** (`user_connections`) are sealed values like the others, so check 2
//! covers them, and they are copied with the other tables of values. A row keeps its id, its
//! version and its `position`, and the sequence of Postgres goes on after the last number SQLite
//! gave: a later sign-in has a higher one than every connection that was copied.
//! `user_connections_guard` lets a row begin only as a sign-in makes it, connected and at version
//! 1, and these have a life behind them. So its trigger is off for their insert, as for the
//! forget markers. What it would check else, the times, [`connection_check`] checks before
//! anything is written, with every form the table's `CHECK`s ask for.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use attenuo_core::{DecisionRecord, EncryptionInfo, RecordKind, TenantId};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::super::pool::Deadline;
use super::super::Tx;
use super::{copy_table, insert_sql, with_trigger_off, Batch, GuardOff};
use crate::enable_encryption::EncryptionState;
use crate::error::AuditError;
use crate::key_check::{KeyCheck, KeyRefusal};
use crate::key_rows::{KeyRow, KeyRowPurpose, KeyRowState};
use crate::sealed_log::{DEK_CREATED_TOOL, KEY_RECORD_TOOLS};
use crate::sqlite::import_source::{key_tenant, Source};
use crate::store_copy::digest::{Digester, TableDigest, Value};
use crate::store_copy::{
    refuse, ImportError, TableSpec, ENCRYPTION_SPECS, TABLES, USER_CONNECTIONS,
};
use crate::user_connections::{check_provider, valid_connection_id, ConnectionState};

const KEYS: &TableSpec = &ENCRYPTION_SPECS[0];
const STATE: &TableSpec = &ENCRYPTION_SPECS[1];
const FORGET: &TableSpec = &ENCRYPTION_SPECS[2];

/// The rows of the three tables the import takes, in bytes of memory: a key row has a bounded
/// size ([`KeyRow::check`]) and their number has none. Some 200,000 key rows of the usual size,
/// more than 20 years of one tenant whose data key is replaced every hour.
const MAX_KEY_BYTES: usize = 256 * 1024 * 1024;

/// What a row takes in memory beside its values, about: a key row with its [`Key`].
const ROW_BYTES: usize = 1024;

/// The time that checking `keys` keys with the key service may take: 10 minutes, long enough
/// for a service that is away for a moment or slow for a few keys, and 100 ms more for each key.
/// A service in order answers in a few milliseconds, and in less than those 100 ms from another
/// region, so a store is not refused for having many keys. A service on average slower than that
/// ends the check.
fn budget(keys: usize) -> Duration {
    let each = Duration::from_millis(100);
    Duration::from_secs(600) + each.saturating_mul(u32::try_from(keys).unwrap_or(u32::MAX))
}

/// A key that has a row, and what the chain and the values say of it.
struct Key {
    /// What the row says the key is for.
    purpose: KeyRowPurpose,
    /// The commitment of the row.
    commitment: String,
    /// The key's record in the retained chain.
    record: Option<EncryptionInfo>,
    /// The first place found that is sealed under the key.
    used: Option<String>,
}

/// The keys of one tenant.
#[derive(Default)]
struct TenantKeys {
    /// The rows, by id. Only [`rows_of`] adds one.
    rows: BTreeMap<String, Key>,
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
            "the file was written with customer-held encryption keys, and no config with an \
             [encryption] section was given: nothing could open what is sealed. Give the config \
             of the target's servers (--config), whose section names the KEK that the file's \
             keys are wrapped under",
        ));
    }
    let (mut keys, rows) = rows_of(source, MAX_KEY_BYTES)?;
    records_of(source, None, source.floor, &mut keys)?;
    for c in &source.chains {
        records_of(source, Some(c.tenant.as_str()), c.floor, &mut keys)?;
    }
    values_of(source, &mut keys)?;
    for (tenant, k) in &keys {
        used_keys_have_records(tenant, k)?;
    }
    finished(source)?;
    // Last, the KEK: a file that is refused for what it holds costs the key service nothing.
    match kek {
        Some(kek) if !rows.is_empty() => ask(kek, &rows, budget(rows.len()), notice),
        _ => Ok(()),
    }
}

/// Check 5 of the module docs.
fn finished(source: &Source) -> Result<(), ImportError> {
    match source.encryption_state() {
        Ok(EncryptionState::Enabled | EncryptionState::NotEnabled) => Ok(()),
        Ok(EncryptionState::Unfinished) => Err(refuse(
            "encryption_unfinished",
            "turning encryption on for this file began and did not end. Run \
             `attenuo store enable-encryption` on it again, which finishes the step, then import \
             it",
        )),
        Err(e @ (AuditError::Storage(_) | AuditError::Sealing { .. })) => Err(refuse(
            "bad_value",
            format!("{e}; it cannot be imported as it is"),
        )),
        Err(e) => Err(e.into()),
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
    for (done, (tenant, row)) in rows.iter().enumerate() {
        if Instant::now() >= deadline {
            return Err(refuse(
                "kek_unavailable",
                format!(
                    "the target's key service is slow: {done} of {of} keys were checked in the \
                     {} seconds the check has; import again when it answers faster",
                    budget.as_secs()
                ),
            ));
        }
        let Err(e) = kek.check(tenant, row, deadline) else {
            continue;
        };
        let (code, more) = match e {
            KeyRefusal::OtherKek { .. } => ("kek_mismatch", String::new()),
            KeyRefusal::NotUnwrapped { .. } => ("key_not_unwrapped", String::new()),
            KeyRefusal::OtherKey => ("key_commitment_mismatch", String::new()),
            KeyRefusal::Unavailable { .. } => {
                // The end of the whole check may have cut the call short. The cause is told all
                // the same: the service may also have gone down just then.
                let over = if Instant::now() >= deadline {
                    let time = budget.as_secs();
                    format!(", and the {time} seconds the check has for all of them are over")
                } else {
                    String::new()
                };
                (
                    "kek_unavailable",
                    format!("; {done} of {of} keys were checked{over}"),
                )
            }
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

/// The rows of the three tables, each checked, and the key rows: `most` bytes of all three
/// together at most.
#[allow(clippy::type_complexity)]
fn rows_of(
    source: &Source,
    most: usize,
) -> Result<(ByTenant, Vec<(TenantId, KeyRow)>), ImportError> {
    let mut keys = ByTenant::new();
    let (mut rows, mut bytes, mut seen) = (Vec::new(), 0, 0_u64);
    let mut hold = |spec: &TableSpec, values: &[Value]| {
        bytes += ROW_BYTES + values.iter().map(Value::size).sum::<usize>();
        if bytes > most {
            return Err(refuse(
                "too_many_keys",
                format!(
                    "the tables of the encryption keys hold more than the {most} bytes of rows \
                     this import checks: with table {}, more than {seen} rows",
                    spec.name
                ),
            ));
        }
        seen += 1;
        Ok(())
    };
    source.rows(KEYS, |values| {
        hold(KEYS, &values)?;
        let (tenant, row) = key_row(&values)?;
        let of = keys.entry(tenant.as_str().to_owned()).or_default();
        let key = Key {
            purpose: row.purpose,
            commitment: row.commitment.clone(),
            record: None,
            used: None,
        };
        of.rows.insert(row.id.clone(), key);
        rows.push((tenant, row));
        Ok(())
    })?;
    source.rows(STATE, |values| {
        hold(STATE, &values)?;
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
    // [`copy`] holds these, from the same snapshot.
    source.rows(FORGET, |values| {
        hold(FORGET, &values)?;
        let name = text(&values[0]);
        key_tenant(name).map_err(|e| bad(FORGET.name, name, e))?;
        match values[1] {
            Value::Int(n) if n >= 1 => Ok(()),
            _ => Err(bad(FORGET.name, name, "a generation below 1")),
        }
    })?;
    Ok((keys, rows))
}

/// Check 2 of the module docs, but for the key's record: something at `place` is sealed under the
/// key `id` of `tenant`, which must have a row of that `purpose`.
fn use_key(
    keys: &mut ByTenant,
    tenant: &str,
    id: &str,
    purpose: KeyRowPurpose,
    place: impl Fn() -> String,
) -> Result<(), ImportError> {
    let key = keys.get_mut(tenant).and_then(|k| k.rows.get_mut(id));
    let Some(key) = key.filter(|k| k.purpose == purpose) else {
        return Err(refuse(
            "key_row_missing",
            format!(
                "{} is under the {} `{id}` of tenant {tenant}, which has no row in \
                 encryption_keys: nothing can open it",
                place(),
                name_of(purpose)
            ),
        ));
    };
    key.used.get_or_insert_with(place);
    Ok(())
}

/// Check 3 of the module docs, for the key record `info` of `tenant`'s chain, at `seq`.
fn take_record(
    keys: &mut ByTenant,
    tenant: &str,
    purpose: KeyRowPurpose,
    info: EncryptionInfo,
    seq: u64,
) -> Result<(), ImportError> {
    let (id, what) = (&info.key_id, name_of(purpose));
    let key = keys.get_mut(tenant).and_then(|k| k.rows.get_mut(id));
    if let Some(Key {
        purpose: of,
        record: Some(first),
        ..
    }) = &key
    {
        if *of != purpose || *first != info {
            return Err(refuse(
                "key_record_mismatch",
                format!(
                    "the key `{id}` of tenant {tenant} has two records in the audit chain that \
                     disagree (the second at seq {seq})"
                ),
            ));
        }
    }
    let Some(key) = key.filter(|k| k.purpose == purpose) else {
        return Err(refuse(
            "key_row_missing",
            format!(
                "the audit chain of tenant {tenant} has a record of the {what} `{id}`, which has \
                 no row in encryption_keys: what is sealed under it cannot be opened"
            ),
        ));
    };
    if key.commitment != info.commitment {
        return Err(refuse(
            "key_commitment_mismatch",
            format!(
                "the row of the {what} `{id}` of tenant {tenant} has another commitment than the \
                 key's record in the audit chain: the row is not the key that was taken into use"
            ),
        ));
    }
    key.record = Some(info);
    Ok(())
}

/// Whether a server that looks for the key records of a chain reads the clear record `r`: the
/// condition of `key_entries` in `sqlite/opening.rs` and `postgres/opening.rs`.
fn names_a_key_tool(r: &DecisionRecord) -> bool {
    r.kind == RecordKind::Admin
        && r.chain_id.is_none()
        && KEY_RECORD_TOOLS.contains(&r.tool.as_str())
}

/// The key records of a chain past `floor`, and the keys its sealed records name, each held to
/// the key's row.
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
            let place = || format!("the sealed record at seq {}", entry.seq);
            use_key(keys, tenant, &header.dek, KeyRowPurpose::Dek, place)?;
            use_key(keys, tenant, &header.ix, KeyRowPurpose::Index, place)?;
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
            take_record(keys, tenant, purpose, info, seq)?;
        }
    }
    Ok(())
}

/// The data keys the sealed values of the copied tables name, each held to the key's row. A test
/// holds every table of `SEALED_COLUMNS` to having the columns read here.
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
                let place = || format!("a sealed value of {column}");
                use_key(keys, tenant, &id, KeyRowPurpose::Dek, place)?;
            }
            Ok(())
        })?;
    }
    let platform = attenuo_core::tenant::DEFAULT_TENANT;
    for (name, id) in &source.sealed_run_limit_keys {
        let place = || format!("the sealed run-limit key {name} of budget_meta");
        use_key(keys, platform, id, KeyRowPurpose::Dek, place)?;
    }
    Ok(())
}

/// The rest of check 2 of the module docs, for one tenant, when its whole chain was read: a prune
/// may have written a key's record again after what is sealed under the key.
fn used_keys_have_records(tenant: &str, k: &TenantKeys) -> Result<(), ImportError> {
    for (id, key) in &k.rows {
        if let (Some(place), None) = (&key.used, &key.record) {
            return Err(refuse(
                "key_record_missing",
                format!(
                    "{place} is under the {} `{id}` of tenant {tenant}, which has no record in \
                     the retained audit chain: a server writes the record first, and opens \
                     nothing under a key without one",
                    name_of(key.purpose)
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

/// Whether a row of `user_connections`, its values in the order of its spec, has the forms that
/// the Postgres table takes, but for those of a sealed value and of a tag, which [`check`] judges
/// ([`values_of`]). Its tenant was checked when the source was opened.
pub(super) fn connection_check(values: &[Value]) -> Result<(), ImportError> {
    let at = |column: &str| {
        let i = USER_CONNECTIONS
            .columns
            .iter()
            .position(|(c, _)| *c == column);
        &values[i.expect("a column of the spec")]
    };
    let id = text(at("id"));
    let refused = |what: &str| {
        let id: String = id.chars().take(64).collect();
        let why = format!("the connection {id:?} has {what}, which the Postgres store refuses");
        Err(bad(USER_CONNECTIONS.name, text(at("tenant")), why))
    };
    if !valid_connection_id(id) {
        return refused("an id that is not 32 lowercase hex digits");
    }
    if check_provider(text(at("provider"))).is_err() {
        return refused("a provider that is not named as one can be");
    }
    for (column, most) in [("user_info", 8192), ("credential", 65536)] {
        if text(at(column)).len() > most {
            return refused(&format!("a {column} of more than {most} bytes"));
        }
    }
    let connected = match ConnectionState::parse(text(at("state"))) {
        Ok(state) => state == ConnectionState::Connected,
        Err(_) => return refused("an unknown state"),
    };
    if connected == (*at("credential") == Value::Null) {
        return refused("a credential that does not fit its state");
    }
    for column in ["version", "position"] {
        if !matches!(at(column), Value::Int(1..)) {
            return refused(&format!("a {column} below 1"));
        }
    }
    for column in ["created_at", "updated_at"] {
        if stored_time(text(at(column))).is_none() {
            return refused(&format!(
                "a time in {column} that is not one the stores keep"
            ));
        }
    }
    Ok(())
}

/// Copy the connections of users, `spec` in [`TABLES`], with the guard off that lets a row begin
/// at version 1 only (module docs). Without a row no trigger is touched.
pub(super) fn copy_connections(
    source: &Source,
    spec: &'static TableSpec,
    tx: &mut Tx<'_>,
    max_rows: usize,
    bytes: &mut u64,
    budget: Duration,
) -> Result<TableDigest, ImportError> {
    if source.count(spec)? == 0 {
        return copy_table(source, spec, tx, max_rows, bytes, budget, 0);
    }
    let mut digest = None;
    with_trigger_off(tx, budget, GuardOff::Connections, |tx| {
        digest = Some(copy_table(source, spec, tx, max_rows, bytes, budget, 0)?);
        Ok(())
    })?;
    Ok(digest.expect("the copy ended with its digest"))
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
    use crate::store_copy::NOT_COPIED_TABLES;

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
        let cut = format!(
            "(`timeout`); {} of 1000 keys were checked, and the",
            asked - 1
        );
        let slow = format!(" is slow: {asked} of 1000 keys were checked in the");
        assert!(text.contains(&cut) || text.contains(&slow), "{text}");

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
        assert!(!text.contains("slow") && !text.contains("over"), "{text}");

        // One that goes down as the time ends is told by its cause, too.
        struct DownAtTheEnd;
        impl KeyCheck for DownAtTheEnd {
            fn check(&self, _: &TenantId, _: &KeyRow, by: Instant) -> Result<(), KeyRefusal> {
                std::thread::sleep(by.saturating_duration_since(Instant::now()));
                Err(KeyRefusal::Unavailable {
                    cause: "credential_refused",
                })
            }
        }
        let e = ask(&DownAtTheEnd, &rows, Duration::from_millis(20), &|_| ()).unwrap_err();
        assert_eq!(e.code(), Some("kek_unavailable"), "{e}");
        let text = e.to_string();
        assert!(
            text.contains("the data key `dek-0` of tenant default"),
            "{text}"
        );
        assert!(
            text.contains("(`credential_refused`); 0 of 1000 keys"),
            "{text}"
        );
        assert!(
            text.contains("the check has for all of them are over"),
            "{text}"
        );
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
        drop(source);

        // The rows of the two other tables count with them.
        for (name, row) in [
            ("encryption_state", "(tenant) VALUES ('t1'), ('t2')"),
            (
                "encryption_forget",
                "(tenant, generation) VALUES ('t1', 1), ('t2', 1)",
            ),
        ] {
            let path = dir.path().join(format!("{name}.sqlite"));
            drop(crate::SqliteAudit::open(&path).unwrap());
            let file = rusqlite::Connection::open(&path).unwrap();
            file.execute_batch(&format!("INSERT INTO {name} {row}"))
                .unwrap();
            drop(file);
            let source = Source::open_with_keys(&path, crate::SEALED_READER_VERSION).unwrap();
            rows_of(&source, MAX_KEY_BYTES).unwrap();
            let e = rows_of(&source, 2 * ROW_BYTES).map(|_| ()).unwrap_err();
            assert_eq!(e.code(), Some("too_many_keys"), "{e}");
            let text = e.to_string();
            assert!(
                text.contains(&format!("{name}, more than 1 rows")),
                "{text}"
            );
        }
    }

    /// Every table with sealed values is read by [`values_of`], with each of its columns and its
    /// tenant, or is never copied.
    #[test]
    fn no_table_with_sealed_values_is_passed_over() {
        for sealed in crate::value_seal::SEALED_COLUMNS {
            if NOT_COPIED_TABLES.contains(&sealed.table) {
                continue;
            }
            let spec = TABLES.iter().find(|t| t.name == sealed.table);
            let spec = spec.unwrap_or_else(|| panic!("{sealed} is not looked at"));
            for column in ["tenant", sealed.column] {
                let there = spec.columns.iter().any(|(c, _)| *c == column);
                assert!(there, "{sealed}: {column} is not read");
            }
        }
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
