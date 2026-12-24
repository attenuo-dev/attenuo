//! A single-tenant store's history brought in as a tenant (ADR-0039 section 7; the tenancy
//! design, section 4.2): the marker the offline import writes, the two `tenant.import`
//! records the first leader appends after it, and the state of an import read back from the
//! store.
//!
//! **The marker.** `audit_meta` key `tenant_import:<tenant>`, written once by the import in
//! the transaction that copies the chain, by the schema owner's role only on Postgres, and
//! never changed or deleted (schema 18's guards). It holds the source's head, a digest of
//! what was copied, the operator, the ids of the two records to come, and the source's public
//! keys (`source_jwks`, the keys that signed the source's retained checkpoints and anchors).
//! Those keys are trusted for the imported section of the tenant's chain only, and only from
//! here: no key file adds one. Every start and every keys reload gives them to the chain
//! again, marked as a source's ([`crate::CheckpointTrust::with_source_keys`]).
//!
//! **The pin.** Nothing in the store says that a marker is the one the import wrote, and on
//! SQLite whoever can write the file can put another in its place. So the platform's config
//! names, for each imported tenant, the SHA-256 of its marker as stored ([`ImportPins`],
//! [`TenantImportMarker::digest`]), and every judging of an import takes the pins: a marker
//! with no pin, or with another digest, proves nothing, and a pin whose marker is gone is an
//! import that does not agree. The digest covers every member, since the stored text is the
//! marker's canonical JSON and [`TenantImportMarker::parse`] takes no other text; both stores
//! hold that text, and `attenuo store import` copies it byte for byte.
//!
//! **The records.** Once the tenant loads, before any other append of its chain, the leader
//! appends `tenant.import` at `v2_from_seq` of the tenant's chain, then its twin in the
//! platform chain ([`complete_import`]). Both carry the marker's subject, the record ids it
//! minted, and an arguments digest that binds the source's head, digest and keys. Until both
//! are written the tenant is held. Every start reads them back against the marker
//! ([`import_progress`]).

use std::collections::BTreeMap;

use attenuo_core::{Decision, DecisionRecord, RecordKind, TenantId, ToolCall};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit_store::AuditStore;
use crate::chain_engine::ImportedBy;
use crate::checkpoint::{CheckpointKeys, CheckpointTrust};
use crate::enable::AuditTenancy;
use crate::error::AuditError;
#[cfg(any(test, feature = "testing"))]
use crate::log::AuditEntry;
use crate::pending::ChainOptions;

pub(crate) mod command;

pub use command::{
    codes, tenant_import, ImportedRows, TenantImport, TenantImportError, TenantImportReport,
    TenantImportTarget, DEFAULT_MAX_ROWS, DRY_RUN_PIN_NOTE, FUTURE_SLACK, PIN_NOTE, TOKENS_NOTE,
};

pub use crate::store_copy::digest::TableDigest;

/// The prefix of the `audit_meta` key of a tenant's import marker.
pub const IMPORT_MARKER_PREFIX: &str = "tenant_import:";

/// The tool both records name.
pub const IMPORT_TOOL: &str = "tenant.import";

/// The largest stored marker: the import refuses to write one past it, and a reader refuses
/// one past it.
pub const IMPORT_MARKER_MAX: usize = 64 * 1024;

/// The only state a marker is written in.
pub const IMPORT_MARKER_DONE: &str = "done";

/// Refusal: a tenant's chain is of the imported form and the store holds no import marker
/// for it.
pub const TENANT_IMPORT_UNRECORDED: &str = "tenant_import_unrecorded";

/// Refusal: an import marker that does not parse, names no imported chain, or does not agree
/// with the records written for it.
pub const TENANT_IMPORT_MISMATCH: &str = "tenant_import_mismatch";

/// A tenant held until both `tenant.import` records are written.
pub const TENANT_IMPORT_PENDING: &str = "tenant_import_pending";

/// The import cannot be judged: its record is missing below the oldest own row kept, and no
/// keys were given to verify the prune anchor that would cover it. Never read as pruned.
pub const TENANT_IMPORT_UNJUDGED: &str = "tenant_chain_unjudged";

/// Refusal at a keys load: the tenant's signing key is one of the keys of its imported
/// section.
pub const TENANT_KEY_IMPORTED: &str = "tenant_key_imported";

/// Refusal: the store holds an import marker for a tenant, and the platform's config does not
/// pin it ([`ImportPins`]).
pub const TENANT_IMPORT_UNPINNED: &str = "tenant_import_unpinned";

/// What a pinned digest starts with in the config.
pub const PIN_PREFIX: &str = "sha256:";

/// The import markers the platform's config pins (`[tenancy.imports.<tenant>] marker`): for
/// each imported tenant, the SHA-256 of its marker as stored. The store cannot say which
/// marker is the right one, so every function that judges an import takes these.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportPins(BTreeMap<TenantId, String>);

impl ImportPins {
    /// No pin: every import marker is one nothing names.
    pub const fn none() -> Self {
        Self(BTreeMap::new())
    }

    /// Pin the marker of `tenant` to `marker`, as the config writes it: `sha256:` and 64
    /// lower-case hex digits.
    ///
    /// # Errors
    ///
    /// Why `marker` is not a digest.
    pub fn pin(&mut self, tenant: TenantId, marker: &str) -> Result<(), String> {
        let hex = marker
            .strip_prefix(PIN_PREFIX)
            .filter(|hex| is_hex64(hex))
            .ok_or_else(|| {
                format!("a marker's digest is `{PIN_PREFIX}` and 64 lower-case hex digits")
            })?;
        self.0.insert(tenant, hex.to_owned());
        Ok(())
    }

    /// Whether `text`, the marker of `tenant` as stored, is the one pinned; `None` when no
    /// marker of the tenant is pinned.
    pub fn matches(&self, tenant: &TenantId, text: &str) -> Option<bool> {
        self.0.get(tenant).map(|pin| *pin == marker_digest(text))
    }

    /// Whether a marker of `tenant` is pinned.
    pub fn names(&self, tenant: &TenantId) -> bool {
        self.0.contains_key(tenant)
    }

    /// The tenants with a pin, in order.
    pub fn tenants(&self) -> impl Iterator<Item = &TenantId> {
        self.0.keys()
    }

    /// The pins by tenant, in order, each as the config writes it.
    pub fn as_written(&self) -> impl Iterator<Item = (&TenantId, String)> {
        self.0
            .iter()
            .map(|(t, hex)| (t, format!("{PIN_PREFIX}{hex}")))
    }

    /// The first tenant with a pin that `facts` hold no import marker for.
    pub fn without_marker(&self, facts: &crate::TenancyFacts) -> Option<&TenantId> {
        self.tenants()
            .find(|t| marker_in(&facts.import_markers, t).is_none())
    }

    /// Tests: a pin of every marker `facts` hold, as they hold it.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn of_store(facts: &crate::TenancyFacts) -> Self {
        Self(
            facts
                .import_markers
                .iter()
                .filter_map(|(key, text)| {
                    let name = key.strip_prefix(IMPORT_MARKER_PREFIX)?;
                    Some((TenantId::parse(name).ok()?, marker_digest(text)))
                })
                .collect(),
        )
    }
}

/// The SHA-256 (hex) of a marker's text as stored.
fn marker_digest(text: &str) -> String {
    attenuo_core::digest::sha256_bytes(text.as_bytes())
}

/// The lines of the platform's config that pin the marker of `tenant` whose stored text has
/// the SHA-256 `digest` (hex).
pub(crate) fn pin_lines(tenant: &str, digest: &str) -> Vec<String> {
    vec![
        format!("[tenancy.imports.{tenant}]"),
        format!("marker = \"{PIN_PREFIX}{digest}\""),
    ]
}

/// The `audit_meta` key of the marker of `tenant`.
pub fn marker_key(tenant: &TenantId) -> String {
    format!("{IMPORT_MARKER_PREFIX}{tenant}")
}

/// The marker of one import, as stored under [`marker_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantImportMarker {
    /// Always [`IMPORT_MARKER_DONE`]: the marker is written in the transaction that copies.
    pub state: String,
    /// The seq of the source's newest record.
    pub source_head_seq: u64,
    /// The entry hash of the source's newest record.
    pub source_head_hash: String,
    /// The SHA-256 (hex) of the digests of every table copied from the source.
    pub source_digest: String,
    /// The `kid`s of the keys that signed the source's retained checkpoints and anchors, in
    /// order, each once.
    pub source_kids: Vec<String>,
    /// Those keys, public part only: a JWK Set of Ed25519 keys.
    pub source_jwks: serde_json::Value,
    /// Who ran the import ([`crate::enable::check_operator`]).
    pub operator: String,
    /// When the import ran.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// The id of the tenant chain's `tenant.import` record.
    pub tenant_record_id: Uuid,
    /// The id of the platform chain's `tenant.import` record.
    pub platform_record_id: Uuid,
}

fn mismatch(detail: impl Into<String>) -> AuditError {
    AuditError::Tenancy {
        code: TENANT_IMPORT_MISMATCH,
        detail: detail.into(),
    }
}

impl TenantImportMarker {
    /// The marker as stored: its canonical JSON (RFC 8785).
    pub fn to_text(&self) -> String {
        attenuo_core::jcs::to_string(self).expect("a marker has a canonical JSON form")
    }

    /// The SHA-256 (hex) of the marker as stored: what the platform's config pins.
    pub fn digest(&self) -> String {
        marker_digest(&self.to_text())
    }

    /// The lines of the platform's config that pin this marker for `tenant`.
    pub fn config_lines(&self, tenant: &TenantId) -> Vec<String> {
        pin_lines(tenant.as_str(), &self.digest())
    }

    /// `text` read back as a marker: canonical JSON, state `done`, an operator the import
    /// takes, two distinct record ids, and keys whose JWK Set parses, holds no private part
    /// and names exactly `source_kids`. Anything else is refused, so a marker written by hand
    /// in another form never reads as one the import wrote.
    ///
    /// # Errors
    ///
    /// [`AuditError::Tenancy`] ([`TENANT_IMPORT_MISMATCH`]).
    pub fn parse(text: &str) -> Result<Self, AuditError> {
        let bad = |why: &str| mismatch(format!("the import marker {why}"));
        if text.len() > IMPORT_MARKER_MAX {
            return Err(bad("is larger than the largest marker the import writes"));
        }
        let marker: Self = serde_json::from_str(text).map_err(|_| bad("is not readable"))?;
        if marker.to_text() != text {
            return Err(bad("is not in the form the import writes"));
        }
        if marker.state != IMPORT_MARKER_DONE {
            return Err(bad("is not in the state the import writes"));
        }
        if crate::enable::check_operator(&marker.operator).is_err() {
            return Err(bad("names an operator that is not allowed"));
        }
        if marker.tenant_record_id == marker.platform_record_id {
            return Err(bad("names one id for both records"));
        }
        if !is_hex64(&marker.source_head_hash) || !is_hex64(&marker.source_digest) {
            return Err(bad("holds a hash that is not 64 hex digits"));
        }
        let keys = marker.parse_keys().map_err(|e| bad(&e))?;
        let kids: Vec<&str> = keys.kids().collect();
        if marker.source_kids.is_empty()
            || kids
                != marker
                    .source_kids
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
        {
            return Err(bad("does not name exactly the keys it holds"));
        }
        Ok(marker)
    }

    fn parse_keys(&self) -> Result<CheckpointKeys, String> {
        let private = self
            .source_jwks
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|l| l.iter().any(|k| k.get("d").is_some()));
        if private {
            return Err("holds a private key".into());
        }
        let keys = CheckpointKeys::from_jwks(&self.source_jwks).map_err(|e| e.to_string())?;
        if keys.is_empty() {
            return Err("holds no Ed25519 key".into());
        }
        Ok(keys)
    }

    /// The source's keys, marked as a source store's: they vouch for version 1 checkpoints
    /// and anchors only ([`CheckpointKeys::as_source`]).
    ///
    /// # Errors
    ///
    /// [`AuditError::Tenancy`] ([`TENANT_IMPORT_MISMATCH`]) for keys that do not parse.
    pub fn source_keys(&self) -> Result<CheckpointKeys, AuditError> {
        self.parse_keys()
            .map(CheckpointKeys::as_source)
            .map_err(|e| mismatch(format!("the import marker's keys: {e}")))
    }

    /// The subject both records name.
    pub fn subject(&self) -> String {
        format!("{}{}", crate::enable::ENABLE_SUBJECT_PREFIX, self.operator)
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Which of the two records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportRecord {
    /// The record at `v2_from_seq` of the tenant's chain.
    Tenant,
    /// Its twin in the platform chain.
    Platform,
}

impl ImportRecord {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Platform => "platform",
        }
    }
}

/// One of the two `tenant.import` records of `marker`'s import into `tenant`, at `now`, as the
/// server writes it (before its chain stamps it). Its arguments name the tenant, which chain
/// it is for, the source's head, digest and keys, and both record ids; the record keeps their
/// digest.
pub fn import_record(
    marker: &TenantImportMarker,
    tenant: &TenantId,
    which: ImportRecord,
    now: OffsetDateTime,
) -> DecisionRecord {
    let arguments = serde_json::json!({
        "chain": which.as_str(),
        "tenant": tenant.as_str(),
        "source_head_seq": marker.source_head_seq,
        "source_head_hash": marker.source_head_hash,
        "source_digest": marker.source_digest,
        "source_kids": marker.source_kids,
        "tenant_record_id": marker.tenant_record_id.to_string(),
        "platform_record_id": marker.platform_record_id.to_string(),
    });
    let call = ToolCall::new(crate::enable::ENABLE_SERVER, IMPORT_TOOL, arguments);
    let id = match which {
        ImportRecord::Tenant => marker.tenant_record_id,
        ImportRecord::Platform => marker.platform_record_id,
    };
    DecisionRecord {
        id,
        at: now,
        kind: RecordKind::Admin,
        chain_id: None,
        decision: Decision::Allow,
        reason: crate::enable::ENABLE_REASON.to_owned(),
        originating_subject: marker.subject(),
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: attenuo_core::digest::sha256_json(&serde_json::Value::Null),
        leases: Vec::new(),
        server: call.server.clone(),
        tool: call.tool.clone(),
        arguments_digest: call.arguments_digest(),
        session_id: None,
        policy_ids: Vec::new(),
        policy_source: None,
        dpop_bound: false,
        cert_bound: false,
        decision_id: None,
        result: None,
        labels: None,
        approval: None,
        budget: None,
        usage: None,
        search: None,
        id_jag_ceiling: None,
        upstream_credential: None,
        single_writer: None,
        tenant: None,
        tenancy: None,
        access: None,
        encryption: None,
    }
}

/// Whether `record`, read from the chain of `tenant`, is a `tenant.import` record of that
/// tenant, by what the record carries readably: its kind, server, tool, reason and tenant.
/// What it was written for (the source's head seq and hash, among others) is held only in its
/// `arguments_digest`, so an export reader cannot check those against it.
pub(crate) fn is_an_import_record(record: &DecisionRecord, tenant: &TenantId) -> bool {
    record.kind == RecordKind::Admin
        && record.server == crate::enable::ENABLE_SERVER
        && record.tool == IMPORT_TOOL
        && record.reason == crate::enable::ENABLE_REASON
        && record.tenant.as_deref() == Some(tenant.as_str())
}

/// Whether `found`, read from `chain`'s rows, is `which` record of `marker` for `tenant`:
/// member for member the record the server writes, stamped for its chain, with only its time
/// free.
fn is_the_record(
    found: &DecisionRecord,
    marker: &TenantImportMarker,
    tenant: &TenantId,
    which: ImportRecord,
    chain: &TenantId,
) -> bool {
    let mut want = import_record(marker, tenant, which, found.at);
    want.tenant = Some(chain.as_str().to_owned());
    *found == want
}

/// Hold the first record of an imported chain's own section to the chain's import marker: run
/// by the store in the transaction that would write `record` at `first_own` onto `head`
/// (`chain_engine::append_in`). The marker must be the one the import wrote for this chain (it
/// names the head of the imported section), and `record` the tenant chain's `tenant.import`
/// record it names, with only its time free. So whatever a caller appends first, the chain's
/// own section starts with that record or stays empty.
///
/// # Errors
///
/// [`AuditError::Tenancy`]: [`TENANT_IMPORT_UNRECORDED`] with no marker,
/// [`TENANT_IMPORT_MISMATCH`] for a marker that does not parse or names another head,
/// [`TENANT_IMPORT_PENDING`] for any other record.
pub(crate) fn check_first_own_record(
    by: Option<&ImportedBy>,
    record: &DecisionRecord,
    head: (u64, &str),
    first_own: u64,
) -> Result<(), AuditError> {
    let Some((tenant, text)) = by.and_then(|b| Some((&b.tenant, b.marker.as_deref()?))) else {
        return Err(AuditError::Tenancy {
            code: TENANT_IMPORT_UNRECORDED,
            detail: "the chain is of the imported form, but the store holds no import marker \
                     for it: nothing is appended to it"
                .into(),
        });
    };
    let marker = TenantImportMarker::parse(text)?;
    if head.0.checked_add(1) != Some(first_own)
        || (marker.source_head_seq, marker.source_head_hash.as_str()) != head
    {
        return Err(mismatch(format!(
            "the import marker of tenant `{tenant}` names a source head that is not the head \
             of its chain's imported section: nothing is appended to it"
        )));
    }
    if !is_the_record(record, &marker, tenant, ImportRecord::Tenant, tenant) {
        return Err(AuditError::Tenancy {
            code: TENANT_IMPORT_PENDING,
            detail: format!(
                "the chain of tenant `{tenant}` takes no record before the `tenant.import` \
                 record its import marker names"
            ),
        });
    }
    Ok(())
}

/// Refuse a `tenant.import` record among `records`, which would follow the first own record of
/// an imported chain: the store writes one, once, so of two runs of [`complete_import`] at the
/// same time only one writes it.
///
/// # Errors
///
/// [`AuditError::Tenancy`] ([`TENANT_IMPORT_MISMATCH`]).
pub(crate) fn refuse_another_import_record(records: &[DecisionRecord]) -> Result<(), AuditError> {
    let is_import = |r: &DecisionRecord| {
        r.kind == RecordKind::Admin
            && r.server == crate::enable::ENABLE_SERVER
            && r.tool == IMPORT_TOOL
    };
    if records.iter().any(is_import) {
        return Err(mismatch(
            "an imported chain takes one `tenant.import` record, as the first record of its \
             own section",
        ));
    }
    Ok(())
}

/// The tenant chain's `tenant.import` record of the import `by` describes, stamped for its
/// chain, at `now`: what a store puts before a record of its own making that would otherwise
/// be the first of the chain's own section.
///
/// # Errors
///
/// [`AuditError::Tenancy`]: [`TENANT_IMPORT_UNRECORDED`] with no marker,
/// [`TENANT_IMPORT_MISMATCH`] for one that does not parse.
pub(crate) fn first_own_record(
    by: Option<&ImportedBy>,
    now: OffsetDateTime,
) -> Result<DecisionRecord, AuditError> {
    let Some((tenant, text)) = by.and_then(|b| Some((&b.tenant, b.marker.as_deref()?))) else {
        return Err(AuditError::Tenancy {
            code: TENANT_IMPORT_UNRECORDED,
            detail: "the chain is of the imported form, but the store holds no import marker \
                     for it"
                .into(),
        });
    };
    let marker = TenantImportMarker::parse(text)?;
    let mut record = import_record(&marker, tenant, ImportRecord::Tenant, now);
    record.tenant = Some(tenant.as_str().to_owned());
    Ok(record)
}

/// Where the import into a tenant stands, read from the store ([`import_progress`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportProgress {
    /// The tenant's chain is not of the imported form, and no marker names the tenant.
    NotImported,
    /// Imported, and one of the two records is not written yet: the tenant is held.
    Pending {
        /// The marker.
        marker: Box<TenantImportMarker>,
        /// The tenant chain's record is written.
        tenant_done: bool,
        /// The platform chain's record is written.
        platform_done: bool,
    },
    /// Imported, and both records are written and agree with the marker.
    Done(Box<TenantImportMarker>),
}

impl ImportProgress {
    /// The marker, for an imported tenant.
    pub fn marker(&self) -> Option<&TenantImportMarker> {
        match self {
            Self::NotImported => None,
            Self::Pending { marker, .. } | Self::Done(marker) => Some(marker),
        }
    }
}

/// The stored text of the import marker of `tenant` in `markers` (key and value, as
/// [`crate::TenancyFacts::import_markers`] holds them).
pub fn marker_in<'a>(markers: &'a [(String, String)], tenant: &TenantId) -> Option<&'a str> {
    let key = marker_key(tenant);
    markers
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

/// What `facts` alone say of the import into `tenant`: a read any node may make, the leader or
/// not. `Ok(None)` for a tenant with no imported chain, no marker and no pin, else its marker,
/// which is the one `pins` names and agrees with the chain's form. Whether the two records are
/// written is not in the facts ([`import_progress`] reads it).
///
/// # Errors
///
/// [`AuditError::Tenancy`]: [`TENANT_IMPORT_UNRECORDED`] for an imported chain with no marker,
/// [`TENANT_IMPORT_UNPINNED`] for a marker `pins` do not name, [`TENANT_IMPORT_MISMATCH`] for
/// one that is not the marker pinned, does not parse, names no imported chain, or names another
/// head than the last seq of the chain's imported section, and for a pin with no marker.
pub fn import_in_facts(
    facts: &crate::TenancyFacts,
    pins: &ImportPins,
    tenant: &TenantId,
) -> Result<Option<TenantImportMarker>, AuditError> {
    let first_own = facts
        .imported_chains
        .iter()
        .find(|(t, _)| t == tenant.as_str())
        .map(|(_, first)| *first);
    judge_marker(
        tenant,
        first_own,
        marker_in(&facts.import_markers, tenant),
        pins,
    )
}

/// Every name `facts` hold an imported chain or an import marker for, as stored, and every
/// name `pins` hold, in order: a start and a takeover look at each of them, whatever tenants
/// the files name.
pub fn imports_named<'a>(
    facts: &'a crate::TenancyFacts,
    pins: &'a ImportPins,
) -> std::collections::BTreeSet<&'a str> {
    facts
        .imported_chains
        .iter()
        .map(|(t, _)| t.as_str())
        .chain(
            facts
                .import_markers
                .iter()
                .map(|(k, _)| k.strip_prefix(IMPORT_MARKER_PREFIX).unwrap_or(k)),
        )
        .chain(pins.tenants().map(TenantId::as_str))
        .collect()
}

/// The marker's text against `pins` and the form of the chain: `first_own` is the first seq of
/// an imported chain's own section, `None` for a chain that is not imported. The pin comes
/// first: nothing is read out of a marker that is not the one pinned.
fn judge_marker(
    tenant: &TenantId,
    first_own: Option<u64>,
    text: Option<&str>,
    pins: &ImportPins,
) -> Result<Option<TenantImportMarker>, AuditError> {
    match text {
        None if pins.names(tenant) => {
            return Err(mismatch(format!(
                "[tenancy.imports.{tenant}] pins an import marker, but the store has no import \
                 for that name: remove the lines if the name is a mistake, or bring back the \
                 store the tenant was imported into"
            )))
        }
        None => {}
        Some(text) => match pins.matches(tenant, text) {
            Some(true) => {}
            Some(false) => {
                return Err(mismatch(format!(
                    "the store's import marker of tenant `{tenant}` is not the one \
                     [tenancy.imports.{tenant}] pins: its digest is another"
                )))
            }
            None => {
                return Err(AuditError::Tenancy {
                    code: TENANT_IMPORT_UNPINNED,
                    detail: format!(
                        "the store holds an import marker for tenant `{tenant}`, and the \
                         platform's config does not pin it: add the [tenancy.imports.{tenant}] \
                         lines `attenuo tenant import` printed, and restart"
                    ),
                })
            }
        },
    }
    let (first_own, text) = match (first_own, text) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return Err(AuditError::Tenancy {
                code: TENANT_IMPORT_UNRECORDED,
                detail: format!(
                    "the chain of tenant `{tenant}` is of the imported form, but the store \
                     holds no import marker for it: it was not written by `attenuo tenant \
                     import`"
                ),
            })
        }
        (None, Some(_)) => {
            return Err(mismatch(format!(
                "the store holds an import marker for tenant `{tenant}`, whose chain is not of \
                 the imported form"
            )))
        }
        (Some(first_own), Some(text)) => (first_own, text),
    };
    let marker = TenantImportMarker::parse(text)?;
    if marker.source_head_seq.checked_add(1) != Some(first_own) {
        return Err(mismatch(format!(
            "the import marker of tenant `{tenant}` names a source head that is not the last \
             seq of its chain's imported section"
        )));
    }
    Ok(Some(marker))
}

/// The import into `tenant` as the store holds it: its chain's form, its marker, which must be
/// the one `pins` names, and the two records. A chain of the imported form needs its marker, and a
/// marker needs a chain of the imported form; a record found must be the marker's, member for
/// member, the tenant's at `v2_from_seq` exactly. When the oldest own row kept is a later one, the
/// record is taken as written only if a prune anchor of the chain that verifies covers every row
/// that is missing (the store prunes only past what the tenant wrote itself); rows gone with no
/// such anchor were not pruned. The anchor must verify under `own`, the tenant's own keys as its
/// chain is about to trust them, with the source's keys added from the marker (which vouch for the
/// imported section only). With no `own` such an import is not judged.
///
/// The newest anchor stored over the record must verify under the same keys, whether its prune
/// has deleted the record or not, and in either state: an older one that verifies does not
/// stand for it. With no `own` this is not asked.
///
/// # Errors
///
/// [`AuditError::Tenancy`]: [`TENANT_IMPORT_UNRECORDED`] for an imported chain with no marker,
/// [`TENANT_IMPORT_UNPINNED`] for a marker `pins` do not name, [`TENANT_IMPORT_MISMATCH`] for a
/// marker that is not the one pinned, does not parse, names no imported chain, or whose records
/// are not the ones the server writes for it, for a pin with no marker, and for a record of the
/// tenant's chain that is missing with no anchor over it that verifies, or over which the newest
/// anchor does not verify under `own`; [`TENANT_IMPORT_UNJUDGED`] for one that is missing when
/// `own` is `None`; a store fault.
pub fn import_progress<S: AuditTenancy + ?Sized>(
    store: &S,
    pins: &ImportPins,
    tenant: &TenantId,
    own: Option<&CheckpointTrust>,
) -> Result<ImportProgress, AuditError> {
    progress_in(store, &store.tenancy_facts()?, pins, tenant, own)
}

/// [`import_progress`] with the store's facts already read. On Postgres a plain read, made by
/// any node, the leader or not.
///
/// # Errors
///
/// As [`import_progress`].
pub fn progress_in<S: AuditTenancy + ?Sized>(
    store: &S,
    facts: &crate::TenancyFacts,
    pins: &ImportPins,
    tenant: &TenantId,
    own: Option<&CheckpointTrust>,
) -> Result<ImportProgress, AuditError> {
    let Some(marker) = import_in_facts(facts, pins, tenant)? else {
        return Ok(ImportProgress::NotImported);
    };
    // The facts' check: the chain's own section starts one past the source's head.
    let first_own = marker.source_head_seq.saturating_add(1);
    let trust = match own {
        Some(own) => Some(own.clone().with_source_keys(&marker.source_keys()?)),
        None => None,
    };
    let rows = store.import_rows(tenant, first_own, marker.platform_record_id, trust.as_ref())?;
    let unverified = trust.as_ref().and_then(|trust| {
        let a = rows.unverified_anchor.as_ref()?;
        (a.through_seq >= first_own).then(|| newest_unverified(tenant, a, trust))
    });
    let tenant_done = match &rows.first_own {
        None => false,
        Some(e) if e.seq == first_own => {
            if !is_the_record(&e.record, &marker, tenant, ImportRecord::Tenant, tenant) {
                return Err(mismatch(format!(
                    "the first record of tenant `{tenant}`'s own section is not the \
                     `tenant.import` record its import marker names"
                )));
            }
            true
        }
        // Pruned with the rows after it: written before them. The anchor is stored before the
        // first row is deleted, so it covers every row a prune took. Only an anchor that
        // verifies counts: anyone who can insert a row can insert an anchor nobody signed.
        Some(e)
            if rows
                .pruned_through
                .is_some_and(|b| e.seq <= b.saturating_add(1)) =>
        {
            true
        }
        Some(e) if trust.is_none() => {
            return Err(AuditError::Tenancy {
                code: TENANT_IMPORT_UNJUDGED,
                detail: format!(
                    "the oldest row kept of tenant `{tenant}`'s own section is seq {}, and there \
                     are no keys at hand to tell whether the rows before it were pruned",
                    e.seq
                ),
            });
        }
        Some(e) => {
            let newest = unverified.map(|why| format!("; {why}")).unwrap_or_default();
            return Err(mismatch(format!(
                "the `tenant.import` record of tenant `{tenant}`'s own section is missing: the \
                 oldest row kept of the section is seq {}, and no prune anchor that verifies \
                 under the tenant's keys covers the rows before it{newest}",
                e.seq
            )));
        }
    };
    // Only the newest anchor over the record counts, before and after its prune deletes a row:
    // the prune goes on, and the next check under these keys passes, only when they verify it.
    if let Some(why) = unverified {
        return Err(mismatch(why));
    }
    let platform = TenantId::platform();
    let platform_done = match &rows.twin {
        None => false,
        Some(e) => {
            if !is_the_record(
                &e.record,
                &marker,
                tenant,
                ImportRecord::Platform,
                &platform,
            ) {
                return Err(mismatch(format!(
                    "the platform chain's record with the id the import marker of tenant \
                     `{tenant}` names is not its `tenant.import` record"
                )));
            }
            true
        }
    };
    let marker = Box::new(marker);
    if tenant_done && platform_done {
        Ok(ImportProgress::Done(marker))
    } else {
        Ok(ImportProgress::Pending {
            marker,
            tenant_done,
            platform_done,
        })
    }
}

/// Why the newest prune anchor over the import record of `tenant`, `anchor`, holds the tenant
/// when it does not verify under `trust`, and what ends that. The `kid` it names is as stored,
/// so it is shown quoted, escaped and cut. A key that `trust` lacks can be put back. One that it
/// has did not sign the anchor, and no key changes that.
fn newest_unverified(
    tenant: &TenantId,
    anchor: &crate::UnverifiedAnchor,
    trust: &CheckpointTrust,
) -> String {
    let kid: String = anchor.kid.chars().take(KID_SHOWN).collect();
    let end = if trust.kids().any(|k| k == anchor.kid) {
        "is among the keys given: the stored anchor is not one this key signed for this chain, \
         and no key ends the hold (docs/design/tenancy-enable-and-import.md, section 4.2, \
         \"Known limits\")"
    } else {
        "is not among them: put that key back among the tenant's retired keys"
    };
    format!(
        "the newest prune anchor over the `tenant.import` record of tenant `{tenant}`, through \
         seq {}, does not verify under the tenant's keys; the key it names, {kid:?}, {end}",
        anchor.through_seq
    )
}

/// How many characters of a stored `kid` an error shows.
const KID_SHOWN: usize = 64;

/// Whether `new`, the keys a tenant is about to be given, leave out the key that signed the
/// newest prune anchor over its `tenant.import` record, which verifies under `in_force`, the
/// keys it has: under `new` the newest anchor at or past the record's position that verifies
/// is an older one, or none. The record's row may still be there: the anchor is stored first,
/// and the rows go later. Once they are gone, only that anchor shows that they were pruned.
/// `false` for a tenant that was not imported, and while nothing covers the record.
///
/// # Errors
///
/// As [`import_in_facts`]; a store fault.
pub fn drops_anchor_key<S: AuditTenancy + ?Sized>(
    store: &S,
    facts: &crate::TenancyFacts,
    pins: &ImportPins,
    tenant: &TenantId,
    in_force: &CheckpointTrust,
    new: &CheckpointTrust,
) -> Result<bool, AuditError> {
    let Some(marker) = import_in_facts(facts, pins, tenant)? else {
        return Ok(false);
    };
    let first_own = marker.source_head_seq.saturating_add(1);
    let source = marker.source_keys()?;
    let covering = |own: &CheckpointTrust| {
        let trust = own.clone().with_source_keys(&source);
        let through = store.pruned_through_under(tenant, &trust)?;
        Ok::<_, AuditError>(through.filter(|b| *b >= first_own))
    };
    let Some(now) = covering(in_force)? else {
        return Ok(false);
    };
    Ok(covering(new)?.is_none_or(|b| b < now))
}

/// The point [`complete_import`] reached, for a test hook between its steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportPoint {
    /// Before the tenant chain's record is appended.
    BeforeTenant,
    /// The tenant chain's record is committed; the platform chain's is not.
    AfterTenant,
}

/// Finish an import into `tenant`: append the tenant chain's `tenant.import` record if it is
/// not written (it lands at `v2_from_seq`, the chain's first own record), then the platform
/// chain's. Run by the leader once the tenant's keys and the platform key are in force, before
/// any other append of the tenant's chain. Nothing for a tenant that was not imported, or
/// whose records are written. `hook` is called at each [`ImportPoint`]; an error it returns
/// stops the step there, as a crash would.
///
/// # Errors
///
/// The refusals of [`import_progress`] under `own`; [`AuditError::Tenancy`] with
/// [`TENANT_IMPORT_PENDING`] for an append whose outcome is not known (the next run looks the
/// record up again); the append's own errors. Two runs for one tenant at the same time are the
/// caller's to keep apart: neither writes a record twice (the store refuses a second record in
/// the tenant's chain, and a record id the platform chain holds already), but the one that
/// comes second fails.
pub fn complete_import(
    store: &dyn AuditStore,
    pins: &ImportPins,
    tenant: &TenantId,
    own: Option<&CheckpointTrust>,
    now: OffsetDateTime,
    hook: &mut dyn FnMut(ImportPoint) -> Result<(), AuditError>,
) -> Result<ImportProgress, AuditError> {
    let (marker, tenant_done, platform_done) = match import_progress(store, pins, tenant, own)? {
        p @ (ImportProgress::NotImported | ImportProgress::Done(_)) => return Ok(p),
        ImportProgress::Pending {
            marker,
            tenant_done,
            platform_done,
        } => (marker, tenant_done, platform_done),
    };
    // With the slack: the record gives the tenant its keys, so it takes no place of the
    // tenants' share of the writer or of the connections, which other tenants may fill.
    let opts = ChainOptions {
        slack: true,
        synced: true,
    };
    if !tenant_done {
        hook(ImportPoint::BeforeTenant)?;
        let record = import_record(&marker, tenant, ImportRecord::Tenant, now);
        // The store takes it as the first record of the chain's own section or not at all
        // (`check_first_own_record`). Refused because it is there already (another run wrote
        // it, or the store did): the read finds it.
        if let Err(e) = store.chain_append(tenant, record, opts) {
            let there = matches!(&e, AuditError::Tenancy { .. })
                && matches!(
                    import_progress(store, pins, tenant, own)?,
                    ImportProgress::Done(_)
                        | ImportProgress::Pending {
                            tenant_done: true,
                            ..
                        }
                );
            if !there {
                return Err(unknown(e));
            }
        }
        hook(ImportPoint::AfterTenant)?;
    }
    if !platform_done {
        let record = import_record(&marker, tenant, ImportRecord::Platform, now);
        store
            .chain_append(&TenantId::platform(), record, opts)
            .map_err(unknown)?;
    }
    match import_progress(store, pins, tenant, own)? {
        done @ ImportProgress::Done(_) => Ok(done),
        _ => Err(mismatch(format!(
            "the `tenant.import` records of tenant `{tenant}` cannot be read back"
        ))),
    }
}

/// An append whose outcome is not known keeps the tenant held; the next run looks it up.
fn unknown(e: AuditError) -> AuditError {
    if e.may_be_in_log() {
        AuditError::Tenancy {
            code: TENANT_IMPORT_PENDING,
            detail: "a `tenant.import` record's commit has an unknown outcome; the next start \
                     or reload looks it up"
                .into(),
        }
    } else {
        e
    }
}

/// Tests: the marker the import writes for a chain whose imported head is `head`, with the
/// public keys of `source` as the source's.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn marker_for_tests(head: &AuditEntry, source: &attenuo_token::Issuer) -> TenantImportMarker {
    use base64::Engine as _;
    let mut keys: Vec<(String, serde_json::Value)> = source
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .expect("a PEM body");
            let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&der[der.len().saturating_sub(32)..]);
            let jwk = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": x});
            (kid.to_string(), jwk)
        })
        .collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    let (kids, jwks): (Vec<_>, Vec<_>) = keys.into_iter().unzip();
    TenantImportMarker {
        state: IMPORT_MARKER_DONE.into(),
        source_head_seq: head.seq,
        source_head_hash: head.entry_hash.clone(),
        source_digest: "cd".repeat(32),
        source_kids: kids,
        source_jwks: serde_json::json!({ "keys": jwks }),
        operator: "ops".into(),
        at: OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .expect("a whole second"),
        tenant_record_id: Uuid::new_v4(),
        platform_record_id: Uuid::new_v4(),
    }
}

#[cfg(test)]
mod tests;
