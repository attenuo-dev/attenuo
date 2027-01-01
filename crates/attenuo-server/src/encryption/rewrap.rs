//! A rewrap: every key of a tenant wrapped again with the newest version of its KEK (ADR-0040
//! section 7, plan PR 10), so that the versions before it can be disabled.
//!
//! **Not reachable yet**, as the ring: no config that has `[encryption]` starts.
//!
//! # The run
//!
//! 1. The KEK is held to the store ([`KeyRing::check_newest`]), and a wrap of a random key that is
//!    thrown away says which version is the newest. A key service of several nodes can answer from
//!    one that has not seen the rotation yet, so the records of the chain count too.
//! 2. Each row of the tenant with an older version, in whichever state, is wrapped again. The new
//!    wrapped key is unwrapped and held to the key's commitment **before** it takes the place of
//!    the old one, and it does so only over the bytes that were read. The commitment is that of
//!    the chain; a key that no record vouches for (a spare, or a key that was never used) has only
//!    its row's.
//! 3. When no row is left with an older version, the three keys of the run limits are sealed again
//!    under the data key of now, so that a store does not need the row of its first data key for
//!    good.
//! 4. The record `encryption.rewrap` goes into the chain. From then on the store needs no older
//!    version.
//!
//! # What is left undone
//!
//! What a run still has to do is read from the rows, and there is no other note of it: a run that
//! was cut off anywhere is gone on with by the next one. A row whose key does not come back is left
//! as it is, named ([`NotRewrapped`]), and holds up no other row. While one is left there is no
//! record, and the old versions are needed. An outage of the key service or a store fault ends the
//! run ([`Stop`]) with what it did.
//!
//! The record can be missing though every row is done, when a run was cut off before it or a prune
//! took it. The next run writes it: the records of before are read for that and nothing else. No
//! rewrap is recorded for a KEK that has one version, as a key file has.
//!
//! # Beside a running server
//!
//! No key is asked for with a lock of a store held or a transaction open. A request waits for the
//! run only when it needs a new key while the run reads the rows at its end, twice at most. The run
//! waits there for a key that is being made, as long as the calls for that one take. A row changes
//! in one write, and a key that is retired or taken into use at that moment keeps both changes. A
//! key ring that holds the wrapped key of before looks at the row before it asks the key service
//! again, on every node. This node's key cache is told ([`KeyCache::adopt`]), so that it needs no
//! answer to go on. Two runs at once do no harm: each row takes the first one's wrapped key.
//!
//! The rows are read once more just before the record, while no key is being made. A key can still
//! be made under the old version after that, by a server whose node of the key service has not seen
//! the rotation. A second run finds it, and writes nothing when there is none.
//!
//! [`KeyCache::adopt`]: attenuo_kms::KeyCache::adopt

use std::collections::HashMap;
use std::time::Instant;

use attenuo_audit::record_seal::{rewrap_record, ChainKeyRecords};
use attenuo_audit::seal::Commitment;
use attenuo_audit::sealed_log::KEY_RECORD_TOOLS;
use attenuo_audit::value_seal::TenantSealer;
use attenuo_audit::{AuditError, KeyRow, KeyRowPurpose, Rewrapped, RunLimitKeysIn};
use attenuo_core::TenantId;
use attenuo_kms::{KeyPurpose, WrapError, WrapErrorKind, Wrapped, KEY_LEN};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::ring::{kms_purpose, same_key, KeyRing, RingError};
use super::sealer::fault;
use super::service::Encryption;

/// How much one run may do before it answers what is left. At least one row is tried in any case.
#[derive(Debug, Clone, Default)]
pub struct Bounds {
    /// Begin no row after this. It is no deadline of the run: a row that has begun ends, which
    /// takes two calls to the key service, the run asks it a few times before the rows, and after
    /// the last one it seals the keys of the run limits again, waits for a key that is being made
    /// and writes the record.
    pub until: Option<Instant>,
    /// Try at most this many rows.
    pub rows: Option<usize>,
    /// Go on after the row of this id: [`RewrapRun::next`] of the run before. From the first row
    /// when no row has it.
    pub after: Option<String>,
}

/// What a run did.
#[derive(Debug)]
pub struct RewrapRun {
    /// The newest version of the KEK, when it was found out.
    pub version: Option<u32>,
    /// How many rows it wrapped again.
    pub rewrapped: usize,
    /// How many rows still need an older version, as far as the run knows.
    pub left: usize,
    /// The rows it tried and left as they are.
    pub not_rewrapped: Vec<NotRewrapped>,
    /// The row it tried last, when it ended before the last one: [`Bounds::after`] of the next.
    pub next: Option<String>,
    /// How it ended.
    pub end: End,
}

/// How a run ended.
#[derive(Debug)]
pub enum End {
    /// No row needs an older version, and the chain says so.
    Finished,
    /// At its bounds: call it again.
    AtItsBounds,
    /// It went through every row, and some still need an older version.
    RowsLeft,
    /// It could not go on.
    Stopped(Stop),
}

/// A row that is left as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRewrapped {
    /// The id of its key.
    pub id: String,
    /// The version of the KEK it needs.
    pub kek_version: u32,
    /// Why.
    pub why: Why,
}

/// Why a row was left as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// The key service refuses its key, or gave no valid answer about it.
    #[error("the key service does not give the key ({0})")]
    KeyService(WrapErrorKind),
    /// The row does not have the commitment that the chain has.
    #[error("the row is not the one its record in the audit chain names")]
    ChangedRow,
    /// What the key service wrapped does not give the same key.
    #[error("the key service wrapped another key")]
    OtherKey,
    /// The key service wrapped it with an older version than the newest: the node of it that
    /// answered has not seen the rotation.
    #[error("the key service wrapped it with an older version than the newest; run it again")]
    OlderVersion,
}

impl Why {
    /// The stable word for it, in the answer of the route and of the command.
    pub fn code(&self) -> &'static str {
        match self {
            Self::KeyService(_) => "key_service",
            Self::ChangedRow => "changed_row",
            Self::OtherKey => "other_key",
            Self::OlderVersion => "older_version",
        }
    }
}

/// Why a run could not go on.
#[derive(Debug, thiserror::Error)]
pub enum Stop {
    /// The key service cannot be used, or has another key than the store's.
    #[error("the keys: {0}")]
    Keys(#[from] RingError),
    /// The three keys of the run limits could not be sealed again.
    #[error("the keys of the run limits: {0}")]
    RunLimits(AuditError),
    /// A store fault; this node does not lead.
    #[error("the store: {0}")]
    Store(#[from] AuditError),
}

impl Stop {
    /// The store's error for it, as any other use of the keys has it.
    pub fn into_store_error(self, tenant: &TenantId) -> AuditError {
        match self {
            Self::Keys(e) => fault(tenant, "wrapping the keys again", e),
            Self::RunLimits(e) | Self::Store(e) => e,
        }
    }

    fn key_service(e: WrapError) -> Self {
        Self::Keys(match e.class().withdraws_keys() {
            true => RingError::Withdrawn(e.kind()),
            false => RingError::Unavailable(e),
        })
    }
}

/// What became of one row.
enum Row {
    Rewrapped,
    /// Another process replaced its wrapped key, or it is gone.
    ChangedMeanwhile,
    Left(Why),
}

/// What one run works with.
pub(super) struct Run<'a> {
    pub(super) ring: &'a KeyRing,
    /// The sealer over `ring`.
    pub(super) sealer: &'a dyn TenantSealer,
    /// The log that has the tenant's chain.
    pub(super) log: &'a dyn ChainKeyRecords,
    /// The store with the keys of the run limits; `None` for a tenant that they are not sealed
    /// under.
    pub(super) run_limits: Option<&'a dyn RunLimitKeysIn>,
    /// Who the record names.
    pub(super) by: &'a str,
}

/// The commitment of each key that the chain has a record of: `None` when its records disagree.
type Commitments = HashMap<(KeyRowPurpose, String), Option<Commitment>>;

impl Encryption {
    /// One run over the keys of this server's tenant (the module docs), within `bounds`. The record
    /// names `by`. `run_limits` is the store that keeps the keys of the run limits. It calls the
    /// key service and the stores: call it on a thread that may block, with no lock of a store held
    /// and no transaction open.
    ///
    /// # Errors
    ///
    /// The run did not begin: there is no key ring of this term, or no record of a rewrap can be
    /// written. What ends a run that began is in [`RewrapRun::end`].
    pub fn rewrap(
        &self,
        run_limits: &dyn RunLimitKeysIn,
        by: &str,
        bounds: &Bounds,
    ) -> Result<RewrapRun, AuditError> {
        let sealer = self.0.current()?;
        let log = self.0.log()?;
        Ok(Run {
            ring: &sealer.ring,
            sealer: &*sealer,
            log: &*log,
            run_limits: Some(run_limits),
            by,
        }
        .run(bounds))
    }
}

impl Run<'_> {
    /// The run, within `bounds`.
    pub(super) fn run(&self, bounds: &Bounds) -> RewrapRun {
        let mut run = RewrapRun {
            version: None,
            rewrapped: 0,
            left: 0,
            not_rewrapped: Vec::new(),
            next: bounds.after.clone(),
            end: End::Finished,
        };
        run.end = self
            .go_through(&mut run, bounds)
            .unwrap_or_else(End::Stopped);
        let tenant = self.ring.tenant().as_str();
        for row in &run.not_rewrapped {
            tracing::error!(
                tenant,
                key_id = %row.id,
                kek_version = row.kek_version,
                reason = %row.why,
                "a key could not be wrapped again: what is sealed under it needs this version of \
                 the key of [encryption]"
            );
        }
        tracing::info!(
            tenant,
            kek_version = run.version,
            rewrapped = run.rewrapped,
            left = run.left,
            end = ?run.end,
            "went through the keys to wrap them again"
        );
        run
    }

    fn go_through(&self, run: &mut RewrapRun, bounds: &Bounds) -> Result<End, Stop> {
        (self.ring.may_write)()?;
        self.ring.check_newest()?;
        let version = self.newest_version()?;
        run.version = Some(version);
        let rows = self.rows()?;
        let is_due = |row: &&KeyRow| row.kek_version < version;
        run.left = rows.iter().filter(is_due).count();
        let first = match &bounds.after {
            Some(after) => rows
                .iter()
                .position(|r| r.id == *after)
                .map_or(0, |i| i + 1),
            None => 0,
        };
        let chain = self.commitments()?;
        for (tried, row) in rows[first..].iter().filter(is_due).enumerate() {
            if tried > 0 && Self::is_past(bounds, tried) {
                return Ok(End::AtItsBounds);
            }
            match self.rewrap(row, version, &chain)? {
                Row::Rewrapped => {
                    run.rewrapped += 1;
                    run.left -= 1;
                }
                Row::ChangedMeanwhile => {}
                Row::Left(why) => run.not_rewrapped.push(NotRewrapped {
                    id: row.id.clone(),
                    kek_version: row.kek_version,
                    why,
                }),
            }
            run.next = Some(row.id.clone());
        }
        run.next = None;
        // The rows as they are now say whether it is done, not what this run did.
        run.left = self.due(version)?;
        if run.left > 0 {
            return Ok(End::RowsLeft);
        }
        if !self.record_is_due(version, run.rewrapped > 0)? {
            return Ok(End::Finished);
        }
        if let Some(store) = self.run_limits {
            let resealed = store.reseal_run_limit_keys(self.sealer);
            resealed.map_err(Stop::RunLimits)?;
        }
        // That can have made a key, and so can a request meanwhile: with an older version, or with a
        // newer one than this run went by, when the KEK was rotated again. A key that is made with a
        // still newer one after this line has the store refuse the record: the next run goes by it.
        let version = self.newest_recorded(version)?;
        run.version = Some(version);
        run.left = self.due(version)?;
        if run.left > 0 {
            return Ok(End::RowsLeft);
        }
        self.record(version)?;
        Ok(End::Finished)
    }

    /// How many rows need an older version than `version` now. It waits for a key that the ring is
    /// making: that one is wrapped already, perhaps with an older version, and has no row yet.
    fn due(&self, version: u32) -> Result<usize, AuditError> {
        let _making = self.ring.none_is_made();
        let rows = self.rows()?;
        Ok(rows.iter().filter(|r| r.kek_version < version).count())
    }

    fn rows(&self) -> Result<Vec<KeyRow>, AuditError> {
        self.ring.store.key_rows(self.ring.tenant())
    }

    /// Whether `bounds` leave no room for another row after `tried`.
    fn is_past(bounds: &Bounds, tried: usize) -> bool {
        bounds.rows.is_some_and(|most| tried >= most)
            || bounds.until.is_some_and(|until| Instant::now() >= until)
    }

    /// The newest version of the KEK: the one that a new key is wrapped with, or a newer one that
    /// a record of the chain names.
    fn newest_version(&self) -> Result<u32, Stop> {
        let ring = self.ring;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut *key)
            .map_err(|_| AuditError::Storage("the system random source failed".into()))?;
        let id = format!("probe-{}", uuid::Uuid::new_v4().simple());
        let ctx = ring.context(&id, KeyPurpose::Dek)?;
        let probe = ring.wrapper.wrap(&key, &ctx, ring.deadline());
        let probe = probe.map_err(Stop::key_service)?.kek_version();
        Ok(self.newest_recorded(probe)?)
    }

    /// `version`, or a newer one that a record of the chain names.
    fn newest_recorded(&self, version: u32) -> Result<u32, AuditError> {
        let (ring, mut newest) = (self.ring, version);
        let mut records = self.log.rewraps(ring.tenant())?;
        for tool in KEY_RECORD_TOOLS {
            records.extend(self.log.key_records(ring.tenant(), tool)?);
        }
        for named in records.iter().filter_map(|r| r.encryption.as_ref()) {
            // The versions of two backends have no order.
            if named.kek_backend == ring.wrapper.backend() {
                newest = newest.max(named.kek_version);
            }
        }
        Ok(newest)
    }

    fn commitments(&self) -> Result<Commitments, AuditError> {
        let mut all = Commitments::new();
        for purpose in [KeyRowPurpose::Dek, KeyRowPurpose::Index] {
            let keys = self.ring.chain.all_committed(self.ring.tenant(), purpose)?;
            let keys = keys.into_iter();
            all.extend(keys.map(|(id, key)| ((purpose, id), key.ok().map(|k| k.commitment))));
        }
        Ok(all)
    }

    /// Wrap the key of `row` again, and put it in the place of the old one once it is shown to
    /// give the same key.
    fn rewrap(&self, row: &KeyRow, version: u32, chain: &Commitments) -> Result<Row, Stop> {
        let ring = self.ring;
        let tenant = ring.tenant();
        let Ok(commitment) = Commitment::parse(&row.commitment) else {
            return Ok(Row::Left(Why::ChangedRow));
        };
        let vouched = chain.get(&(row.purpose, row.id.clone()));
        if vouched.is_some_and(|c| c.as_ref() != Some(&commitment)) {
            return Ok(Row::Left(Why::ChangedRow));
        }
        let purpose = kms_purpose(row.purpose);
        let ctx = ring.context(&row.id, purpose)?;
        let before = Wrapped::new(row.kek_version, row.wrapped.clone());
        let now = match ring.wrapper.rewrap(&before, &ctx, ring.deadline()) {
            Ok(now) => now,
            Err(e) => return left_or_stopped(e),
        };
        if now.kek_version() < version {
            return Ok(Row::Left(Why::OlderVersion));
        }
        let back = match ring.wrapper.unwrap(&now, &ctx, ring.deadline()) {
            Ok(back) => back,
            Err(e) => return left_or_stopped(e),
        };
        if !same_key(tenant.as_str(), &row.id, purpose, &back, &commitment) {
            return Ok(Row::Left(Why::OtherKey));
        }
        drop(back);
        let stored = Rewrapped {
            kek_backend: ring.wrapper.backend().to_owned(),
            kek_ref: ring.wrapper.key_ref().to_owned(),
            kek_version: now.kek_version(),
            wrapped: now.as_bytes().to_vec(),
        };
        let store = &ring.store;
        match store.replace_wrapped_key(tenant, &row.id, before.as_bytes(), &stored) {
            Ok(true) => {}
            Ok(false) => return Ok(Row::ChangedMeanwhile),
            // A commit whose answer was lost may have been made: the row says.
            Err(e) => match store.key_row(tenant, &row.id) {
                Ok(Some(there)) if there.wrapped == stored.wrapped => {}
                _ => return Err(e.into()),
            },
        }
        ring.cache.adopt(&ctx, &before, &now, &*ring.wrapper);
        Ok(Row::Rewrapped)
    }

    /// Whether the chain needs a record that no row has an older version than `version`: not when
    /// it has one and this run changed nothing, and never for a KEK with one version.
    fn record_is_due(&self, version: u32, changed: bool) -> Result<bool, Stop> {
        let rewraps = self.log.rewraps(self.ring.tenant())?;
        let mut named = rewraps.iter().filter_map(|r| r.encryption.as_ref());
        let recorded = named.any(|key| key.kek_version >= version);
        Ok(version > 1 && (changed || !recorded))
    }

    /// Write the record.
    fn record(&self, version: u32) -> Result<(), Stop> {
        let tenant = self.ring.tenant();
        let (id, at) = (uuid::Uuid::new_v4(), OffsetDateTime::now_utc());
        let record = rewrap_record(self.log, tenant, version, self.by, id, at)?;
        self.log.append_rewrap(tenant, record)?;
        Ok(())
    }
}

/// What the failure `e` of the key service about one row means: a refusal, and an answer that is
/// not valid, are of that row; any other ends the run.
fn left_or_stopped(e: WrapError) -> Result<Row, Stop> {
    if e.class().withdraws_keys() || e.kind() == WrapErrorKind::BadResponse {
        Ok(Row::Left(Why::KeyService(e.kind())))
    } else {
        Err(Stop::key_service(e))
    }
}
