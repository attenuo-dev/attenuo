//! The key ring of one tenant (ADR-0040 section 3, plan PR 4).
//!
//! # What it does
//!
//! - **A DEK made at the first seal, used until its limits.** A process makes its active DEK
//!   at its first seal, and a new one only at rotation or when it lets the old one go
//!   (below). The timer ([`KeyRing::maintain`]) also makes a spare DEK when one is due, so a
//!   process that runs the timer makes DEK rows even when it seals nothing: at most one per
//!   half `dek_max_age` per node name. The DEK is made in this process
//!   ([`SealingDek::generate`]), wrapped under the tenant's KEK, its row committed to the
//!   store, and only then unwrapped again through the key cache, checked against its own
//!   commitment and used. So nothing is sealed under a DEK whose row is not committed, and
//!   the KEK is shown to give the key back before anything depends on it. When it does not,
//!   the new row is retired, and no key is made again for [`MAKE_BACKOFF`].
//! - **Never a DEK read back from a row to seal.** A key read from a row becomes an
//!   [`OpenOnlyDek`], which has no way to seal; the only sealing keys are the ones this ring
//!   made in this process. So the in-memory count of a [`SealingDek`] is its key's whole
//!   count, and no nonce space is shared between processes.
//! - **Rotation.** The active DEK seals until it has made `max_seals_per_dek` encryptions or
//!   is `dek_max_age` old; then its row is retired and the next seal takes the spare or makes
//!   a new DEK. A sealing DEK the ring lets go of for any other reason (its key withdrawn, a
//!   forget, the KEK giving back another key, or the KEK out of reach past the cache's bound)
//!   has its row retired too: no process can seal with it again.
//! - **An idle key is not lost.** The cache drops a key that no call refreshed within
//!   `max_unavailable_seconds`, or that its size bound pushed out. The next use asks the KEK
//!   again; when the KEK gives the key back, the ring checks it against the key's commitment
//!   and keeps using the same key object under the new handle. So an idle gap, an outage
//!   that ended within the bound or a full cache costs a call to the KEK, never a new key.
//!   The timer asks for the ring's own keys at each run, so an idle ring keeps them while
//!   the KEK answers.
//! - **A key the KEK cannot give back past the bound is dropped.** The ring keeps, with each
//!   key object, when the KEK last gave the key back ([`KeyCache::answered_at`]), and dates
//!   the cache's bound (`max_unavailable_seconds`) from it. When the KEK cannot be reached
//!   within the bound, the use fails and the object is kept, even when the cache already let
//!   the key go (pushed out, or forgotten): one failed call costs no new key. Past the bound
//!   the ring drops its object too: the next seal or the next run of the timer does it, so
//!   no key object outlives the bound by more than one run of the timer and that run's own
//!   length. A sealing DEK dropped so has its row retired, and the next seal once the KEK
//!   answers makes a new one; an index key or an opened key is read from its row again.
//! - **At most one spare per process.** [`KeyRing::maintain`], run on a timer, makes a spare
//!   DEK when one is due and none is held: made, wrapped, committed with state `spare` and
//!   claimed by this node, and held in this process. Only this process uses it, and only once
//!   the store moved its row from `spare` to `active` for this node and epoch
//!   ([`KeyRowsIn::activate_spare`]); a restarted process has a new node id and does not hold
//!   the key. A spare is due when the active DEK has made half its encryptions, or when no DEK
//!   row of this node's name is younger than half `dek_max_age` (so at most one per half age
//!   per node name, whatever the restarts; a row dated more than [`CLOCK_SKEW`] ahead of now
//!   is not counted). An unused spare is retired at `dek_max_age`, whichever process made
//!   it.
//! - **The index key per epoch.** The ring seals with an index key younger than
//!   `index_key_max_age`: the one it holds, else the newest index row (of at most
//!   [`MAX_INDEX_CANDIDATES`] tried, newest first, none dated more than [`CLOCK_SKEW`] ahead)
//!   whose key matches its commitment in the chain, else a new one. A key's age is taken from
//!   the time its chain record gives ([`ChainKey::made_at`]), not from its row, which nothing
//!   hashes.
//! - **Key records.** A key the ring makes comes with its [`KeyRecord`]
//!   (`encryption.dek_created` or `encryption.index_key_created`, with the commitment and the
//!   time the key went into use: when it was made, or for a spare when it was taken into
//!   use). The ring hands it out with every envelope sealed under that key until the caller
//!   confirms that the record was written ([`KeyRing::confirm_recorded`]);
//!   [`SealedRecord::batch`] puts the records before the envelope, so the commitment is in
//!   the chain before the first entry sealed with the key. Seals that run before the
//!   confirmation each carry the same record: the writer (plan PR 5) appends a key's record
//!   once, by key id.
//! - **Reading.** To open, a key is read from its row, the row's commitment is compared with
//!   the commitment in the tenant's audit chain ([`ChainCommitments`]), the key is unwrapped
//!   through the cache and checked against the chain's commitment again
//!   ([`OpenOnlyDek::new`], [`IndexKey::new`]). The key object is kept for the next reads, so
//!   the commitment is checked once per key while the cache holds it. The row is not hashed
//!   into the chain, so the chain's commitment, not the row's, is what a key must match. An
//!   open retires no row unless the KEK refuses one of the ring's own keys: when the ring's
//!   own sealing DEK cannot be used to open, the open fails or reads the key from its row,
//!   and the next seal or the timer lets it go. A key that the KEK refuses as it is first
//!   read from a row (its wrapped key changed, say) fails only that use: the ring's own keys
//!   are judged by their own next refresh, and the index search skips such a row. The plan's
//!   "As built" for this step lists where this does not hold yet.
//!
//! # Column values: keys got ready, then used with no I/O
//!
//! A store seals column values under its own lock or inside a transaction, and the key rows
//! are in that same store, so a seal there may not call the ring's store, chain or KEK. So
//! the work is in two steps. [`KeyRing::prepare_values`] gets or makes the DEK and the index
//! key and gives [`ReadyKeys`]; [`KeyRing::seal_value_ready`] and [`KeyRing::tag_ready`] use
//! them from memory: no I/O and no wait for the lock that makes keys. They fail, and never
//! ask for a key again, when a key left the cache, was withdrawn or was dropped by a forget
//! since; the caller then prepares again. The keys got ready are for one operation: a DEK
//! that reaches its age, or `max_seals_per_dek`, meanwhile still seals for that operation
//! (never past [`MAX_SEALS_PER_DEK`]), also when its row was retired by then.
//!
//! A value looked up by its tag can have been stored under any index key of the tenant, so
//! [`KeyRing::lookup_tags`] makes one tag under each index key the chain vouches for
//! ([`ChainCommitments::index_keys`]). The ring keeps their ids once read; ids are only added
//! (the chain read again, a key of this ring whose record is confirmed, a key read from its
//! row to seal with), never the keys themselves.
//!
//! # The cache's bounds hold for what the ring keeps
//!
//! Every key object the ring keeps (sealing DEKs, opened DEKs, index keys) is kept with its
//! [`KeyHandle`]. Before each use the ring asks the cache for the key again
//! ([`KeyCache::unwrap`]: a hit within `cache_seconds`, otherwise a call to the KEK, which is
//! how a withdrawal is found). When the handle is no longer current and the KEK gives the
//! key back, the object is kept under the new handle; when the KEK cannot be reached, the
//! object is dropped (above). The timer drops every opened key whose handle is no longer
//! current, with no call. The use itself runs inside [`KeyCache::with_current`], so the keys
//! cannot be withdrawn, reach their bound or be pushed out between that check and the seal
//! or open. The closure is one seal or one open of one value: no I/O, and short, since every
//! other use of the cache, for every tenant, waits for it. A key-class refusal of one of the
//! ring's own keys drops every key object of the ring. The cache must hold the ring's own
//! three keys (the active DEK, the spare, the index key) and the two an open reads from rows
//! (its DEK and its index key): `max_opened_keys` is at most the cache's `max_cached_keys`
//! less [`RESERVED_KEYS`], and at least two. That minimum fits one open at a time: opens that
//! overlap at a small cache push each other's keys out, which costs more calls to the KEK
//! and can fail an open closed with an error a retry clears. A cache above the number of
//! opens that run at once times two, plus three, avoids it.
//!
//! # A forget stops what is under way
//!
//! [`KeyRing::forget`] (and a key-class refusal of the ring's own key) moves the ring to a
//! new generation; a forget first forgets the tenant in the cache. Every seal, open and run
//! of the timer reads the generation when it starts, and checks it under the state lock
//! before it keeps a key under a new handle, installs a key it made, took into use or read,
//! or takes the spare. Every seal and open checks it again inside
//! [`KeyCache::with_current`], so a use that already holds its keys does not run after a
//! forget. A mismatch installs nothing, retires a row the operation made or took into use,
//! and fails with [`RingError::Dropped`].
//!
//! # Locks and I/O
//!
//! The ring's state lock is never held across a call to the KEK or the store, and never
//! together with the cache's lock: the generation a use checks under the cache's lock is
//! read without the state lock. Making a key
//! (wrap, insert the row, unwrap) is serialized by a second lock, so two seals that find no
//! DEK make one. The ring calls the KEK to wrap before the store's fenced insert: on a node
//! that does not lead, the insert is refused after that call (plan PR 7 checks leadership
//! first).

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_audit::seal::{
    Cell, Commitment, IndexKey, KeyMaterial, OpenOnlyDek, RecordEnvelope, SealError, SealingDek,
    TagField, ValueEnvelope, MAX_SEALS_PER_DEK,
};
use attenuo_audit::{AuditError, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_kms::{
    Clock, ClockReading, KeyCache, KeyHandle, KeyPurpose, KeyWrapper, WrapContext, WrapError,
    WrapErrorKind, Wrapped,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// How many times a seal or an open starts again after a key it held was dropped from the
/// cache with no failure (pushed out, or forgotten): once more, after the keys are asked for
/// again.
const ATTEMPTS: usize = 2;

/// The cache entries the ring keeps beside its opened keys: the active DEK, the spare and the
/// index key it seals with.
pub const RESERVED_KEYS: usize = 3;

/// How far ahead of this node's clock a key row may be dated and still be counted: a row
/// dated further ahead is not taken as an index key to seal with, nor as this node's recent
/// DEK.
pub const CLOCK_SKEW: Duration = Duration::from_secs(300);

/// The most index rows tried, newest first, when the ring looks for an index key to seal
/// with; past them it makes a new one. A store that holds many rows no chain record vouches
/// for costs at most this many reads.
pub const MAX_INDEX_CANDIDATES: usize = 8;

/// How long the ring makes no new key after the KEK did not give back a key it had just
/// wrapped and whose row was committed (that row is retired), or could not be reached to
/// wrap one. A KEK that wraps but does not unwrap so costs at most one row and two calls per
/// this time, not one of each per seal, and seals that wait to make a key behind a failed
/// wrap answer at once. Meanwhile the ring answers the failure that started it.
pub const MAKE_BACKOFF: Duration = Duration::from_secs(30);

/// The node a ring runs on and its epoch, as key rows name them (`claimed_by`,
/// `claimed_epoch`): `<name>/<32 lowercase hex digits>`, the suffix new for each process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeClaim {
    node: String,
    epoch: u64,
}

impl NodeClaim {
    /// `node` (a node id) at `epoch`.
    ///
    /// # Errors
    ///
    /// [`RingError::Invalid`] for a node that is not `<name>/<32 lowercase hex digits>` with
    /// a name of 1 to 64 printable characters, or an epoch above `i64::MAX`.
    pub fn new(node: &str, epoch: u64) -> Result<Self, RingError> {
        if !attenuo_audit::valid_node_id(node) || i64::try_from(epoch).is_err() {
            return Err(RingError::Invalid("node id or epoch"));
        }
        Ok(Self {
            node: node.to_owned(),
            epoch,
        })
    }

    /// The node `name` with a random suffix of this process, at `epoch`.
    ///
    /// # Errors
    ///
    /// As [`NodeClaim::new`].
    pub fn for_process(name: &str, epoch: u64) -> Result<Self, RingError> {
        Self::new(&format!("{name}/{}", uuid::Uuid::new_v4().simple()), epoch)
    }

    /// The node id.
    pub fn node(&self) -> &str {
        &self.node
    }

    /// The node's name: the node id without its suffix.
    pub fn name(&self) -> &str {
        self.node
            .rsplit_once('/')
            .map_or(self.node.as_str(), |(n, _)| n)
    }

    /// The epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// The ring's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingConfig {
    /// A DEK seals for at most this long; a spare not used by then is retired.
    pub dek_max_age: Duration,
    /// An index key makes tags for at most this long.
    pub index_key_max_age: Duration,
    /// A DEK is retired after this many encryptions: at most [`MAX_SEALS_PER_DEK`], which the
    /// DEK itself enforces. Two seals that race at the limit may each make one more (the
    /// DEK's own limit still holds).
    pub max_seals_per_dek: u64,
    /// The most keys the ring keeps opened for reading, least recently used dropped first. At
    /// least two (an open may read its DEK and its index key from their rows), and at most
    /// the cache's `max_cached_keys` less [`RESERVED_KEYS`].
    pub max_opened_keys: usize,
    /// How long one call to the KEK may take.
    pub kms_timeout: Duration,
}

impl Default for RingConfig {
    /// `dek_max_age` one day, `index_key_max_age` thirty days, [`MAX_SEALS_PER_DEK`]
    /// encryptions, 1021 opened keys (the default cache's 1024 less [`RESERVED_KEYS`]), 10
    /// seconds per KEK call.
    fn default() -> Self {
        Self {
            dek_max_age: Duration::from_secs(crate::config::DEFAULT_DEK_MAX_AGE_SECONDS),
            index_key_max_age: Duration::from_secs(
                crate::config::DEFAULT_INDEX_KEY_MAX_AGE_SECONDS,
            ),
            max_seals_per_dek: MAX_SEALS_PER_DEK,
            max_opened_keys: 1024 - RESERVED_KEYS,
            kms_timeout: Duration::from_secs(10),
        }
    }
}

impl RingConfig {
    /// The ring's limits from `[encryption]`: `max_cached_keys` less [`RESERVED_KEYS`]
    /// opened keys.
    pub fn from_section(section: &crate::config::EncryptionSection) -> Self {
        Self {
            dek_max_age: Duration::from_secs(section.dek_max_age_seconds),
            index_key_max_age: Duration::from_secs(section.index_key_max_age_seconds),
            max_opened_keys: section.max_cached_keys.saturating_sub(RESERVED_KEYS),
            ..Self::default()
        }
    }

    fn check(&self, cache_keys: usize) -> Result<(), RingError> {
        if self.dek_max_age.is_zero()
            || self.index_key_max_age.is_zero()
            || self.kms_timeout.is_zero()
            || self.max_opened_keys < 2
            || !(2..=MAX_SEALS_PER_DEK).contains(&self.max_seals_per_dek)
        {
            return Err(RingError::Invalid("key ring limits"));
        }
        if self.max_opened_keys.saturating_add(RESERVED_KEYS) > cache_keys {
            return Err(RingError::Invalid(
                "max_opened_keys: the cache must hold the opened keys and the ring's own three",
            ));
        }
        Ok(())
    }
}

/// What the tenant's audit chain says of one key: its commitment and when it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainKey {
    /// The key's commitment.
    pub commitment: Commitment,
    /// When the key was made: the time of its key record ([`KeyRecord::made_at`]), which the
    /// chain hashes. The ring takes a key's age from this, never from its row.
    pub made_at: OffsetDateTime,
}

/// Where the ring finds a key in the tenant's audit chain: the clear
/// `encryption.dek_created` or `encryption.index_key_created` record of key `id`. The audit
/// log implements it (plan PR 5). The ring checks every key it reads from a row against this,
/// never against the row alone.
pub trait ChainCommitments: Send + Sync {
    /// What the chain of `tenant` holds for key `id` of `purpose`, or `None`.
    ///
    /// # Errors
    ///
    /// A store fault reading the chain.
    fn committed(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
        id: &str,
    ) -> Result<Option<ChainKey>, AuditError>;

    /// The id of every index key the chain of `tenant` vouches for, in any order. A lookup by
    /// tag covers exactly these, so a key left out would hide the rows stored under it: a key
    /// whose record a prune took from the chain must still be listed while a row can hold a
    /// tag made under it.
    ///
    /// # Errors
    ///
    /// A store fault reading the chain.
    fn index_keys(&self, tenant: &TenantId) -> Result<Vec<String>, AuditError>;
}

/// Which key record a [`KeyRecord`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyEvent {
    /// A DEK was made, or a spare claimed: `encryption.dek_created`.
    DekCreated,
    /// An index key was made: `encryption.index_key_created`.
    IndexKeyCreated,
}

impl KeyEvent {
    /// The record's `tool`.
    pub fn tool(self) -> &'static str {
        match self {
            Self::DekCreated => "encryption.dek_created",
            Self::IndexKeyCreated => "encryption.index_key_created",
        }
    }
}

/// What a clear key record says (ADR-0040 sections 2 and 5): the key's id and commitment, the
/// KEK that wrapped it, and the node that made it. No key bytes. Plan PR 5 writes it as an
/// admin record of the tenant's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    /// Which record.
    pub event: KeyEvent,
    /// The tenant.
    pub tenant: TenantId,
    /// The key's id.
    pub key_id: String,
    /// The key's commitment.
    pub commitment: Commitment,
    /// The KEK's backend.
    pub kek_backend: String,
    /// The KEK's printable reference.
    pub kek_ref: String,
    /// The KEK version that wrapped the key.
    pub kek_version: u32,
    /// The node that made the key.
    pub node: String,
    /// The node's epoch.
    pub epoch: u64,
    /// When the key went into use, by this node's wall clock: when it was made, or for a
    /// spare when this node took it into use. The time the record is written with, and what
    /// [`ChainKey::made_at`] gives back.
    pub made_at: OffsetDateTime,
}

/// One item of a sealed batch, in the order it is appended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchItem<'a> {
    /// A clear key record.
    Key(&'a KeyRecord),
    /// The sealed record.
    Sealed(&'a RecordEnvelope),
}

/// A sealed record, with the key records that must be in the chain before it.
#[derive(Debug, Clone)]
pub struct SealedRecord {
    key_records: Vec<KeyRecord>,
    envelope: RecordEnvelope,
}

impl SealedRecord {
    /// The key records not yet confirmed as written: the index key's, then the DEK's.
    pub fn key_records(&self) -> &[KeyRecord] {
        &self.key_records
    }

    /// The envelope.
    pub fn envelope(&self) -> &RecordEnvelope {
        &self.envelope
    }

    /// What to append, in one batch and in this order: every key record, then the envelope.
    pub fn batch(&self) -> Vec<BatchItem<'_>> {
        let mut out: Vec<BatchItem<'_>> = self.key_records.iter().map(BatchItem::Key).collect();
        out.push(BatchItem::Sealed(&self.envelope));
        out
    }
}

/// A sealed value, with the DEK's key record when it is not yet confirmed as written.
#[derive(Debug, Clone)]
pub struct SealedValue {
    /// The key record to write before the value is stored.
    pub key_records: Vec<KeyRecord>,
    /// The envelope.
    pub envelope: ValueEnvelope,
}

/// The keys to seal and tag the values of one operation with, got ready by
/// [`KeyRing::prepare_values`]. They hold no more than the ring does: a use fails once the
/// ring or the cache dropped them.
pub struct ReadyKeys {
    ix: Arc<HeldIndex>,
    dek: Arc<HeldDek>,
    generation: u64,
}

impl fmt::Debug for ReadyKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadyKeys")
            .field("dek", &self.dek_id())
            .field("index_key", &self.index_key_id())
            .finish_non_exhaustive()
    }
}

impl ReadyKeys {
    /// The id of the DEK.
    pub fn dek_id(&self) -> &str {
        self.dek.kept.key.id()
    }

    /// The id of the index key.
    pub fn index_key_id(&self) -> &str {
        self.ix.kept.key.id()
    }
}

/// What [`KeyRing::maintain`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Maintenance {
    /// Whether a spare was made.
    pub spare_made: bool,
    /// How many spare rows were retired at `dek_max_age`.
    pub retired: usize,
}

/// Why the ring could not seal or open. No variant holds key bytes or content.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RingError {
    /// The KEK could not be used, or refused attenuo's own credential, and no kept key could
    /// stand in (plan PR 7 answers 503 `encryption_key_unavailable`).
    #[error("the key service cannot be used: {0}")]
    Unavailable(WrapError),
    /// The tenant's key was refused, is gone or disabled: every key of the ring was dropped
    /// (plan PR 7 answers 410 `encryption_key_withdrawn`).
    #[error("the tenant's key was withdrawn ({0})")]
    Withdrawn(WrapErrorKind),
    /// A kept key left the cache (pushed out or forgotten) and could not be replaced in the
    /// attempts the ring makes, or the ring's keys were dropped ([`KeyRing::forget`], a
    /// key-class refusal) while the operation ran.
    #[error("a key was dropped from the cache while it was in use")]
    Dropped,
    /// No key row of the tenant has this id.
    #[error("key `{0}` is not among the tenant's key rows")]
    UnknownKey(String),
    /// The key row of this id is not of the kind it is used as.
    #[error("key `{0}` is not of the kind it is used as")]
    WrongPurpose(String),
    /// The tenant's chain holds no commitment for this key.
    #[error("key `{0}` has no commitment in the tenant's audit chain")]
    NotCommitted(String),
    /// The key, or its row, does not match the commitment in the tenant's chain.
    #[error("key `{0}` does not match its commitment in the tenant's audit chain")]
    CommitmentMismatch(String),
    /// The store failed.
    #[error("the key rows: {0}")]
    Store(#[from] AuditError),
    /// Sealing or opening failed.
    #[error("sealing: {0}")]
    Seal(SealError),
    /// A value given to the ring is not acceptable.
    #[error("invalid {0}")]
    Invalid(&'static str),
}

/// What the ring needs: the tenant's store of key rows, its KEK, the shared key cache, the
/// clock the cache measures on, where commitments are found, and this node.
pub struct RingParts {
    /// The key rows.
    pub store: Arc<dyn KeyRowsIn>,
    /// The tenant's KEK.
    pub wrapper: Arc<dyn KeyWrapper>,
    /// The key cache (shared by every ring of the process).
    pub cache: Arc<KeyCache>,
    /// The clock the cache measures on; its wall time is what key rows record.
    pub clock: Arc<dyn Clock>,
    /// The commitments in the tenant's chain.
    pub chain: Arc<dyn ChainCommitments>,
    /// This node and its epoch.
    pub node: NodeClaim,
    /// The limits.
    pub config: RingConfig,
}

/// A key object kept with its handle and with what to ask the cache for it again.
struct Kept<K> {
    key: K,
    /// The handle the key is used under; replaced when the cache gives the same key back
    /// under a new one ([`KeyRing::refresh`]).
    handle: Mutex<KeyHandle>,
    ctx: WrapContext,
    wrapped: Wrapped,
    /// The commitment the key matched: its own (a key made here) or the chain's.
    commitment: Commitment,
    /// When this process made or read the key.
    made: ClockReading,
    /// When the KEK last gave the key back, as the cache says ([`KeyCache::answered_at`]):
    /// the cache's bound for the key while the KEK cannot be reached runs from this.
    good: Mutex<ClockReading>,
    /// When the key was made: by this node's clock for a key made here, else as the chain
    /// says ([`ChainKey::made_at`]).
    born: OffsetDateTime,
    /// Order of last use, for dropping the least recently used opened key.
    used: AtomicU64,
}

impl<K> Kept<K> {
    fn handle(&self) -> KeyHandle {
        lock(&self.handle).clone()
    }
}

/// A DEK this ring made: active or spare.
struct HeldDek {
    kept: Kept<SealingDek>,
    /// Its key record; a spare's time is set when it is taken into use.
    record: Mutex<KeyRecord>,
    recorded: AtomicBool,
}

impl HeldDek {
    fn record(&self) -> KeyRecord {
        lock(&self.record).clone()
    }
}

/// The index key the ring seals with: made here (with its record) or read from its row.
struct HeldIndex {
    kept: Kept<IndexKey>,
    record: Option<KeyRecord>,
    recorded: AtomicBool,
}

/// A key read back from its row, to open with.
enum OpenKey {
    Dek(Box<OpenOnlyDek>),
    Index(Box<IndexKey>),
}

#[derive(Default)]
struct State {
    active: Option<Arc<HeldDek>>,
    spare: Option<Arc<HeldDek>>,
    index: Option<Arc<HeldIndex>>,
    opened: HashMap<(KeyRowPurpose, String), Arc<Kept<OpenKey>>>,
    uses: u64,
    /// The ids of the index keys known to be in the chain, for lookups by tag. Only added to:
    /// a key the chain vouches for stays vouched for. Not cleared by a drop of all the keys,
    /// since it holds none.
    vouched_index: BTreeSet<String>,
    /// Whether the chain's own list was read into `vouched_index`.
    vouched_read: bool,
    /// When making a key last failed, and how ([`MAKE_BACKOFF`]).
    make_failed: Option<(ClockReading, MakeFailure)>,
}

/// How making a key failed, to answer the same during the back-off.
#[derive(Debug, Clone)]
enum MakeFailure {
    Unavailable(WrapError),
    Withdrawn(WrapErrorKind),
    Mismatch(String),
}

impl MakeFailure {
    /// The failures that hold back the next key: the KEK out of reach or refusing, or giving
    /// back another key. Not a key dropped from the cache, nor a store fault.
    fn of(e: &RingError) -> Option<Self> {
        match e {
            RingError::Unavailable(w) => Some(Self::Unavailable(w.clone())),
            RingError::Withdrawn(k) => Some(Self::Withdrawn(*k)),
            RingError::CommitmentMismatch(id) => Some(Self::Mismatch(id.clone())),
            _ => None,
        }
    }

    fn error(&self) -> RingError {
        match self {
            Self::Unavailable(w) => RingError::Unavailable(w.clone()),
            Self::Withdrawn(k) => RingError::Withdrawn(*k),
            Self::Mismatch(id) => RingError::CommitmentMismatch(id.clone()),
        }
    }
}

/// Test only: what the ring holds.
#[cfg(test)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HeldView {
    pub(crate) active: Option<String>,
    pub(crate) spare: Option<String>,
    pub(crate) index: Option<String>,
    pub(crate) opened: Vec<String>,
}

/// A DEK to open with.
enum DekRef {
    Own(Arc<HeldDek>),
    Read(Arc<Kept<OpenKey>>),
}

impl DekRef {
    fn handle(&self) -> KeyHandle {
        match self {
            Self::Own(h) => h.kept.handle(),
            Self::Read(k) => k.handle(),
        }
    }

    fn open_record(
        &self,
        index: &IndexKey,
        envelope: &RecordEnvelope,
    ) -> Result<DecisionRecord, SealError> {
        match self {
            Self::Own(h) => h.kept.key.open_record(index, envelope),
            Self::Read(k) => match &k.key {
                OpenKey::Dek(d) => d.open_record(index, envelope),
                OpenKey::Index(_) => Err(SealError::WrongDek),
            },
        }
    }

    fn open_value(
        &self,
        cell: &Cell<'_>,
        envelope: &ValueEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        match self {
            Self::Own(h) => h.kept.key.open_value(cell, envelope),
            Self::Read(k) => match &k.key {
                OpenKey::Dek(d) => d.open_value(cell, envelope),
                OpenKey::Index(_) => Err(SealError::WrongDek),
            },
        }
    }
}

/// An index key to open with.
enum IndexRef {
    Own(Arc<HeldIndex>),
    Read(Arc<Kept<OpenKey>>),
}

impl IndexRef {
    fn handle(&self) -> KeyHandle {
        match self {
            Self::Own(h) => h.kept.handle(),
            Self::Read(k) => k.handle(),
        }
    }

    fn key(&self) -> Option<&IndexKey> {
        match self {
            Self::Own(h) => Some(&h.kept.key),
            Self::Read(k) => match &k.key {
                OpenKey::Index(i) => Some(i),
                OpenKey::Dek(_) => None,
            },
        }
    }
}

/// Test hooks.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Hooks {
    /// Run once between the refresh of the keys and their use (a seal or an open).
    pub(crate) before_use: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once in a refresh, between the cache's answer and the check of the handle.
    pub(crate) after_unwrap: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once as the spare is taken into use, after it was asked for again.
    pub(crate) before_activate: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once before a seal waits for the lock that makes one key at a time.
    pub(crate) before_making: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// The key ring of one tenant. See the module docs.
pub struct KeyRing {
    tenant: TenantId,
    store: Arc<dyn KeyRowsIn>,
    wrapper: Arc<dyn KeyWrapper>,
    cache: Arc<KeyCache>,
    clock: Arc<dyn Clock>,
    chain: Arc<dyn ChainCommitments>,
    node: NodeClaim,
    config: RingConfig,
    state: Mutex<State>,
    /// Moved on, under the state lock, by every drop of all the keys ([`KeyRing::forget`], a
    /// refusal of the ring's own key). Read without the lock inside a seal or an open.
    generation: AtomicU64,
    /// Held while a key is made: one at a time.
    making: Mutex<()>,
    #[cfg(test)]
    pub(crate) hooks: Hooks,
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRing")
            .field("tenant", &self.tenant)
            .field("node", &self.node)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A fresh key id: `<prefix>-` and 32 hex digits.
fn new_id(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

fn wall_of(r: &ClockReading) -> OffsetDateTime {
    OffsetDateTime::from(r.wall)
}

/// How old a row made at `born` is at `now`; a time ahead of `now` is age zero.
fn age(now: OffsetDateTime, born: OffsetDateTime) -> Duration {
    Duration::try_from(now - born).unwrap_or(Duration::ZERO)
}

/// Whether `bytes` are the key `id` of `purpose` that `commitment` names.
fn same_key(
    tenant: &str,
    id: &str,
    purpose: KeyPurpose,
    bytes: &[u8; 32],
    commitment: &Commitment,
) -> bool {
    let m = KeyMaterial::from_bytes(Zeroizing::new(*bytes));
    match purpose {
        KeyPurpose::Dek => OpenOnlyDek::new(tenant, id, m, commitment).is_ok(),
        KeyPurpose::Index => IndexKey::new(tenant, id, m, commitment).is_ok(),
        _ => false,
    }
}

fn kms_purpose(p: KeyRowPurpose) -> KeyPurpose {
    match p {
        KeyRowPurpose::Dek => KeyPurpose::Dek,
        KeyRowPurpose::Index => KeyPurpose::Index,
    }
}

impl KeyRing {
    /// The ring of `tenant`.
    ///
    /// # Errors
    ///
    /// [`RingError::Invalid`] for limits out of range, or more opened keys than the cache
    /// holds beside the ring's own three.
    pub fn new(tenant: TenantId, parts: RingParts) -> Result<Self, RingError> {
        parts.config.check(parts.cache.config().max_cached_keys())?;
        Ok(Self {
            tenant,
            store: parts.store,
            wrapper: parts.wrapper,
            cache: parts.cache,
            clock: parts.clock,
            chain: parts.chain,
            node: parts.node,
            config: parts.config,
            state: Mutex::new(State::default()),
            generation: AtomicU64::new(0),
            making: Mutex::new(()),
            #[cfg(test)]
            hooks: Hooks::default(),
        })
    }

    /// The tenant.
    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    fn deadline(&self) -> Instant {
        Instant::now() + self.config.kms_timeout
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Run the test hook between the refresh of the keys and their use.
    fn before_use(&self) {
        #[cfg(test)]
        {
            let hook = lock(&self.hooks.before_use).take();
            if let Some(hook) = hook {
                hook();
            }
        }
    }

    /// Run the test hook between the cache's answer and the check of the handle.
    fn after_unwrap(&self) {
        #[cfg(test)]
        {
            let hook = lock(&self.hooks.after_unwrap).take();
            if let Some(hook) = hook {
                hook();
            }
        }
    }

    /// Run the test hook before the wait for the lock that makes keys.
    fn before_making(&self) {
        #[cfg(test)]
        {
            let hook = lock(&self.hooks.before_making).take();
            if let Some(hook) = hook {
                hook();
            }
        }
    }

    /// Run the test hook as the spare is taken into use.
    fn before_activate(&self) {
        #[cfg(test)]
        {
            let hook = lock(&self.hooks.before_activate).take();
            if let Some(hook) = hook {
                hook();
            }
        }
    }

    /// The ring's generation, read when an operation starts.
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Run `f` on the state if no drop of all the keys happened since `generation`; whether
    /// it ran.
    fn install(&self, generation: u64, f: impl FnOnce(&mut State)) -> bool {
        let mut st = self.state();
        if self.generation() != generation {
            return false;
        }
        f(&mut st);
        true
    }

    /// Whether making a key is held back after a recent failure: then that failure again,
    /// of the same class.
    fn backing_off(&self) -> Result<(), RingError> {
        let now = self.clock.now();
        match &self.state().make_failed {
            Some((at, failure)) if now.since(at) < MAKE_BACKOFF => Err(failure.error()),
            _ => Ok(()),
        }
    }

    /// Hold back the next key after making one failed with `e`, when `e` is a failure of
    /// the KEK ([`MakeFailure::of`]); `e` is given back.
    fn hold_back(&self, e: RingError) -> RingError {
        if let Some(failure) = MakeFailure::of(&e) {
            self.state().make_failed = Some((self.clock.now(), failure));
            tracing::warn!(
                tenant = self.tenant.as_str(),
                error = %e,
                "a new key could not be made; no key is made for the back-off"
            );
        }
        e
    }

    /// Whether the cache's bound for `kept` has passed: `max_unavailable_seconds` since the
    /// KEK last gave it back.
    fn past_bound<K>(&self, kept: &Kept<K>) -> bool {
        let good = *lock(&kept.good);
        self.clock.now().since(&good) >= self.cache.config().max_unavailable()
    }

    /// Note when the KEK last gave back the key of `kept`, after a good refresh.
    fn mark_good<K>(&self, kept: &Kept<K>) {
        if let Some(at) = self.cache.answered_at(&kept.handle()) {
            *lock(&kept.good) = at;
        }
    }

    fn context(&self, id: &str, purpose: KeyPurpose) -> Result<WrapContext, RingError> {
        WrapContext::new(self.tenant.as_str(), id, purpose)
            .map_err(|_| RingError::Invalid("key id"))
    }

    /// Drop every key object the ring keeps; the rows of its sealing DEKs are retired.
    fn drop_all(&self) {
        let sealing = {
            let mut st = self.state();
            self.generation.fetch_add(1, Ordering::SeqCst);
            st.index = None;
            st.opened.clear();
            [st.active.take(), st.spare.take()]
        };
        for held in sealing.into_iter().flatten() {
            self.retire(held.kept.key.id());
        }
    }

    /// The error for a key error of the cache or the KEK on one of the ring's own keys. A
    /// key-class error drops every key object of the ring.
    fn wrap_error(&self, e: WrapError) -> RingError {
        if e.class().withdraws_keys() {
            self.drop_all();
            RingError::Withdrawn(e.kind())
        } else {
            RingError::Unavailable(e)
        }
    }

    /// The error for a handle that is no longer current, from the tenant's failing state.
    /// It drops nothing: a key-class failure may be of a key read from a row, and the ring's
    /// own keys are judged by their own refresh, which the caller asks for again.
    fn not_current(&self) -> RingError {
        match self.cache.failing(self.tenant.as_str()) {
            Some(kind) if kind.class().withdraws_keys() => RingError::Withdrawn(kind),
            Some(kind) => RingError::Unavailable(WrapError::new(
                kind,
                "the key service could not be used and the key passed its bound",
            )),
            None => RingError::Dropped,
        }
    }

    /// Ask the cache for a kept key again (a call to the KEK once `cache_seconds` have
    /// passed) and check that the kept handle is still current. When it is not, because the
    /// cache dropped the key at its bound with no call or pushed it out, and the call just
    /// made gave the key back under a new handle, the key is checked against its commitment
    /// and kept under the new handle: an idle key is not lost. A key the cache drops between
    /// its answer and that check is asked for once more. The new handle is kept only if no
    /// drop of all the keys happened since `generation`.
    ///
    /// # Errors
    ///
    /// As the cache's unwrap: [`RingError::Unavailable`] means the KEK cannot be reached and
    /// the cache no longer holds the key. [`RingError::CommitmentMismatch`] when the KEK gave
    /// back another key; [`RingError::Dropped`] after a drop of all the keys; the tenant's
    /// state ([`KeyRing::not_current`]) when the new handle is not current either.
    fn refresh<K>(&self, kept: &Kept<K>, generation: u64) -> Result<(), RingError> {
        let tenant = self.tenant.as_str();
        let id = kept.ctx.key_id();
        let purpose = kept.ctx.purpose();
        let mut tries = 0;
        loop {
            tries += 1;
            let fresh = self
                .cache
                .unwrap(&*self.wrapper, &kept.wrapped, &kept.ctx, self.deadline())
                .map_err(|e| self.wrap_error(e))?;
            self.after_unwrap();
            if self.cache.is_current(&kept.handle()) {
                self.mark_good(kept);
                return Ok(());
            }
            match self.cache.with_key(&fresh, |bytes| {
                same_key(tenant, id, purpose, bytes, &kept.commitment)
            }) {
                Some(true) => {
                    return if self.install(generation, |_| *lock(&kept.handle) = fresh) {
                        self.mark_good(kept);
                        Ok(())
                    } else {
                        Err(RingError::Dropped)
                    };
                }
                Some(false) => return Err(RingError::CommitmentMismatch(id.to_owned())),
                None => match self.not_current() {
                    RingError::Dropped | RingError::Withdrawn(_) if tries < ATTEMPTS => {}
                    e => return Err(e),
                },
            }
        }
    }

    /// Wrap `material` for `ctx`. A key-class refusal also drops the tenant's keys from the
    /// cache, which a wrap does not reach otherwise.
    fn wrap(&self, material: &KeyMaterial, ctx: &WrapContext) -> Result<Wrapped, RingError> {
        self.wrapper
            .wrap(material.expose(), ctx, self.deadline())
            .map_err(|e| {
                if e.class().withdraws_keys() {
                    self.cache.forget_tenant(self.tenant.as_str());
                }
                self.wrap_error(e)
            })
    }

    /// Wrap a new key; a KEK out of reach or refusing attenuo's credential holds back the
    /// next key, so that seals queued behind this one answer at once instead of each calling
    /// the KEK in turn.
    fn wrap_new(&self, material: &KeyMaterial, ctx: &WrapContext) -> Result<Wrapped, RingError> {
        self.wrap(material, ctx).map_err(|e| match e {
            RingError::Unavailable(_) => self.hold_back(e),
            e => e,
        })
    }

    /// The row of a key this ring made.
    fn new_row(
        &self,
        id: &str,
        purpose: KeyRowPurpose,
        wrapped: &Wrapped,
        commitment: &Commitment,
        state: KeyRowState,
        born: OffsetDateTime,
    ) -> KeyRow {
        KeyRow {
            id: id.to_owned(),
            purpose,
            kek_backend: self.wrapper.backend().to_owned(),
            kek_ref: self.wrapper.key_ref().to_owned(),
            kek_version: wrapped.kek_version(),
            wrapped: wrapped.as_bytes().to_vec(),
            commitment: commitment.to_string(),
            state,
            claimed_by: Some(self.node.node().to_owned()),
            claimed_epoch: Some(self.node.epoch()),
            created_at: born,
            retired_at: None,
        }
    }

    fn record(
        &self,
        event: KeyEvent,
        id: &str,
        c: &Commitment,
        w: &Wrapped,
        made_at: OffsetDateTime,
    ) -> KeyRecord {
        KeyRecord {
            event,
            tenant: self.tenant.clone(),
            key_id: id.to_owned(),
            commitment: c.clone(),
            kek_backend: self.wrapper.backend().to_owned(),
            kek_ref: self.wrapper.key_ref().to_owned(),
            kek_version: w.kek_version(),
            node: self.node.node().to_owned(),
            epoch: self.node.epoch(),
            made_at,
        }
    }

    /// Insert `row`; a row of that id already there is a fault (ids are random).
    fn insert(&self, row: &KeyRow) -> Result<(), RingError> {
        if self.store.insert_key_row(&self.tenant, row)? {
            Ok(())
        } else {
            Err(RingError::Store(AuditError::Storage(format!(
                "a key row `{}` of tenant `{}` already exists",
                row.id, self.tenant
            ))))
        }
    }

    /// Unwrap a key through the cache, and build its object from what the KEK gave back
    /// with `build`, inside [`KeyCache::with_key`]. `own` for a key this ring just made: a
    /// key-class refusal of it drops every key object of the ring. A refusal of a key read
    /// from a row fails only this use: the row may be damaged, and the ring's own keys are
    /// judged at their own refresh.
    fn unwrap_and_build<K>(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        own: bool,
        build: impl FnOnce(KeyMaterial) -> Result<K, SealError>,
    ) -> Result<(K, KeyHandle), RingError> {
        let handle = self
            .cache
            .unwrap(&*self.wrapper, wrapped, ctx, self.deadline())
            .map_err(|e| {
                if own {
                    self.wrap_error(e)
                } else if e.class().withdraws_keys() {
                    RingError::Withdrawn(e.kind())
                } else {
                    RingError::Unavailable(e)
                }
            })?;
        let built = self
            .cache
            .with_key(&handle, |bytes| {
                build(KeyMaterial::from_bytes(Zeroizing::new(*bytes)))
            })
            .ok_or_else(|| self.not_current())?;
        match built {
            Ok(k) => Ok((k, handle)),
            Err(SealError::CommitmentMismatch) => {
                Err(RingError::CommitmentMismatch(ctx.key_id().to_owned()))
            }
            Err(e) => Err(RingError::Seal(e)),
        }
    }

    /// After the wrap of a new key: commit its row and unwrap the key again through the
    /// cache with `build`. When the key does not come back, its row is retired, since
    /// nothing will use it, and a failure of the KEK holds back the next key for
    /// [`MAKE_BACKOFF`].
    fn commit_and_check<K>(
        &self,
        row: &KeyRow,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        build: impl FnOnce(KeyMaterial) -> Result<K, SealError>,
    ) -> Result<(K, KeyHandle), RingError> {
        self.insert(row)?;
        let failed = match self.unwrap_and_build(wrapped, ctx, true, build) {
            Ok(made) => return Ok(made),
            Err(e) => e,
        };
        tracing::warn!(
            tenant = self.tenant.as_str(),
            key_id = %row.id,
            error = %failed,
            "a new key could not be had back from the key service; its row is retired"
        );
        self.retire(&row.id);
        Err(self.hold_back(failed))
    }

    /// Make a DEK: generate it, wrap it, commit its row with `state`, and unwrap it again
    /// through the cache, which must give back the key of the commitment. Nothing seals
    /// under it before its row is committed.
    fn make_dek(&self, state: KeyRowState) -> Result<Arc<HeldDek>, RingError> {
        self.backing_off()?;
        let id = new_id("dek");
        let tenant = self.tenant.as_str();
        let (dek, material) = SealingDek::generate(tenant, &id).map_err(RingError::Seal)?;
        let ctx = self.context(&id, KeyPurpose::Dek)?;
        let wrapped = self.wrap_new(&material, &ctx)?;
        drop(material);
        let commitment = dek.commitment();
        let now = self.clock.now();
        let born = wall_of(&now);
        let row = self.new_row(&id, KeyRowPurpose::Dek, &wrapped, &commitment, state, born);
        let ((), handle) = self.commit_and_check(&row, &wrapped, &ctx, |m| {
            OpenOnlyDek::new(tenant, &id, m, &commitment).map(|_| ())
        })?;
        let good = self.cache.answered_at(&handle).unwrap_or(now);
        let record = self.record(KeyEvent::DekCreated, &id, &commitment, &wrapped, born);
        tracing::info!(
            tenant,
            key_id = %id,
            state = state.as_str(),
            node = self.node.node(),
            "made a data key"
        );
        Ok(Arc::new(HeldDek {
            kept: Kept {
                key: dek,
                handle: Mutex::new(handle),
                ctx,
                wrapped,
                commitment,
                made: now,
                good: Mutex::new(good),
                born,
                used: AtomicU64::new(0),
            },
            record: Mutex::new(record),
            recorded: AtomicBool::new(false),
        }))
    }

    /// Make an index key, as [`KeyRing::make_dek`] makes a DEK.
    fn make_index(&self) -> Result<Arc<HeldIndex>, RingError> {
        self.backing_off()?;
        let id = new_id("ix");
        let tenant = self.tenant.as_str();
        let (ix, material) = IndexKey::generate(tenant, &id).map_err(RingError::Seal)?;
        let ctx = self.context(&id, KeyPurpose::Index)?;
        let wrapped = self.wrap_new(&material, &ctx)?;
        drop(material);
        let commitment = ix.commitment();
        let now = self.clock.now();
        let born = wall_of(&now);
        let row = self.new_row(
            &id,
            KeyRowPurpose::Index,
            &wrapped,
            &commitment,
            KeyRowState::Active,
            born,
        );
        let ((), handle) = self.commit_and_check(&row, &wrapped, &ctx, |m| {
            IndexKey::new(tenant, &id, m, &commitment).map(|_| ())
        })?;
        let good = self.cache.answered_at(&handle).unwrap_or(now);
        let record = self.record(KeyEvent::IndexKeyCreated, &id, &commitment, &wrapped, born);
        tracing::info!(tenant, key_id = %id, node = self.node.node(), "made an index key");
        Ok(Arc::new(HeldIndex {
            kept: Kept {
                key: ix,
                handle: Mutex::new(handle),
                ctx,
                wrapped,
                commitment,
                made: now,
                good: Mutex::new(good),
                born,
                used: AtomicU64::new(0),
            },
            record: Some(record),
            recorded: AtomicBool::new(false),
        }))
    }

    /// Read key `id` of `purpose` from its row, checked against the chain's commitment; its
    /// birth is the chain's ([`ChainKey::made_at`]).
    fn read_key(&self, purpose: KeyRowPurpose, id: &str) -> Result<Kept<OpenKey>, RingError> {
        let row = self
            .store
            .key_row(&self.tenant, id)?
            .ok_or_else(|| RingError::UnknownKey(id.to_owned()))?;
        if row.purpose != purpose {
            return Err(RingError::WrongPurpose(id.to_owned()));
        }
        let ChainKey {
            commitment: committed,
            made_at,
        } = self
            .chain
            .committed(&self.tenant, purpose, id)?
            .ok_or_else(|| RingError::NotCommitted(id.to_owned()))?;
        // The row's own commitment finds a changed row before any call to the KEK; the
        // key itself is checked against the chain's below.
        let in_row = Commitment::parse(&row.commitment)
            .map_err(|_| RingError::CommitmentMismatch(id.to_owned()))?;
        if in_row != committed {
            return Err(RingError::CommitmentMismatch(id.to_owned()));
        }
        let ctx = self.context(id, kms_purpose(purpose))?;
        let wrapped = Wrapped::new(row.kek_version, row.wrapped.clone());
        let tenant = self.tenant.as_str();
        let (key, handle) = self.unwrap_and_build(&wrapped, &ctx, false, |m| match purpose {
            KeyRowPurpose::Dek => {
                OpenOnlyDek::new(tenant, id, m, &committed).map(|d| OpenKey::Dek(Box::new(d)))
            }
            KeyRowPurpose::Index => {
                IndexKey::new(tenant, id, m, &committed).map(|k| OpenKey::Index(Box::new(k)))
            }
        })?;
        let now = self.clock.now();
        let good = self.cache.answered_at(&handle).unwrap_or(now);
        Ok(Kept {
            key,
            handle: Mutex::new(handle),
            ctx,
            wrapped,
            commitment: committed,
            made: now,
            good: Mutex::new(good),
            born: made_at,
            used: AtomicU64::new(0),
        })
    }

    /// The opened key `id` of `purpose`: kept, refreshed, or read from its row.
    fn opened(
        &self,
        purpose: KeyRowPurpose,
        id: &str,
        generation: u64,
    ) -> Result<Arc<Kept<OpenKey>>, RingError> {
        let key = (purpose, id.to_owned());
        let kept = self.state().opened.get(&key).cloned();
        if let Some(k) = kept {
            match self.refresh(&k, generation) {
                Ok(()) => {
                    let mut st = self.state();
                    st.uses += 1;
                    k.used.store(st.uses, Ordering::Relaxed);
                    return Ok(k);
                }
                Err(e) => {
                    {
                        let mut st = self.state();
                        if st.opened.get(&key).is_some_and(|o| Arc::ptr_eq(o, &k)) {
                            st.opened.remove(&key);
                        }
                    }
                    if !matches!(e, RingError::Dropped) {
                        return Err(e);
                    }
                }
            }
        }
        let k = Arc::new(self.read_key(purpose, id)?);
        let max = self.config.max_opened_keys;
        let installed = self.install(generation, |st| {
            st.uses += 1;
            k.used.store(st.uses, Ordering::Relaxed);
            st.opened.insert(key, k.clone());
            while st.opened.len() > max {
                let oldest = st
                    .opened
                    .iter()
                    .min_by_key(|(_, v)| v.used.load(Ordering::Relaxed))
                    .map(|(k, _)| k.clone())
                    .expect("not empty");
                st.opened.remove(&oldest);
            }
        });
        if installed {
            Ok(k)
        } else {
            Err(RingError::Dropped)
        }
    }

    /// Whether `held` may seal one more: younger than `dek_max_age`, fewer encryptions than
    /// `max_seals_per_dek`.
    fn dek_usable(&self, held: &HeldDek, now: &ClockReading) -> bool {
        now.since(&held.kept.made) < self.config.dek_max_age
            && held.kept.key.seals_used() < self.config.max_seals_per_dek
    }

    /// Retire the row of key `id`; whether it changed. A failure is logged: the row stays in
    /// its state and a spare is retired by a later run of the timer.
    fn retire(&self, id: &str) -> bool {
        let at = wall_of(&self.clock.now());
        match self.store.retire_key_row(&self.tenant, id, at) {
            Ok(changed) => changed,
            Err(e) => {
                tracing::warn!(
                    tenant = self.tenant.as_str(),
                    key_id = id,
                    error = %e,
                    "a key row could not be retired; it stays in its state"
                );
                false
            }
        }
    }

    /// After a refresh of the sealing DEK `held` failed with `e` (in a seal or a run of the
    /// timer, never an open): let go of the key, its row retired, unless the failure leaves
    /// it usable later. The KEK out of reach within the cache's bound for the key keeps it
    /// (this seal fails); past the bound it is let go. `Ok` when a new key may be made in its
    /// place: the key was dropped from the cache with no failure, twice.
    fn lost_dek(
        &self,
        held: &Arc<HeldDek>,
        e: RingError,
        generation: u64,
    ) -> Result<(), RingError> {
        if matches!(e, RingError::Withdrawn(_)) {
            // A refusal of the ring's own key dropped every key and retired the rows; one
            // seen only in the cache's state is judged at the next refresh.
            return Err(e);
        }
        if matches!(e, RingError::Unavailable(_)) && !self.past_bound(&held.kept) {
            return Err(e);
        }
        if self.generation() != generation {
            // Every key was dropped since the operation started.
            return Err(RingError::Dropped);
        }
        match e {
            RingError::Dropped => {
                self.forget_dek(held);
                Ok(())
            }
            other => {
                self.forget_dek(held);
                Err(other)
            }
        }
    }

    /// The DEK to seal with: the active one while usable and current; else the spare, made
    /// active for this node; else a new one.
    fn sealing_dek(&self, generation: u64) -> Result<Arc<HeldDek>, RingError> {
        let active = self.state().active.clone();
        if let Some(a) = active {
            if self.dek_usable(&a, &self.clock.now()) {
                match self.refresh(&a.kept, generation) {
                    Ok(()) => return Ok(a),
                    Err(e) => self.lost_dek(&a, e, generation)?,
                }
            } else {
                self.retire_active(&a);
            }
        }
        self.before_making();
        let _making = lock(&self.making);
        if let Some(a) = self.state().active.clone() {
            if self.dek_usable(&a, &self.clock.now()) {
                return Ok(a);
            }
        }
        let spare = {
            let mut st = self.state();
            if self.generation() != generation {
                return Err(RingError::Dropped);
            }
            st.spare.take()
        };
        if let Some(s) = spare {
            if let Some(taken) = self.take_spare(s, generation)? {
                return Ok(taken);
            }
        }
        let made = self.make_dek(KeyRowState::Active)?;
        if self.install(generation, |st| st.active = Some(made.clone())) {
            Ok(made)
        } else {
            self.retire(made.kept.key.id());
            Err(RingError::Dropped)
        }
    }

    /// Take the spare `s`, already out of the state, into use: asked for again, its row moved
    /// to `active` for this node, and installed as the active DEK. `None` when it cannot be
    /// used and a new DEK may be made instead; its row is then retired. On a store error the
    /// spare is put back.
    fn take_spare(
        &self,
        s: Arc<HeldDek>,
        generation: u64,
    ) -> Result<Option<Arc<HeldDek>>, RingError> {
        let id = s.kept.key.id().to_owned();
        if !self.dek_usable(&s, &self.clock.now()) {
            self.retire(&id);
            return Ok(None);
        }
        if let Err(e) = self.refresh(&s.kept, generation) {
            if matches!(e, RingError::Unavailable(_)) && !self.past_bound(&s.kept) {
                // Kept for when the KEK answers again, within the cache's bound.
                if !self.install(generation, |st| {
                    if st.spare.is_none() {
                        st.spare = Some(s.clone());
                    }
                }) {
                    self.retire(&id);
                }
                return Err(e);
            }
            self.retire(&id);
            return match e {
                RingError::Dropped if self.generation() == generation => Ok(None),
                e => Err(e),
            };
        }
        self.before_activate();
        if !self.cache.is_current(&s.kept.handle()) {
            tracing::warn!(
                tenant = self.tenant.as_str(),
                key_id = %id,
                "the spare data key left the cache as it was taken into use; a new key is made"
            );
            self.retire(&id);
            return Ok(None);
        }
        match self
            .store
            .activate_spare(&self.tenant, &id, self.node.node(), self.node.epoch())
        {
            Err(e) => {
                if !self.install(generation, |st| {
                    if st.spare.is_none() {
                        st.spare = Some(s.clone());
                    }
                }) {
                    self.retire(&id);
                }
                Err(e.into())
            }
            Ok(true) => {
                let at = wall_of(&self.clock.now());
                if self.install(generation, |st| {
                    lock(&s.record).made_at = at;
                    st.active = Some(s.clone());
                }) {
                    tracing::info!(
                        tenant = self.tenant.as_str(),
                        key_id = %id,
                        "took the spare data key into use"
                    );
                    Ok(Some(s))
                } else {
                    self.retire(&id);
                    Err(RingError::Dropped)
                }
            }
            Ok(false) => {
                tracing::warn!(
                    tenant = self.tenant.as_str(),
                    key_id = %id,
                    "the spare data key's row is no longer this node's spare; a new key is made"
                );
                self.retire(&id);
                Ok(None)
            }
        }
    }

    /// Let go of the sealing DEK `held` for good: no process seals with it again, so its
    /// row is retired. Whether the row changed.
    fn forget_dek(&self, held: &Arc<HeldDek>) -> bool {
        let was = {
            let mut st = self.state();
            let mut was = false;
            if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, held)) {
                st.active = None;
                was = true;
            }
            if st.spare.as_ref().is_some_and(|a| Arc::ptr_eq(a, held)) {
                st.spare = None;
                was = true;
            }
            was
        };
        was && self.retire(held.kept.key.id())
    }

    fn retire_active(&self, held: &Arc<HeldDek>) {
        let was = {
            let mut st = self.state();
            if st.active.as_ref().is_some_and(|a| Arc::ptr_eq(a, held)) {
                st.active = None;
                true
            } else {
                false
            }
        };
        if was {
            self.retire(held.kept.key.id());
        }
    }

    /// Let go of the index key `ix`: dropped from the state, and its row retired when it has
    /// passed its age and this ring made it.
    fn let_go_index(&self, ix: &Arc<HeldIndex>, aged: bool) {
        self.forget_index(ix);
        if aged && ix.record.is_some() {
            self.retire(ix.kept.key.id());
        }
    }

    /// The index key to seal with: the kept one while younger than `index_key_max_age` and
    /// current; else the newest index key row young enough whose commitment is in the chain;
    /// else a new one.
    fn sealing_index(&self, generation: u64) -> Result<Arc<HeldIndex>, RingError> {
        let now = wall_of(&self.clock.now());
        let young = |born: OffsetDateTime| {
            age(now, born) < self.config.index_key_max_age && born <= now + CLOCK_SKEW
        };
        let held = self.state().index.clone();
        if let Some(ix) = held {
            if young(ix.kept.born) {
                match self.refresh(&ix.kept, generation) {
                    Ok(()) => return Ok(ix),
                    Err(e @ RingError::Unavailable(_)) if !self.past_bound(&ix.kept) => {
                        return Err(e)
                    }
                    Err(e) => {
                        // The KEK out of reach past the bound, another key, or a drop of all
                        // the keys: the object goes. Its row is read again when the KEK
                        // answers.
                        self.let_go_index(&ix, false);
                        if !matches!(e, RingError::Dropped) || self.generation() != generation {
                            return Err(e);
                        }
                    }
                }
            } else {
                self.let_go_index(&ix, true);
            }
        }
        self.before_making();
        let _making = lock(&self.making);
        if let Some(ix) = self.state().index.clone() {
            if young(ix.kept.born) {
                return Ok(ix);
            }
        }
        let rows = self.store.key_rows(&self.tenant)?;
        // Newest first by the row's date, which only orders the search: the key's own age is
        // the chain's.
        let candidates = rows
            .iter()
            .rev()
            .filter(|r| {
                r.purpose == KeyRowPurpose::Index
                    && r.state != KeyRowState::Retired
                    && young(r.created_at)
            })
            .take(MAX_INDEX_CANDIDATES);
        for row in candidates {
            match self.read_key(KeyRowPurpose::Index, &row.id) {
                Ok(kept) if young(kept.born) => {
                    if let OpenKey::Index(key) = kept.key {
                        let held = Arc::new(HeldIndex {
                            kept: Kept {
                                key: *key,
                                handle: kept.handle,
                                ctx: kept.ctx,
                                wrapped: kept.wrapped,
                                commitment: kept.commitment,
                                made: kept.made,
                                good: kept.good,
                                born: kept.born,
                                used: AtomicU64::new(0),
                            },
                            record: None,
                            recorded: AtomicBool::new(true),
                        });
                        return if self.install(generation, |st| {
                            st.vouched_index.insert(row.id.clone());
                            st.index = Some(held.clone());
                        }) {
                            Ok(held)
                        } else {
                            Err(RingError::Dropped)
                        };
                    }
                }
                Ok(_) => {}
                // The KEK out of reach, a store fault or a drop of all the keys ends the
                // search; a row whose key is refused or does not match is skipped (a refusal
                // of the KEK itself shows at the wrap of the new key).
                Err(e @ (RingError::Unavailable(_) | RingError::Store(_) | RingError::Dropped)) => {
                    return Err(e)
                }
                Err(e) => tracing::warn!(
                    tenant = self.tenant.as_str(),
                    key_id = %row.id,
                    error = %e,
                    "an index key row cannot be used; the next one is tried"
                ),
            }
        }
        let made = self.make_index()?;
        if self.install(generation, |st| st.index = Some(made.clone())) {
            Ok(made)
        } else {
            self.retire(made.kept.key.id());
            Err(RingError::Dropped)
        }
    }

    fn forget_index(&self, held: &Arc<HeldIndex>) {
        let mut st = self.state();
        if st.index.as_ref().is_some_and(|a| Arc::ptr_eq(a, held)) {
            st.index = None;
        }
    }

    /// The key records of `ix` and `dek` not yet confirmed as written, index key first.
    fn pending(ix: Option<&HeldIndex>, dek: &HeldDek) -> Vec<KeyRecord> {
        let mut out = Vec::new();
        if let Some(ix) = ix {
            if let Some(r) = &ix.record {
                if !ix.recorded.load(Ordering::SeqCst) {
                    out.push(r.clone());
                }
            }
        }
        if !dek.recorded.load(Ordering::SeqCst) {
            out.push(dek.record());
        }
        out
    }

    /// Seal `record` under the tenant's DEK and index key. The result carries the key
    /// records that must be appended before the envelope, in the same batch
    /// ([`SealedRecord::batch`]), until [`KeyRing::confirm_recorded`] says they are written.
    ///
    /// # Errors
    ///
    /// [`RingError::Unavailable`] or [`RingError::Withdrawn`] when the KEK cannot give a
    /// key; [`RingError::Store`] when a new key's row cannot be committed (nothing is sealed
    /// then); [`RingError::Dropped`] when the ring's keys were dropped while it ran;
    /// [`RingError::Seal`] for a record of another tenant ([`SealError::WrongTenant`]).
    pub fn seal_record(&self, record: &DecisionRecord) -> Result<SealedRecord, RingError> {
        let generation = self.generation();
        let mut last = RingError::Dropped;
        for _ in 0..ATTEMPTS {
            let ix = self.sealing_index(generation)?;
            let dek = self.sealing_dek(generation)?;
            let handles = [dek.kept.handle(), ix.kept.handle()];
            self.before_use();
            // The generation is checked with the keys: a forgotten ring never seals.
            let out = self.cache.with_current(&[&handles[0], &handles[1]], || {
                (self.generation() == generation)
                    .then(|| dek.kept.key.seal_record(&ix.kept.key, record))
            });
            match out {
                Some(Some(Ok(envelope))) => {
                    return Ok(SealedRecord {
                        key_records: Self::pending(Some(&ix), &dek),
                        envelope,
                    })
                }
                Some(Some(Err(SealError::UseLimitReached))) => {
                    self.retire_active(&dek);
                    last = RingError::Seal(SealError::UseLimitReached);
                }
                Some(Some(Err(e))) => return Err(RingError::Seal(e)),
                Some(None) => return Err(RingError::Dropped),
                None => {
                    // A key pushed out, forgotten or refused is asked for again by the next
                    // attempt's refresh, which judges the ring's own keys.
                    let e = self.not_current();
                    if !matches!(e, RingError::Dropped | RingError::Withdrawn(_)) {
                        return Err(e);
                    }
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// Seal `plaintext` for `cell` under the tenant's DEK. As [`KeyRing::seal_record`], the
    /// DEK's key record comes with it until it is confirmed.
    ///
    /// # Errors
    ///
    /// As [`KeyRing::seal_record`]; [`SealError::WrongTenant`] for a cell of another tenant.
    pub fn seal_value(&self, cell: &Cell<'_>, plaintext: &[u8]) -> Result<SealedValue, RingError> {
        let generation = self.generation();
        let mut last = RingError::Dropped;
        for _ in 0..ATTEMPTS {
            let dek = self.sealing_dek(generation)?;
            let handle = dek.kept.handle();
            self.before_use();
            let out = self.cache.with_current(&[&handle], || {
                (self.generation() == generation).then(|| dek.kept.key.seal_value(cell, plaintext))
            });
            match out {
                Some(Some(Ok(envelope))) => {
                    return Ok(SealedValue {
                        key_records: Self::pending(None, &dek),
                        envelope,
                    })
                }
                Some(Some(Err(SealError::UseLimitReached))) => {
                    self.retire_active(&dek);
                    last = RingError::Seal(SealError::UseLimitReached);
                }
                Some(Some(Err(e))) => return Err(RingError::Seal(e)),
                Some(None) => return Err(RingError::Dropped),
                None => {
                    // A key pushed out, forgotten or refused is asked for again by the next
                    // attempt's refresh, which judges the ring's own keys.
                    let e = self.not_current();
                    if !matches!(e, RingError::Dropped | RingError::Withdrawn(_)) {
                        return Err(e);
                    }
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// Get the keys ready to seal and tag the values of one operation with: the DEK and the
    /// index key as [`KeyRing::seal_record`] gets them, with every call to the KEK and the
    /// store that takes. The key records not yet confirmed as written come with them, the
    /// index key's first: they must be in the tenant's chain before a value sealed or tagged
    /// with these keys is stored.
    ///
    /// # Errors
    ///
    /// As [`KeyRing::seal_record`], without [`RingError::Seal`].
    pub fn prepare_values(&self) -> Result<(ReadyKeys, Vec<KeyRecord>), RingError> {
        let generation = self.generation();
        let mut last = RingError::Dropped;
        for _ in 0..ATTEMPTS {
            let ix = self.sealing_index(generation)?;
            let dek = self.sealing_dek(generation)?;
            let handles = [dek.kept.handle(), ix.kept.handle()];
            self.before_use();
            let current = self.cache.with_current(&[&handles[0], &handles[1]], || {
                self.generation() == generation
            });
            match current {
                Some(true) => {
                    let records = Self::pending(Some(&ix), &dek);
                    let ready = ReadyKeys {
                        ix,
                        dek,
                        generation,
                    };
                    return Ok((ready, records));
                }
                Some(false) => return Err(RingError::Dropped),
                None => last = self.worth_another_attempt()?,
            }
        }
        Err(last)
    }

    /// After a key was found not current between its refresh and its use: the error to give
    /// when no attempt is left, for one that asking for the key again may clear.
    ///
    /// # Errors
    ///
    /// The error of a KEK out of reach, which another attempt does not clear.
    fn worth_another_attempt(&self) -> Result<RingError, RingError> {
        match self.not_current() {
            e @ (RingError::Dropped | RingError::Withdrawn(_)) => Ok(e),
            e => Err(e),
        }
    }

    /// Run `f` while the key under `handle`, held by an operation that started at
    /// `generation`, is current: in memory only.
    fn use_ready<R>(
        &self,
        handle: &KeyHandle,
        generation: u64,
        f: impl FnOnce() -> R,
    ) -> Result<R, RingError> {
        self.cache
            .with_current(&[handle], || (self.generation() == generation).then(f))
            .ok_or_else(|| self.not_current())?
            .ok_or(RingError::Dropped)
    }

    /// Seal `plaintext` for `cell` under the DEK of `ready`, from memory: no call to the KEK
    /// or the store, and no wait for a key being made. For use under a store's lock or
    /// inside a transaction.
    ///
    /// # Errors
    ///
    /// [`RingError::Dropped`], [`RingError::Withdrawn`] or [`RingError::Unavailable`] when
    /// the keys got ready may no longer be used, and [`SealError::UseLimitReached`] when the
    /// DEK makes no more encryptions: get the keys ready again. [`SealError::WrongTenant`]
    /// for a cell of another tenant.
    pub fn seal_value_ready(
        &self,
        ready: &ReadyKeys,
        cell: &Cell<'_>,
        plaintext: &[u8],
    ) -> Result<ValueEnvelope, RingError> {
        let dek = &ready.dek.kept;
        self.use_ready(&dek.handle(), ready.generation, || {
            dek.key.seal_value(cell, plaintext)
        })?
        .map_err(RingError::Seal)
    }

    /// The tag of `value` for `field` under the index key of `ready`, from memory as
    /// [`KeyRing::seal_value_ready`]. The key's id is [`ReadyKeys::index_key_id`].
    ///
    /// # Errors
    ///
    /// As [`KeyRing::seal_value_ready`], without [`RingError::Seal`].
    pub fn tag_ready(
        &self,
        ready: &ReadyKeys,
        field: TagField,
        value: &str,
    ) -> Result<String, RingError> {
        let ix = &ready.ix.kept;
        self.use_ready(&ix.handle(), ready.generation, || ix.key.tag(field, value))
    }

    /// The tag of `value` for `field` under the index key `ix`, from the ring or its row, as
    /// [`KeyRing::open_record`] has it.
    ///
    /// # Errors
    ///
    /// As [`KeyRing::open_record`], without [`RingError::Seal`].
    pub fn tag_under(&self, ix: &str, field: TagField, value: &str) -> Result<String, RingError> {
        self.tag_at(ix, field, value, self.generation())
    }

    fn tag_at(
        &self,
        ix: &str,
        field: TagField,
        value: &str,
        generation: u64,
    ) -> Result<String, RingError> {
        let mut last = RingError::Dropped;
        for _ in 0..ATTEMPTS {
            let held = self.index_for_open(ix, generation)?;
            let Some(key) = held.key() else {
                return Err(RingError::WrongPurpose(ix.to_owned()));
            };
            let handle = held.handle();
            self.before_use();
            let out = self.cache.with_current(&[&handle], || {
                (self.generation() == generation).then(|| key.tag(field, value))
            });
            match out {
                Some(Some(tag)) => return Ok(tag),
                Some(None) => return Err(RingError::Dropped),
                None => last = self.worth_another_attempt()?,
            }
        }
        Err(last)
    }

    /// The tag of `value` for `field` under each index key the tenant's chain vouches for:
    /// what a stored tag of `value` can be. With `fresh` the chain's list is read again;
    /// without, the ids kept in memory are used, which hold every index key this ring sealed
    /// values with and may miss one another process made since. A row whose key no chain
    /// record vouches for has no part in it.
    ///
    /// # Errors
    ///
    /// As [`KeyRing::open_record`], without [`RingError::Seal`], for any one of the keys: a
    /// key that cannot be used is never left out of the answer.
    pub fn lookup_tags(
        &self,
        field: TagField,
        value: &str,
        fresh: bool,
    ) -> Result<Vec<String>, RingError> {
        let generation = self.generation();
        let read = fresh || !self.state().vouched_read;
        let listed = if read {
            self.chain.index_keys(&self.tenant)?
        } else {
            Vec::new()
        };
        let ids = {
            let mut st = self.state();
            st.vouched_index.extend(listed);
            st.vouched_read |= read;
            st.vouched_index.clone()
        };
        ids.iter()
            .map(|ix| self.tag_at(ix, field, value, generation))
            .collect()
    }

    /// The caller wrote `records` (in a batch that committed): they are not handed out again.
    pub fn confirm_recorded(&self, records: &[KeyRecord]) {
        let mut st = self.state();
        for r in records {
            match r.event {
                KeyEvent::DekCreated => {
                    for held in [&st.active, &st.spare].into_iter().flatten() {
                        if held.record() == *r {
                            held.recorded.store(true, Ordering::SeqCst);
                        }
                    }
                }
                KeyEvent::IndexKeyCreated => {
                    // Also when the ring let the key go since: values may be stored under it.
                    st.vouched_index.insert(r.key_id.clone());
                    if let Some(ix) = &st.index {
                        if ix.record.as_ref() == Some(r) {
                            ix.recorded.store(true, Ordering::SeqCst);
                        }
                    }
                }
            }
        }
    }

    /// The DEK `id` to open with: this ring's own, or one read from its row. An open never
    /// lets go of the ring's own DEK: when it cannot be had, the open fails, or reads the key
    /// from its row when the cache dropped it with no failure; the next seal or run of the
    /// timer deals with the DEK itself.
    fn dek_for_open(&self, id: &str, generation: u64) -> Result<DekRef, RingError> {
        let own = {
            let st = self.state();
            let found = [&st.active, &st.spare]
                .into_iter()
                .flatten()
                .find(|h| h.kept.key.id() == id)
                .cloned();
            found
        };
        if let Some(h) = own {
            match self.refresh(&h.kept, generation) {
                Ok(()) => return Ok(DekRef::Own(h)),
                Err(RingError::Dropped) if self.generation() == generation => {}
                Err(e) => return Err(e),
            }
        }
        self.opened(KeyRowPurpose::Dek, id, generation)
            .map(DekRef::Read)
    }

    /// The index key `id` to open with: the one the ring seals with, or one read from its
    /// row.
    fn index_for_open(&self, id: &str, generation: u64) -> Result<IndexRef, RingError> {
        let own = self.state().index.clone().filter(|h| h.kept.key.id() == id);
        if let Some(h) = own {
            match self.refresh(&h.kept, generation) {
                Ok(()) => return Ok(IndexRef::Own(h)),
                Err(e @ RingError::Unavailable(_)) if !self.past_bound(&h.kept) => return Err(e),
                Err(e) => {
                    self.forget_index(&h);
                    if !matches!(e, RingError::Dropped) || self.generation() != generation {
                        return Err(e);
                    }
                }
            }
        }
        self.opened(KeyRowPurpose::Index, id, generation)
            .map(IndexRef::Read)
    }

    /// Open a record of this tenant: its DEK and index key from the ring or their rows,
    /// each checked against the chain's commitment.
    ///
    /// # Errors
    ///
    /// [`RingError::UnknownKey`], [`RingError::WrongPurpose`], [`RingError::NotCommitted`] or
    /// [`RingError::CommitmentMismatch`] for a key that cannot be trusted;
    /// [`RingError::Unavailable`] or [`RingError::Withdrawn`]; [`RingError::Seal`] when the
    /// envelope does not open or does not match its header.
    pub fn open_record(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, RingError> {
        let generation = self.generation();
        let header = envelope.header();
        let mut last = RingError::Dropped;
        for _ in 0..ATTEMPTS {
            let dek = self.dek_for_open(&header.dek, generation)?;
            let ix = self.index_for_open(&header.ix, generation)?;
            let Some(index) = ix.key() else {
                return Err(RingError::WrongPurpose(header.ix.clone()));
            };
            let handles = [dek.handle(), ix.handle()];
            self.before_use();
            let out = self.cache.with_current(&[&handles[0], &handles[1]], || {
                (self.generation() == generation).then(|| dek.open_record(index, envelope))
            });
            match out {
                Some(Some(r)) => return r.map_err(RingError::Seal),
                Some(None) => return Err(RingError::Dropped),
                None => {
                    // A key pushed out, forgotten or refused is asked for again by the next
                    // attempt's refresh, which judges the ring's own keys.
                    let e = self.not_current();
                    if !matches!(e, RingError::Dropped | RingError::Withdrawn(_)) {
                        return Err(e);
                    }
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// Open a value of `cell` sealed by this tenant.
    ///
    /// # Errors
    ///
    /// As [`KeyRing::open_record`].
    pub fn open_value(
        &self,
        cell: &Cell<'_>,
        envelope: &ValueEnvelope,
    ) -> Result<Zeroizing<Vec<u8>>, RingError> {
        let generation = self.generation();
        let mut last = RingError::Dropped;
        for _ in 0..ATTEMPTS {
            let dek = self.dek_for_open(envelope.dek(), generation)?;
            let handle = dek.handle();
            self.before_use();
            let out = self.cache.with_current(&[&handle], || {
                (self.generation() == generation).then(|| dek.open_value(cell, envelope))
            });
            match out {
                Some(Some(r)) => return r.map_err(RingError::Seal),
                Some(None) => return Err(RingError::Dropped),
                None => {
                    // A key pushed out, forgotten or refused is asked for again by the next
                    // attempt's refresh, which judges the ring's own keys.
                    let e = self.not_current();
                    if !matches!(e, RingError::Dropped | RingError::Withdrawn(_)) {
                        return Err(e);
                    }
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// Whether a spare is due: the active DEK made half its encryptions, or no DEK row of the
    /// tenant made by this node name (any process of it) is younger than half `dek_max_age`
    /// (a row dated more than [`CLOCK_SKEW`] ahead is not counted).
    fn spare_due(&self, rows: &[KeyRow], now: OffsetDateTime) -> bool {
        let half_used = self
            .state()
            .active
            .as_ref()
            .is_some_and(|a| a.kept.key.seals_used() >= self.config.max_seals_per_dek / 2);
        if half_used {
            return true;
        }
        let half_age = self.config.dek_max_age / 2;
        !rows.iter().any(|r| {
            r.purpose == KeyRowPurpose::Dek
                && r.node_name() == Some(self.node.name())
                && age(now, r.created_at) < half_age
                && r.created_at <= now + CLOCK_SKEW
        })
    }

    /// The timer's part for the keys the ring holds: ask the cache for the active DEK, the
    /// spare and the index key again, so an idle ring keeps them while the KEK answers, and
    /// let go of each one the KEK cannot give back (a sealing DEK's row retired); drop every
    /// opened key whose handle is no longer current; retire the spare and the index key at
    /// their ages. How many spare rows were retired at their age, and the first error.
    fn keep_or_drop(&self, generation: u64) -> (usize, Option<RingError>) {
        let mut first = None;
        let mut retired = 0;
        let now = self.clock.now();
        let (active, spare, index) = {
            let st = self.state();
            (st.active.clone(), st.spare.clone(), st.index.clone())
        };
        if let Some(a) = active {
            if !self.dek_usable(&a, &now) {
                self.retire_active(&a);
            } else if let Err(e) = self.refresh(&a.kept, generation) {
                match self.lost_dek(&a, e, generation) {
                    // The ring's own key was refused: nothing more to ask for in this run.
                    Err(e @ RingError::Withdrawn(_)) => return (retired, Some(e)),
                    Err(e) => {
                        first.get_or_insert(e);
                    }
                    Ok(()) => {}
                }
            }
        }
        if let Some(s) = spare {
            if now.since(&s.kept.made) >= self.config.dek_max_age {
                if self.forget_dek(&s) {
                    retired += 1;
                }
            } else if let Err(e) = self.refresh(&s.kept, generation) {
                if let Err(e) = self.lost_dek(&s, e, generation) {
                    first.get_or_insert(e);
                }
            }
        }
        if let Some(ix) = index {
            let wall = wall_of(&now);
            if age(wall, ix.kept.born) >= self.config.index_key_max_age {
                self.let_go_index(&ix, true);
            } else if let Err(e) = self.refresh(&ix.kept, generation) {
                let keep = matches!(e, RingError::Unavailable(_)) && !self.past_bound(&ix.kept);
                if !keep {
                    self.let_go_index(&ix, false);
                }
                if !matches!(e, RingError::Dropped) {
                    first.get_or_insert(e);
                }
            }
        }
        let opened: Vec<_> = self
            .state()
            .opened
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, k) in opened {
            if !self.cache.is_current(&k.handle()) {
                let mut st = self.state();
                if st.opened.get(&key).is_some_and(|o| Arc::ptr_eq(o, &k)) {
                    st.opened.remove(&key);
                }
            }
        }
        (retired, first)
    }

    /// The timer's work: ask the cache for the active DEK, the spare and the index key
    /// again, so an idle ring keeps them while the KEK answers, and let go of each one the
    /// KEK cannot give back (a sealing DEK's row retired); drop every opened key whose handle
    /// is no longer current; retire the spare and the index key at their ages, and any other
    /// spare row of the tenant at `dek_max_age`; and make a spare when none is held and one
    /// is due.
    ///
    /// # Errors
    ///
    /// The store's or the KEK's error; the spare is made on a later run.
    pub fn maintain(&self) -> Result<Maintenance, RingError> {
        let generation = self.generation();
        let (retired, failed) = self.keep_or_drop(generation);
        if let Some(e) = failed {
            return Err(e);
        }
        let mut out = Maintenance {
            retired,
            ..Maintenance::default()
        };
        let wall = wall_of(&self.clock.now());
        let rows = self.store.key_rows(&self.tenant)?;
        let held = self.spare_dek();
        for r in &rows {
            if r.state == KeyRowState::Spare
                && held.as_deref() != Some(r.id.as_str())
                && age(wall, r.created_at) >= self.config.dek_max_age
                && self.store.retire_spare_row(&self.tenant, &r.id, wall)?
            {
                out.retired += 1;
            }
        }
        if self.state().spare.is_none() && self.spare_due(&rows, wall) {
            let _making = lock(&self.making);
            if self.state().spare.is_none() {
                let made = self.make_dek(KeyRowState::Spare)?;
                if !self.install(generation, |st| st.spare = Some(made.clone())) {
                    self.retire(made.kept.key.id());
                    return Err(RingError::Dropped);
                }
                out.spare_made = true;
            }
        }
        Ok(out)
    }

    /// Test only: drop every key object, as a refusal of the ring's own key does, leaving
    /// the cache as it is.
    #[cfg(test)]
    pub(crate) fn drop_all_for_tests(&self) {
        self.drop_all();
    }

    /// Test only: hold the lock that a key is made under.
    #[cfg(test)]
    pub(crate) fn hold_making_for_tests(&self) -> MutexGuard<'_, ()> {
        lock(&self.making)
    }

    /// Test only: what the ring holds.
    #[cfg(test)]
    pub(crate) fn held_for_tests(&self) -> HeldView {
        let st = self.state();
        let mut opened: Vec<String> = st.opened.keys().map(|(_, id)| id.clone()).collect();
        opened.sort();
        HeldView {
            active: st.active.as_ref().map(|a| a.kept.key.id().to_owned()),
            spare: st.spare.as_ref().map(|a| a.kept.key.id().to_owned()),
            index: st.index.as_ref().map(|a| a.kept.key.id().to_owned()),
            opened,
        }
    }

    /// Test only: the active DEK's count of encryptions.
    #[cfg(test)]
    pub(crate) fn set_active_seals_used_for_tests(&self, n: u64) {
        if let Some(a) = &self.state().active {
            a.kept.key.set_seals_used_for_tests(n);
        }
    }

    /// Drop every key object the ring keeps (on a forget of the tenant); the rows of its
    /// sealing DEKs are retired.
    pub fn forget(&self) {
        // The cache first (its lock alone), so a use already holding a handle fails at its
        // check; then the ring's generation and objects (the state lock alone).
        self.cache.forget_tenant(self.tenant.as_str());
        self.drop_all();
    }

    /// The id of the DEK the ring seals with, if it holds one.
    pub fn active_dek(&self) -> Option<String> {
        self.state()
            .active
            .as_ref()
            .map(|a| a.kept.key.id().to_owned())
    }

    /// The id of the spare DEK the ring holds, if any.
    pub fn spare_dek(&self) -> Option<String> {
        self.state()
            .spare
            .as_ref()
            .map(|a| a.kept.key.id().to_owned())
    }
}
