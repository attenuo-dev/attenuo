//! The key ring of one tenant (ADR-0040 section 3, plan PR 4).
//!
//! # What it does
//!
//! - **A DEK made at the first seal, used until its limits.** A process makes its active DEK
//!   at its first seal, and a new one only at rotation or when it lets the old one go
//!   (below). The timer ([`KeyRing::maintain`]) also makes a spare DEK when one is due, so a
//!   process that runs the timer makes DEK rows even when it seals nothing: at most one per
//!   half `dek_max_age` per node name. A node that makes more than [`MANY_DEKS`] of them in an
//!   hour says so in the log. The DEK is made in this process
//!   ([`SealingDek::generate`]), wrapped under the tenant's KEK, its row committed to the
//!   store, and only then unwrapped again through the key cache, checked against its own
//!   commitment and used. So nothing is sealed under a DEK whose row is not committed, and
//!   the KEK is shown to give the key back before anything depends on it. When it does not,
//!   the new row is retired. After a failure of the KEK as a key is wrapped, comes back or
//!   is looked for among the index rows, none of these is tried again for [`MAKE_BACKOFF`]:
//!   seals that wait behind that one fail at once. When the KEK could not be used, and no row
//!   was written for the key, they are tried again as soon as the cache asks the KEK again
//!   (`KeyCache::pause_left`). One use tries; the others get the failure until the KEK answers.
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
//! - **A key that was wrapped again.** A rewrap (`rewrap.rs`) gives a row another wrapped key, on
//!   any node, and the KEK may refuse the one of before from then on. So before the ring asks for
//!   a key it holds, it reads the key's row again, and asks for what the row has now. When that
//!   is refused, or gives another key, the row alone is wrong: the ring says so in the log and
//!   asks for the wrapped key it has. It does the same when the store does not answer.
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
//!   confirmation each carry the same record: the writer (`chain_keys.rs`) appends a key's
//!   record once, by key id.
//! - **Reading.** To open, a key is read from its row, the row's commitment is compared with
//!   the commitment in the tenant's audit chain ([`ChainCommitments`]), the key is unwrapped
//!   through the cache and checked against the chain's commitment again
//!   ([`OpenOnlyDek::new`], [`IndexKey::new`]). The key object is kept for the next reads, so
//!   the commitment is checked once per key while the cache holds it. The row is not hashed
//!   into the chain, so the chain's commitment, not the row's, is what a key must match.
//! - **An open writes no row.** When the KEK refuses one of the ring's own keys in an open, also
//!   one that a seal made while the open ran, every key object goes at once, and the rows of the
//!   sealing DEKs are retired by the next seal, run of the timer or forget. When the ring's own
//!   sealing DEK cannot be used to open for another reason, the open fails or reads the key from
//!   its row, and the ring keeps the DEK.
//! - **A refusal of another key.** A key read from a row that the KEK refuses (its wrapped
//!   key changed, say) fails only that use, at its first read and at every later one. The
//!   cache lets go of that key alone ([`KeyCache::unwrap_row`]), and the ring asks the KEK for
//!   its own keys at once, also for those that are not due: with one of them given back and
//!   none refused nothing else goes, so a use of the keys that runs beside such a read does not
//!   fail for it. When one is refused, every key object goes, and so does every key of the
//!   tenant in the cache. When none can be judged, since the KEK cannot be used at that moment
//!   or the page may not ask, nothing is known: the own keys stay for as long as they would
//!   without the refusal, and each is asked for at its next use ([`KeyCache::mark_due`]). A ring
//!   with no key of its own, as after a start, asks for the newest keys of the store instead
//!   (`KeyRing::hold_to_store`): with one of them given back only this row is refused. When they
//!   cannot be asked it goes by the kind of the refusal: the tenant's cached keys go, unless the
//!   KEK only says that this wrapped key does not open.
//! - **What such a refusal means for the use.** What the ring's own keys say is also what the
//!   error says: the tenant's key was withdrawn ([`RingError::Withdrawn`]), or this row alone is
//!   refused ([`RingError::RowRefused`]). The search for an index key to seal with goes on to the
//!   next row, unless an own key was refused or the KEK could not be reached for it.
//! - **A row that was refused alone is remembered** for [`REFUSED_FOR`], at most
//!   [`MAX_REFUSED_ROWS`] of them: a use of it in that time gets the same error with no call to
//!   the KEK, so records under a damaged row that are read again and again do not empty the
//!   cache of the tenant's good keys each time. The refusal is remembered of the row's wrapped
//!   bytes, so a row that was repaired is asked for at once. A refusal that meant a withdrawal
//!   is not remembered: the keys work again as soon as the KEK gives them back.
//! - **A key that does not stay in the cache.** When the KEK gives a key back and the cache
//!   drops it before its use, the ring asks once more for its own key or a kept one (a key
//!   read from its row is asked for once), then fails that use with [`RingError::NotKept`]
//!   and keeps its own key: it is as good as before.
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
//! object is kept within the bound and dropped past it (above). The timer drops every opened
//! key whose handle is no longer current, with no call. The use itself runs inside
//! [`KeyCache::with_current`], so the keys cannot be withdrawn, reach their bound or be pushed
//! out between that check and the seal or open. The closure is one
//! seal or one open of one value: no I/O, and short, since every other use of the cache, for
//! every tenant, waits for it. A key-class refusal of one of the
//! ring's own keys drops every key object of the ring. The cache must hold the ring's own
//! three keys (the active DEK, the spare, the index key) and the two an open reads from rows
//! (its DEK and its index key): `max_opened_keys` is at most the cache's `max_cached_keys`
//! less [`RESERVED_KEYS`], and at least two. That minimum fits one open at a time: opens that
//! overlap at a small cache push each other's keys out, which costs more calls to the KEK
//! and can fail an open closed with an error a retry clears. A cache above the number of
//! opens that run at once times two, plus three, avoids it.
//!
//! The ring's own three are marked in the cache for as long as they are in its state
//! ([`KeyCache::own`]): what is opened to read pushes out the other keys of the tenant first, so
//! readers do not take from the ring what it seals with. The marks end with the ring's term
//! ([`KeyRing::end_term`]), and the cache keeps no more keys for them.
//!
//! # The key is held to the store before a key is made
//!
//! The KEK may be another one than the keys of the store were wrapped with: the wrong file put
//! in place, a key of the key service deleted and made again under its name. A key made under it
//! would split the store between two KEKs. So before a key is made, and before the ring looks
//! for keys to seal with after a time without any, the KEK has to give back a key of the store,
//! asked for now and not taken from the cache (`KeyRing::hold_to_store`): one of the ring's
//! own, which was made or read under this rule, or, when the ring holds none, one of the newest
//! index key and the newest DEK that the tenant's chain vouches for, held to its commitment.
//! It is asked once more after a new key was wrapped and before its row is committed, so a KEK
//! that was changed in between and stays so leaves no row. One that was there for the wrap alone
//! leaves a row that does not open: it is retired at once, and no record names it.
//!
//! A KEK that answers and opens neither of the two is [`RingError::WrongKey`]: nothing is made
//! or sealed until one that opens them is there. When it opens one of them it is the store's, and
//! the other row is refused alone: it may be damaged, or wrapped with a version that is disabled.
//! It is remembered and logged, and a new key is made in its place. A newest key with no row, or
//! one that does not match its commitment, is a store that was changed: nothing is made or sealed
//! until that is put right ([`RingError::is_changed_store`]), and a retry waits for
//! [`MAKE_BACKOFF`] as after a refusal of the KEK.
//!
//! # A forget stops what is under way
//!
//! [`KeyRing::forget`] (and a key-class refusal of the ring's own key) moves the ring to a
//! new generation and drops its key objects in one step. A forget then forgets the tenant in
//! the cache, which waits for a use already inside it, and does both once more, for the
//! operations that started in between. Every seal, open and run of the timer reads the
//! generation when it starts, and checks it before each call to the KEK, so it makes no call
//! once it sees the forget. A call that starts between that check and the forget, or that a
//! forget overtakes, leaves no key in the cache. The generation is checked again under the
//! state lock before the operation keeps a key under a new handle, installs a key it made,
//! took into use or read, or takes the spare. Every seal and open checks it again inside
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
//! DEK make one. The ring calls the KEK to wrap before the store's fenced insert, so it asks
//! first whether this node may write at all ([`RingParts::may_write`]): a node that does not
//! lead makes no call to make a key. A node that stops leading during the call has its insert
//! refused, as before.

use std::cell::{Cell as MutCell, OnceCell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use attenuo_audit::seal::{
    Cell, Commitment, IndexKey, KeyMaterial, OpenOnlyDek, RecordEnvelope, SealError, SealingDek,
    TagField, ValueEnvelope, MAX_SEALS_PER_DEK,
};
use attenuo_audit::{AuditError, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_kms::{
    Clock, ClockReading, KeyCache, KeyHandle, KeyPurpose, KeyWrapper, OwnKey, WrapContext,
    WrapError, WrapErrorKind, Wrapped, RETRY_PAUSE,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// How many times a seal or an open starts again after a key it held was dropped from the
/// cache with no failure (pushed out, or forgotten): once more, after the keys are asked for
/// again.
const ATTEMPTS: usize = 2;

pub use attenuo_encryption::section::RESERVED_KEYS;

/// How far ahead of this node's clock a key row may be dated and still be counted: a row
/// dated further ahead is not taken as an index key to seal with, nor as this node's recent
/// DEK.
pub const CLOCK_SKEW: Duration = Duration::from_secs(300);

/// The most index rows tried, newest first, when the ring looks for an index key to seal
/// with; past them it makes a new one. A store that holds many rows no chain record vouches
/// for costs at most this many reads.
pub const MAX_INDEX_CANDIDATES: usize = 8;

/// How long the ring neither makes a key nor looks for an index key among the rows after the
/// KEK did not give back a key it had just wrapped and whose row was committed (that row is
/// retired), refused to wrap one, or refused the ring's own keys in that search, or after the
/// newest keys of the store were not those the chain vouches for. A KEK that wraps but does not
/// unwrap so costs at most one row and two calls per this time, not one of each per seal.
/// Meanwhile the ring answers the failure that started it.
///
/// After a KEK that could not be used at all, and no row written, the time is what is left of the
/// cache's pause, a second at least, and [`RETRY_PAUSE`] after a wrap, for which the cache has none.
pub const MAKE_BACKOFF: Duration = Duration::from_secs(30);

/// The least time between two tries to make a key or to find an index key, however little of the
/// cache's pause is left ([`KeyCache::pause_left`]): each try reads the store first.
const LEAST_BACKOFF: Duration = Duration::from_secs(1);

/// How long the ring remembers that the KEK refused one row alone ([`RingError::RowRefused`]):
/// uses of it in that time get the same error with no call. A key that the KEK gives again
/// after a refusal works after this time at the latest.
pub const REFUSED_FOR: Duration = Duration::from_secs(60);

/// The most refused rows remembered, the longest remembered dropped first. A row past them is
/// asked for again at its next use.
pub const MAX_REFUSED_ROWS: usize = 256;

/// The fewest calls to the KEK a page may make ([`RingConfig::max_unwraps_per_request`]). The
/// first entry of a page can need this many: its data key and its index key, and, when the KEK
/// refuses the second, the ring's own three. With fewer, reading on from that entry would never
/// get past it.
pub const MIN_UNWRAPS_PER_PAGE: usize = crate::config::MAX_UNWRAPS_PER_REQUEST_RANGE.0;

/// How many DEKs of one tenant one node may make within an hour before it says so.
pub const MANY_DEKS: usize = 10;

/// The time in which [`MANY_DEKS`] are counted, and between two lines about it.
const MANY_WITHIN: Duration = Duration::from_secs(3600);

/// Whether a line about too many DEKs is due for the one just made, among `made` (when each was
/// made, and whether it is that one): the number made in the hour that ends with it. It is told
/// from the times alone, as if a line had been written at the first DEK with more than
/// [`MANY_DEKS`] in its hour, and after that at the first such one an hour later or more.
pub(super) fn warns_of_many(made: impl Iterator<Item = (OffsetDateTime, bool)>) -> Option<usize> {
    let mut made: Vec<_> = made.collect();
    // Of two made at one time the one just made is the later.
    made.sort_unstable();
    let (mut first, mut said) = (0, None);
    for (n, (at, just)) in made.iter().enumerate() {
        while age(*at, made[first].0) >= MANY_WITHIN {
            first += 1;
        }
        let count = n + 1 - first;
        let due = count > MANY_DEKS && said.is_none_or(|t| age(*at, t) >= MANY_WITHIN);
        if due {
            said = Some(*at);
        }
        if *just {
            return due.then_some(count);
        }
    }
    None
}

/// Asked before each call to the KEK for a new key: whether this node may write key rows now.
/// It answers from memory, without the store.
pub type MayWrite = Arc<dyn Fn() -> Result<(), AuditError> + Send + Sync>;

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
    /// The most calls to the KEK one answer that shows many records makes for the keys to open
    /// them ([`ReadPage`]). At least [`MIN_UNWRAPS_PER_PAGE`].
    pub max_unwraps_per_request: usize,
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
            max_unwraps_per_request: crate::config::DEFAULT_MAX_UNWRAPS_PER_REQUEST,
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
            max_unwraps_per_request: section.max_unwraps_per_request,
            ..Self::default()
        }
    }

    fn check(&self, cache_keys: usize) -> Result<(), RingError> {
        if self.dek_max_age.is_zero()
            || self.index_key_max_age.is_zero()
            || self.kms_timeout.is_zero()
            || self.max_opened_keys < 2
            || self.max_unwraps_per_request < MIN_UNWRAPS_PER_PAGE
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

    /// The id of the key of `purpose` that the chain of `tenant` says was made last, or `None`
    /// when it vouches for no such key.
    ///
    /// # Errors
    ///
    /// A store fault reading the chain.
    fn newest(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
    ) -> Result<Option<String>, AuditError>;

    /// The id of every index key the chain of `tenant` vouches for, in any order. A lookup by
    /// tag covers exactly these, so a key left out would hide the rows stored under it: a key
    /// whose record a prune took from the chain must still be listed while a row can hold a
    /// tag made under it.
    ///
    /// # Errors
    ///
    /// A store fault reading the chain.
    fn index_keys(&self, tenant: &TenantId) -> Result<Vec<String>, AuditError>;

    /// What the chain of `tenant` holds for every key of `purpose`, by id, in one read: each as
    /// [`committed`](Self::committed) has it, or why the chain does not vouch for it.
    ///
    /// # Errors
    ///
    /// A store fault reading the chain.
    fn all_committed(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
    ) -> Result<CommittedKeys, AuditError>;
}

/// The keys of one purpose in a chain, by id ([`ChainCommitments::all_committed`]).
pub type CommittedKeys = HashMap<String, Result<ChainKey, &'static str>>;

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

    /// What to append, in this order: every key record, then the envelope.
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
/// [`KeyRing::prepare_values`]. They hold no more than the ring does: a use fails once a
/// forget or a refusal dropped them, or they left the cache.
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
    /// The KEK refused the tenant's keys: one of the ring's own, and every key of the ring was
    /// dropped, or a key read from a row, while the KEK is gone or disabled or refused the
    /// ring's own keys last (410 `encryption_key_withdrawn`).
    #[error("the tenant's key was withdrawn ({0})")]
    Withdrawn(WrapErrorKind),
    /// The KEK refused the key `id`, read from its row, and that alone: it gives the ring's own
    /// keys back, or did not say that the KEK itself is gone. The row may be damaged, so only
    /// this use failed.
    #[error("the key service refuses key `{id}` ({kind}), and not the tenant's other keys")]
    RowRefused {
        /// The key's id.
        id: String,
        /// How it was refused.
        kind: WrapErrorKind,
    },
    /// The KEK answers and does not open the key of this id, the newest of its kind that the
    /// tenant's chain vouches for: it is another key than the one that wrapped the tenant's
    /// keys. Nothing is made or sealed until it is the right one again.
    #[error(
        "the key service has another key than the one that wrapped the tenant's keys: it does \
         not open the newest of them, `{0}`"
    )]
    WrongKey(String),
    /// The tenant's chain vouches for no key of this kind, although the tenant has keys: the
    /// store was changed.
    #[error("the tenant's audit chain vouches for no {0}, and its store was encrypted")]
    NoKeys(&'static str),
    /// The KEK gave a key back, but it left the cache again before its use, in every attempt
    /// the ring makes (one for a key read from its row, else two): other keys pushed it out,
    /// or the KEK refused another key of the tenant, which drops them all from the cache. The
    /// ring keeps its own key, and a retry works once no other key is refused at the same
    /// moment.
    #[error("a key left the cache before it could be used")]
    NotKept,
    /// The ring's keys were dropped ([`KeyRing::forget`], or a refusal of one of the ring's own
    /// keys) while the operation ran.
    #[error("the ring's keys were dropped while it ran")]
    Dropped,
    /// The key would have cost a page a call to the KEK that it may not make ([`ReadPage`]):
    /// nothing is known of the key.
    #[error("the key was not asked for: this read has made its calls to the key service")]
    NotAsked,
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

impl RingError {
    /// Whether a key could not be had because the store is not as its chain says: a key that has
    /// no record or no row, or that is not the one its record names. The key service has no part
    /// in it, and no wait ends it.
    pub fn is_changed_store(&self) -> bool {
        matches!(
            self,
            Self::NoKeys(_)
                | Self::UnknownKey(_)
                | Self::WrongPurpose(_)
                | Self::NotCommitted(_)
                | Self::CommitmentMismatch(_)
        )
    }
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
    /// Whether this node may write now: `Ok` always for a store with one node, the store's
    /// refusal ([`AuditError::LeaderFenced`]) on a node that does not lead. The refusal is what
    /// the operation that needed a new key fails with, and it holds back no later key.
    pub may_write: MayWrite,
    /// Whether the ring may make the tenant's first index key and DEK. Only the command that
    /// encrypts a store does: with `false`, a chain that vouches for none is
    /// [`RingError::NoKeys`].
    pub first_keys: bool,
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
    /// The wrapped key it was read from last; replaced once a rewrap gave the row another one
    /// ([`KeyRing::wrapped_again`]).
    wrapped: Mutex<Wrapped>,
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

/// What it takes to ask the KEK for a key, and to know it.
struct WrappedKey {
    ctx: WrapContext,
    wrapped: Wrapped,
    commitment: Commitment,
}

impl<K> Kept<K> {
    fn wrapped_key(&self) -> WrappedKey {
        WrappedKey {
            ctx: self.ctx.clone(),
            wrapped: self.wrapped(),
            commitment: self.commitment.clone(),
        }
    }

    fn wrapped(&self) -> Wrapped {
        lock(&self.wrapped).clone()
    }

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

/// What the metrics show of the keys a ring seals with ([`KeyRing::in_use`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InUse {
    /// The age of the data key, and the encryptions counted for it.
    pub(super) dek: Option<(Duration, u64)>,
    /// The age of the index key.
    pub(super) index: Option<Duration>,
    /// How many index keys the tenant's chain vouches for: a search by name looks for a tag under
    /// each. `None` until the chain was read.
    pub(super) index_keys: Option<usize>,
}

/// A key read back from its row, to open with.
enum OpenKey {
    Dek(Box<OpenOnlyDek>),
    Index(Box<IndexKey>),
}

/// A row the KEK refused alone, as [`State::refused`] keeps it by the key's id.
struct RefusedRow {
    /// What was refused: a row with other wrapped bytes since is another one.
    wrapped: Wrapped,
    kind: WrapErrorKind,
    at: ClockReading,
}

/// A key row that may be read: its wrapped key and what the chain says of it.
struct VouchedRow {
    wrapped: Wrapped,
    chain: ChainKey,
}

/// One of the ring's own keys, in its place in the ring's state. While it is there the cache
/// pushes out the keys that were opened to read before it ([`KeyCache::own`]).
struct Own<H> {
    held: Arc<H>,
    /// Gone at the end of the term the ring was made for ([`KeyRing::end_term`]).
    mark: Option<OwnKey>,
}

/// The key in the place `own`, if any.
fn held<H>(own: &Option<Own<H>>) -> Option<Arc<H>> {
    own.as_ref().map(|o| o.held.clone())
}

/// Whether `held` is the key in the place `own`.
fn is_held<H>(own: &Option<Own<H>>, held: &Arc<H>) -> bool {
    own.as_ref().is_some_and(|o| Arc::ptr_eq(&o.held, held))
}

#[derive(Default)]
struct State {
    /// The rows the KEK refused alone in the last [`REFUSED_FOR`], by key id. It holds no key.
    /// Only [`KeyRing::forget`] empties it: a withdrawal of the tenant's keys says nothing
    /// good of a refused row.
    refused: HashMap<String, RefusedRow>,
    active: Option<Own<HeldDek>>,
    spare: Option<Own<HeldDek>>,
    index: Option<Own<HeldIndex>>,
    opened: HashMap<(KeyRowPurpose, String), Arc<Kept<OpenKey>>>,
    uses: u64,
    /// The ids of the index keys known to be in the chain, for lookups by tag. Only added to:
    /// a key the chain vouches for stays vouched for. Not cleared by a drop of all the keys,
    /// since it holds none.
    vouched_index: BTreeSet<String>,
    /// Whether the chain's own list was read into `vouched_index`.
    vouched_read: bool,
    /// When making a key last failed, how, and for how long that holds back the next one.
    make_failed: Option<HeldBack>,
    /// The failure told to the uses that come behind the one that asks the KEK now
    /// ([`KeyRing::asks`]).
    asking: Option<MakeFailure>,
    /// Sealing DEKs the ring let go of whose rows are not retired yet
    /// ([`KeyRing::retire_deferred`]).
    retire_later: Vec<String>,
    /// Whether the KEK refused one of the ring's own keys and gave no key back since. Written
    /// only by a use of the generation it began in: an answer that a drop of all the keys
    /// overtook says nothing of the keys asked for after it.
    own_refused: bool,
    /// The generation in which the KEK was last held to the store, while no call to it failed
    /// since ([`KeyRing::hold_to_store`]).
    held_in: Option<u64>,
}

/// What the ring's own keys say of the tenant's key ([`KeyRing::judge_own_keys`]).
enum OwnKeys {
    /// The KEK refused one of them: the tenant's key is withdrawn.
    Refused(RingError),
    /// The KEK gave back every one that it was asked for, and it was asked for one at least.
    GivenBack,
    /// There was none to ask for, or one was not judged: the KEK cannot be reached, another key
    /// came back, or the ring let its keys go meanwhile.
    NotKnown {
        /// Why the asking ended, when there was one to ask for.
        error: Option<RingError>,
        /// Whether the KEK gave back another of them before that.
        given_back: bool,
    },
}

/// What a key-class refusal by the KEK does to the key objects the ring keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnRefusal {
    /// One of the ring's own keys, in a seal or a run of the timer: every key object goes and
    /// the rows of the sealing DEKs are retired.
    DropAll,
    /// One of the ring's own keys, in an open: every key object goes; the rows are retired by
    /// the next seal or run of the timer, since an open writes no row.
    LetGo,
    /// A key read from a row: only this use fails. The caller then asks for the ring's own
    /// keys ([`KeyRing::judge_own_keys`]).
    FailUse,
}

/// A failure that holds back the next key.
struct HeldBack {
    at: ClockReading,
    /// From `at` on, no key is made or looked for.
    lasts: Duration,
    failure: MakeFailure,
}

impl HeldBack {
    fn holds(&self, now: &ClockReading) -> bool {
        !self.left(now).is_zero()
    }

    fn left(&self, now: &ClockReading) -> Duration {
        self.lasts.saturating_sub(now.since(&self.at))
    }

    /// Whether the KEK could not be used, and no row was written for the key: after one was, the
    /// next key waits for [`MAKE_BACKOFF`] whatever the failure is.
    fn is_away(&self) -> bool {
        matches!(self.failure, MakeFailure::Unavailable(_)) && self.lasts < MAKE_BACKOFF
    }
}

/// The time in which the use that has the turn asks the KEK ([`KeyRing::asks`]).
struct Asking<'a>(&'a KeyRing);

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.0.answered();
    }
}

/// How making a key failed, to answer the same during the back-off.
#[derive(Debug, Clone)]
enum MakeFailure {
    Unavailable(WrapError),
    Withdrawn(WrapErrorKind),
    WrongKey(String),
    NoKeys(&'static str),
    UnknownKey(String),
    WrongPurpose(String),
    NotCommitted(String),
    Mismatch(String),
}

impl MakeFailure {
    /// The failures that hold back the next key: the KEK out of reach or refusing, or giving
    /// back another key, or being another one, and a store that was changed. Not a key dropped
    /// from the cache, nor a store fault.
    fn of(e: &RingError) -> Option<Self> {
        match e {
            RingError::Unavailable(w) => Some(Self::Unavailable(w.clone())),
            RingError::Withdrawn(k) => Some(Self::Withdrawn(*k)),
            RingError::WrongKey(id) => Some(Self::WrongKey(id.clone())),
            RingError::NoKeys(name) => Some(Self::NoKeys(name)),
            RingError::UnknownKey(id) => Some(Self::UnknownKey(id.clone())),
            RingError::WrongPurpose(id) => Some(Self::WrongPurpose(id.clone())),
            RingError::NotCommitted(id) => Some(Self::NotCommitted(id.clone())),
            RingError::CommitmentMismatch(id) => Some(Self::Mismatch(id.clone())),
            _ => None,
        }
    }

    fn error(&self) -> RingError {
        match self {
            Self::Unavailable(w) => RingError::Unavailable(w.clone()),
            Self::Withdrawn(k) => RingError::Withdrawn(*k),
            Self::WrongKey(id) => RingError::WrongKey(id.clone()),
            Self::NoKeys(name) => RingError::NoKeys(name),
            Self::UnknownKey(id) => RingError::UnknownKey(id.clone()),
            Self::WrongPurpose(id) => RingError::WrongPurpose(id.clone()),
            Self::NotCommitted(id) => RingError::NotCommitted(id.clone()),
            Self::Mismatch(id) => RingError::CommitmentMismatch(id.clone()),
        }
    }
}

/// What an open works within. A plain generation is that of a use with no page.
#[derive(Clone, Copy)]
struct Within<'p> {
    /// The ring's generation when the use began.
    generation: u64,
    /// The page the use is for.
    page: Option<&'p ReadPage>,
    /// The KEK is asked also for a key that is not due ([`KeyCache::confirm`]).
    confirm: bool,
}

impl From<u64> for Within<'_> {
    fn from(generation: u64) -> Self {
        Self {
            generation,
            page: None,
            confirm: false,
        }
    }
}

/// The opening of many records for one answer ([`KeyRing::open_record_on`]). It bounds what the
/// answer costs:
///
/// - It makes at most `max_unwraps_per_request` calls to the KEK, those that find out what a
///   refusal means among them. A key the ring or its cache holds costs none.
/// - It begins no call that could end after `until`: each call has its whole `kms_timeout`, so
///   that a page that runs out of time is never taken for a KEK that does not answer.
/// - After the KEK could not be used once it makes no other call. A key the cache holds is used
///   on within `max_unavailable_seconds`, as in any outage. An answer that is not valid is about
///   its one key, and does not end the page.
/// - What the chain says of its keys is read once, for all the keys of the page. The entries were
///   read before it, and a key's record is written before the first entry under the key.
///
/// A key that is left out for these bounds is [`RingError::NotAsked`].
pub struct ReadPage {
    /// `None`: no call at all.
    until: Option<Instant>,
    calls_left: MutCell<usize>,
    /// Why the KEK could not be used.
    down: RefCell<Option<WrapError>>,
    deks: OnceCell<CommittedKeys>,
    index_keys: OnceCell<CommittedKeys>,
}

impl ReadPage {
    /// Take one call of `timeout` at most from what the page may make.
    fn take_call(&self, timeout: Duration) -> Result<(), RingError> {
        if let Some(e) = &*self.down.borrow() {
            return Err(RingError::Unavailable(e.clone()));
        }
        let in_time = self.until.is_some_and(|t| Instant::now() + timeout <= t);
        let left = self.calls_left.get();
        if !in_time || left == 0 {
            return Err(RingError::NotAsked);
        }
        self.calls_left.set(left - 1);
        Ok(())
    }

    /// Note how a use of the cache failed.
    fn failed(&self, e: &WrapError) {
        if !e.class().withdraws_keys() && e.kind() != WrapErrorKind::BadResponse {
            self.down.borrow_mut().get_or_insert_with(|| e.clone());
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
    /// Run once between the check of the generation and the call to the cache for a key.
    pub(crate) before_unwrap: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once between the cache's answer for a key and the check of the generation.
    pub(crate) after_answer: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once in a refresh, between the cache's answer and the check of the handle.
    pub(crate) after_unwrap: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once as the spare is taken into use, after it was asked for again.
    pub(crate) before_activate: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once in an open whose row was refused, when the ring has no key of its own and is about
    /// to ask for the newest of the store.
    pub(crate) before_newest: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once before a seal waits for the lock that makes one key at a time.
    pub(crate) before_making: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once in a forget, after the ring's key objects were dropped and before the cache
    /// forgets the tenant.
    pub(crate) within_forget: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once in a forget, after the ring's key objects were dropped and the cache forgot
    /// the tenant for the first time.
    pub(crate) mid_forget: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once as a key is read or made, between the cache's answer and the build of the
    /// key object.
    pub(crate) before_build: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// An index key's id, with the tag under it or why the key cannot be used
/// ([`KeyRing::lookup_each`]).
pub type TagUnder = (String, Result<String, RingError>);

/// The key ring of one tenant. See the module docs.
pub struct KeyRing {
    pub(super) tenant: TenantId,
    pub(super) store: Arc<dyn KeyRowsIn>,
    pub(super) wrapper: Arc<dyn KeyWrapper>,
    pub(super) cache: Arc<KeyCache>,
    clock: Arc<dyn Clock>,
    pub(super) chain: Arc<dyn ChainCommitments>,
    node: NodeClaim,
    pub(super) may_write: MayWrite,
    first_keys: bool,
    pub(super) config: RingConfig,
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

pub(super) fn wall_of(r: &ClockReading) -> OffsetDateTime {
    OffsetDateTime::from(r.wall)
}

/// How old a row made at `born` is at `now`; a time ahead of `now` is age zero.
fn age(now: OffsetDateTime, born: OffsetDateTime) -> Duration {
    Duration::try_from(now - born).unwrap_or(Duration::ZERO)
}

/// Whether `bytes` are the key `id` of `purpose` that `commitment` names.
pub(super) fn same_key(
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

pub(super) fn kms_purpose(p: KeyRowPurpose) -> KeyPurpose {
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
            may_write: parts.may_write,
            first_keys: parts.first_keys,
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

    pub(super) fn deadline(&self) -> Instant {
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

    /// Run a test hook once.
    #[cfg(test)]
    fn run_hook(hook: &Mutex<Option<Box<dyn FnOnce() + Send>>>) {
        let hook = lock(hook).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Run the test hook between the check of the generation and the call to the cache.
    fn before_newest(&self) {
        #[cfg(test)]
        Self::run_hook(&self.hooks.before_newest);
    }

    fn before_unwrap(&self) {
        #[cfg(test)]
        Self::run_hook(&self.hooks.before_unwrap);
    }

    /// Run the test hook between the cache's answer and the check of the generation.
    fn after_answer(&self) {
        #[cfg(test)]
        Self::run_hook(&self.hooks.after_answer);
    }

    /// Run the test hook between the first drop of the keys and the cache forgetting the tenant.
    fn within_forget(&self) {
        #[cfg(test)]
        Self::run_hook(&self.hooks.within_forget);
    }

    /// Run the test hook after the first round of a forget.
    fn mid_forget(&self) {
        #[cfg(test)]
        Self::run_hook(&self.hooks.mid_forget);
    }

    /// Run the test hook between the cache's answer and the build of a key object.
    fn before_build(&self) {
        #[cfg(test)]
        Self::run_hook(&self.hooks.before_build);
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

    /// [`RingError::Dropped`] when a drop of all the keys happened since `generation`: an
    /// operation checks it before each call to the KEK, so a forget stops it from asking for
    /// a key again (which would leave the key in the cache).
    fn live(&self, generation: u64) -> Result<(), RingError> {
        if self.generation() == generation {
            Ok(())
        } else {
            Err(RingError::Dropped)
        }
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
            Some(held) if held.holds(&now) => Err(held.failure.error()),
            _ => Ok(()),
        }
    }

    /// The turn to make a key or to look for an index key: one use at a time. The others wait for
    /// it, except while it asks a KEK that could not be used just now ([`KeyRing::asks`]): they
    /// get that failure at once, since the call can take as long as one may.
    fn turn_to_make(&self) -> Result<MutexGuard<'_, ()>, RingError> {
        match self.making.try_lock() {
            Ok(turn) => Ok(turn),
            Err(TryLockError::Poisoned(turn)) => Ok(turn.into_inner()),
            Err(TryLockError::WouldBlock) => {
                let asking = self.state().asking.clone();
                match asking {
                    Some(failure) => Err(failure.error()),
                    None => Ok(lock(&self.making)),
                }
            }
        }
    }

    /// Note that the use that has the turn asks the KEK now. When the KEK could not be used just
    /// before, the others are told so until it gives a key back or wraps one
    /// ([`KeyRing::answered`]), or the use ends. An
    /// older failure, from which on a first try would have ended by now, says nothing of the KEK.
    fn asks(&self) -> Asking<'_> {
        let now = self.clock.now();
        let mut st = self.state();
        st.asking = st.make_failed.as_ref().and_then(|held| {
            let recent = now.since(&held.at) < held.lasts + self.config.kms_timeout;
            (recent && held.is_away()).then(|| held.failure.clone())
        });
        Asking(self)
    }

    /// The KEK gave a key back that the ring asked it for past the cache, or wrapped one.
    fn answered(&self) {
        self.state().asking = None;
    }

    /// The KEK gave a key that seals: the last failure is over, unless it holds back the next key
    /// for another reason than a KEK that could not be used.
    fn makes_again(&self) {
        let now = self.clock.now();
        let mut st = self.state();
        let held = st.make_failed.as_ref();
        if held.is_some_and(|held| held.is_away() || !held.holds(&now)) {
            st.make_failed = None;
        }
    }

    /// Hold back the next key after `e`, when `e` is a failure of the KEK or a store that was
    /// changed ([`MakeFailure::of`]) as a key was made or an index key was looked for, before a
    /// row was written; `e` is given back. A KEK that could not be used is asked again when the
    /// cache asks it again, so the two waits do not add up. For a wrap the cache has no pause:
    /// it comes after an unwrap that ended one, or on a store without keys. What is left for a row
    /// that is broken counts all the same, which can make this wait shorter.
    fn hold_back(&self, e: RingError) -> RingError {
        let left = self.cache.pause_left(self.tenant.as_str());
        self.hold_back_for(left.unwrap_or(RETRY_PAUSE).max(LEAST_BACKOFF), e)
    }

    /// Hold back the next key after `e` for the time `away` when the KEK could not be used, and
    /// for [`MAKE_BACKOFF`] after another failure. A failure that holds back for longer stays.
    fn hold_back_for(&self, away: Duration, e: RingError) -> RingError {
        if let Some(failure) = MakeFailure::of(&e) {
            let lasts = match failure {
                MakeFailure::Unavailable(_) => away,
                _ => MAKE_BACKOFF,
            };
            let at = self.clock.now();
            {
                let mut st = self.state();
                let left = st.make_failed.as_ref().map(|held| held.left(&at));
                if left.is_none_or(|left| left <= lasts) {
                    st.make_failed = Some(HeldBack { at, lasts, failure });
                }
            }
            let tenant = self.tenant.as_str();
            if e.is_changed_store() {
                // The server says so once, at the change (`outage.rs`).
                tracing::debug!(
                    tenant,
                    error = %e,
                    "the newest keys cannot be used; no key is made for the back-off"
                );
            } else {
                tracing::warn!(
                    tenant,
                    error = %e,
                    "the key service could not give a key; no key is made for the back-off"
                );
            }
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

    pub(super) fn context(&self, id: &str, purpose: KeyPurpose) -> Result<WrapContext, RingError> {
        WrapContext::new(self.tenant.as_str(), id, purpose)
            .map_err(|_| RingError::Invalid("key id"))
    }

    /// Move the ring to a new generation and drop every key object it keeps, in one hold of
    /// the state lock. The rows of its sealing DEKs are noted for
    /// [`KeyRing::retire_deferred`]. `refused_in` is the generation of a use of one of the
    /// ring's own keys that the KEK refused.
    fn let_go_all(&self, refused_in: Option<u64>) {
        let mut st = self.state();
        if refused_in == Some(self.generation()) {
            st.own_refused = true;
        }
        self.generation.fetch_add(1, Ordering::SeqCst);
        st.index = None;
        st.opened.clear();
        let sealing = [st.active.take(), st.spare.take()];
        for own in sealing.into_iter().flatten() {
            st.retire_later.push(own.held.kept.key.id().to_owned());
        }
    }

    /// Drop every key object the ring keeps; the rows of its sealing DEKs are retired.
    fn drop_all(&self, refused_in: Option<u64>) {
        self.let_go_all(refused_in);
        self.retire_deferred();
    }

    /// The error for a key error of the cache or the KEK in a use that began in `generation`; a
    /// key-class refusal does what `refused` says.
    fn wrap_error(&self, e: WrapError, generation: u64, refused: OnRefusal) -> RingError {
        // Whatever failed, the next key is held to the store again first.
        self.state().held_in = None;
        if !e.class().withdraws_keys() {
            return RingError::Unavailable(e);
        }
        match refused {
            OnRefusal::DropAll => self.drop_all(Some(generation)),
            OnRefusal::LetGo => self.let_go_all(Some(generation)),
            OnRefusal::FailUse => {}
        }
        RingError::Withdrawn(e.kind())
    }

    /// The error of a use of key `id`, read from its row (its wrapped key `wrapped`), that
    /// failed with `e`. When the KEK refused it, the ring's own keys are asked for
    /// ([`KeyRing::judge_own_keys`]), and they say what the refusal means
    /// ([`KeyRing::of_this_row_alone`]): the tenant's key was withdrawn, or the KEK refuses this
    /// row alone, which is remembered.
    fn read_refused(
        &self,
        id: &str,
        wrapped: &Wrapped,
        e: RingError,
        within: Within<'_>,
    ) -> RingError {
        let RingError::Withdrawn(kind) = e else {
            return e;
        };
        let judged = match self.judge_own_keys(within, OnRefusal::LetGo) {
            // One of the ring's own keys was not judged, since the KEK cannot be used now or the
            // page may not ask for it: nothing is known of the tenant's key, and the next use of
            // each of the ring's own keys asks.
            OwnKeys::NotKnown {
                error: Some(e @ (RingError::Unavailable(_) | RingError::NotAsked)),
                given_back: false,
            } => return e,
            judged => judged,
        };
        let judged = match judged {
            // With no key of its own to ask for, as after a start, the ring asks for the newest of
            // the store: the KEK may be another one, and then this row is as good as the others.
            OwnKeys::NotKnown {
                error: None,
                given_back: false,
            } if !self.state().own_refused => {
                self.before_newest();
                match self.hold_to_store(within, false, OnRefusal::LetGo) {
                    Ok(()) => OwnKeys::GivenBack,
                    Err(e @ (RingError::Withdrawn(_) | RingError::WrongKey(_))) => {
                        self.drop_stale_opened();
                        return e;
                    }
                    // They cannot be asked, and the KEK said itself that it is gone or disabled.
                    Err(
                        RingError::Unavailable(_)
                        | RingError::NotAsked
                        | RingError::NoKeys(_)
                        | RingError::UnknownKey(_)
                        | RingError::WrongPurpose(_)
                        | RingError::NotCommitted(_)
                        | RingError::CommitmentMismatch(_),
                    ) if kind != WrapErrorKind::UnwrapRefused => judged,
                    // The newest keys of the store say nothing of the KEK, so this refusal is of
                    // its row as far as anyone knows, and nothing is remembered.
                    Err(e) if e.is_changed_store() => {
                        return RingError::RowRefused {
                            id: id.to_owned(),
                            kind,
                        }
                    }
                    Err(e) => return e,
                }
            }
            judged => judged,
        };
        if !self.alone_or_withdrawn(kind, &judged) {
            return match judged {
                OwnKeys::Refused(e) => e,
                _ => RingError::Withdrawn(kind),
            };
        }
        self.remember_refused(id, wrapped, kind, within.generation);
        RingError::RowRefused {
            id: id.to_owned(),
            kind,
        }
    }

    /// Hold the KEK to the store in the operation of `generation`, before a key is made (the
    /// module docs). With `again` it is asked now in any case; without, not when it gave a key
    /// of the store back in this generation and no call failed since.
    ///
    /// # Errors
    ///
    /// [`RingError::Withdrawn`] when it refuses one of the ring's own keys, which drops them all as
    /// `refused` says;
    /// as [`KeyRing::hold_newest`] when there is none.
    fn hold_to_store<'p>(
        &self,
        within: impl Into<Within<'p>>,
        again: bool,
        refused: OnRefusal,
    ) -> Result<(), RingError> {
        let within = within.into();
        let generation = within.generation;
        let (index, dek) = {
            let st = self.state();
            if !again && st.held_in == Some(generation) {
                return Ok(());
            }
            let dek = held(&st.active).or_else(|| held(&st.spare));
            (held(&st.index), dek)
        };
        match (index, dek) {
            (Some(ix), _) => self.own_gives_back(&ix.kept, within, refused)?,
            (None, Some(dek)) => self.own_gives_back(&dek.kept, within, refused)?,
            (None, None) => return self.hold_newest(within),
        }
        self.install(generation, |st| st.held_in = Some(generation));
        Ok(())
    }

    /// Have the KEK unwrap the newest index key and the newest DEK that the tenant's chain
    /// vouches for, and hold each it gives back to its commitment. The cache is not asked, nor
    /// what the ring remembers of refused rows. One of the two is enough to know the store's KEK
    /// by: when the other is refused, that is of its row alone (it may be damaged, or wrapped with
    /// a version that is disabled), which is remembered, and a new key is made in its place.
    ///
    /// # Errors
    ///
    /// [`RingError::WrongKey`]; [`RingError::Withdrawn`] when the KEK is gone or disabled;
    /// [`RingError::Unavailable`]; [`RingError::NotAsked`]; [`RingError::NoKeys`],
    /// [`RingError::UnknownKey`] or [`RingError::CommitmentMismatch`] for a store that was
    /// changed.
    fn hold_newest(&self, within: Within<'_>) -> Result<(), RingError> {
        let generation = within.generation;
        let mut given_back = false;
        let mut refused = Vec::new();
        for (purpose, name) in [
            (KeyRowPurpose::Index, "index key"),
            (KeyRowPurpose::Dek, "data key"),
        ] {
            let Some(id) = self.chain.newest(&self.tenant, purpose)? else {
                if self.first_keys {
                    continue;
                }
                return Err(RingError::NoKeys(name));
            };
            let (row, chain) = self.row_and_record(purpose, &id, within.page)?;
            let newest = WrappedKey {
                ctx: self.context(&id, kms_purpose(purpose))?,
                wrapped: Wrapped::new(row.kek_version, row.wrapped),
                commitment: chain.commitment,
            };
            match self.gives_back(&newest, within, OnRefusal::FailUse) {
                Ok(()) => given_back = true,
                Err(RingError::Withdrawn(kind)) => {
                    refused.push((id, newest.wrapped, row.kek_ref, kind));
                }
                // The first one says that the KEK is the store's. The page has no call left for
                // the second, which is asked for before a key is made.
                Err(RingError::NotAsked) if given_back => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        if !given_back && !refused.is_empty() {
            return Err(self.none_given_back(refused, generation));
        }
        for (id, wrapped, kek_ref, kind) in refused {
            if self.refused_before(&id, &wrapped).is_none() {
                tracing::error!(
                    tenant = self.tenant.as_str(),
                    key_ref = self.wrapper.key_ref(),
                    key_id = %id,
                    wrapped_with = %kek_ref,
                    kind = kind.as_str(),
                    "the key of [encryption] opens this store's keys but this one: its row in \
                     encryption_keys may be damaged, or the version of the key it was wrapped with \
                     is disabled. A new key is made in its place, and what was sealed under this \
                     one cannot be read until its row is put right"
                );
            }
            self.remember_refused(&id, &wrapped, kind, generation);
        }
        self.install(generation, |st| {
            st.held_in = Some(generation);
            st.own_refused = false;
        });
        Ok(())
    }

    /// The error of [`KeyRing::hold_newest`] when the KEK gave back none of the keys `refused`
    /// (id, wrapped key, KEK of the row, kind). The tenant's keys are refused, not one row: until a
    /// key comes back, that is what the refusal of any row means, and what was remembered of one
    /// says nothing.
    fn none_given_back(
        &self,
        refused: Vec<(String, Wrapped, String, WrapErrorKind)>,
        generation: u64,
    ) -> RingError {
        self.install(generation, |st| {
            st.own_refused = true;
            st.refused.clear();
        });
        // A KEK that is gone or disabled says so for each of its keys, but for a row that is
        // damaged as well.
        let gone = |(.., kind): &&(_, _, _, WrapErrorKind)| *kind != WrapErrorKind::UnwrapRefused;
        if let Some((.., kind)) = refused.iter().find(gone) {
            self.cache.withdraw(self.tenant.as_str(), *kind);
            return RingError::Withdrawn(*kind);
        }
        self.cache
            .withdraw(self.tenant.as_str(), WrapErrorKind::UnwrapRefused);
        let (id, _, kek_ref, _) = refused.into_iter().next().expect("one at least");
        tracing::error!(
            tenant = self.tenant.as_str(),
            key_ref = self.wrapper.key_ref(),
            key_id = %id,
            wrapped_with = %kek_ref,
            "the key of [encryption] is another one than the one that wrapped this store's \
             keys: nothing is sealed until the right key is there again"
        );
        RingError::WrongKey(id)
    }

    /// [`KeyRing::gives_back`] of one of the ring's own keys, by its row when a rewrap gave it
    /// another wrapped key.
    fn own_gives_back<K>(
        &self,
        kept: &Kept<K>,
        within: Within<'_>,
        refused: OnRefusal,
    ) -> Result<(), RingError> {
        let now = Within {
            confirm: true,
            ..within
        };
        match self.wrapped_again(kept, now) {
            Some(_) => Ok(()),
            None => self.gives_back(&kept.wrapped_key(), within, refused),
        }
    }

    /// Whether the KEK, asked now whatever the cache holds, gives `key` back as its commitment
    /// says.
    fn gives_back(
        &self,
        key: &WrappedKey,
        within: Within<'_>,
        refused: OnRefusal,
    ) -> Result<(), RingError> {
        self.live(within.generation)?;
        if let Some(page) = within.page {
            page.take_call(self.config.kms_timeout)?;
        }
        let asked = self
            .cache
            .unwrap_anew(&*self.wrapper, &key.wrapped, &key.ctx, self.deadline());
        if let (Err(e), true) = (&asked, refused != OnRefusal::FailUse) {
            if e.class().withdraws_keys() {
                self.cache.withdraw(self.tenant.as_str(), e.kind());
            }
        }
        let given = self.given(asked, within, refused)?;
        self.answered();
        let (id, tenant) = (key.ctx.key_id(), self.tenant.as_str());
        if same_key(
            tenant,
            id,
            key.ctx.purpose(),
            given.expose(),
            &key.commitment,
        ) {
            Ok(())
        } else {
            Err(RingError::CommitmentMismatch(id.to_owned()))
        }
    }

    /// Whether a refusal of `kind` of a key read from its row is of that row alone, as the
    /// ring's own keys say: with one of them refused too, now or the last time, the tenant's
    /// key was withdrawn; with them given back, the KEK refuses this row alone. With none to ask
    /// for, or when they do not say, the refusal says it itself: whether the KEK is gone, or the
    /// wrapped key does not open.
    fn of_this_row_alone(&self, kind: WrapErrorKind, judged: &OwnKeys) -> bool {
        match judged {
            OwnKeys::Refused(_) => false,
            OwnKeys::GivenBack => true,
            // Given back in this generation, a key clears `own_refused`: it is set here only by a
            // refusal of another own key that came after.
            OwnKeys::NotKnown {
                given_back: true, ..
            } => !self.state().own_refused,
            OwnKeys::NotKnown { .. } => {
                kind == WrapErrorKind::UnwrapRefused && !self.state().own_refused
            }
        }
    }

    /// [`KeyRing::of_this_row_alone`], and what follows when it is not: the tenant's cached keys
    /// go. When one of the ring's own keys was refused they are gone already.
    fn alone_or_withdrawn(&self, kind: WrapErrorKind, judged: &OwnKeys) -> bool {
        let alone = self.of_this_row_alone(kind, judged);
        if !alone && matches!(judged, OwnKeys::NotKnown { .. }) {
            self.cache.withdraw(self.tenant.as_str(), kind);
            self.drop_stale_opened();
        }
        alone
    }

    /// Remember that the KEK refused `wrapped`, the row of key `id`, alone.
    fn remember_refused(&self, id: &str, wrapped: &Wrapped, kind: WrapErrorKind, generation: u64) {
        let at = self.clock.now();
        self.install(generation, |st| {
            st.refused.retain(|_, r| at.since(&r.at) < REFUSED_FOR);
            st.refused.remove(id);
            while st.refused.len() >= MAX_REFUSED_ROWS {
                let oldest = st
                    .refused
                    .iter()
                    .min_by_key(|(_, r)| r.at.boot)
                    .map(|(id, _)| id.clone())
                    .expect("not empty");
                st.refused.remove(&oldest);
            }
            let row = RefusedRow {
                wrapped: wrapped.clone(),
                kind,
                at,
            };
            st.refused.insert(id.to_owned(), row);
        });
    }

    /// The refusal of `wrapped`, the row of key `id`, when the KEK refused it alone in the last
    /// [`REFUSED_FOR`]. What the ring learned of its own keys since still counts: with one of
    /// them refused, the tenant's key was withdrawn.
    fn refused_before(&self, id: &str, wrapped: &Wrapped) -> Option<RingError> {
        let now = self.clock.now();
        let (kind, own_refused) = {
            let st = self.state();
            let r = st.refused.get(id)?;
            let kind =
                (r.wrapped == *wrapped && now.since(&r.at) < REFUSED_FOR).then_some(r.kind)?;
            (kind, st.own_refused)
        };
        Some(if own_refused {
            RingError::Withdrawn(kind)
        } else {
            RingError::RowRefused {
                id: id.to_owned(),
                kind,
            }
        })
    }

    /// Ask the cache for a key (a hit, or a call to the KEK) unless every key was dropped
    /// since `generation`. When that happens during the call, the operation ends too. A call
    /// that started after the forget left its key in the cache; the tenant is then forgotten
    /// there once more. A call that was already under way left nothing (the cache sees to it).
    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        within: Within<'_>,
        refused: OnRefusal,
    ) -> Result<KeyHandle, RingError> {
        let generation = within.generation;
        self.live(generation)?;
        if let Some(page) = within.page {
            let wrapper = &*self.wrapper;
            if within.confirm || !self.cache.answers_without_a_call(wrapper, wrapped, ctx) {
                match page.take_call(self.config.kms_timeout) {
                    Ok(()) => {}
                    // The KEK could not be used a moment ago. That call would fail as the last
                    // one did, and leave a key the cache holds in use within its bound.
                    Err(RingError::Unavailable(e)) if !within.confirm => {
                        let held = self.cache.held_through(e, wrapper, wrapped, ctx);
                        return self.given(held, within, refused);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        self.before_unwrap();
        let (cache, wrapper, deadline) = (&self.cache, &*self.wrapper, self.deadline());
        let asked = if within.confirm {
            cache.confirm(wrapper, wrapped, ctx, deadline)
        } else if refused == OnRefusal::FailUse {
            cache.unwrap_row(wrapper, wrapped, ctx, deadline)
        } else {
            cache.unwrap(wrapper, wrapped, ctx, deadline)
        };
        self.after_answer();
        self.given(asked, within, refused)
    }

    /// The answer of the cache or the KEK in the use `within`, when the ring's keys were not
    /// dropped meanwhile.
    fn given(
        &self,
        asked: Result<KeyHandle, WrapError>,
        within: Within<'_>,
        refused: OnRefusal,
    ) -> Result<KeyHandle, RingError> {
        let generation = within.generation;
        let handle = asked.map_err(|e| {
            if let Some(page) = within.page {
                page.failed(&e);
            }
            self.wrap_error(e, generation, refused)
        })?;
        // A refusal of an own key emptied the cache, so this key was given back after it.
        if !self.install(generation, |st| st.own_refused = false) {
            if self.cache.is_current(&handle) {
                self.cache.forget_tenant(self.tenant.as_str());
            }
            return Err(RingError::Dropped);
        }
        Ok(handle)
    }

    /// Retire the rows of the sealing DEKs [`KeyRing::let_go_all`] let go of. Each seal and
    /// each run of the timer starts with it, since an open writes no row itself.
    /// A row the store cannot retire is noted again ([`KeyRing::retire`]).
    fn retire_deferred(&self) {
        let ids = std::mem::take(&mut self.state().retire_later);
        for id in ids {
            self.retire(&id);
        }
    }

    /// Drop every opened key whose handle is no longer current, with no call to the KEK.
    fn drop_stale_opened(&self) {
        let opened: Vec<_> = self
            .state()
            .opened
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, k) in opened {
            if !self.cache.is_current(&k.handle()) {
                self.forget_opened(&key, &k);
            }
        }
    }

    fn forget_opened(&self, key: &(KeyRowPurpose, String), k: &Arc<Kept<OpenKey>>) {
        let mut st = self.state();
        if st.opened.get(key).is_some_and(|o| Arc::ptr_eq(o, k)) {
            st.opened.remove(key);
        }
    }

    /// Whether the ring keeps its own key `kept` after a refresh of it failed with `e`: the KEK
    /// out of reach within the cache's bound, or a key the KEK gave back that did not stay in
    /// the cache. After a refusal of the key itself nothing is left to let go of: it dropped
    /// every key.
    fn keeps<K>(&self, kept: &Kept<K>, e: &RingError) -> bool {
        match e {
            RingError::Unavailable(_) => !self.past_bound(kept),
            // A use that may not ask for the key learned nothing of it.
            RingError::NotKept | RingError::Withdrawn(_) | RingError::NotAsked => true,
            _ => false,
        }
    }

    /// After the KEK refused a key that is not one of the ring's own (read from a row, or
    /// kept opened): the KEK is asked for the ring's own keys, also for those that are not due.
    /// None of them stays in memory past a real withdrawal, but one being made at that moment,
    /// which the next use or run of the timer judges. An own key the KEK gives back is kept (only
    /// the other key was refused). The first one it refuses lets every key object go, as `refused`
    /// says. Any other failure ends the asking; when no own key was given back before it, each is
    /// asked for again at its next use.
    fn judge_own_keys<'p>(&self, within: impl Into<Within<'p>>, refused: OnRefusal) -> OwnKeys {
        let within = Within {
            confirm: true,
            ..within.into()
        };
        let (active, spare, index) = {
            let st = self.state();
            (held(&st.active), held(&st.spare), held(&st.index))
        };
        let own: [&dyn Fn() -> Option<Result<(), RingError>>; 3] = [
            &|| Some(self.refresh(&active.as_ref()?.kept, within, refused)),
            &|| Some(self.refresh(&spare.as_ref()?.kept, within, refused)),
            &|| Some(self.refresh(&index.as_ref()?.kept, within, refused)),
        ];
        let mut given_back = false;
        for ask in own {
            match ask() {
                None => {}
                Some(Ok(())) => given_back = true,
                Some(Err(e @ RingError::Withdrawn(_))) => return OwnKeys::Refused(e),
                Some(Err(e)) => {
                    // They stay, for as long as they would without this refusal, but each next
                    // use asks the KEK whether it was withdrawn.
                    if !given_back && matches!(e, RingError::Unavailable(_) | RingError::NotAsked) {
                        let handles =
                            [&active, &spare].map(|k| k.as_ref().map(|k| k.kept.handle()));
                        let index = index.as_ref().map(|k| k.kept.handle());
                        for handle in handles.into_iter().chain([index]).flatten() {
                            self.cache.mark_due(&handle);
                        }
                    }
                    return OwnKeys::NotKnown {
                        error: Some(e),
                        given_back,
                    };
                }
            }
        }
        if given_back {
            OwnKeys::GivenBack
        } else {
            OwnKeys::NotKnown {
                error: None,
                given_back,
            }
        }
    }

    /// The error for a key the cache gave out and that is no longer in it, from the tenant's
    /// failing state. A refusal seen there is of another key (or of this one, which its next
    /// refresh finds), so it is not taken for one of this key.
    fn not_current(&self) -> RingError {
        match self.cache.failing(self.tenant.as_str()) {
            Some(kind) if !kind.class().withdraws_keys() => RingError::Unavailable(WrapError::new(
                kind,
                "the key service could not be used and the key passed its bound",
            )),
            _ => RingError::NotKept,
        }
    }

    /// Ask the cache for a kept key again (a call to the KEK once `cache_seconds` have
    /// passed) and check that the kept handle is still current. When it is not, because the
    /// cache dropped the key at its bound with no call or pushed it out, and the call just
    /// made gave the key back under a new handle, the key is checked against its commitment
    /// and kept under the new handle: an idle key is not lost. A key the cache drops between
    /// its answer and that check is asked for once more. The new handle is kept only if no
    /// drop of all the keys happened since `generation`, and no call to the KEK is made after
    /// one. A key-class refusal does what `refused` says.
    ///
    /// # Errors
    ///
    /// As the cache's unwrap: [`RingError::Unavailable`] means the KEK cannot be reached and
    /// the cache no longer holds the key. [`RingError::CommitmentMismatch`] when the KEK gave
    /// back another key; [`RingError::Dropped`] after a drop of all the keys;
    /// [`KeyRing::not_current`] when the new handle is not current either.
    fn refresh<'p, K>(
        &self,
        kept: &Kept<K>,
        within: impl Into<Within<'p>>,
        refused: OnRefusal,
    ) -> Result<(), RingError> {
        let within = within.into();
        let generation = within.generation;
        let tenant = self.tenant.as_str();
        let id = kept.ctx.key_id();
        let purpose = kept.ctx.purpose();
        let mut tries = 0;
        loop {
            tries += 1;
            // The cache decides in one step whether the KEK has to be asked: the row is read before
            // that, never after it.
            let (cache, wrapper) = (&self.cache, &*self.wrapper);
            let answer = match within.confirm {
                true => None,
                false => cache.answer_without_a_call(wrapper, &kept.wrapped(), &kept.ctx),
            };
            let fresh = match answer {
                Some(answer) => {
                    self.live(generation)?;
                    self.given(answer, within, refused)?
                }
                None => match self.wrapped_again(kept, within) {
                    Some(fresh) => fresh,
                    None => self.unwrap(&kept.wrapped(), &kept.ctx, within, refused)?,
                },
            };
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
                    RingError::NotKept if tries < ATTEMPTS => {}
                    e => return Err(e),
                },
            }
        }
    }

    /// The key of `kept` out of its row, when a rewrap gave the row another wrapped key since it
    /// was read (ADR-0040, the amendment on the run of a rewrap). For a caller about to ask the KEK
    /// for the key: it may refuse the wrapped key of before by now, since its version may be
    /// disabled once every row has a newer one, and that would be taken for a withdrawal.
    ///
    /// `None` when there is nothing to learn from the row: it says the same as before, has an older
    /// version than the wrapped key of before, cannot be read, or does not give the same key now,
    /// which is said in the log. The ring then goes by the wrapped key it has: a row that was
    /// damaged withdraws nothing. When the KEK refuses that one it is a withdrawal, also when the
    /// row could not be read or the KEK's answer about the new wrapped key was not valid: a
    /// withdrawal is never put off for a fault beside it.
    fn wrapped_again<K>(&self, kept: &Kept<K>, within: Within<'_>) -> Option<KeyHandle> {
        let (cache, wrapper) = (&self.cache, &*self.wrapper);
        let before = kept.wrapped();
        let id = kept.ctx.key_id();
        let row = match self.store.key_row(&self.tenant, id) {
            Ok(row) => row?,
            Err(e) => {
                tracing::debug!(key_id = id, error = %e, "the row of a kept key could not be read");
                return None;
            }
        };
        let now = Wrapped::new(row.kek_version, row.wrapped);
        let older = now.kek_version() < before.kek_version();
        if now == before || older || self.live(within.generation).is_err() {
            return None;
        }
        if let Some(page) = within.page {
            page.take_call(self.config.kms_timeout).ok()?;
        }
        // A refusal is of this wrapped key alone, whatever the use does with one of its own.
        let asked = match within.confirm {
            true => cache.unwrap_anew(wrapper, &now, &kept.ctx, self.deadline()),
            false => cache.unwrap_row(wrapper, &now, &kept.ctx, self.deadline()),
        };
        let given = self.given(asked, within, OnRefusal::FailUse);
        let (tenant, purpose) = (self.tenant.as_str(), kept.ctx.purpose());
        let failed = match given {
            Ok(key) if same_key(tenant, id, purpose, key.expose(), &kept.commitment) => {
                *lock(&kept.wrapped) = now;
                return Some(key);
            }
            Ok(_) => RingError::CommitmentMismatch(id.to_owned()),
            Err(e) => e,
        };
        if matches!(
            failed,
            RingError::CommitmentMismatch(_) | RingError::Withdrawn(_)
        ) {
            tracing::warn!(
                tenant,
                key_id = id,
                error = %failed,
                "the wrapped key in the row of a key in use was replaced, and the new one does not \
                 give the key: the row in encryption_keys may be damaged. The wrapped key of \
                 before is asked for"
            );
        }
        None
    }

    /// Wrap `material` for `ctx`. A key-class refusal also drops the tenant's keys from the
    /// cache, which a wrap does not reach otherwise. A good wrap shows that the key service
    /// answers again, so the cache need not wait out its pause: the new key is asked for back
    /// at once.
    fn wrap(
        &self,
        material: &KeyMaterial,
        ctx: &WrapContext,
        generation: u64,
    ) -> Result<Wrapped, RingError> {
        self.wrapper
            .wrap(material.expose(), ctx, self.deadline())
            .inspect(|_| {
                self.cache.service_answered(self.tenant.as_str());
                self.answered();
            })
            .map_err(|e| {
                if e.class().withdraws_keys() {
                    self.cache.forget_tenant(self.tenant.as_str());
                }
                self.wrap_error(e, generation, OnRefusal::DropAll)
            })
    }

    /// Wrap a new key, on a node that may write its row; a KEK out of reach, refusing attenuo's
    /// credential or refusing the tenant's key holds back the next key, so that seals queued
    /// behind this one answer at once instead of each calling the KEK in turn.
    fn wrap_new(
        &self,
        material: &KeyMaterial,
        ctx: &WrapContext,
        generation: u64,
    ) -> Result<Wrapped, RingError> {
        self.live(generation)?;
        (self.may_write)()?;
        let wrapped = self
            .wrap(material, ctx, generation)
            .map_err(|e| self.hold_back(e))?;
        // The KEK that wrapped it is the store's: it may have been changed before the wrap.
        self.held(generation, true)?;
        Ok(wrapped)
    }

    /// [`KeyRing::hold_to_store`]; a failure of the KEK holds back the next key.
    fn held(&self, generation: u64, again: bool) -> Result<(), RingError> {
        self.hold_to_store(generation, again, OnRefusal::DropAll)
            .map_err(|e| self.hold_back(e))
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
    /// with `build`, inside [`KeyCache::with_key`]. `refused` is [`OnRefusal::DropAll`] for a
    /// key this ring just made. A refusal of a key read from a row fails only this use
    /// ([`OnRefusal::FailUse`]): the row may be damaged, and the caller asks for the ring's
    /// own keys ([`KeyRing::judge_own_keys`]).
    fn unwrap_and_build<K>(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        within: Within<'_>,
        refused: OnRefusal,
        build: impl FnOnce(KeyMaterial) -> Result<K, SealError>,
    ) -> Result<(K, KeyHandle), RingError> {
        let handle = self.unwrap(wrapped, ctx, within, refused)?;
        self.before_build();
        // The KEK gave this key back: when the cache lets it go before the build, that is no
        // failure of this key, whatever the tenant's failing state says (another key may have
        // been refused meanwhile), so it holds back nothing.
        let built = self
            .cache
            .with_key(&handle, |bytes| {
                build(KeyMaterial::from_bytes(Zeroizing::new(*bytes)))
            })
            .ok_or(RingError::NotKept)?;
        match built {
            Ok(k) => Ok((k, handle)),
            Err(SealError::CommitmentMismatch) => {
                Err(RingError::CommitmentMismatch(ctx.key_id().to_owned()))
            }
            Err(e) => Err(RingError::Seal(e)),
        }
    }

    /// After the wrap of a new key: commit its row and unwrap the key again through the
    /// cache with `build`, twice at most. When the key does not come back, its row is retired,
    /// since nothing will use it, and a failure of the KEK holds back the next key for
    /// [`MAKE_BACKOFF`].
    fn commit_and_check<K>(
        &self,
        row: &KeyRow,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        generation: u64,
        build: impl Fn(KeyMaterial) -> Result<K, SealError>,
    ) -> Result<(K, KeyHandle), RingError> {
        self.insert(row)?;
        let within = Within::from(generation);
        let back = || self.unwrap_and_build(wrapped, ctx, within, OnRefusal::DropAll, &build);
        let mut made = back();
        if matches!(made, Err(RingError::NotKept)) {
            // Asked for once more, as a refresh does.
            made = back();
        }
        let failed = match made {
            Ok(made) => {
                self.makes_again();
                return Ok(made);
            }
            Err(e) => e,
        };
        tracing::warn!(
            tenant = self.tenant.as_str(),
            key_id = %row.id,
            error = %failed,
            "a new key could not be had back from the key service; its row is retired"
        );
        self.retire(&row.id);
        // Each try writes a row, so the next one waits the whole time whatever the failure is.
        Err(self.hold_back_for(MAKE_BACKOFF, failed))
    }

    /// Make a DEK: generate it, wrap it, commit its row with `state`, and unwrap it again
    /// through the cache, which must give back the key of the commitment. Nothing seals
    /// under it before its row is committed.
    fn make_dek(&self, state: KeyRowState, generation: u64) -> Result<Arc<HeldDek>, RingError> {
        self.backing_off()?;
        let _asking = self.asks();
        (self.may_write)()?;
        self.held(generation, false)?;
        let id = new_id("dek");
        let tenant = self.tenant.as_str();
        let (dek, material) = SealingDek::generate(tenant, &id).map_err(RingError::Seal)?;
        let ctx = self.context(&id, KeyPurpose::Dek)?;
        let wrapped = self.wrap_new(&material, &ctx, generation)?;
        drop(material);
        let commitment = dek.commitment();
        let now = self.clock.now();
        let born = wall_of(&now);
        let row = self.new_row(&id, KeyRowPurpose::Dek, &wrapped, &commitment, state, born);
        let checked = self.commit_and_check(&row, &wrapped, &ctx, generation, |m| {
            OpenOnlyDek::new(tenant, &id, m, &commitment).map(|_| ())
        });
        self.warn_of_many(&id);
        let ((), handle) = checked?;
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
                wrapped: Mutex::new(wrapped),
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

    /// Say so when this node made more than [`MANY_DEKS`] DEKs of the tenant in the hour before
    /// the one it just made, `id`: a server that starts again and again, or limits far too low.
    /// The rows are counted, by the node's name, so a restart does not begin again. At most one
    /// line an hour ([`warns_of_many`]).
    fn warn_of_many(&self, id: &str) {
        let rows = match self.store.key_rows(&self.tenant) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::debug!(error = %e, "the data keys of this node could not be counted");
                return;
            }
        };
        let name = self.node.name();
        let ours = |r: &&KeyRow| r.purpose == KeyRowPurpose::Dek && r.node_name() == Some(name);
        let made = rows.iter().filter(ours);
        if let Some(n) = warns_of_many(made.map(|r| (r.created_at, r.id == id))) {
            tracing::warn!(
                tenant = self.tenant.as_str(),
                node = name,
                made = n,
                "this node made {n} data keys of one tenant within an hour. Each start that seals \
                 makes one: look for a server that starts again and again, or raise \
                 max_seals_per_dek and dek_max_age_seconds of [encryption]. This is said at most \
                 once an hour"
            );
        }
    }

    /// Make an index key, as [`KeyRing::make_dek`] makes a DEK. The search that found none has
    /// noted that the KEK is asked.
    fn make_index(&self, generation: u64) -> Result<Arc<HeldIndex>, RingError> {
        self.backing_off()?;
        (self.may_write)()?;
        self.held(generation, false)?;
        let id = new_id("ix");
        let tenant = self.tenant.as_str();
        let (ix, material) = IndexKey::generate(tenant, &id).map_err(RingError::Seal)?;
        let ctx = self.context(&id, KeyPurpose::Index)?;
        let wrapped = self.wrap_new(&material, &ctx, generation)?;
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
        let ((), handle) = self.commit_and_check(&row, &wrapped, &ctx, generation, |m| {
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
                wrapped: Mutex::new(wrapped),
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

    /// [`ChainCommitments::committed`] from what `page` read of the chain, at its first use.
    fn committed_on(
        &self,
        page: &ReadPage,
        purpose: KeyRowPurpose,
        id: &str,
    ) -> Result<Option<ChainKey>, RingError> {
        let read = match purpose {
            KeyRowPurpose::Dek => &page.deks,
            KeyRowPurpose::Index => &page.index_keys,
        };
        let keys = match read.get() {
            Some(keys) => keys,
            None => {
                let all = self.chain.all_committed(&self.tenant, purpose)?;
                read.get_or_init(|| all)
            }
        };
        match keys.get(id) {
            None => Ok(None),
            Some(Ok(key)) => Ok(Some(key.clone())),
            Some(Err(_)) => Err(RingError::CommitmentMismatch(id.to_owned())),
        }
    }

    /// The row of key `id` of `purpose`, when the tenant's chain vouches for its commitment and
    /// the KEK did not just refuse it ([`KeyRing::refused_before`]). No call to the KEK.
    fn vouched_row(
        &self,
        purpose: KeyRowPurpose,
        id: &str,
        page: Option<&ReadPage>,
    ) -> Result<VouchedRow, RingError> {
        let (row, chain) = self.row_and_record(purpose, id, page)?;
        let wrapped = Wrapped::new(row.kek_version, row.wrapped);
        match self.refused_before(id, &wrapped) {
            Some(refused) => Err(refused),
            None => Ok(VouchedRow { wrapped, chain }),
        }
    }

    /// The row of key `id` of `purpose` and what the tenant's chain says of the key, when it
    /// vouches for the row's commitment.
    fn row_and_record(
        &self,
        purpose: KeyRowPurpose,
        id: &str,
        page: Option<&ReadPage>,
    ) -> Result<(KeyRow, ChainKey), RingError> {
        let row = self
            .store
            .key_row(&self.tenant, id)?
            .ok_or_else(|| RingError::UnknownKey(id.to_owned()))?;
        if row.purpose != purpose {
            return Err(RingError::WrongPurpose(id.to_owned()));
        }
        let chain = match page {
            None => self.chain.committed(&self.tenant, purpose, id)?,
            Some(page) => self.committed_on(page, purpose, id)?,
        }
        .ok_or_else(|| RingError::NotCommitted(id.to_owned()))?;
        // The row's own commitment finds a changed row before any call to the KEK; the
        // key itself is checked against the chain's when it is read.
        let in_row = Commitment::parse(&row.commitment)
            .map_err(|_| RingError::CommitmentMismatch(id.to_owned()))?;
        if in_row != chain.commitment {
            return Err(RingError::CommitmentMismatch(id.to_owned()));
        }
        Ok((row, chain))
    }

    /// Read key `id` of `purpose` from `row`, checked against the chain's commitment; its
    /// birth is the chain's ([`ChainKey::made_at`]).
    fn read_key(
        &self,
        purpose: KeyRowPurpose,
        id: &str,
        row: VouchedRow,
        within: Within<'_>,
    ) -> Result<Kept<OpenKey>, RingError> {
        let VouchedRow {
            wrapped,
            chain:
                ChainKey {
                    commitment: committed,
                    made_at,
                },
        } = row;
        let ctx = self.context(id, kms_purpose(purpose))?;
        let tenant = self.tenant.as_str();
        let build = |m| match purpose {
            KeyRowPurpose::Dek => {
                OpenOnlyDek::new(tenant, id, m, &committed).map(|d| OpenKey::Dek(Box::new(d)))
            }
            KeyRowPurpose::Index => {
                IndexKey::new(tenant, id, m, &committed).map(|k| OpenKey::Index(Box::new(k)))
            }
        };
        let (key, handle) =
            self.unwrap_and_build(&wrapped, &ctx, within, OnRefusal::FailUse, build)?;
        let now = self.clock.now();
        let good = self.cache.answered_at(&handle).unwrap_or(now);
        Ok(Kept {
            key,
            handle: Mutex::new(handle),
            ctx,
            wrapped: Mutex::new(wrapped),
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
        within: Within<'_>,
    ) -> Result<Arc<Kept<OpenKey>>, RingError> {
        let key = (purpose, id.to_owned());
        let kept = self.state().opened.get(&key).cloned();
        if let Some(k) = kept {
            match self.refresh(&k, within, OnRefusal::FailUse) {
                Ok(()) => {
                    let mut st = self.state();
                    st.uses += 1;
                    k.used.store(st.uses, Ordering::Relaxed);
                    return Ok(k);
                }
                // The page may not ask: nothing is known of the key, so it stays.
                Err(e @ RingError::NotAsked) => return Err(e),
                Err(e) => {
                    self.forget_opened(&key, &k);
                    if !matches!(e, RingError::NotKept) {
                        return Err(self.read_refused(id, &k.wrapped(), e, within));
                    }
                }
            }
        }
        let row = self.vouched_row(purpose, id, within.page)?;
        let wrapped = row.wrapped.clone();
        let k = match self.read_key(purpose, id, row, within) {
            Ok(k) => Arc::new(k),
            Err(e) => return Err(self.read_refused(id, &wrapped, e, within)),
        };
        let max = self.config.max_opened_keys;
        let installed = self.install(within.generation, |st| {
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

    /// Retire the row of key `id`; whether it changed. A failure is logged, and the row is
    /// noted for the next seal, run of the timer or forget ([`KeyRing::retire_deferred`]).
    /// So is the row on a node that may not write now, which does not try: it leads again, or
    /// never retires it.
    fn retire(&self, id: &str) -> bool {
        if (self.may_write)().is_err() {
            self.state().retire_later.push(id.to_owned());
            return false;
        }
        let at = wall_of(&self.clock.now());
        match self.store.retire_key_row(&self.tenant, id, at) {
            Ok(changed) => changed,
            Err(e) => {
                tracing::warn!(
                    tenant = self.tenant.as_str(),
                    key_id = id,
                    error = %e,
                    "a key row could not be retired; it stays in its state until a later try"
                );
                self.state().retire_later.push(id.to_owned());
                false
            }
        }
    }

    /// After a refresh of the sealing DEK `held` failed with `e` (in a seal or a run of the
    /// timer, never an open): let go of the key, its row retired, unless the ring keeps it
    /// ([`KeyRing::keeps`]). The error of the operation.
    fn lost_dek(&self, held: &Arc<HeldDek>, e: RingError, generation: u64) -> RingError {
        if self.keeps(&held.kept, &e) {
            return e;
        }
        if self.generation() != generation {
            // Every key was dropped since the operation started.
            return RingError::Dropped;
        }
        self.forget_dek(held);
        e
    }

    /// The DEK to seal with: the active one while usable and current; else the spare, made
    /// active for this node; else a new one.
    fn sealing_dek(&self, generation: u64) -> Result<Arc<HeldDek>, RingError> {
        let active = held(&self.state().active);
        if let Some(a) = active {
            if self.dek_usable(&a, &self.clock.now()) {
                match self.refresh(&a.kept, generation, OnRefusal::DropAll) {
                    Ok(()) => return Ok(a),
                    Err(e) => return Err(self.lost_dek(&a, e, generation)),
                }
            } else {
                self.retire_active(&a);
            }
        }
        self.before_making();
        let _making = self.turn_to_make()?;
        let active = held(&self.state().active);
        if let Some(a) = active {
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
        let made = self.make_dek(KeyRowState::Active, generation)?;
        let own = self.own(&made, &made.kept);
        if self.install(generation, |st| st.active = Some(own)) {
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
        own: Own<HeldDek>,
        generation: u64,
    ) -> Result<Option<Arc<HeldDek>>, RingError> {
        let s = own.held.clone();
        let id = s.kept.key.id().to_owned();
        if !self.dek_usable(&s, &self.clock.now()) {
            self.retire(&id);
            return Ok(None);
        }
        // A rewrap may have wrapped it again while it waited. Its record names the version of the
        // row, also when the cache needs no answer of the KEK for the key.
        let _ = self.wrapped_again(&s.kept, generation.into());
        if let Err(e) = self.refresh(&s.kept, generation, OnRefusal::DropAll) {
            if self.keeps(&s.kept, &e) {
                // Put back, unless every key was dropped meanwhile (as its own refusal does).
                if !self.install(generation, |st| {
                    st.spare.get_or_insert(own);
                }) {
                    self.retire(&id);
                }
                return Err(e);
            }
            self.retire(&id);
            return Err(e);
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
                    st.spare.get_or_insert(own);
                }) {
                    self.retire(&id);
                }
                Err(e.into())
            }
            Ok(true) => {
                let at = wall_of(&self.clock.now());
                if self.install(generation, |st| {
                    let mut record = lock(&s.record);
                    record.made_at = at;
                    record.kek_version = s.kept.wrapped().kek_version();
                    drop(record);
                    st.active = Some(own);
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
            if is_held(&st.active, held) {
                st.active = None;
                was = true;
            }
            if is_held(&st.spare, held) {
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
            if is_held(&st.active, held) {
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
        let ix = held(&self.state().index);
        if let Some(ix) = ix {
            if young(ix.kept.born) {
                match self.refresh(&ix.kept, generation, OnRefusal::DropAll) {
                    Ok(()) => return Ok(ix),
                    Err(e) => {
                        // Past the bound, another key, or a drop of all the keys: the object
                        // goes. Its row is read again when the KEK answers.
                        if !self.keeps(&ix.kept, &e) {
                            self.let_go_index(&ix, false);
                        }
                        return Err(e);
                    }
                }
            } else {
                self.let_go_index(&ix, true);
            }
        }
        self.before_making();
        let _making = self.turn_to_make()?;
        let ix = held(&self.state().index);
        if let Some(ix) = ix {
            if young(ix.kept.born) {
                return Ok(ix);
            }
        }
        // The back-off covers the search too: each row tried is a call to the KEK.
        self.backing_off()?;
        let _asking = self.asks();
        self.held(generation, false)?;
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
            // The wrapped key the KEK is asked for, unless it refused it just before.
            let mut asked = None;
            let read = self
                .vouched_row(KeyRowPurpose::Index, &row.id, None)
                .and_then(|r| {
                    asked = Some(r.wrapped.clone());
                    self.read_key(KeyRowPurpose::Index, &row.id, r, generation.into())
                });
            match read {
                Ok(kept) if young(kept.born) => {
                    if let OpenKey::Index(key) = kept.key {
                        self.makes_again();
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
                        let own = self.own(&held, &held.kept);
                        return if self.install(generation, |st| {
                            st.vouched_index.insert(row.id.clone());
                            st.index = Some(own);
                        }) {
                            Ok(held)
                        } else {
                            Err(RingError::Dropped)
                        };
                    }
                }
                Ok(_) => {}
                // The KEK out of reach ends the search and holds back the next search or key
                // (seals queued behind this one answer at once); a store fault, a key that did
                // not stay in the cache or a drop of all the keys ends it; a row whose key does
                // not match is skipped. A row whose key is refused is skipped once the ring's
                // own keys are given back (only that row was refused), or did not stay in the
                // cache; a refusal of those, or a KEK that cannot be reached for them, ends the
                // search.
                Err(e @ RingError::Unavailable(_)) => return Err(self.hold_back(e)),
                Err(e @ (RingError::Store(_) | RingError::NotKept | RingError::Dropped)) => {
                    return Err(e)
                }
                Err(e) => {
                    if let RingError::Withdrawn(kind) = e {
                        // Before the refusal is given a meaning, which can empty the cache of the
                        // tenant's keys: the KEK that cannot be asked says nothing of them.
                        let judged = match self.judge_own_keys(generation, OnRefusal::DropAll) {
                            OwnKeys::Refused(e)
                            | OwnKeys::NotKnown {
                                error: Some(e @ RingError::Unavailable(_)),
                                ..
                            } => return Err(self.hold_back(e)),
                            judged => judged,
                        };
                        let alone = self.alone_or_withdrawn(kind, &judged);
                        if let (true, Some(wrapped)) = (alone, &asked) {
                            self.remember_refused(&row.id, wrapped, kind, generation);
                        }
                    }
                    tracing::warn!(
                        tenant = self.tenant.as_str(),
                        key_id = %row.id,
                        error = %e,
                        "an index key row cannot be used; the next one is tried"
                    );
                }
            }
        }
        let made = self.make_index(generation)?;
        let own = self.own(&made, &made.kept);
        if self.install(generation, |st| st.index = Some(own)) {
            Ok(made)
        } else {
            self.retire(made.kept.key.id());
            Err(RingError::Dropped)
        }
    }

    fn forget_index(&self, held: &Arc<HeldIndex>) {
        let mut st = self.state();
        if is_held(&st.index, held) {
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
    /// records that must be in the chain before the envelope ([`SealedRecord::batch`] has
    /// their order), until [`KeyRing::confirm_recorded`] says they are written.
    ///
    /// # Errors
    ///
    /// [`RingError::Unavailable`] or [`RingError::Withdrawn`] when the KEK cannot give a
    /// key; [`RingError::Store`] when a new key's row cannot be committed (nothing is sealed
    /// then); [`RingError::NotKept`] when a key does not stay in the cache;
    /// [`RingError::Dropped`] when the ring's keys were dropped while it ran;
    /// [`RingError::Seal`] for a record of another tenant ([`SealError::WrongTenant`]).
    pub fn seal_record(&self, record: &DecisionRecord) -> Result<SealedRecord, RingError> {
        self.retire_deferred();
        let generation = self.generation();
        let mut last = RingError::NotKept;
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
                    if !matches!(e, RingError::NotKept) {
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
        self.retire_deferred();
        let generation = self.generation();
        let mut last = RingError::NotKept;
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
                    if !matches!(e, RingError::NotKept) {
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
    /// As [`KeyRing::seal_record`]; [`RingError::Seal`] only when a key cannot be made.
    pub fn prepare_values(&self) -> Result<(ReadyKeys, Vec<KeyRecord>), RingError> {
        self.retire_deferred();
        let generation = self.generation();
        let mut last = RingError::NotKept;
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
            e @ RingError::NotKept => Ok(e),
            e => Err(e),
        }
    }

    /// Run `f` while the keys under `handles`, held by an operation that started at
    /// `generation`, are current: in memory only.
    fn use_ready<R>(
        &self,
        handles: &[&KeyHandle],
        generation: u64,
        f: impl FnOnce() -> R,
    ) -> Result<R, RingError> {
        self.cache
            .with_current(handles, || (self.generation() == generation).then(f))
            .ok_or_else(|| match self.live(generation) {
                Ok(()) => self.not_current(),
                Err(dropped) => dropped,
            })?
            .ok_or(RingError::Dropped)
    }

    /// Seal `record` under the DEK and the index key of `ready`, from memory as
    /// [`KeyRing::seal_value_ready`].
    ///
    /// # Errors
    ///
    /// As [`KeyRing::seal_value_ready`]; [`SealError::WrongTenant`] for a record of another
    /// tenant.
    pub fn seal_record_ready(
        &self,
        ready: &ReadyKeys,
        record: &DecisionRecord,
    ) -> Result<RecordEnvelope, RingError> {
        let (dek, ix) = (&ready.dek.kept, &ready.ix.kept);
        self.use_ready(&[&dek.handle(), &ix.handle()], ready.generation, || {
            dek.key.seal_record(&ix.key, record)
        })?
        .map_err(RingError::Seal)
    }

    /// Open a record sealed under the DEK and the index key of `ready`, from memory as
    /// [`KeyRing::seal_value_ready`].
    ///
    /// # Errors
    ///
    /// As [`KeyRing::seal_value_ready`]; [`RingError::NotKept`] for a record under other keys,
    /// which [`KeyRing::open_record`] may open; [`RingError::Seal`] for one that does not open.
    pub fn open_record_ready(
        &self,
        ready: &ReadyKeys,
        envelope: &RecordEnvelope,
    ) -> Result<DecisionRecord, RingError> {
        let header = envelope.header();
        if header.dek != ready.dek_id() || header.ix != ready.index_key_id() {
            return Err(RingError::NotKept);
        }
        let (dek, ix) = (&ready.dek.kept, &ready.ix.kept);
        self.use_ready(&[&dek.handle(), &ix.handle()], ready.generation, || {
            dek.key.open_record(&ix.key, envelope)
        })?
        .map_err(RingError::Seal)
    }

    /// Seal `plaintext` for `cell` under the DEK of `ready`, from memory: no call to the KEK
    /// or the store, and no wait for a key being made. For use under a store's lock or
    /// inside a transaction.
    ///
    /// # Errors
    ///
    /// [`RingError::Dropped`], [`RingError::NotKept`] or [`RingError::Unavailable`] when the
    /// keys got ready may no longer be used (whether the KEK refuses them is for the next
    /// [`KeyRing::prepare_values`] to find), and [`SealError::UseLimitReached`] when the
    /// DEK makes no more encryptions: get the keys ready again. [`SealError::WrongTenant`]
    /// for a cell of another tenant.
    pub fn seal_value_ready(
        &self,
        ready: &ReadyKeys,
        cell: &Cell<'_>,
        plaintext: &[u8],
    ) -> Result<ValueEnvelope, RingError> {
        let dek = &ready.dek.kept;
        self.use_ready(&[&dek.handle()], ready.generation, || {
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
        self.use_ready(&[&ix.handle()], ready.generation, || {
            ix.key.tag(field, value)
        })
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
        let mut last = RingError::NotKept;
        for _ in 0..ATTEMPTS {
            let held = self.index_for_open(ix, generation.into())?;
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
        self.vouched(fresh)?
            .iter()
            .map(|ix| self.tag_at(ix, field, value, generation))
            .collect()
    }

    /// [`KeyRing::lookup_tags`] with `fresh`, key by key: each index key the tenant's chain
    /// vouches for, with the tag of `value` under it or why that key cannot be used. A key that
    /// cannot be used does not stand in the way of the others: each is a use of its own, also
    /// when the refusal of one let go of all the ring's keys.
    ///
    /// # Errors
    ///
    /// The chain cannot be read: it is then not known which keys there are.
    pub fn lookup_each(&self, field: TagField, value: &str) -> Result<Vec<TagUnder>, RingError> {
        let ids = self.vouched(true)?;
        Ok(ids
            .into_iter()
            .map(|ix| {
                let tag = self.tag_at(&ix, field, value, self.generation());
                (ix, tag)
            })
            .collect())
    }

    /// The index keys the tenant's chain vouches for, as [`KeyRing::lookup_tags`] says.
    fn vouched(&self, fresh: bool) -> Result<BTreeSet<String>, RingError> {
        let read = fresh || !self.state().vouched_read;
        let listed = if read {
            self.chain.index_keys(&self.tenant)?
        } else {
            Vec::new()
        };
        let mut st = self.state();
        st.vouched_index.extend(listed);
        st.vouched_read |= read;
        Ok(st.vouched_index.clone())
    }

    /// Learn from the chain which index keys there are, once in the life of the ring, for
    /// [`KeyRing::in_use`]. It asks for no key.
    ///
    /// # Errors
    ///
    /// The chain cannot be read.
    pub(super) fn count_index_keys(&self) -> Result<(), RingError> {
        self.vouched(false).map(drop)
    }

    /// What the metrics show of the keys the ring seals with: from memory alone.
    pub(super) fn in_use(&self) -> InUse {
        let now = wall_of(&self.clock.now());
        let st = self.state();
        InUse {
            dek: st.active.as_ref().map(|a| {
                let kept = &a.held.kept;
                (age(now, kept.born), kept.key.seals_used())
            }),
            index: st.index.as_ref().map(|ix| age(now, ix.held.kept.born)),
            index_keys: st.vouched_read.then_some(st.vouched_index.len()),
        }
    }

    /// The caller wrote `records` (durably): they are not handed out again.
    pub fn confirm_recorded(&self, records: &[KeyRecord]) {
        let mut st = self.state();
        for r in records {
            match r.event {
                KeyEvent::DekCreated => {
                    for Own { held, .. } in [&st.active, &st.spare].into_iter().flatten() {
                        if held.record() == *r {
                            held.recorded.store(true, Ordering::SeqCst);
                        }
                    }
                }
                KeyEvent::IndexKeyCreated => {
                    // Also when the ring let the key go since: values may be stored under it.
                    st.vouched_index.insert(r.key_id.clone());
                    if let Some(Own { held: ix, .. }) = &st.index {
                        if ix.record.as_ref() == Some(r) {
                            ix.recorded.store(true, Ordering::SeqCst);
                        }
                    }
                }
            }
        }
    }

    /// The DEK `id` to open with: this ring's own, or one read from its row. When the ring's
    /// own DEK does not stay in the cache, it is read from its row for this open. An open lets
    /// go of the ring's own DEK only when the KEK refuses it; after any other failure the next
    /// seal or run of the timer deals with the DEK itself.
    fn dek_for_open(&self, id: &str, within: Within<'_>) -> Result<DekRef, RingError> {
        let own = {
            let st = self.state();
            let mut deks = [held(&st.active), held(&st.spare)].into_iter().flatten();
            deks.find(|h| h.kept.key.id() == id)
        };
        if let Some(h) = own {
            match self.refresh(&h.kept, within, OnRefusal::LetGo) {
                Ok(()) => return Ok(DekRef::Own(h)),
                Err(RingError::NotKept) => {}
                Err(e) => return Err(e),
            }
        }
        self.opened(KeyRowPurpose::Dek, id, within)
            .map(DekRef::Read)
    }

    /// The index key `id` to open with: the one the ring seals with, or one read from its
    /// row.
    fn index_for_open(&self, id: &str, within: Within<'_>) -> Result<IndexRef, RingError> {
        let own = held(&self.state().index).filter(|h| h.kept.key.id() == id);
        if let Some(h) = own {
            match self.refresh(&h.kept, within, OnRefusal::LetGo) {
                Ok(()) => return Ok(IndexRef::Own(h)),
                Err(RingError::NotKept) => {}
                Err(e) => {
                    if !self.keeps(&h.kept, &e) {
                        self.forget_index(&h);
                    }
                    return Err(e);
                }
            }
        }
        self.opened(KeyRowPurpose::Index, id, within)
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
        self.open_record_within(None, envelope)
    }

    /// A page of this ring that may call the KEK until `until`, or not at all with `None`.
    pub fn page(&self, until: Option<Instant>) -> ReadPage {
        ReadPage {
            until,
            calls_left: MutCell::new(self.config.max_unwraps_per_request),
            down: RefCell::default(),
            deks: OnceCell::new(),
            index_keys: OnceCell::new(),
        }
    }

    /// [`KeyRing::open_record`], as one of many of `page`.
    ///
    /// # Errors
    ///
    /// As [`KeyRing::open_record`], and [`RingError::NotAsked`].
    pub fn open_record_on(
        &self,
        page: &ReadPage,
        envelope: &RecordEnvelope,
    ) -> Result<DecisionRecord, RingError> {
        self.open_record_within(Some(page), envelope)
    }

    fn open_record_within(
        &self,
        page: Option<&ReadPage>,
        envelope: &RecordEnvelope,
    ) -> Result<DecisionRecord, RingError> {
        let generation = self.generation();
        let within = Within {
            page,
            ..generation.into()
        };
        let header = envelope.header();
        let mut last = RingError::NotKept;
        for _ in 0..ATTEMPTS {
            let dek = self.dek_for_open(&header.dek, within)?;
            let ix = self.index_for_open(&header.ix, within)?;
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
                    if !matches!(e, RingError::NotKept) {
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
        let mut last = RingError::NotKept;
        for _ in 0..ATTEMPTS {
            let dek = self.dek_for_open(envelope.dek(), generation.into())?;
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
                    if !matches!(e, RingError::NotKept) {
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
            .is_some_and(|a| a.held.kept.key.seals_used() >= self.config.max_seals_per_dek / 2);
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
            (held(&st.active), held(&st.spare), held(&st.index))
        };
        if let Some(a) = active {
            if !self.dek_usable(&a, &now) {
                self.retire_active(&a);
            } else if let Err(e) = self.refresh(&a.kept, generation, OnRefusal::DropAll) {
                let e = self.lost_dek(&a, e, generation);
                if matches!(e, RingError::Withdrawn(_)) {
                    // The ring's own key was refused: nothing more to ask for in this run.
                    return (retired, Some(e));
                }
                first.get_or_insert(e);
            }
        }
        if let Some(s) = spare {
            if now.since(&s.kept.made) >= self.config.dek_max_age {
                if self.forget_dek(&s) {
                    retired += 1;
                }
            } else if let Err(e) = self.refresh(&s.kept, generation, OnRefusal::DropAll) {
                first.get_or_insert(self.lost_dek(&s, e, generation));
            }
        }
        if let Some(ix) = index {
            let wall = wall_of(&now);
            if age(wall, ix.kept.born) >= self.config.index_key_max_age {
                self.let_go_index(&ix, true);
            } else if let Err(e) = self.refresh(&ix.kept, generation, OnRefusal::DropAll) {
                if !self.keeps(&ix.kept, &e) {
                    self.let_go_index(&ix, false);
                }
                if !matches!(e, RingError::Dropped) {
                    first.get_or_insert(e);
                }
            }
        }
        self.drop_stale_opened();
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
        self.retire_deferred();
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
                let made = self.make_dek(KeyRowState::Spare, generation)?;
                let own = self.own(&made, &made.kept);
                if !self.install(generation, |st| st.spare = Some(own)) {
                    self.retire(made.kept.key.id());
                    return Err(RingError::Dropped);
                }
                out.spare_made = true;
            }
        }
        Ok(out)
    }

    /// The lock that a key is made under: while it is held, every key that was wrapped has its row.
    /// It may wait for the calls to the KEK that a key being made takes. Nothing that makes a key
    /// may be asked of the ring until it is let go.
    pub(super) fn none_is_made(&self) -> MutexGuard<'_, ()> {
        lock(&self.making)
    }

    /// Test only: drop every key object, as a refusal of the ring's own key does, leaving
    /// the cache as it is.
    #[cfg(test)]
    pub(crate) fn drop_all_for_tests(&self) {
        self.drop_all(None);
    }

    /// Test only: a failure as a key was made, told by another use.
    #[cfg(test)]
    pub(crate) fn failed_for_tests(&self, away: Duration, e: RingError) -> RingError {
        self.hold_back_for(away, e)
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
            active: st.active.as_ref().map(|a| a.held.kept.key.id().to_owned()),
            spare: st.spare.as_ref().map(|a| a.held.kept.key.id().to_owned()),
            index: st.index.as_ref().map(|a| a.held.kept.key.id().to_owned()),
            opened,
        }
    }

    /// Test only: the active DEK's count of encryptions.
    #[cfg(test)]
    pub(crate) fn set_active_seals_used_for_tests(&self, n: u64) {
        if let Some(a) = &self.state().active {
            a.held.kept.key.set_seals_used_for_tests(n);
        }
    }

    /// `held`, whose key is `kept`, for its place in the state: a key of the ring's own from now
    /// until the state lets go of it. Called with no lock of the ring held.
    fn own<H, K>(&self, held: &Arc<H>, kept: &Kept<K>) -> Own<H> {
        Own {
            held: held.clone(),
            mark: Some(self.cache.own(&kept.handle())),
        }
    }

    /// The term the ring was made for is over: its keys are no longer kept in the cache before
    /// those that were opened to read. The keys stay until [`KeyRing::let_go`]. From memory
    /// alone.
    pub fn end_term(&self) {
        let mut st = self.state();
        let State {
            active,
            spare,
            index,
            ..
        } = &mut *st;
        for own in [active, spare].into_iter().flatten() {
            own.mark = None;
        }
        if let Some(own) = index {
            own.mark = None;
        }
    }

    /// Drop every key object the ring keeps (on a forget of the tenant); the rows of its
    /// sealing DEKs are retired. The refused rows it remembers are forgotten too, so the KEK is
    /// asked for everything again.
    pub fn forget(&self) {
        // The generation and the ring's objects first (the state lock alone): a use that
        // checks the generation inside the cache's lock from now on does not run, and one
        // that starts from now on finds none of these keys. Then the cache (its lock alone),
        // which waits for a use already inside it, so none runs once this returns. Then both
        // once more: an operation that started between the two steps may have built an object
        // from the cache, or asked the KEK for a key again. The rows last.
        self.let_go_all(None);
        self.within_forget();
        self.cache.forget_tenant(self.tenant.as_str());
        self.mid_forget();
        self.let_go_all(None);
        self.state().refused.clear();
        self.cache.forget_tenant(self.tenant.as_str());
        self.retire_deferred();
    }

    /// Let go of every key object the ring keeps and retire the rows of its sealing DEKs, at
    /// the end of the term the ring was made for. The cache keeps the tenant's keys: the ring
    /// of the next term reads with them. Whether every row was retired; if not, call it again.
    pub fn let_go(&self) -> bool {
        self.drop_all(None);
        self.state().retire_later.is_empty()
    }

    /// Whether the DEK `id` can be had to open with: it is asked for as an open of a value does.
    ///
    /// # Errors
    ///
    /// As [`KeyRing::open_value`].
    pub fn dek_opens(&self, id: &str) -> Result<(), RingError> {
        self.dek_for_open(id, self.generation().into()).map(drop)
    }

    /// Whether the ring holds the keys to seal with now, so that asking for them makes none.
    pub fn has_keys_to_seal(&self) -> bool {
        let (active, index) = {
            let st = self.state();
            (held(&st.active), held(&st.index))
        };
        let now = self.clock.now();
        let young =
            |ix: Arc<HeldIndex>| age(wall_of(&now), ix.kept.born) < self.config.index_key_max_age;
        active.is_some_and(|a| self.dek_usable(&a, &now)) && index.is_some_and(young)
    }

    /// Whether a key to seal with could be made now, for a ring that holds none: what the timer
    /// asks to learn that an outage is over. The KEK gives a key of the store back, and then wraps
    /// a key that is thrown away: one that opens and does not wrap is no KEK to seal with. No row
    /// is written and no key is kept.
    ///
    /// # Errors
    ///
    /// Why no key can be made; while a failure holds back the next key, the same again, with no
    /// call.
    pub fn could_make_a_key(&self) -> Result<(), RingError> {
        self.backing_off()?;
        let generation = self.generation();
        let id = new_id("ix");
        let (_, material) =
            IndexKey::generate(self.tenant.as_str(), &id).map_err(RingError::Seal)?;
        let ctx = self.context(&id, KeyPurpose::Index)?;
        self.held(generation, true)?;
        self.wrap(&material, &ctx, generation)
            .map_err(|e| self.hold_back(e))?;
        self.makes_again();
        Ok(())
    }

    /// Hold the KEK to the store now, by the newest keys that the tenant's chain vouches for
    /// (the module docs), whatever the ring holds: what a start and a takeover ask before
    /// anything is sealed. The two are then read into the cache, which serves them through an
    /// outage that comes next. Nothing is made or written.
    ///
    /// # Errors
    ///
    /// Why no key can be made: [`RingError::WrongKey`] for another KEK than the store's. A row
    /// that the KEK refuses alone is no error, since a new key is made in its place.
    pub fn check_newest(&self) -> Result<(), RingError> {
        // The timer of a node that takes its term over at this moment can let the keys go in
        // between: once more then.
        match self.read_newest() {
            Err(RingError::NotKept | RingError::Dropped) => self.read_newest(),
            answer => answer,
        }
    }

    fn read_newest(&self) -> Result<(), RingError> {
        let generation = self.generation();
        self.hold_newest(generation.into())?;
        for purpose in [KeyRowPurpose::Index, KeyRowPurpose::Dek] {
            if let Some(id) = self.chain.newest(&self.tenant, purpose)? {
                match self.opened(purpose, &id, generation.into()) {
                    Ok(_) | Err(RingError::RowRefused { .. }) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    /// The id of the DEK the ring seals with, if it holds one.
    pub fn active_dek(&self) -> Option<String> {
        self.state()
            .active
            .as_ref()
            .map(|a| a.held.kept.key.id().to_owned())
    }

    /// The id of the spare DEK the ring holds, if any.
    pub fn spare_dek(&self) -> Option<String> {
        self.state()
            .spare
            .as_ref()
            .map(|a| a.held.kept.key.id().to_owned())
    }
}
