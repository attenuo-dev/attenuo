//! What a rewrap on Postgres replaced and kept, as the schema's owner reads it, and what goes back
//! (ADR-0040, amendment of 2026-12-25 on the stores). The table is read and written by
//! `postgres::PostgresReplacedKeys`, in a build with the `postgres` feature.

use time::OffsetDateTime;

use crate::enable::EnableCommandError;
use crate::key_rows::KeyRowPurpose;

/// A key row as far as a restore looks at it. The server's login can write most of it, so what is
/// no key at all is no error here: it is a key that does not open.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyInPlace {
    /// The id of the key.
    pub id: String,
    /// What the key is for.
    pub purpose: KeyRowPurpose,
    /// The version of its KEK. `None` when the number is none that a KEK's version can be.
    pub kek_version: Option<u32>,
    /// The wrapped key.
    pub wrapped: Vec<u8>,
    /// The commitment to the key. No login of the server can change it.
    pub commitment: String,
    /// Whether the audit log has the record of the key. Nothing is sealed under a key before that.
    pub recorded: bool,
}

impl std::fmt::Debug for KeyInPlace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyInPlace")
            .field("id", &self.id)
            .field("kek_version", &self.kek_version)
            .field("recorded", &self.recorded)
            .finish_non_exhaustive()
    }
}

/// A wrapped key as it was before something took its place.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptKey {
    /// The number of its row: a higher one was replaced later.
    pub n: i64,
    /// The id of the key.
    pub id: String,
    /// The version of its KEK.
    pub kek_version: u32,
    /// The wrapped key.
    pub wrapped: Vec<u8>,
    /// When it was replaced, by the database's clock.
    pub replaced_at: OffsetDateTime,
}

impl std::fmt::Debug for KeptKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeptKey")
            .field("id", &self.id)
            .field("kek_version", &self.kek_version)
            .field("replaced_at", &self.replaced_at)
            .finish_non_exhaustive()
    }
}

/// The three sealed keys of the run limits as they were before others took their place.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptRunLimitKeys {
    /// The envelopes, in the order the store has them.
    pub sealed: [String; 3],
    /// When they were replaced, by the database's clock.
    pub replaced_at: OffsetDateTime,
}

impl std::fmt::Debug for KeptRunLimitKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeptRunLimitKeys")
            .field("replaced_at", &self.replaced_at)
            .finish_non_exhaustive()
    }
}

/// The default tenant's keys as they are stored, read in one snapshot.
#[derive(Debug)]
pub struct HeldKeys {
    /// The key rows.
    pub keys: Vec<KeyInPlace>,
    /// The keys of the run limits, in the order of [`KeptRunLimitKeys::sealed`]. `None` when one
    /// of them is missing.
    pub run_limits: Option<[String; 3]>,
    /// The keys of the run limits are all there and clear: encryption is not on, or the step that
    /// turns it on stopped halfway.
    pub clear: bool,
    /// The audit log does not begin with its first entry any more, so that the record of a key can
    /// be gone.
    pub pruned: bool,
}

/// What was kept of the default tenant's keys. There can be any number of it, so it is asked for one
/// at a time.
pub trait Kept {
    /// The numbers of what was kept of the key `id`, the oldest first.
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    fn keys_of(&self, id: &str) -> Result<Vec<i64>, EnableCommandError>;

    /// The kept key `n`. `None` when it is gone, or its KEK's version is none a KEK can have.
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    fn key(&self, n: i64) -> Result<Option<KeptKey>, EnableCommandError>;

    /// The numbers of the kept keys of the run limits, by the three that were replaced together,
    /// the oldest first.
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    fn run_limit_sets(&self) -> Result<Vec<[i64; 3]>, EnableCommandError>;

    /// The kept keys of the run limits of `set`. `None` when one is gone.
    ///
    /// # Errors
    ///
    /// The store cannot be read.
    fn run_limit_set(&self, set: [i64; 3]) -> Result<Option<KeptRunLimitKeys>, EnableCommandError>;
}

/// What to put back.
#[derive(Debug, Default)]
pub struct PutBack<'a> {
    /// Each key row, as it was read, with what takes its place.
    pub keys: Vec<(&'a KeyInPlace, KeptKey)>,
    /// The keys of the run limits, as they were read, with what takes their place.
    pub run_limits: Option<(&'a [String; 3], KeptRunLimitKeys)>,
}
