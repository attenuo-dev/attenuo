//! What `attenuo store restore-keys` puts back (ADR-0040, amendment of 2026-12-25 on the stores):
//! which wrapped keys of a Postgres store do not open, and which of the ones they took the place of
//! do.
//!
//! The server's login can put bytes in the place of a wrapped key that open nothing. What they
//! took the place of is kept, and only the KEK can tell one from the other. So each key is
//! unwrapped and held to the commitment of its row, which that login cannot change, and a key that
//! does not open is looked for among the kept ones. The keys of the run limits are opened with the
//! data keys that they name, as they will be once the rows are put back.
//!
//! **From both ends.** That login can put bytes there as often as it likes, and each is kept. So
//! the kept ones are tried the newest and the oldest in turn: what stood there before the first of
//! them is found soon, however many there are.
//!
//! **What the key service says counts only when it is about the key.** An outage, and an answer
//! that is not valid, end the restore with nothing written: a good key must not make way for an
//! older one because of them. A wrapped key with a newer version than the key service wraps with
//! gets such an answer too, and it is looked for among the kept ones once it got it twice.
//!
//! No key ring is made here: a store in this state does not open for one.
//!
//! **Not reachable yet**: the command answers `not_available` in every shipped build.

use std::collections::HashMap;
use std::time::Instant;

use attenuo_audit::replaced_keys::{HeldKeys, Kept, KeyInPlace, PutBack};
use attenuo_audit::seal::{Commitment, KeyMaterial, OpenOnlyDek};
use attenuo_audit::{run_limit_keys_open, EnableCommandError, KeyRowPurpose};
use attenuo_core::tenant::DEFAULT_TENANT;
use attenuo_kms::{KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN};
use zeroize::Zeroizing;

use super::offline::CALL;
use super::ring::{kms_purpose, same_key};

/// What a restore of the keys that were read finds.
#[derive(Debug)]
pub struct Restore<'a> {
    /// What to put back: a kept key that opens for each that does not.
    pub back: PutBack<'a>,
    /// How many wrapped keys open as they are.
    pub open: usize,
    /// The ids of the keys that do not open, and no kept one does.
    pub lost: Vec<String>,
    /// The same of keys that the whole audit log has no record of: nothing was sealed under them.
    pub unused: Vec<String>,
    /// The ids of the keys in place whose version is newer than the one the key service wraps with.
    pub too_new: Vec<String>,
    /// The oldest version of the KEK that a key needs once the rows are put back. `None` when it is
    /// the newest.
    pub needs: Option<u32>,
    /// The keys of the run limits.
    pub run_limits: RunLimits,
}

/// What the keys of the run limits are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunLimits {
    /// They open as they are.
    Open,
    /// They do not, and a kept set does ([`PutBack::run_limits`]).
    PutBack,
    /// They do not, and no kept set does.
    Lost,
}

/// Why it could not be found out.
#[derive(Debug)]
pub enum Fault {
    /// The key service could not be used, or gave no valid answer about a key.
    KeyService(WrapError),
    /// The store could not be read.
    Store(EnableCommandError),
}

impl From<WrapError> for Fault {
    fn from(e: WrapError) -> Self {
        Self::KeyService(e)
    }
}

impl From<EnableCommandError> for Fault {
    fn from(e: EnableCommandError) -> Self {
        Self::Store(e)
    }
}

type Key = Zeroizing<[u8; KEY_LEN]>;

/// What the KEK says of a wrapped key.
enum Said {
    Opens(Key),
    DoesNot,
    /// It gave no valid answer, and the version is newer than the one it wraps with.
    TooNew,
}

/// Find out which of the keys of `held` open with `wrapper`, whose newest version is `newest`, and
/// which of those that `kept` has do in the place of those that do not. It writes nothing.
///
/// # Errors
///
/// [`Fault`]. A key that the key service refuses is no error: the key does not open.
pub fn look<'a>(
    wrapper: &dyn KeyWrapper,
    newest: u32,
    held: &'a HeldKeys,
    kept: &dyn Kept,
) -> Result<Restore<'a>, Fault> {
    let ask = Ask { wrapper, newest };
    let mut found = Restore {
        back: PutBack::default(),
        open: 0,
        lost: Vec::new(),
        unused: Vec::new(),
        too_new: Vec::new(),
        needs: None,
        run_limits: RunLimits::Open,
    };
    let mut deks = HashMap::new();
    let mut oldest = newest;
    for row in &held.keys {
        let (key, version) = match ask.in_place(row)? {
            Said::Opens(key) => {
                found.open += 1;
                (key, row.kek_version)
            }
            said => {
                if let Said::TooNew = said {
                    found.too_new.push(row.id.clone());
                }
                let back = from_both_ends(&kept.keys_of(&row.id)?, |n| {
                    let Some(kept) = kept.key(n)? else {
                        return Ok(None);
                    };
                    Ok(match ask.of(row, kept.kek_version, &kept.wrapped)? {
                        Said::Opens(key) => Some((key, kept)),
                        Said::DoesNot | Said::TooNew => None,
                    })
                })?;
                let Some((key, kept)) = back else {
                    match row.recorded || held.pruned {
                        true => found.lost.push(row.id.clone()),
                        false => found.unused.push(row.id.clone()),
                    }
                    continue;
                };
                let version = kept.kek_version;
                found.back.keys.push((row, kept));
                (key, Some(version))
            }
        };
        oldest = oldest.min(version.unwrap_or(newest));
        if row.purpose == KeyRowPurpose::Dek {
            if let Some(dek) = data_key(row, key) {
                deks.insert(row.id.as_str(), dek);
            }
        }
    }
    // A row that named a newer version than `newest` shows that `newest` may be behind.
    let behind = |row: &&KeyInPlace| found.too_new.contains(&row.id);
    let went_back = found.back.keys.iter().any(|(row, _)| behind(row));
    found.needs = (oldest < newest || went_back).then_some(oldest);
    let opens = |sealed: &[String; 3]| run_limit_keys_open(sealed, |id| deks.get(id));
    if !held.run_limits.as_ref().is_some_and(opens) {
        let back = from_both_ends(&kept.run_limit_sets()?, |set| {
            Ok(kept.run_limit_set(set)?.filter(|k| opens(&k.sealed)))
        })?;
        found.back.run_limits = held.run_limits.as_ref().zip(back);
        found.run_limits = match found.back.run_limits {
            Some(_) => RunLimits::PutBack,
            None => RunLimits::Lost,
        };
    }
    Ok(found)
}

/// The most that are tried at the old end after one that opens, for a newer one.
const NEWER: usize = 100;

/// Try `all`, which has the oldest first, from both ends in turn, the newest one first. Of those
/// that `opens` in a row at the old end the last is taken, up to [`NEWER`] of them.
fn from_both_ends<N: Copy, T>(
    all: &[N],
    mut opens: impl FnMut(N) -> Result<Option<T>, Fault>,
) -> Result<Option<T>, Fault> {
    let mut left = all;
    while let Some((newest, rest)) = left.split_last() {
        if let Some(found) = opens(*newest)? {
            return Ok(Some(found));
        }
        left = rest;
        let mut last = None;
        for _ in 0..NEWER {
            let Some((oldest, rest)) = left.split_first() else {
                break;
            };
            left = rest;
            match opens(*oldest)? {
                Some(found) => last = Some(found),
                None => break,
            }
        }
        if last.is_some() {
            return Ok(last);
        }
    }
    Ok(None)
}

struct Ask<'a> {
    wrapper: &'a dyn KeyWrapper,
    newest: u32,
}

impl Ask<'_> {
    /// Whether the key in `row` opens as it stands there. A version that seems to be too new is
    /// asked for once more: a part of the key service may not have seen a rotation yet.
    fn in_place(&self, row: &KeyInPlace) -> Result<Said, WrapError> {
        let Some(version) = row.kek_version else {
            return Ok(Said::DoesNot);
        };
        match self.of(row, version, &row.wrapped)? {
            Said::TooNew => self.of(row, version, &row.wrapped),
            said => Ok(said),
        }
    }

    /// Whether `wrapped` opens for `row`, and the key is the one that its commitment names.
    fn of(&self, row: &KeyInPlace, version: u32, wrapped: &[u8]) -> Result<Said, WrapError> {
        let purpose = kms_purpose(row.purpose);
        let (Ok(ctx), Ok(commitment)) = (
            WrapContext::new(DEFAULT_TENANT, &row.id, purpose),
            Commitment::parse(&row.commitment),
        ) else {
            return Ok(Said::DoesNot);
        };
        let wrapped = Wrapped::new(version, wrapped.to_vec());
        match self.wrapper.unwrap(&wrapped, &ctx, Instant::now() + CALL) {
            Ok(key) if same_key(DEFAULT_TENANT, &row.id, purpose, &key, &commitment) => {
                Ok(Said::Opens(key))
            }
            Ok(_) => Ok(Said::DoesNot),
            Err(e) if e.class().withdraws_keys() => Ok(Said::DoesNot),
            Err(e) if e.kind() == WrapErrorKind::BadResponse && version > self.newest => {
                Ok(Said::TooNew)
            }
            Err(e) => Err(e),
        }
    }
}

fn data_key(row: &KeyInPlace, key: Key) -> Option<OpenOnlyDek> {
    let commitment = Commitment::parse(&row.commitment).ok()?;
    let key = KeyMaterial::from_bytes(key);
    OpenOnlyDek::new(DEFAULT_TENANT, &row.id, key, &commitment).ok()
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod tests;
