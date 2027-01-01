//! Records of a later version: how a reader tells a record it does not fully know from one that
//! was changed.
//!
//! A later version may add a member to a record. This version's [`DecisionRecord`] has no place
//! for it, so the record does not encode back to the text the chain hashes. Two things can be
//! true of such a record, and the hash of the text as it stands tells them apart: either it is
//! what was written and this version is too old to know all of it, or it was changed.
//!
//! Only the walk that checks signatures asks for the first
//! ([`verify_with_checkpoints_in`](crate::checkpoint::verify_with_checkpoints_in)), and only under a
//! checkpoint that verifies. For everything else such a record is one that does not hold
//! together: nothing signs it, builds on it, prunes it or copies it.

use attenuo_core::{jcs, DecisionRecord};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::log::{canonical_record_json, SEALED_MEMBER};

/// How many names of unknown members a report has at most.
const MAX_NAMES: usize = 8;

/// The length of one name in a report, in characters, at most.
const MAX_NAME_CHARS: usize = 64;

/// The records of a log that have members this version does not know ([`SignedVerifyReport`]
/// has it when there is one). A later version wrote them, as far as the keys can say: each
/// one's hash and link are right, and a checkpoint that verifies covers it. What the unknown
/// members say was not checked, so a report with one is never `ok`.
///
/// [`SignedVerifyReport`]: crate::checkpoint::SignedVerifyReport
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewerRecords {
    /// How many such records a checkpoint with a good signature covers.
    pub entries: u64,
    /// The seq of the first of them; `null` when there is none.
    pub first_seq: Option<u64>,
    /// The seq of the first such record that no valid checkpoint covers. Nobody vouches for it,
    /// so it is the break that `first_bad_seq` names. Left out of the JSON when there is none,
    /// and when a break after the record comes before a checkpoint that may cover it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_seq: Option<u64>,
    /// The names of the unknown members, as paths (`labels.example`, `budget.charged[].example`):
    /// each one once, in the order they were met, 8 at most, each cut at 64 characters. They
    /// are text of the log, not of this version: escape them before you show them.
    pub members: Vec<String>,
}

impl NewerRecords {
    /// Keep `names`, within the bounds of [`NewerRecords::members`].
    pub(crate) fn note(&mut self, names: &[String]) {
        for name in names {
            if self.members.len() >= MAX_NAMES {
                return;
            }
            let short: String = name.chars().take(MAX_NAME_CHARS).collect();
            if !self.members.contains(&short) {
                self.members.push(short);
            }
        }
    }
}

/// A record in the clear that holds everything this version knows of it in the form this version
/// writes, and members it does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NewerRecord {
    /// The canonical JSON of the record as read: what its chain hashes.
    pub(crate) text: String,
    /// The paths of the members this version does not know.
    pub(crate) members: Vec<String>,
}

impl NewerRecord {
    /// `text` as such a record, `record` being what this version reads in it. `None` when the
    /// text is not canonical JSON, or when it differs from what this version writes for
    /// `record` in anything but members this version does not know: a known member in another
    /// spelling, or one written out where this version leaves it out. `None` too for a text
    /// with a member `sealed`, which a row of a store is read as an envelope for, and which no
    /// clear record has.
    ///
    /// It says nothing of the hash.
    pub(crate) fn read(text: &str, record: &DecisionRecord) -> Option<Self> {
        let as_read: Value = serde_json::from_str(text).ok()?;
        if jcs::to_string(&as_read).ok()? != text || text.contains(SEALED_MEMBER) {
            return None;
        }
        let known = serde_json::to_value(record).ok()?;
        let mut members = Vec::new();
        let mut without = as_read.clone();
        each_unknown(&mut without, &known, "", &mut |object, name, path| {
            object.remove(name);
            members.push(path);
        });
        if members.is_empty() || jcs::to_string(&without).ok()? != canonical_record_json(record) {
            return None;
        }
        // A member is unknown when this version reads the same record whatever it holds. One
        // it knows and leaves out when it is empty does not take this value, or is read as
        // another record.
        let mut other = as_read;
        each_unknown(&mut other, &known, "", &mut |object, name, _| {
            object.insert(name.to_string(), json!({ "\u{0}": null }));
        });
        match serde_json::from_value::<DecisionRecord>(other) {
            Ok(r) if r == *record => Some(Self {
                text: text.to_string(),
                members,
            }),
            _ => None,
        }
    }
}

/// Call `f` with each member of an object in `v` that the same object in `known` does not have:
/// the object, the member's name and its path.
fn each_unknown(
    v: &mut Value,
    known: &Value,
    path: &str,
    f: &mut impl FnMut(&mut serde_json::Map<String, Value>, &str, String),
) {
    let at = |name: &str| match path {
        "" => name.to_string(),
        _ => format!("{path}.{name}"),
    };
    match (v, known) {
        (Value::Object(v), Value::Object(known)) => {
            let unknown: Vec<String> = v
                .keys()
                .filter(|name| !known.contains_key(*name))
                .cloned()
                .collect();
            for name in &unknown {
                f(v, name, at(name));
            }
            for (name, member) in v.iter_mut() {
                if let Some(k) = known.get(name) {
                    each_unknown(member, k, &at(name), f);
                }
            }
        }
        (Value::Array(v), Value::Array(known)) => {
            for (item, k) in v.iter_mut().zip(known) {
                each_unknown(item, k, &format!("{path}[]"), f);
            }
        }
        _ => {}
    }
}
