//! Filters for reading the audit log ([`SqliteAudit::entries_matching`]).
//!
//! [`EntryFilter`] is what `GET /admin/audit` accepts. It is separate from
//! [`RecordFilter`], which is the `filter` member of an export header and so part of a file
//! format: widening that would change what an export says about itself. A `RecordFilter`
//! converts into an `EntryFilter` with the same meaning.
//!
//! Every field is an exact match. Nothing here is a pattern: a `%` or `_` in a value is that
//! character, and `agent = "l1"` does not match an agent called `l10`.
//!
//! [`SqliteAudit::entries_matching`]: crate::AuditLog::entries_matching

use attenuo_core::{AgentId, Decision, DecisionRecord, LeaseId, RecordKind};
use time::OffsetDateTime;

use crate::chain::ChainRef;
use crate::error::AuditError;
use crate::export::RecordFilter;
use crate::record_seal::SealingSlot;
use crate::seal::TagField;

/// Which audit entries a query wants. An empty (default) filter matches every entry; each
/// field that is set must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryFilter {
    /// The record's `kind` is one of these. Empty means any kind.
    pub kinds: Vec<RecordKind>,
    /// The record's `decision`.
    pub decision: Option<Decision>,
    /// The record's `reason` (for example `policy_deny`).
    pub reason: Option<String>,
    /// The record's `originating_subject`.
    pub subject: Option<String>,
    /// One of the record's `agents`.
    pub agent: Option<AgentId>,
    /// One of the record's `leases`.
    pub lease: Option<LeaseId>,
    /// The record's `server`.
    pub server: Option<String>,
    /// The record's `tool`.
    pub tool: Option<String>,
    /// The record's `chain_id`.
    pub chain_id: Option<String>,
    /// The record's `arguments_digest`. A sealed entry shows none, so this finds only entries in
    /// the clear (ADR-0040 section 2).
    pub arguments_digest: Option<String>,
    /// The record's `at` is at or after this instant.
    pub since: Option<OffsetDateTime>,
    /// The record's `at` is strictly before this instant, so `since` and `until` describe a
    /// half-open window and adjacent windows do not share an entry.
    pub until: Option<OffsetDateTime>,
}

impl EntryFilter {
    /// True when no field is set, so the filter matches every entry.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Does `record`, in the clear, pass? This is the authoritative check, for a sealed entry
    /// with the tags of four of the fields: the SQL that
    /// [`SqliteAudit::entries_matching`](crate::AuditLog::entries_matching) runs only
    /// narrows the rows down, and every row it returns is checked here again.
    pub fn matches(&self, record: &DecisionRecord) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&record.kind))
            && self.decision.as_ref().is_none_or(|d| *d == record.decision)
            && self.reason.as_ref().is_none_or(|r| *r == record.reason)
            && self
                .subject
                .as_ref()
                .is_none_or(|s| *s == record.originating_subject)
            && self
                .agent
                .as_ref()
                .is_none_or(|a| record.agents.contains(a))
            && self
                .lease
                .as_ref()
                .is_none_or(|l| record.leases.contains(l))
            && self.server.as_ref().is_none_or(|s| *s == record.server)
            && self.tool.as_ref().is_none_or(|t| *t == record.tool)
            && self
                .chain_id
                .as_ref()
                .is_none_or(|c| record.chain_id.as_ref() == Some(c))
            && self
                .arguments_digest
                .as_ref()
                .is_none_or(|d| *d == record.arguments_digest)
            && self.since.is_none_or(|t| record.at >= t)
            && self.until.is_none_or(|t| record.at < t)
    }
}

/// An [`EntryFilter`] made ready for one chain. In a sealed entry the subject, the agents, the
/// server and the tool are keyed tags ([`AuditEntry::record`](crate::AuditEntry::record)), so
/// each of these four is looked for as the value itself and as its tags.
#[derive(Debug)]
pub(crate) struct Search {
    /// The other fields.
    rest: EntryFilter,
    /// What the record's `originating_subject` may be.
    pub(crate) subject: Option<Vec<String>>,
    /// What one of the record's `agents` may be.
    agent: Option<Vec<String>>,
    /// What the record's `server` may be.
    pub(crate) server: Option<Vec<String>>,
    /// What the record's `tool` may be.
    pub(crate) tool: Option<Vec<String>>,
}

impl Search {
    /// `filter` for the entries of `chain`. It may block, as [`SealingSlot::stored_as`]; it asks
    /// for no key when none of the four fields is set.
    ///
    /// # Errors
    ///
    /// As [`SealingSlot::stored_as`].
    pub(crate) fn new(
        filter: &EntryFilter,
        sealing: &SealingSlot,
        chain: &ChainRef,
    ) -> Result<Self, AuditError> {
        let stored = |field, value: Option<&String>| {
            value
                .map(|v| sealing.stored_as(chain, field, v))
                .transpose()
        };
        Ok(Self {
            subject: stored(TagField::Subject, filter.subject.as_ref())?,
            agent: stored(TagField::Agents, filter.agent.as_ref().map(|a| &a.0))?,
            server: stored(TagField::Server, filter.server.as_ref())?,
            tool: stored(TagField::Tool, filter.tool.as_ref())?,
            rest: EntryFilter {
                subject: None,
                agent: None,
                server: None,
                tool: None,
                ..filter.clone()
            },
        })
    }

    /// The `LIKE` patterns for the column of the agents, a JSON array of strings: each looks
    /// for one element as a quoted string.
    ///
    /// # Errors
    ///
    /// A value that is not written as JSON.
    pub(crate) fn agent_patterns(&self) -> Result<Option<Vec<String>>, serde_json::Error> {
        let pattern = |a: &String| serde_json::to_string(a).map(|a| like_contains(&a));
        let all = |of: &Vec<String>| of.iter().map(pattern).collect();
        self.agent.as_ref().map(all).transpose()
    }

    /// Does `record`, as an entry holds it, pass? The authoritative check, as
    /// [`EntryFilter::matches`].
    pub(crate) fn matches(&self, record: &DecisionRecord) -> bool {
        let is = |may: &Option<Vec<String>>, v: &String| may.as_ref().is_none_or(|m| m.contains(v));
        self.rest.matches(record)
            && is(&self.subject, &record.originating_subject)
            && is(&self.server, &record.server)
            && is(&self.tool, &record.tool)
            && self
                .agent
                .as_ref()
                .is_none_or(|m| record.agents.iter().any(|a| m.contains(&a.0)))
    }
}

impl From<&RecordFilter> for EntryFilter {
    fn from(f: &RecordFilter) -> Self {
        Self {
            kinds: f.kind.into_iter().collect(),
            chain_id: f.chain_id.clone(),
            tool: f.tool.clone(),
            decision: f.decision.clone(),
            ..Self::default()
        }
    }
}

/// The order entries come back in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Order {
    /// Oldest first (ascending `seq`).
    #[default]
    Ascending,
    /// Newest first (descending `seq`).
    Descending,
}

/// `value` as a `LIKE` pattern that matches any text containing it literally: `\`, `%` and
/// `_` are escaped with `\` (use `ESCAPE '\'`), and the result is wrapped in `%`.
pub(crate) fn like_contains(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_patterns_escape_wildcards() {
        assert_eq!(like_contains(r#""a_b%c""#), r#"%"a\_b\%c"%"#);
        assert_eq!(like_contains(r"x\y"), r"%x\\y%");
    }

    #[test]
    fn a_record_filter_converts_with_the_same_meaning() {
        let rf = RecordFilter {
            kind: Some(RecordKind::Exchange),
            chain_id: Some("root".into()),
            ..Default::default()
        };
        let ef = EntryFilter::from(&rf);
        assert_eq!(ef.kinds, vec![RecordKind::Exchange]);
        assert_eq!(ef.chain_id.as_deref(), Some("root"));
        assert!(EntryFilter::from(&RecordFilter::default()).is_empty());
    }
}
