//! The changes of groups: each store call with its audit record (ADR-0045 section 8).
//!
//! **The store first, always.** No call for a group gives anyone access: a group gives no role, and
//! whoever is added to one signs in as before. So nothing here waits for a record, and every change
//! stands without the record that cannot be written. The error log has it then.
//!
//! **Which calls have a record.** One that ended a session, also when it was refused or answered
//! that the group is there already. One that made, renamed or deleted the group, or gave it another
//! `externalId`. And one that set the mark `incomplete`, because the next whole list, a rename or a
//! delete then signs people out who are on no list. Members that come and go without a session that
//! ends have none, and a repeated call has none.
//!
//! **What a record holds.** Its arguments are the issuer and the SCIM id of the group, so the
//! records of one group all have the same `arguments_digest` ([`records_digest`]). A name and an
//! `externalId` can change; the id cannot. How many sessions ended is in the log and in a metric.
//!
//! **After a store fault** the group is looked at again, unless the error says for certain that
//! nothing was written. What can be seen then gets its record: a new or a deleted group, another
//! name, another `externalId`, the mark. Whether a session ended cannot be seen, so the error log
//! says that it is not known. The answer is an error in every case.
//!
//! Everything here blocks: it runs in [`super::accounts::in_store`], as one step that ends also when
//! the caller has gone away. The records are written once the call has left the store.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;

use attenuo_audit::{
    AuditError, ConsoleGroup, GroupChanged, GroupCreate, GroupProblem, MemberOp,
    ACCOUNT_REFUSED_CALL,
};
use axum::http::StatusCode;
use serde_json::{json, Value};
use uuid::Uuid;

use super::accounts::Accounts;
use super::group_members::id_of;
use super::group_read::GroupCall;
use super::ScimError;
use crate::routes::{Slack, REASON_ADMIN_ACTION};

/// The tool of the record of a group that was made.
pub(crate) const CREATE_TOOL: &str = "admin.console.groups.create";
/// The tool of the record of every other call for a group that ended a session or changed what a
/// group is called.
pub(crate) const CHANGE_TOOL: &str = attenuo_audit::GROUP_CHANGE_TOOL;
/// The tool of the record of a delete.
pub(crate) const DELETE_TOOL: &str = attenuo_audit::GROUP_DELETE_TOOL;

/// Most ids of members in the text of an answer.
const MAX_SHOWN_IDS: usize = 10;

/// The arguments of every record of one group.
fn arguments(issuer: &str, group_id: &str) -> Value {
    json!({ "issuer": issuer, "group_id": group_id })
}

/// The `arguments_digest` of every record of the group.
pub(crate) fn records_digest(issuer: &str, group_id: &str) -> String {
    attenuo_core::digest::sha256_json(&arguments(issuer, group_id))
}

/// The groups of the provider in force, for one call.
pub(crate) struct Groups<'a> {
    of: &'a Accounts<'a>,
}

impl<'a> Groups<'a> {
    pub(crate) fn new(of: &'a Accounts<'a>) -> Self {
        Self { of }
    }

    /// The issuer whose groups these are.
    pub(crate) fn issuer(&self) -> &str {
        self.of.issuer
    }

    /// `[admin_ui.scim] max_groups` and `max_members`.
    pub(crate) fn caps(&self) -> (usize, usize) {
        (self.of.bounds.max_groups, self.of.bounds.max_members)
    }

    /// The store, for the calls that only read.
    pub(crate) fn store(&self) -> &dyn attenuo_audit::ConsoleAccountStore {
        self.of.store
    }

    /// Create the group of `call`. `refused` is what is wrong with the call beside its body.
    ///
    /// # Errors
    ///
    /// Why the call is not answered with success. A new group is stored with the members that are
    /// known all the same, when its names can be stored.
    pub(crate) fn create(
        &self,
        mut call: GroupCall,
        refused: Option<ScimError>,
    ) -> Result<ConsoleGroup, ScimError> {
        let why_not = refused.or_else(|| of_body(&call));
        let not_members = NotMembers::of(&mut call);
        let mut new = call.into_new();
        new.refused = why_not.is_some();
        // Only to know after a store fault what this call did.
        let find = || {
            let (issuer, store) = (self.of.issuer, self.of.store);
            match &new.external_id {
                Some(id) => store.console_group_by_external_id(issuer, id),
                None => store
                    .console_groups_by_display_name(issuer, &new.display_name)
                    .map(|found| found.into_iter().find(|g| g.external_id.is_none())),
            }
        };
        let before = find();
        #[cfg(test)]
        self.of.limits.run_hook(super::limits::Step::Write);
        let created = self.of.store.console_create_group(
            self.of.issuer,
            &new,
            &self.of.bounds,
            self.of.unix(),
        );
        let created = match created {
            Ok(created) => created,
            Err(e) => {
                self.after_failed_create(&e, before, find, new.refused);
                return Err(e.into());
            }
        };
        match created {
            GroupCreate::Created { group, problems } => {
                let refused = !problems.is_empty();
                self.record(CREATE_TOOL, refused, &group.id, 0);
                self.changed(CREATE_TOOL, &group.id, 0, refused);
                self.count();
                if refused {
                    return Err(self.why_not(why_not, &problems, &not_members, &[]));
                }
                Ok(group)
            }
            GroupCreate::Exists {
                before,
                after,
                sessions,
            } => {
                if sessions > 0 || after.incomplete != before.incomplete {
                    self.record(CHANGE_TOOL, true, &after.id, sessions);
                    self.changed(CHANGE_TOOL, &after.id, sessions, true);
                }
                // Whatever else is wrong with the call.
                Err(already_there(after.external_id.is_some()))
            }
            GroupCreate::Refused { problems } => {
                Err(self.why_not(why_not, &problems, &not_members, &[]))
            }
            GroupCreate::Full => Err(self.full("max_groups", self.of.bounds.max_groups, "groups")),
        }
    }

    /// Change the group `id`: `atomic` for a `PATCH`. `refused` is what is wrong with the call
    /// beside its body. Gives the group as it is now.
    ///
    /// # Errors
    ///
    /// Why the call was refused. Whoever it takes out was signed out all the same.
    pub(crate) fn change(
        &self,
        id: &str,
        mut call: GroupCall,
        atomic: bool,
        refused: Option<ScimError>,
    ) -> Result<ConsoleGroup, ScimError> {
        let why_not = refused.or_else(|| of_body(&call));
        let not_members = NotMembers::of(&mut call);
        let names_nobody = call.names_nobody;
        let mut change = call.into_change(atomic);
        change.refused = why_not.is_some();
        let before = self.of.store.console_group_row(self.of.issuer, id);
        #[cfg(test)]
        self.of.limits.run_hook(super::limits::Step::Write);
        let done = self.of.store.console_change_group(
            self.of.issuer,
            id,
            &change,
            &self.of.bounds,
            self.of.unix(),
        );
        let done = match done {
            Ok(Some(done)) => done,
            Ok(None) => return Err(ScimError::no_such_resource()),
            Err(e) => {
                self.after_failed_change(&e, id, before, change.refused);
                return Err(e.into());
            }
        };
        self.recorded(&done);
        if names_nobody {
            self.of
                .limits
                .removal_names_nobody(&done.after.id, std::time::Instant::now());
        }
        if done.problems.is_empty() {
            Ok(done.after)
        } else {
            Err(self.why_not(why_not, &done.problems, &not_members, &change.ops))
        }
    }

    /// Delete the group `id`.
    ///
    /// # Errors
    ///
    /// 404 when no group has the id.
    pub(crate) fn delete(&self, id: &str) -> Result<(), ScimError> {
        let before = self.of.store.console_group_row(self.of.issuer, id);
        #[cfg(test)]
        self.of.limits.run_hook(super::limits::Step::Write);
        let deleted =
            self.of
                .store
                .console_delete_group(self.of.issuer, id, &self.of.bounds, self.of.unix());
        match deleted {
            Ok(Some(deleted)) => {
                self.record(DELETE_TOOL, false, &deleted.before.id, deleted.sessions);
                self.changed(DELETE_TOOL, &deleted.before.id, deleted.sessions, false);
                self.count();
                Ok(())
            }
            Ok(None) => Err(ScimError::no_such_resource()),
            Err(e) => {
                self.after_failed_delete(&e, id, &before);
                Err(e.into())
            }
        }
    }

    /// The groups now, for the metrics and the warnings about a table that is nearly full. A store
    /// fault leaves the last numbers.
    pub(crate) fn count(&self) {
        match self.of.store.console_count_groups(self.of.issuer) {
            Ok(counts) => self
                .of
                .limits
                .counted_groups(counts, std::time::Instant::now()),
            Err(e) => tracing::warn!(error = %e, "the console's groups could not be counted"),
        }
    }

    // Records.

    /// The record, the log line and the metrics of a change that the store has answered.
    fn recorded(&self, done: &GroupChanged) {
        let refused = !done.problems.is_empty();
        if done.sessions > 0 || has_a_record(&done.before, &done.after) {
            self.record(CHANGE_TOOL, refused, &done.after.id, done.sessions);
            self.changed(CHANGE_TOOL, &done.after.id, done.sessions, refused);
        }
        if done.members_changed {
            self.count();
        }
    }

    /// The record of a change of the group `id` that is made already. It may use the slack of the
    /// audit log only when a session ended: each use then needs a sign-in before it, whose record
    /// may not use it. A provider that repeats itself cannot use it up.
    fn record(&self, tool: &'static str, refused: bool, id: &str, sessions: usize) {
        let reason = if refused {
            ACCOUNT_REFUSED_CALL
        } else {
            REASON_ADMIN_ACTION
        };
        let slack = if sessions > 0 { Slack::Use } else { Slack::No };
        self.of
            .record_done(tool, reason, arguments(self.of.issuer, id), slack);
    }

    /// The log line and the metric of a change that has a record.
    fn changed(&self, tool: &str, id: &str, sessions: usize, refused: bool) {
        tracing::info!(
            tool,
            group = id,
            sessions_ended = sessions,
            refused_call = refused,
            "the identity provider changed a group of console accounts"
        );
        self.of.limits.metrics.sessions_ended(sessions);
    }

    // After a store fault.

    /// A create failed: when `find` gives a group that was not there `before`, it was made.
    fn after_failed_create(
        &self,
        e: &AuditError,
        before: Result<Option<ConsoleGroup>, AuditError>,
        find: impl FnOnce() -> Result<Option<ConsoleGroup>, AuditError>,
        refused: bool,
    ) {
        if e.says_nothing_was_written() {
            return;
        }
        self.of.second_look();
        match (before, find()) {
            (Ok(None), Ok(Some(now))) => self.record(CREATE_TOOL, refused, &now.id, 0),
            (Ok(Some(before)), Ok(Some(now)))
                if before.id == now.id && has_a_record(&before, &now) =>
            {
                self.record(CHANGE_TOOL, true, &now.id, 0);
            }
            _ => unknown_after_fault(CREATE_TOOL),
        }
    }

    /// A change of the group `id` failed: when it is not as it was `before`, it was made.
    fn after_failed_change(
        &self,
        e: &AuditError,
        id: &str,
        before: Result<Option<ConsoleGroup>, AuditError>,
        refused: bool,
    ) {
        if e.says_nothing_was_written() || matches!(before, Ok(None)) {
            return;
        }
        self.of.second_look();
        match (before, self.of.store.console_group_row(self.of.issuer, id)) {
            (Ok(Some(before)), Ok(Some(now))) if has_a_record(&before, &now) => {
                self.record(CHANGE_TOOL, refused, &now.id, 0);
            }
            _ => unknown_after_fault(CHANGE_TOOL),
        }
    }

    /// The same for the delete of `before`.
    fn after_failed_delete(
        &self,
        e: &AuditError,
        id: &str,
        before: &Result<Option<ConsoleGroup>, AuditError>,
    ) {
        if e.says_nothing_was_written() || matches!(before, Ok(None)) {
            return;
        }
        self.of.second_look();
        match (before, self.of.store.console_group_row(self.of.issuer, id)) {
            (Ok(Some(before)), Ok(None)) => self.record(DELETE_TOOL, false, &before.id, 0),
            _ => unknown_after_fault(DELETE_TOOL),
        }
    }

    // Refusals.

    /// The refusal of a call: what is wrong with its body, or else what the store did not take.
    /// `ops` are the changes to the members.
    fn why_not(
        &self,
        of_call: Option<ScimError>,
        problems: &[GroupProblem],
        not_members: &NotMembers,
        ops: &[MemberOp],
    ) -> ScimError {
        let groups = not_members.groups.iter().map(String::as_str);
        let mut not_taken: BTreeSet<&str> = groups.collect();
        for problem in problems {
            if let GroupProblem::UnknownMembers(ids) | GroupProblem::MembersFull(ids) = problem {
                not_taken.extend(ids.iter().map(String::as_str));
            }
        }
        let mut why = of_call.unwrap_or_else(|| {
            let first = problems.iter().min_by_key(|p| rank(p));
            first.map_or_else(
                || ScimError::bad_request("invalidValue", "a part of the call was refused"),
                |p| self.of_problem(p),
            )
        });
        let not_ours = not_members.not_ours;
        if !not_taken.is_empty() || not_ours != (0, 0) {
            let text = ids_not_taken(&not_taken, &only_to_leave(ops), not_ours);
            why.detail = format!("{}; {text}", why.detail).into();
        }
        why
    }

    fn of_problem(&self, problem: &GroupProblem) -> ScimError {
        match problem {
            GroupProblem::Refused => {
                ScimError::bad_request("invalidValue", "a part of the call was refused")
            }
            GroupProblem::DisplayNameNotStorable => ScimError::bad_request(
                "invalidValue",
                "displayName must have 1 to 1024 bytes and no NUL",
            ),
            GroupProblem::ExternalIdNotStorable => ScimError::bad_request(
                "invalidValue",
                "externalId must have 1 to 1024 bytes and no NUL",
            ),
            GroupProblem::UnknownMembers(_) => ScimError::bad_request(
                "invalidValue",
                "a member must be the id of a user that is there",
            ),
            GroupProblem::DisplayNameTaken => ScimError::new(
                StatusCode::CONFLICT,
                Some("uniqueness"),
                "another group without an externalId has this displayName",
            ),
            GroupProblem::ExternalIdTaken => ScimError::new(
                StatusCode::CONFLICT,
                Some("uniqueness"),
                "another group has this externalId",
            ),
            GroupProblem::MembersFull(_) => self.full(
                "max_members",
                self.of.bounds.max_members,
                "members of all groups",
            ),
        }
    }

    /// The refusal of a group or a member for which the table has no place.
    fn full(&self, setting: &str, most: usize, what: &str) -> ScimError {
        ScimError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            None,
            format!("the table of {what} is full: it holds [admin_ui.scim] {setting} = {most}"),
        )
    }
}

/// Whether what differs has a record when no session ended: the names, and a mark that was set.
fn has_a_record(before: &ConsoleGroup, after: &ConsoleGroup) -> bool {
    (&before.display_name, &before.external_id) != (&after.display_name, &after.external_id)
        || (after.incomplete && !before.incomplete)
}

/// The store failed, and what it did cannot be told from what it holds.
fn unknown_after_fault(tool: &'static str) {
    tracing::error!(
        tool,
        "the store failed at a change of a group of console accounts, and what it did is not known: \
         members may be signed out, or may still be, without a record"
    );
}

/// What is wrong with the body of `call`, if anything.
fn of_body(call: &GroupCall) -> Option<ScimError> {
    call.problems
        .first()
        .map(|p| ScimError::new(StatusCode::BAD_REQUEST, p.scim_type(), p.detail()))
}

/// Which of several problems the answer names: what cannot be right in this call comes before what
/// could be right later.
fn rank(problem: &GroupProblem) -> u8 {
    match problem {
        GroupProblem::DisplayNameNotStorable | GroupProblem::ExternalIdNotStorable => 0,
        GroupProblem::UnknownMembers(_) => 1,
        GroupProblem::DisplayNameTaken | GroupProblem::ExternalIdTaken => 2,
        GroupProblem::MembersFull(_) => 3,
        GroupProblem::Refused => 4,
    }
}

fn already_there(by_external_id: bool) -> ScimError {
    ScimError::new(
        StatusCode::CONFLICT,
        Some("uniqueness"),
        if by_external_id {
            "a group with this externalId is there already"
        } else {
            "a group with this displayName, and without an externalId, is there already"
        },
    )
}

/// The ids that `ops` only takes out, and never adds or keeps.
fn only_to_leave(ops: &[MemberOp]) -> HashSet<&str> {
    let mut leave = HashSet::new();
    let mut stay = HashSet::new();
    for op in ops {
        match op {
            MemberOp::Remove { ids } => leave.extend(ids.iter().map(String::as_str)),
            MemberOp::Set { ids, .. } | MemberOp::Add { ids } => {
                stay.extend(ids.iter().map(String::as_str));
            }
        }
    }
    leave.retain(|id| !stay.contains(id));
    leave
}

/// The members of a call that the store never gets as such.
struct NotMembers {
    /// The ids of members that are groups.
    groups: Vec<String>,
    /// How many texts cannot be an id: of members to add or to keep, and of members to take out.
    not_ours: (usize, usize),
}

impl NotMembers {
    fn of(call: &mut GroupCall) -> Self {
        let groups = std::mem::take(&mut call.groups);
        Self {
            groups: groups.iter().map(Uuid::to_string).collect(),
            not_ours: call.not_ours,
        }
    }
}

/// Which members were not taken, and which of them, those of `to_leave`, not taken out. Only what
/// has the form of an id of ours is shown: any other text of the call can be a name, or something
/// that was never meant for a log. `not_ours` are the numbers of those, in the same order.
fn ids_not_taken(
    ids: &BTreeSet<&str>,
    to_leave: &HashSet<&str>,
    not_ours: (usize, usize),
) -> String {
    let (out, members): (Vec<&str>, Vec<&str>) =
        ids.iter().copied().partition(|id| to_leave.contains(id));
    let mut room = MAX_SHOWN_IDS;
    let mut parts = Vec::new();
    for (what, ids, not_ours) in [
        ("not taken as members: ", members, not_ours.0),
        ("not taken out: ", out, not_ours.1),
    ] {
        if ids.is_empty() && not_ours == 0 {
            continue;
        }
        let shown: Vec<&str> = ids
            .iter()
            .copied()
            .filter(|id| id_of(id).is_some())
            .take(room)
            .collect();
        room -= shown.len();
        let mut text = format!("{what}{}", shown.join(", "));
        let more = ids.len() - shown.len() + not_ours;
        if more > 0 {
            let and = if shown.is_empty() { "" } else { " and " };
            let _ = write!(text, "{and}{more} more");
        }
        parts.push(text);
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ids of one answer: the first ten, and how many more. Nothing but an id is shown.
    #[test]
    fn an_answer_shows_ten_ids_and_no_other_text() {
        let ids: Vec<String> = (0..12)
            .map(|i| format!("2819c223-7f76-453a-919d-4138619046{i:02}"))
            .collect();
        let shown =
            |ids: &[&str]| ids_not_taken(&ids.iter().copied().collect(), &HashSet::new(), (0, 0));
        let of: Vec<&str> = ids.iter().map(String::as_str).collect();
        assert_eq!(shown(&of[..1]), format!("not taken as members: {}", of[0]));
        assert_eq!(
            shown(&of),
            format!("not taken as members: {} and 2 more", of[..10].join(", "))
        );
        // A text that is no id is only counted.
        let id = |i: usize| -> BTreeSet<&str> { of[..i].iter().copied().collect() };
        let shown = |ids: usize, not_ours| ids_not_taken(&id(ids), &HashSet::new(), not_ours);
        assert_eq!(shown(0, (1, 0)), "not taken as members: 1 more");
        assert_eq!(shown(0, (0, 2)), "not taken out: 2 more");
        assert_eq!(
            shown(1, (3, 1)),
            format!(
                "not taken as members: {} and 3 more; not taken out: 1 more",
                of[0]
            )
        );
        assert!(shown(12, (1, 0)).ends_with(" and 3 more"));
        // Nothing of the call comes to the answer that has not the form of an id.
        assert_eq!(
            ids_not_taken(&BTreeSet::from(["bjensen"]), &HashSet::new(), (0, 0)),
            "not taken as members: 1 more"
        );
    }

    /// Whoever was only to be taken out is told apart. The ten ids are for both.
    #[test]
    fn an_answer_tells_who_was_not_taken_out() {
        let ids: Vec<String> = (0..12)
            .map(|i| format!("2819c223-7f76-453a-919d-4138619046{i:02}"))
            .collect();
        let of: Vec<&str> = ids.iter().map(String::as_str).collect();
        let op = |range: std::ops::Range<usize>| ids[range].to_vec();
        let shown = |ops: &[MemberOp]| {
            ids_not_taken(&of.iter().copied().collect(), &only_to_leave(ops), (0, 0))
        };
        assert_eq!(
            shown(&[MemberOp::Remove { ids: op(0..12) }]),
            format!("not taken out: {} and 2 more", of[..10].join(", "))
        );
        assert_eq!(
            shown(&[
                MemberOp::Add { ids: op(0..8) },
                MemberOp::Remove { ids: op(4..12) },
            ]),
            format!(
                "not taken as members: {}; not taken out: {} and 2 more",
                of[..8].join(", "),
                of[8..10].join(", ")
            )
        );
        // Whoever is added after the removal is wanted as a member.
        let set = MemberOp::Set {
            ids: op(0..12),
            whole: true,
        };
        assert!(!shown(&[MemberOp::Remove { ids: op(0..3) }, set]).contains("taken out"));
    }

    #[test]
    fn the_records_of_a_group_have_one_digest() {
        let digest = records_digest("https://idp.example", "g1");
        assert_eq!(digest, records_digest("https://idp.example", "g1"));
        assert_ne!(digest, records_digest("https://idp.example", "g2"));
        assert_ne!(digest, records_digest("https://other.example", "g1"));
        // A person with the same text as id has other records.
        assert_ne!(
            digest,
            crate::scim::accounts::records_digest("https://idp.example", "g1")
        );
    }
}
