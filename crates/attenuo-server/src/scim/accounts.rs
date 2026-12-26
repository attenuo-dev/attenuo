//! The changes of accounts: each store call with its audit record (ADR-0045 section 8).
//!
//! **Which comes first.** What takes access away (a deactivate, a delete, a refused call that holds
//! an `active: false`) is done first and recorded after it. It stands without its record. What gives
//! access (a create, an `active: true` for an account that is blocked) is recorded first. Without
//! the record it is not done: the same store call is made as a refused one, so that an
//! `active: false` in it still blocks, and the answer is a 503.
//!
//! **Looking first.** A create and an `active: true` look at the stored account before they write a
//! record, so that a repeated call writes none. The store then never gives access that was not
//! recorded: when the look says that nothing changes, the store call is made without the
//! `active: true`, or as a refused create.
//!
//! **Another call between the look and the write.** A record can take seconds, and a call that
//! takes access away waits for nothing. So the store call names the `last_change` of the look
//! ([`attenuo_audit::AccountUpdate::seen_last_change`]): when the person was signed out since, the
//! store gives no access, a second record says that the change was not made, and the answer is a
//! 409. That is about a call that came between the two. One that went ahead before the look, while
//! this one waited for its place, is told by the order in which they arrived ([`super::arrivals`]),
//! with the same answer. Two calls at one moment can still have their records in the other order: a
//! block is made, then a whole other call runs, then the block is recorded.
//! `GET /admin/console/accounts` says what is true.
//!
//! **When the log cannot say whether it has the first record** ([`AuditError::OutcomeUnknown`]),
//! nothing is changed, and the second record is tried here too: the first may be in the log.
//!
//! **After a store fault** the account is looked at again, unless the error says for certain that
//! nothing was written ([`AuditError::says_nothing_was_written`]). A second record then says that
//! the change was not made, or that this is not known. It is best effort: when it cannot be
//! written, the error log has it.
//!
//! **What a record holds.** Its arguments are the issuer and the `externalId`, and nothing else, so
//! the records of one person all have the same `arguments_digest` ([`records_digest`]).
//! `GET /admin/console/accounts` shows it, and `GET /admin/audit?arguments_digest=` finds them.
//! How many sessions ended is in the log and in a metric.
//!
//! **One of a few places.** A call of the provider has a place among those inside the store
//! ([`super::store_places`]) for as long as it makes store calls, and no longer. [`in_store`] waits
//! for one before the call has a thread. It writes the records that can wait once the place is free.
//! The first record of a change that gives access cannot wait: for that one the call steps out and
//! comes back, so that a slow signer holds no deactivate up. A panic loses no record that waits: it
//! is written when [`Accounts`] is dropped.
//!
//! Everything here blocks: it runs in [`in_store`], as one step that ends also when the caller has
//! gone away.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use attenuo_audit::{
    is_storable_account_text, AccountBounds, AccountCreate, AccountProblem, AccountState,
    AccountUpdated, AuditError, ConsoleAccount, ConsoleAccountStore, NewAccount,
    ACCOUNT_DEACTIVATE_TOOL, ACCOUNT_DELETE_TOOL, ACCOUNT_REFUSED_CALL,
};
use attenuo_core::Decision;
use axum::http::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;

use super::arrivals::{Arrival, Name};
use super::limits::{limits_of, ScimLimits};
use super::read::{Problem, UserCall};
use super::store_places::{InStore, Turn};
use super::{not_configured, ScimError};
use crate::config::UnknownAccountsRule;
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::routes::{
    audit_platform, audit_taken_action, not_audited, platform_audit, Slack, REASON_ADMIN_ACTION,
};
use crate::state::AppState;

/// The tool of the record of an account that was created.
pub(crate) const CREATE_TOOL: &str = "admin.console.accounts.create";
/// The tool of the record of a block that was lifted.
pub(crate) const ACTIVATE_TOOL: &str = "admin.console.accounts.activate";
/// The tools of the records of a block and of a delete.
pub(crate) const DEACTIVATE_TOOL: &str = ACCOUNT_DEACTIVATE_TOOL;
pub(crate) const DELETE_TOOL: &str = ACCOUNT_DELETE_TOOL;

/// The `reason` of the second record of a create or an activate that was recorded and then not
/// done.
pub(crate) const NOT_APPLIED: &str = "change_not_applied";
/// The same when the store could not say whether it was done.
pub(crate) const MAYBE_APPLIED: &str = "change_outcome_unknown";

/// The name of the provider in the audit log: `scim:` and `[admin_ui.scim] name`. No operator can
/// have it, because an operator's name has no colon
/// ([`crate::operators::check_operator_name`]).
fn who(name: &str) -> AdminIdentity {
    AdminIdentity {
        name: format!("scim:{name}"),
        ..crate::takeover::who()
    }
}

/// The arguments of every record of one person.
fn arguments(issuer: &str, external_id: &str) -> Value {
    json!({ "issuer": issuer, "external_id": external_id })
}

/// The `arguments_digest` of every record of the person.
pub(crate) fn records_digest(issuer: &str, external_id: &str) -> String {
    attenuo_core::digest::sha256_json(&arguments(issuer, external_id))
}

/// The accounts of the provider in force, for one call. The groups ([`super::group_calls`]) are
/// built on it.
pub(crate) struct Accounts<'a> {
    pub(super) state: &'a AppState,
    pub(super) store: &'a dyn ConsoleAccountStore,
    pub(super) limits: &'a ScimLimits,
    /// `unknown_accounts = "allow"`: a person without an account may sign in.
    unknown_may_sign_in: bool,
    pub(super) issuer: &'a str,
    pub(super) who: AdminIdentity,
    pub(super) bounds: AccountBounds,
    pub(super) now: OffsetDateTime,
    /// The place of the call among those inside the store. Without one this is no call of the
    /// provider.
    place: Cell<Option<InStore>>,
    /// The records that wait until the call has left the store.
    late: RefCell<VecDeque<LateRecord>>,
    /// When the call arrived, for one that changes an account.
    arrival: Option<Arc<Arrival>>,
}

/// A record that is written after the store calls.
#[derive(Clone)]
enum LateRecord {
    /// A change that is made.
    Done {
        tool: &'static str,
        reason: &'static str,
        arguments: Value,
        slack: Slack,
    },
    /// The second record of a change that was recorded and not made.
    Denied {
        tool: &'static str,
        reason: &'static str,
        arguments: Value,
    },
}

/// Run `f`, which makes the store calls of one call of the provider, and then `answer`, which makes
/// none. The call waits for its place in the store first, in the line of `turn`.
pub(super) async fn in_store<T, R>(
    state: &Arc<AppState>,
    turn: Turn,
    f: impl FnOnce(&Accounts<'_>) -> Result<T, ScimError> + Send + 'static,
    answer: impl FnOnce(T) -> Result<R, ScimError> + Send + 'static,
) -> Result<R, ScimError>
where
    R: Send + 'static,
{
    run(state, None, turn, f, answer).await
}

/// The same for a call that changes an account, and that has arrived at `arrival`.
pub(super) async fn change_in_store<R>(
    state: &Arc<AppState>,
    arrival: Arc<Arrival>,
    turn: Turn,
    f: impl FnOnce(&Accounts<'_>) -> Result<R, ScimError> + Send + 'static,
) -> Result<R, ScimError>
where
    R: Send + 'static,
{
    run(state, Some(arrival), turn, f, Ok).await
}

async fn run<T, R>(
    state: &Arc<AppState>,
    arrival: Option<Arc<Arrival>>,
    turn: Turn,
    f: impl FnOnce(&Accounts<'_>) -> Result<T, ScimError> + Send + 'static,
    answer: impl FnOnce(T) -> Result<R, ScimError> + Send + 'static,
) -> Result<R, ScimError>
where
    R: Send + 'static,
{
    let place = limits_of(state)?.store_places.enter(turn).await;
    state
        .blocking(move |state| {
            let mut accounts = Accounts::of(state).ok_or_else(not_configured)?;
            accounts.arrival = arrival;
            accounts.place.set(Some(place));
            let done = f(&accounts);
            // A change of an account or a group moves the counters that a console sign-in starts at.
            if let Some(oidc) = state.console_oidc() {
                oidc.sessions().forget_counters();
            }
            accounts.leave_store();
            answer(done?)
        })
        .await
}

impl<'a> Accounts<'a> {
    /// `None` without `[admin_ui.scim]`.
    pub(crate) fn of(state: &'a AppState) -> Option<Self> {
        let oidc = state.console_oidc()?;
        let section = state.console_scim()?.section();
        Some(Self {
            state,
            store: state.unscoped_leases().as_ref(),
            limits: state.scim_limits.as_deref()?,
            unknown_may_sign_in: section.unknown_accounts == UnknownAccountsRule::Allow,
            issuer: oidc.issuer(),
            who: who(&section.name),
            bounds: AccountBounds {
                sessions: *oidc.sessions().limits(),
                max_accounts: section.max_accounts,
                max_groups: section.max_groups,
                max_members: section.max_members,
            },
            now: state.now(),
            place: Cell::new(None),
            late: RefCell::default(),
            arrival: None,
        })
    }

    /// The last store call was made: give the place up, and write the records that waited.
    fn leave_store(&self) {
        drop(self.place.take());
        #[cfg(test)]
        if !self.late.borrow().is_empty() {
            self.limits.run_hook(super::limits::Step::LateRecords);
        }
        loop {
            // One at a time, so that a panic leaves the others to `drop`.
            let next = self.late.borrow_mut().pop_front();
            let Some(record) = next else { return };
            self.write(record);
        }
    }

    /// The call says that the person of `row` may not sign in, and is about to ask the store for it:
    /// no call that arrived before it may undo that. `id` is the one that the call names.
    fn takes_access(&self, id: &str, row: Option<&ConsoleAccount>) {
        if let Some(arrival) = &self.arrival {
            arrival.takes_access(&[Name::Id(id)]);
            if let Some(row) = row {
                arrival.takes_access(&names_of(row));
            }
        }
    }

    /// The refusal of a call that gives access to the account with one of `names`, when one that
    /// arrived later took access away from it. It has to look at the account first.
    fn overtaken(&self, names: &[Name<'_>]) -> Option<ScimError> {
        let arrival = self.arrival.as_ref()?;
        arrival.is_overtaken(names).then(changed_meanwhile)
    }

    /// The issuer whose accounts these are.
    pub(crate) fn issuer(&self) -> &str {
        self.issuer
    }

    /// `[admin_ui.scim] max_accounts`.
    pub(crate) fn max_accounts(&self) -> usize {
        self.bounds.max_accounts
    }

    /// The store, for the calls that only read.
    pub(crate) fn store(&self) -> &dyn ConsoleAccountStore {
        self.store
    }

    /// Create the account of `call`. `refused` is what is wrong with the call beside its body.
    ///
    /// # Errors
    ///
    /// Why no account was made.
    pub(crate) fn create(
        &self,
        call: &UserCall,
        refused: Option<ScimError>,
    ) -> Result<ConsoleAccount, ScimError> {
        let mut new = call.to_new();
        let mut why_not = refused.or_else(|| call.problems.first().map(|p| of_problem(*p)));
        // Whether the person could sign in before this call, as far as is known.
        let mut could_sign_in = false;
        let user_name = new.user_name.clone().unwrap_or_default();
        let external_id = new.external_id.clone();
        let mut names = vec![Name::ExternalId(&external_id), Name::User(&user_name)];
        let deleted_id;
        if let (false, Some(arrival)) = (new.active, &self.arrival) {
            arrival.takes_access(&names);
        }
        if why_not.is_none() {
            #[cfg(test)]
            self.limits.run_hook(super::limits::Step::Look);
            // The store answers the same; here it is known before a record is written.
            match self.look_before_create(&new.external_id, new.user_name.as_deref()) {
                Ok(row) => {
                    could_sign_in = row.is_none() && self.unknown_may_sign_in;
                    new.seen_last_change = Some(row.as_ref().map_or(0, |a| a.last_change));
                    deleted_id = row.map(|a| a.id);
                    names.extend(deleted_id.as_deref().map(Name::Id));
                    if new.active {
                        why_not = self.overtaken(&names);
                    }
                }
                Err(e) => why_not = Some(e),
            }
        }
        if why_not.is_none() {
            let names = if new.active { &names[..] } else { &[] };
            why_not = self.record_first(CREATE_TOOL, &new.external_id, names)?;
        }
        let recorded = why_not.is_none();
        new.refused = !recorded;
        // Only to know after a store fault whether this call blocked the person.
        let before = (!recorded && !new.active).then(|| {
            self.store
                .console_account_row(self.issuer, &new.external_id)
        });
        #[cfg(test)]
        self.limits.run_hook(super::limits::Step::Write);
        let created =
            self.store
                .console_create_account(self.issuer, &new, &self.bounds, self.unix());
        let created = match created {
            Ok(created) => created,
            Err(e) => {
                if recorded {
                    self.after_failed_create(&e, &new, could_sign_in);
                } else if let Some(before) = before {
                    self.after_failed_block(&e, before, ACCOUNT_REFUSED_CALL, || {
                        self.store
                            .console_account_row(self.issuer, &new.external_id)
                    });
                }
                return Err(e.into());
            }
        };
        // An account that is there is a 409, whatever else is wrong with the call.
        let is_there = matches!(created, AccountCreate::Exists { .. });
        let (answer, sessions, blocked) = match created {
            AccountCreate::Created {
                account, sessions, ..
            } => {
                if !account.usable() {
                    // The last record of a person says whether they may sign in.
                    self.record_taken(
                        DEACTIVATE_TOOL,
                        REASON_ADMIN_ACTION,
                        &account.external_id,
                        could_sign_in || sessions > 0,
                    );
                }
                self.changed(CREATE_TOOL, Some(&account.id), sessions, false);
                return Ok(account);
            }
            AccountCreate::Exists {
                before,
                after,
                sessions,
            } => {
                could_sign_in = before.usable();
                (already_there(), sessions, after.held != before.held)
            }
            AccountCreate::Refused { problems, sessions } => {
                (of_problems(&problems), sessions, false)
            }
            AccountCreate::UserNameTaken { sessions } => (user_name_taken(), sessions, false),
            AccountCreate::Full { sessions } => (self.full(), sessions, false),
        };
        if recorded {
            // Another call was between the look and the write.
            self.deny(CREATE_TOOL, NOT_APPLIED, &new.external_id);
        }
        if sessions > 0 || blocked {
            self.record_taken(
                DEACTIVATE_TOOL,
                ACCOUNT_REFUSED_CALL,
                &new.external_id,
                could_sign_in || sessions > 0,
            );
            self.changed(DEACTIVATE_TOOL, None, sessions, true);
        }
        Err(why_not.filter(|_| !is_there).unwrap_or(answer))
    }

    /// The row of `external_id` before a create with `user_name`: none, or a deleted one.
    ///
    /// # Errors
    ///
    /// Why the create will make no account.
    fn look_before_create(
        &self,
        external_id: &str,
        user_name: Option<&str>,
    ) -> Result<Option<ConsoleAccount>, ScimError> {
        let Some(user_name) = user_name else {
            return Err(of_problem(Problem::UserNameMissing));
        };
        if !is_storable_account_text(external_id) {
            return Err(of_problems(&[AccountProblem::ExternalIdNotStorable]));
        }
        if !is_storable_account_text(user_name) {
            return Err(of_problems(&[AccountProblem::UserNameNotStorable]));
        }
        let row = self.store.console_account_row(self.issuer, external_id)?;
        if row
            .as_ref()
            .is_some_and(|a| a.state != AccountState::Deleted)
        {
            return Err(already_there());
        }
        if self
            .store
            .console_account_by_user_name(self.issuer, user_name)?
            .is_some()
        {
            return Err(user_name_taken());
        }
        if row.is_none()
            && self.store.console_count_accounts(self.issuer)?.total() >= self.bounds.max_accounts
        {
            return Err(self.full());
        }
        Ok(row)
    }

    /// Change the account `id`: `atomic` for a `PATCH`. `refused` is what is wrong with the call
    /// beside its body. Gives the account as it is now.
    ///
    /// # Errors
    ///
    /// Why the call was refused. An `active: false` in it has blocked the account all the same.
    pub(crate) fn update(
        &self,
        id: &str,
        call: &UserCall,
        atomic: bool,
        refused: Option<ScimError>,
    ) -> Result<ConsoleAccount, ScimError> {
        let mut update = call.to_update(atomic);
        let mut why_not = refused.or_else(|| call.problems.first().map(|p| of_problem(*p)));
        #[cfg(test)]
        self.limits.run_hook(super::limits::Step::Look);
        // A block does not wait for this look, nor depend on it.
        let before = self.store.console_account(self.issuer, id);
        if call.takes_away() {
            self.takes_access(id, before.as_ref().ok().and_then(Option::as_ref));
        }
        let mut recorded = None;
        if why_not.is_none() && update.active.last() == Some(&true) {
            match &before {
                Err(e) => why_not = Some(look_failed(e)),
                Ok(None) => return Err(ScimError::no_such_resource()),
                Ok(Some(account)) => match self.why_not_update(account, &update) {
                    Err(e) => why_not = Some(e.into()),
                    Ok(Some(e)) => why_not = Some(e),
                    // Also for an account that is active: the later call can have failed.
                    Ok(None) if self.overtaken(&names_of(account)).is_some() => {
                        why_not = Some(changed_meanwhile());
                    }
                    Ok(None) if account.usable() && !call.takes_away() => {
                        // It is active already. Without the word, this call cannot lift a block
                        // that another one sets meanwhile, for which there would be no record.
                        update.active.clear();
                    }
                    Ok(None) => {
                        update.seen_last_change = Some(account.last_change);
                        let names = names_of(account);
                        match self.record_first(ACTIVATE_TOOL, &account.external_id, &names)? {
                            None => recorded = Some(account.external_id.clone()),
                            Some(e) => why_not = Some(e),
                        }
                    }
                },
            }
        }
        update.refused = why_not.is_some();
        #[cfg(test)]
        self.limits.run_hook(super::limits::Step::Write);
        let updated =
            self.store
                .console_update_account(self.issuer, id, &update, &self.bounds, self.unix());
        let updated = match updated {
            Ok(Some(updated)) => updated,
            Ok(None) => {
                if let Some(external_id) = &recorded {
                    self.deny(ACTIVATE_TOOL, NOT_APPLIED, external_id);
                }
                return Err(ScimError::no_such_resource());
            }
            Err(e) => {
                if let (Some(external_id), Ok(Some(before))) = (&recorded, &before) {
                    self.after_failed_activate(&e, external_id, before);
                } else if call.takes_away() && !matches!(before, Ok(None)) {
                    let reason = if update.refused {
                        ACCOUNT_REFUSED_CALL
                    } else {
                        REASON_ADMIN_ACTION
                    };
                    self.after_failed_block(&e, before, reason, || {
                        self.store.console_account(self.issuer, id)
                    });
                }
                return Err(e.into());
            }
        };
        self.updated(&updated, recorded.as_deref(), update.refused);
        if let Some(why_not) = why_not {
            return Err(why_not);
        }
        if !updated.problems.is_empty() {
            return Err(of_problems(&updated.problems));
        }
        Ok(updated.after)
    }

    /// Why the store will refuse an update that this call wants recorded first, if so.
    fn why_not_update(
        &self,
        account: &ConsoleAccount,
        update: &attenuo_audit::AccountUpdate,
    ) -> Result<Option<ScimError>, AuditError> {
        let storable = |text: &Option<String>| text.as_deref().is_none_or(is_storable_account_text);
        let problem = if !storable(&update.external_id) {
            AccountProblem::ExternalIdNotStorable
        } else if update
            .external_id
            .as_ref()
            .is_some_and(|e| *e != account.external_id)
        {
            AccountProblem::ExternalIdChanged
        } else if !storable(&update.user_name) {
            AccountProblem::UserNameNotStorable
        } else {
            let holder = match &update.user_name {
                Some(name) => self.store.console_account_by_user_name(self.issuer, name)?,
                None => None,
            };
            if holder.is_none_or(|h| h.id == account.id) {
                return Ok(None);
            }
            AccountProblem::UserNameTaken
        };
        Ok(Some(of_problems(&[problem])))
    }

    /// The records, the log line and the metrics of an update that the store has answered.
    fn updated(&self, updated: &AccountUpdated, recorded: Option<&str>, refused: bool) {
        let AccountUpdated {
            before,
            after,
            problems,
            sessions,
        } = updated;
        let refused = refused || !problems.is_empty();
        let access_changed = (before.state, before.held) != (after.state, after.held);
        if let (Some(external_id), true) = (recorded, refused) {
            // Another call was between the look and the write.
            self.deny(ACTIVATE_TOOL, NOT_APPLIED, external_id);
        }
        let activated = recorded.is_some() && !refused;
        if !activated && (access_changed || *sessions > 0) {
            let reason = if refused {
                ACCOUNT_REFUSED_CALL
            } else {
                REASON_ADMIN_ACTION
            };
            self.record_taken(
                DEACTIVATE_TOOL,
                reason,
                &after.external_id,
                before.usable() || *sessions > 0,
            );
        }
        if access_changed || *sessions > 0 {
            let tool = if activated {
                ACTIVATE_TOOL
            } else {
                DEACTIVATE_TOOL
            };
            self.changed(tool, Some(&after.id), *sessions, refused);
        }
    }

    /// Delete the account `id`.
    ///
    /// # Errors
    ///
    /// 404 when no account has the id, or it is deleted already.
    pub(crate) fn delete(&self, id: &str) -> Result<(), ScimError> {
        let before = self.store.console_account(self.issuer, id);
        self.takes_access(id, before.as_ref().ok().and_then(Option::as_ref));
        #[cfg(test)]
        self.limits.run_hook(super::limits::Step::Write);
        let deleted = self
            .store
            .console_delete_account(self.issuer, id, &self.bounds, self.unix());
        match deleted {
            Ok(Some(deleted)) => {
                self.record_taken(
                    DELETE_TOOL,
                    REASON_ADMIN_ACTION,
                    &deleted.before.external_id,
                    deleted.before.usable() || deleted.sessions > 0,
                );
                self.changed(
                    DELETE_TOOL,
                    Some(&deleted.before.id),
                    deleted.sessions,
                    false,
                );
                Ok(())
            }
            Ok(None) => Err(ScimError::no_such_resource()),
            Err(e) => {
                self.after_failed_delete(&e, before);
                Err(e.into())
            }
        }
    }

    /// The accounts now, for the metrics and the warning about a table that is nearly full. A
    /// store fault leaves the last numbers. A change of an account changes no number of the groups:
    /// the memberships of a deleted account stay.
    pub(crate) fn count(&self) {
        #[cfg(test)]
        self.limits.run_hook(super::limits::Step::Changed);
        match self.store.console_count_accounts(self.issuer) {
            Ok(counts) => self.limits.counted(counts, std::time::Instant::now()),
            Err(e) => tracing::warn!(error = %e, "the console accounts could not be counted"),
        }
    }

    pub(super) fn unix(&self) -> i64 {
        self.now.unix_timestamp()
    }

    /// The refusal of a create for which the table has no place.
    fn full(&self) -> ScimError {
        ScimError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            None,
            format!(
                "the table of accounts is full: it holds [admin_ui.scim] max_accounts = {}, \
                 deleted ones included",
                self.bounds.max_accounts
            ),
        )
    }

    // Records.

    /// The record of a change that gives access, before it is made; why there is none. When the log
    /// cannot say whether it has the record, a second one says that the change was not made.
    ///
    /// The call is not inside the store meanwhile: a signer can be slow, and a call that takes access
    /// away must not wait for it. When one that arrived later took access away from one of `names`
    /// meanwhile, the change is not made either.
    ///
    /// # Errors
    ///
    /// The call finds no place in the store again. Then it ends here, with nothing changed.
    fn record_first(
        &self,
        tool: &'static str,
        external_id: &str,
        names: &[Name<'_>],
    ) -> Result<Option<ScimError>, ScimError> {
        if let Err(e) = self.state.leadership.may_change() {
            return Ok(Some(e.into()));
        }
        let out = self.place.take().map(InStore::step_out);
        #[cfg(test)]
        self.limits.run_hook(super::limits::Step::FirstRecord);
        let written = audit_platform(
            self.state,
            &self.who,
            tool,
            Decision::Allow,
            REASON_ADMIN_ACTION,
            Vec::new(),
            arguments(self.issuer, external_id),
            self.now,
        );
        let may_have_it = match &written {
            Ok(_) => true,
            Err(e) => e.stable_code() == "audit_outcome_unknown",
        };
        if let Some(out) = out {
            match out.come_back(self.state.limits.request_timeout()) {
                Some(place) => self.place.set(Some(place)),
                None => {
                    if may_have_it {
                        self.deny(tool, NOT_APPLIED, external_id);
                    }
                    return Err(ScimError::from(
                        ApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "temporarily_unavailable",
                            "too many other calls are in progress; retry later",
                        )
                        .with_retry_after(1),
                    ));
                }
            }
        }
        let why_not = match written {
            Ok(_) => self.overtaken(names),
            Err(e) => {
                let refusal = not_audited(tool, &e);
                Some(ScimError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    None,
                    format!("{}: {}", refusal.stable_code(), refusal.detail),
                ))
            }
        };
        if why_not.is_some() && may_have_it {
            self.deny(tool, NOT_APPLIED, external_id);
        }
        Ok(why_not)
    }

    /// The second record of a change that was recorded and then not made, best effort.
    fn deny(&self, tool: &'static str, reason: &'static str, external_id: &str) {
        self.record(LateRecord::Denied {
            tool,
            reason,
            arguments: arguments(self.issuer, external_id),
        });
    }

    /// The record of access that was taken away. The change stands when it cannot be written. It
    /// may use the slack of the audit log only when the person `could_sign_in` before the call, or
    /// had a session. So each use needs a create, an activate or a sign-in before it, whose
    /// record may not use the slack. A provider that only repeats itself cannot use it up.
    fn record_taken(
        &self,
        tool: &'static str,
        reason: &'static str,
        external_id: &str,
        could_sign_in: bool,
    ) {
        let slack = if could_sign_in { Slack::Use } else { Slack::No };
        self.record_done(tool, reason, arguments(self.issuer, external_id), slack);
    }

    /// The record of a change that is made already.
    pub(super) fn record_done(
        &self,
        tool: &'static str,
        reason: &'static str,
        arguments: Value,
        slack: Slack,
    ) {
        self.record(LateRecord::Done {
            tool,
            reason,
            arguments,
            slack,
        });
    }

    /// Write `record` once the call has left the store: at once when it is not inside.
    fn record(&self, record: LateRecord) {
        let place = self.place.take();
        if place.is_none() {
            return self.write(record);
        }
        self.place.set(place);
        self.late.borrow_mut().push_back(record);
    }

    fn write(&self, record: LateRecord) {
        #[cfg(test)]
        self.limits.run_hook(super::limits::Step::LateRecord);
        match record {
            LateRecord::Done {
                tool,
                reason,
                arguments,
                slack,
            } => match platform_audit(self.state) {
                Ok(audit) => {
                    audit_taken_action(
                        self.state,
                        &audit,
                        &self.who,
                        tool,
                        reason,
                        Vec::new(),
                        arguments,
                        self.now,
                        slack,
                    );
                }
                Err(e) => {
                    let e = AuditError::Storage(e.detail);
                    crate::routes::log_unaudited(
                        &self.state.metrics,
                        &self.who,
                        tool,
                        &arguments,
                        "",
                        &e,
                    );
                }
            },
            LateRecord::Denied {
                tool,
                reason,
                arguments,
            } => {
                let written = audit_platform(
                    self.state,
                    &self.who,
                    tool,
                    Decision::Deny,
                    reason,
                    Vec::new(),
                    arguments,
                    self.now,
                );
                if let Err(e) = written {
                    tracing::error!(
                        tool,
                        reason,
                        error = ?e.detail,
                        "the log holds, or may hold, a record of a change of a console account that \
                         was not made, or may not have been, and the record that says so could not \
                         be written"
                    );
                }
            }
        }
    }

    // After a store fault.

    /// The create failed after its record was written: say what is known.
    fn after_failed_create(&self, e: &AuditError, new: &NewAccount, could_sign_in: bool) {
        if e.says_nothing_was_written() {
            return self.deny(CREATE_TOOL, NOT_APPLIED, &new.external_id);
        }
        self.second_look();
        match self
            .store
            .console_account_row(self.issuer, &new.external_id)
        {
            // The first record is right. The last one says whether the person may sign in.
            Ok(Some(row)) if row.state != AccountState::Deleted => {
                if !new.active && !row.usable() {
                    self.record_taken(
                        DEACTIVATE_TOOL,
                        REASON_ADMIN_ACTION,
                        &new.external_id,
                        could_sign_in,
                    );
                }
            }
            // The commit can still go through, so a row that is not there proves nothing.
            _ => self.deny(CREATE_TOOL, MAYBE_APPLIED, &new.external_id),
        }
    }

    /// The same for the update of `before` that was recorded as an activate.
    fn after_failed_activate(&self, e: &AuditError, external_id: &str, before: &ConsoleAccount) {
        if e.says_nothing_was_written() {
            return self.deny(ACTIVATE_TOOL, NOT_APPLIED, external_id);
        }
        self.second_look();
        match self.store.console_account_row(self.issuer, external_id) {
            // The first record is right.
            Ok(Some(now)) if now.id == before.id && now.usable() && was_written(before, &now) => {}
            _ => self.deny(ACTIVATE_TOOL, MAYBE_APPLIED, external_id),
        }
    }

    /// A call that says that a person may not sign in failed, and nothing was recorded for it:
    /// when the row that `look` finds was blocked since `before`, or that is not known, the block
    /// has its record.
    fn after_failed_block(
        &self,
        e: &AuditError,
        before: Result<Option<ConsoleAccount>, AuditError>,
        reason: &'static str,
        look: impl FnOnce() -> Result<Option<ConsoleAccount>, AuditError>,
    ) {
        if e.says_nothing_was_written() {
            return;
        }
        self.second_look();
        // Without a row, nothing says whether the person's sessions ended.
        let had_no_row = matches!(before, Ok(None));
        let before = before.ok().flatten();
        match look() {
            Ok(Some(now)) if !now.usable() && !had_no_row => {
                let is_new = before
                    .as_ref()
                    .is_none_or(|b| (b.state, b.held) != (now.state, now.held));
                if is_new {
                    let could_sign_in = before.is_some_and(|b| b.usable());
                    self.record_taken(DEACTIVATE_TOOL, reason, &now.external_id, could_sign_in);
                }
            }
            _ => self.unknown_after_fault(DEACTIVATE_TOOL),
        }
    }

    /// The same for the delete of `before`.
    fn after_failed_delete(
        &self,
        e: &AuditError,
        before: Result<Option<ConsoleAccount>, AuditError>,
    ) {
        if e.says_nothing_was_written() || matches!(before, Ok(None)) {
            return;
        }
        self.second_look();
        let Ok(Some(before)) = before else {
            return self.unknown_after_fault(DELETE_TOOL);
        };
        let row = self
            .store
            .console_account_row(self.issuer, &before.external_id);
        match row {
            Ok(Some(a)) if a.id == before.id && a.state == AccountState::Deleted => {
                self.record_taken(
                    DELETE_TOOL,
                    REASON_ADMIN_ACTION,
                    &before.external_id,
                    before.usable(),
                );
            }
            _ => self.unknown_after_fault(DELETE_TOOL),
        }
    }

    /// The store failed, and what it did cannot be told from what it holds.
    fn unknown_after_fault(&self, tool: &'static str) {
        tracing::error!(
            tool,
            "the store failed at a change of a console account that takes access away, and what it \
             did is not known: the account may be blocked, or may still become so, without a \
             record"
        );
    }

    /// Tests: a step before the look after a fault.
    pub(super) fn second_look(&self) {
        #[cfg(test)]
        self.limits.run_hook(super::limits::Step::SecondLook);
    }

    /// The log line and the metrics of a call that changed who may sign in.
    fn changed(&self, tool: &str, id: Option<&str>, sessions: usize, refused: bool) {
        tracing::info!(
            tool,
            account = id,
            sessions_ended = sessions,
            refused_call = refused,
            "the identity provider changed a console account"
        );
        self.limits.metrics.sessions_ended(sessions);
        self.count();
    }
}

/// A panic between a change and its record leaves the record here. The place is free first, as ever.
/// When writing it panics too, the error log has it, and the count of the actions without a record.
impl Drop for Accounts<'_> {
    fn drop(&mut self) {
        drop(self.place.take());
        for record in self.late.take() {
            let (LateRecord::Done {
                tool, arguments, ..
            }
            | LateRecord::Denied {
                tool, arguments, ..
            }) = record.clone();
            if catch_unwind(AssertUnwindSafe(|| self.write(record))).is_err() {
                let e = AuditError::Storage("a panic stopped the write of the record".into());
                crate::routes::log_unaudited(
                    &self.state.metrics,
                    &self.who,
                    tool,
                    &arguments,
                    "",
                    &e,
                );
            }
        }
    }
}

/// Everything that names an account.
fn names_of(account: &ConsoleAccount) -> [Name<'_>; 3] {
    [
        Name::Id(&account.id),
        Name::ExternalId(&account.external_id),
        Name::User(&account.user_name),
    ]
}

/// Whether a write came between `before` and `now`: each one that signs the person out raises
/// `last_change`, and each other one changes the state or the mark.
fn was_written(before: &ConsoleAccount, now: &ConsoleAccount) -> bool {
    (before.state, before.held, before.last_change) != (now.state, now.held, now.last_change)
}

/// The store could not be read before a change that gives access. The cause is in the log.
fn look_failed(e: &AuditError) -> ScimError {
    tracing::error!(error = %e, "a console account could not be read before its change");
    ScimError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        None,
        format!("server_error: {}", crate::error::INTERNAL_DETAIL),
    )
}

fn already_there() -> ScimError {
    ScimError::new(
        StatusCode::CONFLICT,
        Some("uniqueness"),
        "an account with this externalId is there already",
    )
}

/// The refusal of a call that gives access, when the person was signed out after the look. The
/// provider can send it again: the state that it asks for may still be wanted.
fn changed_meanwhile() -> ScimError {
    ScimError::new(
        StatusCode::CONFLICT,
        None,
        "the account was changed by another call; read it and send the call again if it is still \
         wanted",
    )
}

fn user_name_taken() -> ScimError {
    ScimError::new(
        StatusCode::CONFLICT,
        Some("uniqueness"),
        "another account has this userName; delete that account before its userName is given to \
         someone else",
    )
}

/// The refusal of a part of a body.
fn of_problem(problem: Problem) -> ScimError {
    ScimError::new(
        StatusCode::BAD_REQUEST,
        problem.scim_type(),
        problem.detail(),
    )
}

/// The refusal of a call by the store: the first problem that says more than "refused".
fn of_problems(problems: &[AccountProblem]) -> ScimError {
    let problem = problems
        .iter()
        .find(|p| **p != AccountProblem::Refused)
        .unwrap_or(&AccountProblem::Refused);
    match problem {
        AccountProblem::Refused => ScimError::bad_request("invalidValue", "the call was refused"),
        AccountProblem::UserNameNotStorable => ScimError::bad_request(
            "invalidValue",
            "userName must have 1 to 1024 bytes, also in lower case, and no NUL",
        ),
        AccountProblem::ExternalIdNotStorable => ScimError::bad_request(
            "invalidValue",
            "externalId must have 1 to 1024 bytes, also in lower case, and no NUL",
        ),
        AccountProblem::ExternalIdChanged => ScimError::bad_request(
            "mutability",
            "externalId names the person and cannot change. This account, with its userName, \
             belongs to another person: delete it first, then create the new one",
        ),
        AccountProblem::UserNameTaken => user_name_taken(),
        AccountProblem::ChangedMeanwhile => changed_meanwhile(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No operator of a config can have the provider's subject, whatever the provider's name is.
    #[test]
    fn no_operator_can_have_the_providers_subject() {
        for name in ["corp-idp", "a", "scim"] {
            let who = who(name);
            assert_eq!(who.subject(), format!("urn:attenuo:admin:scim:{name}"));
            assert!(crate::operators::check_operator_name(&who.name).is_err());
        }
        assert!(crate::operators::check_operator_name("scim").is_ok());
        assert_ne!(who("a").name, "scim");
    }

    /// The digest is that of the records' arguments, and tells persons and issuers apart.
    #[test]
    fn the_digest_is_one_for_each_person() {
        let digest = records_digest("https://idp.example", "ext-1");
        assert_eq!(
            digest,
            attenuo_core::ToolCall::new(
                "attenuo",
                DELETE_TOOL,
                arguments("https://idp.example", "ext-1")
            )
            .arguments_digest()
        );
        assert_ne!(digest, records_digest("https://idp.example", "EXT-1"));
        assert_ne!(digest, records_digest("https://other.example", "ext-1"));
    }

    /// Every refusal of the store has a `scimType` of RFC 7644 table 9, but for a call that another
    /// one overtook, and the texts say what to do.
    #[test]
    fn a_refusal_of_the_store_says_what_to_do() {
        for (problem, status, scim_type, says) in [
            (
                AccountProblem::Refused,
                400,
                Some("invalidValue"),
                "refused",
            ),
            (
                AccountProblem::UserNameNotStorable,
                400,
                Some("invalidValue"),
                "userName",
            ),
            (
                AccountProblem::ExternalIdNotStorable,
                400,
                Some("invalidValue"),
                "externalId",
            ),
            (
                AccountProblem::ExternalIdChanged,
                400,
                Some("mutability"),
                "delete it first",
            ),
            (
                AccountProblem::UserNameTaken,
                409,
                Some("uniqueness"),
                "delete",
            ),
            (
                AccountProblem::ChangedMeanwhile,
                409,
                None,
                "send the call again",
            ),
        ] {
            let body = of_problems(&[AccountProblem::Refused, problem]).body();
            assert_eq!(body["status"], status.to_string());
            assert_eq!(body.get("scimType").and_then(Value::as_str), scim_type);
            assert!(body["detail"].as_str().unwrap().contains(says), "{body}");
        }
    }
}
