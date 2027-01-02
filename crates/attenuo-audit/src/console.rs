//! Console sign-in state (`[admin_ui.oidc]`, ADR-0039 section 9): the console sessions
//! (`console_sessions`, schema version 12), and what ends a sign-in in progress (ADR-0050,
//! `SIGN_INS_SCHEMA`): the marks of the used ones (`console_used_sign_ins`) and the *cancel
//! counter* of `console_scim_state`.
//!
//! **A sign-in in progress has no row.** The browser that started it keeps it, sealed
//! (`attenuo-server`'s `console_oidc`), with the two counters of its start
//! ([`SignInCounters`]). A callback brings it back as a [`ConsoleSignIn`].
//!
//! **Platform rows.** Console operators are platform operators today (a role mapping's scope is
//! `platform` or absent), so these tables have no `tenant` column and the trait takes no
//! tenant: [`ConsoleSessionStore`] is implemented by the unscoped stores only, like
//! [`ReplayStore`](crate::ReplayStore).
//!
//! **No secret is stored.** Every key is a SHA-256: of the session id (the 32 random bytes of
//! the session cookie), of the session's CSRF token and of the `state` of a sign-in that was
//! used. So the database alone cannot finish a sign-in or act as a session: a copy of it (a
//! stolen backup) holds no value a browser could send.
//! What it does hold in clear: who signed in (issuer, subject, the name shown, the claims the
//! role mappings read, `acr`) and when.
//!
//! **On an encrypted platform** (ADR-0040 section 6) the name shown and the claims of a session
//! are sealed with the platform's keys and its subject is a keyed tag; the issuer, `acr`, the
//! role and the times stay clear. A session is opened outside the transaction of its call, and
//! the transaction uses it only when its row did not change since. So every use of a session
//! needs its key, and fails as [`AuditError::Sealing`] when the key cannot be had or a stored
//! value does not open: that session is refused, and not deleted. A session is deleted by its
//! id, and one that ended is found, with no key.
//!
//! **Bounds, in the statement that writes.** Each call that writes is one transaction, and
//! every bound is checked in it, with the server's clock passed in ([`ConsoleLimits`]):
//!
//! - [`console_create_session`](ConsoleSessionStore::console_create_session) ends the
//!   sessions that ended, then the account's least recently used ones beyond
//!   [`max_sessions_per_subject`](ConsoleLimits::max_sessions_per_subject), then refuses at
//!   [`max_sessions`](ConsoleLimits::max_sessions) (and then changes nothing).
//! - [`console_finish_sign_in`](ConsoleSessionStore::console_finish_sign_in) is the create of a
//!   callback. In one transaction it compares the cancel counter with the one the sign-in
//!   started at, marks the sign-in as used, and makes the session. When the counter moved the
//!   sign-in was cancelled, and when the mark is there it was used: no session then. The mark is
//!   the key of its table, so the insert itself refuses a second one, and it stays for
//!   [`USED_SIGN_IN_SECONDS`] from the start of the sign-in. Marks need no bound: each is of a
//!   sign-in that the provider answered for. With an
//!   [`AccountRule`] it looks at the account in the same transaction (see
//!   [`crate::console_accounts`]), and makes none for an account that may not sign in, or that
//!   was signed out after the sign-in started. The sign-in holds the change counter of its
//!   start for that (`started_at_change`), so no clock is compared.
//! - [`console_touch_session`](ConsoleSessionStore::console_touch_session) deletes a session
//!   that ended and answers `None`.
//! - [`console_step_up_session`](ConsoleSessionStore::console_step_up_session) does the same two
//!   checks, then raises the `auth_time` of one live session and puts in the claims and
//!   role of the step-up's ID token, and only when the issuer and subject given are the
//!   session's own: the account check and the write are one transaction, so a step-up can
//!   never raise another account's session. Claims that map to no role delete the session, and
//!   so does an account that the [`AccountRule`] refuses.
//!   It answers what it replaced, and
//!   [`console_undo_step_up`](ConsoleSessionStore::console_undo_step_up) puts that back while
//!   the session still holds what the step-up wrote: the server raises first and writes the
//!   step-up's record after, and undoes the raise when the record cannot be written.
//! - [`console_revoke_subject`](ConsoleSessionStore::console_revoke_subject) adds one to the
//!   cancel counter, which cancels every sign-in in progress (none of them names its account
//!   yet), then deletes every session of one account, in one transaction. Every node reads
//!   sessions from the store on each request (there is no cache), so a revoked session is
//!   refused everywhere from the next request on. Of a revocation and a callback whose sign-in
//!   started before it, either the callback made its session first and the revocation deletes it,
//!   or the callback finds the counter moved and makes none. On an encrypted
//!   platform the account's rows can be under several index keys: the platform's keys are read
//!   again after the transaction, and another transaction follows when a new one is there, so
//!   a session stored under it does not stay.
//! - [`console_revoke_all`](ConsoleSessionStore::console_revoke_all) does the same for every
//!   account, and marks every group [`incomplete`](crate::ConsoleGroup::incomplete).
//! - [`console_apply_join_settings`](ConsoleSessionStore::console_apply_join_settings) does what
//!   `console_revoke_all` does when the settings that tie a sign-in to an account are not the
//!   stored ones, and stores them.
//!
//! **The clock.** A session has ended at `now` when `now` is at or past its absolute end, when
//! it was last seen [`idle_seconds`](ConsoleLimits::idle_seconds) ago or more, or when it was
//! last seen more than [`clock_step_seconds`](ConsoleLimits::clock_step_seconds) after `now`:
//! the clock went back (or a node whose clock is ahead wrote it), and a session must not live
//! longer because of that. A clock that jumps forward ends sessions
//! early, which fails closed. How old a sign-in may be is the server's to check, from the time in
//! its cookie; [`USED_SIGN_IN_SECONDS`] leaves room for two clocks that differ.
//!
//! **Postgres.** Every write goes through the leader fence, like the other writes of the
//! store, and every read is a fenced read: a node that does not lead neither reads nor changes
//! a session. A create, a step-up, a revocation and every write of an account or a group take one
//! advisory lock (`console_sessions`), so the caps hold under concurrent sign-ins on every
//! connection, and no revocation or change of an account overlaps with a sign-in. The order of
//! the locks is in `postgres/console.rs`.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{Map, Value};

use crate::console_accounts::{
    check_rule, AccountRows, AccountRule, JoinSettings, MemoryAccounts, MemoryRows, RuleRefusal,
    Text,
};
use crate::error::AuditError;

/// The schema version whose step takes the rows of sign-ins in progress away, adds the marks of
/// the used ones (`console_used_sign_ins`) and the cancel counter (ADR-0050).
pub(crate) const SIGN_INS_SCHEMA: u32 = crate::key_rows::REPLACED_KEYS_SCHEMA + 1;

/// How long the mark of a used sign-in is kept, in seconds from the start of the sign-in: longer
/// than any node still opens its cookie (10 minutes, and the 60 seconds two clocks may differ),
/// also when the clock of the node that deletes the mark is ahead.
pub const USED_SIGN_IN_SECONDS: i64 = 20 * 60;

/// The most rows one [`ConsoleSessionStore::console_prune`] call deletes from each table, by
/// default (the server passes its `[leases] maintenance_batch_rows`).
pub const CONSOLE_PRUNE_BATCH: usize = 256;

/// The two counters a sign-in in progress is measured against. Both only go up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignInCounters {
    /// The cancel counter: one more for each revocation and each change of the join settings.
    /// Every sign-in that started below it is cancelled.
    pub cancelled: i64,
    /// The change counter of the accounts: one more each time an account is signed out (see
    /// [`crate::console_accounts`]).
    pub changes: i64,
}

impl SignInCounters {
    /// Whether a sign-in that started at `self` is cancelled when the counters are at `now`. One
    /// that started at a higher change counter than there is comes from a store that was put
    /// back to an older state, and is cancelled too: what was signed out since cannot be told.
    pub(crate) fn cancelled_at(&self, now: &SignInCounters) -> bool {
        self.cancelled != now.cancelled || self.changes > now.changes
    }
}

/// A sign-in in progress, as its callback brings it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleSignIn {
    /// SHA-256 of the `state` sent to the provider.
    pub state_sha256: [u8; 32],
    /// Unix seconds.
    pub started_at: i64,
    /// The counters when it started
    /// ([`console_sign_in_counters`](ConsoleSessionStore::console_sign_in_counters)).
    pub counters: SignInCounters,
}

impl ConsoleSignIn {
    /// Unix seconds until which the mark of this sign-in is kept.
    pub(crate) fn mark_until(&self) -> i64 {
        self.started_at.saturating_add(USED_SIGN_IN_SECONDS)
    }
}

/// A console session.
#[derive(Debug, Clone, PartialEq)]
pub struct ConsoleSession {
    /// SHA-256 of the session id (32 bytes of the session cookie): the key.
    pub id_sha256: [u8; 32],
    /// The provider's issuer.
    pub issuer: String,
    /// The ID token's `sub`.
    pub subject: String,
    /// The name shown.
    pub display: String,
    /// The claims the role mappings read, as the ID token had them, so that the role can be
    /// worked out again from the mappings in force.
    pub claims: Map<String, Value>,
    /// The role the mappings gave at sign-in (`viewer`, `operator` or `admin`).
    pub role: String,
    /// SHA-256 of the session's CSRF token.
    pub csrf_sha256: [u8; 32],
    /// The ID token's `auth_time`, when it had one.
    pub auth_time: Option<i64>,
    /// The ID token's `acr`, when it had one.
    pub acr: Option<String>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds of the last request, written at most once per
    /// [`ConsoleLimits::touch_every_seconds`].
    pub last_seen: i64,
    /// Unix seconds; the session ends then however it is used.
    pub expires_at: i64,
    /// The `external_id` of the account the session belongs to, when the sign-in was checked
    /// against one ([`AccountRule`]).
    pub external_id: Option<String>,
    /// The client id the session was made with at the provider. `None` for a session made
    /// before schema version 22.
    pub client_id: Option<String>,
}

/// The bounds a call enforces, given by the caller on each call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleLimits {
    /// A session whose `last_seen` is this old has ended.
    pub idle_seconds: i64,
    /// `last_seen` is written when it is at least this old.
    pub touch_every_seconds: i64,
    /// A session last seen more than this many seconds after `now` was written by a clock ahead
    /// of this one, and has ended.
    pub clock_step_seconds: i64,
    /// Most live sessions in all.
    pub max_sessions: usize,
    /// Most live sessions of one account (issuer and `sub`).
    pub max_sessions_per_subject: usize,
}

impl ConsoleLimits {
    /// Whether `s` has ended at `now` (see the [module docs](self)).
    pub fn session_ended(&self, s: &ConsoleSession, now: i64) -> bool {
        self.ended(s.last_seen, s.expires_at, now)
    }

    /// [`session_ended`](Self::session_ended) for a session last seen at `last_seen` whose
    /// absolute end is `expires_at`.
    pub(crate) fn ended(&self, last_seen: i64, expires_at: i64, now: i64) -> bool {
        now >= expires_at
            || now.saturating_sub(last_seen) >= self.idle_seconds
            || last_seen > now.saturating_add(self.clock_step_seconds)
    }

    /// Whether a session last seen at `last_seen` is to be marked as seen at `now`.
    pub(crate) fn touch_due(&self, last_seen: i64, now: i64) -> bool {
        now.saturating_sub(last_seen) >= self.touch_every_seconds
    }

    /// The bounds as the SQL statements take them: the idle cut-off (`now - idle`) and the
    /// clock-step cut-off (`now + step`).
    pub(crate) fn cutoffs(&self, now: i64) -> (i64, i64) {
        (
            now.saturating_sub(self.idle_seconds),
            now.saturating_add(self.clock_step_seconds),
        )
    }
}

/// What [`ConsoleSessionStore::console_create_session`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPut {
    /// The session is kept; `ended` sessions of the same account were ended to make room.
    Created {
        /// How many of the account's least recently used sessions were ended.
        ended: usize,
    },
    /// [`ConsoleLimits::max_sessions`] sessions are live: nothing was changed.
    Full,
    /// Only from [`ConsoleSessionStore::console_finish_sign_in`]: the sign-in started before a
    /// revocation, or a change of the join settings, which cancel every sign-in in progress.
    /// Nothing was changed.
    SignInCancelled,
    /// Only from [`ConsoleSessionStore::console_finish_sign_in`]: the sign-in was used already.
    /// Nothing was changed.
    SignInUsed,
    /// Only with an [`AccountRule`]: the person has no account, and the rule refuses that, or no
    /// account can have the `external_id`. The sign-in is used up; nothing else was
    /// changed. The next two are the same in that.
    AccountUnknown,
    /// Only with an [`AccountRule`]: the account is inactive, deleted or held.
    AccountInactive,
    /// Only with an [`AccountRule`]: the account was signed out after this sign-in started. A
    /// new sign-in gets the claims in force now.
    SignInAgain,
}

/// What [`ConsoleSessionStore::console_step_up_session`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUp {
    /// The session's `auth_time` is now the step-up's (or was already later and not ahead of
    /// `now`), its `acr`, claims and role the step-up's, and it was touched. `undo` is what was
    /// replaced, for [`ConsoleSessionStore::console_undo_step_up`].
    Raised {
        /// What the step-up replaced, and the `auth_time` it wrote.
        undo: StepUpUndo,
    },
    /// The session is live but belongs to another account (the issuer or the subject differ, or
    /// the `external_id` of the [`AccountRule`]): nothing was changed.
    OtherAccount,
    /// No live session has that key (unknown, revoked, logged out or ended; an ended one is
    /// deleted).
    Gone,
    /// The session was the account's, but the step-up's claims map to no role under the
    /// mappings in force: the session was deleted.
    NoRole,
    /// The sign-in started before a revocation, or a change of the join settings: nothing was
    /// changed.
    SignInCancelled,
    /// The sign-in was used already: nothing was changed.
    SignInUsed,
    /// Only with an [`AccountRule`]: the person has no account, and the rule refuses that, or no
    /// account can have the `external_id`. The session was deleted.
    AccountUnknown,
    /// Only with an [`AccountRule`]: the account is inactive, deleted or held. The session was
    /// deleted.
    AccountInactive,
}

/// What a step-up replaced in a session ([`StepUp::Raised`]), and the `auth_time` it wrote: what
/// [`ConsoleSessionStore::console_undo_step_up`] puts back, and what it checks first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpUndo {
    /// The session's `auth_time` before.
    pub auth_time: Option<i64>,
    /// Its `acr` before.
    pub acr: Option<String>,
    /// Its claims before.
    pub claims: Map<String, Value>,
    /// Its role before.
    pub role: String,
    /// The `auth_time` the step-up wrote.
    pub raised_auth_time: i64,
}

/// The `auth_time` a step-up writes over `stored`: the step-up's, unless the stored one is
/// later and not ahead of `now` (one ahead of the clock came from a clock ahead, and is not
/// kept).
pub(crate) fn raised_auth_time(stored: Option<i64>, up: i64, now: i64) -> i64 {
    match stored {
        Some(t) if t >= up && t <= now => t,
        _ => up,
    }
}

/// What a step-up's ID token says, for [`ConsoleSessionStore::console_step_up_session`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StepUpRequest<'a> {
    /// The ID token's issuer: must be the session's.
    pub issuer: &'a str,
    /// The ID token's `sub`: must be the session's.
    pub subject: &'a str,
    /// The ID token's `auth_time`.
    pub auth_time: i64,
    /// The ID token's `acr`, which replaces the session's (also when `auth_time` is not later).
    pub acr: Option<&'a str>,
    /// The claims the role mappings read, from the ID token, and the role they give under the
    /// mappings in force; `None` when they give none, and the session is then deleted.
    pub grant: Option<(&'a Map<String, Value>, &'a str)>,
}

/// What [`ConsoleSessionStore::console_revoke_subject`],
/// [`console_revoke_all`](ConsoleSessionStore::console_revoke_all) or
/// [`console_apply_join_settings`](ConsoleSessionStore::console_apply_join_settings) deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConsoleRevoke {
    /// The sessions that were live: the account's, or everyone's.
    pub sessions: usize,
}

/// What [`ConsoleSessionStore::console_prune`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConsolePrune {
    /// Marks of used sign-ins, [`USED_SIGN_IN_SECONDS`] after the sign-in started.
    pub used_sign_ins: usize,
    /// Sessions that ended.
    pub sessions: usize,
}

/// Console sessions, and what ends a sign-in in progress (see the [module docs](self)).
///
/// # Errors
///
/// Every method fails on a store fault: [`AuditError::Poisoned`] when a writer panicked
/// holding the store's lock, [`AuditError::Database`] when a query or the commit fails,
/// [`AuditError::Serde`] when the stored claims cannot be read back, and on Postgres
/// [`AuditError::LeaderFenced`] or [`AuditError::NotLeader`] on a node that does not lead. On an
/// encrypted platform also [`AuditError::Sealing`], when a key cannot be had or a stored value
/// does not open, and [`AuditError::Storage`] when a session kept changing while it was opened.
/// A fault changes nothing, except as
/// [`console_revoke_subject`](Self::console_revoke_subject) says, and the caller must treat it
/// as a refusal.
pub trait ConsoleSessionStore: Send + Sync {
    /// The counters now, for a sign-in that starts: it carries them until its callback, for
    /// [`console_finish_sign_in`](Self::console_finish_sign_in).
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_sign_in_counters(&self) -> Result<SignInCounters, AuditError>;

    /// Keep a new session, ending the account's least recently used ones beyond
    /// [`ConsoleLimits::max_sessions_per_subject`]; refused, with nothing changed, at
    /// [`ConsoleLimits::max_sessions`].
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]); an `id_sha256` already stored.
    fn console_create_session(
        &self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError>;

    /// A callback's session: mark `sign_in` as used and keep `session` as
    /// [`console_create_session`](Self::console_create_session) does, in one transaction. When
    /// the cancel counter is not the one `sign_in` started at,
    /// [`SessionPut::SignInCancelled`]; when it is marked already, [`SessionPut::SignInUsed`];
    /// at the total cap, [`SessionPut::Full`]. Nothing changed then: the sign-in is not marked.
    ///
    /// With a `rule`, the account of `session.issuer` with the rule's `external_id` is checked
    /// in the same transaction, after the sign-in was marked: no account under
    /// [`UnknownAccounts::Refuse`](crate::UnknownAccounts::Refuse), or an `external_id` that
    /// cannot be stored ([`MAX_ACCOUNT_TEXT_BYTES`](crate::MAX_ACCOUNT_TEXT_BYTES)), is
    /// [`SessionPut::AccountUnknown`], one that is not
    /// [`usable`](crate::ConsoleAccount::usable) is [`SessionPut::AccountInactive`], and one
    /// that was signed out after the sign-in started is [`SessionPut::SignInAgain`] (a person
    /// without an account: when everyone was). The session is kept with the rule's
    /// `external_id`, whatever `session` says, and without a rule as `session` has it.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]); an `id_sha256` already stored.
    fn console_finish_sign_in(
        &self,
        sign_in: &ConsoleSignIn,
        session: &ConsoleSession,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError>;

    /// The live session keyed by `id_sha256`, with `last_seen` moved to `now` when it is
    /// [`ConsoleLimits::touch_every_seconds`] old. A session that ended is deleted and `None`
    /// returned.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_touch_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError>;

    /// The live session keyed by `id_sha256`, read only: nothing is written, `last_seen` is not
    /// moved and a session that ended is not deleted (it is `None` all the same). For a check
    /// that must decide before anything is written (the console's tenant routes).
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_peek_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError>;

    /// Delete the session keyed by `id_sha256`; whether there was one.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_delete_session(&self, id_sha256: &[u8; 32]) -> Result<bool, AuditError>;

    /// A step-up of the live session keyed by `id_sha256`, in one transaction: first the
    /// checks and the mark of `sign_in`, as at
    /// [`console_finish_sign_in`](Self::console_finish_sign_in) ([`StepUp::SignInCancelled`],
    /// [`StepUp::SignInUsed`], nothing changed); then, when the session's issuer and subject are `up`'s, set its `auth_time` to
    /// `up.auth_time` (or keep a later one that is not ahead of `now`), its `acr` to `up.acr`,
    /// its claims and role to `up.grant`'s and its `last_seen` to `now` ([`StepUp::Raised`],
    /// with what was replaced), or delete it when
    /// `up.grant` is `None` ([`StepUp::NoRole`]). A session of another account is left as it
    /// was ([`StepUp::OtherAccount`]); a session that ended is deleted ([`StepUp::Gone`]).
    ///
    /// With a `rule`, a session with another `external_id` than the rule's belongs to another
    /// account, and the account is checked as at a sign-in: when it is refused, the session is
    /// deleted ([`StepUp::AccountUnknown`], [`StepUp::AccountInactive`]). A rule whose
    /// `external_id` cannot be stored
    /// ([`MAX_ACCOUNT_TEXT_BYTES`](crate::MAX_ACCOUNT_TEXT_BYTES)) names no account at all, so it
    /// is an unknown one.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_step_up_session(
        &self,
        id_sha256: &[u8; 32],
        sign_in: &ConsoleSignIn,
        up: &StepUpRequest<'_>,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError>;

    /// Undo a step-up of the session keyed by `id_sha256` that answered
    /// [`StepUp::Raised`] with `undo`: put back its `auth_time`, `acr`, claims and role, only
    /// while the session still holds what that step-up wrote (`undo.raised_auth_time`,
    /// `up.acr` and `up.grant`'s claims and role). Leaves `last_seen` as it is. Whether it was
    /// put back: `false` when the session is gone or was changed since (a later step-up, say),
    /// and then nothing changed. With no `up.grant`, `false`. After `false` the caller must end
    /// the session, as after an error.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]). The session may then still hold what the
    /// step-up wrote, so the caller must end it.
    fn console_undo_step_up(
        &self,
        id_sha256: &[u8; 32],
        up: &StepUpRequest<'_>,
        undo: &StepUpUndo,
    ) -> Result<bool, AuditError>;

    /// Cancel every sign-in in progress (one more on the cancel counter), then delete every
    /// session of the account `issuer` and `subject`, ended or not, in one transaction; how many
    /// of the account's live sessions (at `now`) were deleted. On an encrypted platform a
    /// further such transaction follows for each index key made meanwhile, and while an index key
    /// cannot be used the account's sessions under it are found by opening those of `issuer`, and
    /// deleted one by one. The counts are of them all, with the live sessions of `issuer` that
    /// were met there and that nobody could use, since what is stored of them is refused.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]). On an encrypted platform a fault after the
    /// first transaction is [`AuditError::SessionsEndedInPart`]: what was deleted stays deleted,
    /// other sessions of the account may be live, and the caller has to try again.
    fn console_revoke_subject(
        &self,
        issuer: &str,
        subject: &str,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<ConsoleRevoke, AuditError>;

    /// Cancel every sign-in in progress, mark every group
    /// [`incomplete`](crate::ConsoleGroup::incomplete), and delete every session, in one
    /// transaction; how many live sessions (at `now`) were deleted.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_revoke_all(
        &self,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<ConsoleRevoke, AuditError>;

    /// The join settings in force, `None` when accounts are not used. When they are the stored
    /// ones, `None` and nothing changed. When they are not, everything
    /// [`console_revoke_all`](Self::console_revoke_all) does is done, and they are stored, in one
    /// transaction. The accounts and the groups stay.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_apply_join_settings(
        &self,
        settings: Option<&JoinSettings>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleRevoke>, AuditError>;

    /// How many sessions are live at `now`.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_live_sessions(&self, limits: &ConsoleLimits, now: i64) -> Result<usize, AuditError>;

    /// Delete up to `max_rows` marks of used sign-ins whose time is over at `now` and up to
    /// `max_rows` sessions that ended:
    /// the maintenance pass, so rows nobody comes back for do not stay.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleSessionStore`]).
    fn console_prune(
        &self,
        limits: &ConsoleLimits,
        now: i64,
        max_rows: usize,
    ) -> Result<ConsolePrune, AuditError>;
}

/// The in-memory sessions, marks of used sign-ins, accounts and groups of
/// [`MemoryLeaseStore`](crate::MemoryLeaseStore): lost with the process, the same answers as the
/// SQL stores.
#[derive(Debug, Default)]
pub(crate) struct MemoryConsole {
    inner: Mutex<MemoryConsoleInner>,
}

#[derive(Debug, Default)]
struct MemoryConsoleInner {
    /// The used sign-ins, with the time their marks are kept until.
    used_sign_ins: HashMap<[u8; 32], i64>,
    /// The cancel counter.
    cancelled: i64,
    sessions: HashMap<[u8; 32], ConsoleSession>,
    accounts: MemoryAccounts,
}

/// The least recently used first: by `last_seen`, then `created_at`, then the key, as the SQL
/// stores order them.
fn lru_key(s: &ConsoleSession) -> (i64, i64, [u8; 32]) {
    (s.last_seen, s.created_at, s.id_sha256)
}

impl MemoryConsole {
    pub(crate) fn sign_in_counters(&self) -> Result<SignInCounters, AuditError> {
        Ok(self.inner.lock()?.counters())
    }

    pub(crate) fn create_session(
        &self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        self.inner.lock()?.create_session(session, limits, now)
    }

    pub(crate) fn finish_sign_in(
        &self,
        sign_in: &ConsoleSignIn,
        session: &ConsoleSession,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        let mut inner = self.inner.lock()?;
        if let Err(refused) = inner.use_sign_in(sign_in) {
            return Ok(refused.into());
        }
        let started = Some(sign_in.counters.changes);
        if let Some(refusal) = inner.check_rule(&session.issuer, rule, started)? {
            return Ok(refusal.into());
        }
        let put = inner.create_session(&session_for(session, rule), limits, now);
        if !matches!(put, Ok(SessionPut::Created { .. })) {
            // As the SQL stores roll back: nothing changed.
            inner.used_sign_ins.remove(&sign_in.state_sha256);
        }
        put
    }
}

impl MemoryConsoleInner {
    fn counters(&self) -> SignInCounters {
        SignInCounters {
            cancelled: self.cancelled,
            changes: self.accounts.change_counter,
        }
    }

    /// Mark `sign_in` as used, or say why it cannot be.
    fn use_sign_in(&mut self, sign_in: &ConsoleSignIn) -> Result<(), SignInRefusal> {
        if sign_in.counters.cancelled_at(&self.counters()) {
            return Err(SignInRefusal::Cancelled);
        }
        if self.used_sign_ins.contains_key(&sign_in.state_sha256) {
            return Err(SignInRefusal::Used);
        }
        self.used_sign_ins
            .insert(sign_in.state_sha256, sign_in.mark_until());
        Ok(())
    }

    fn rows(&mut self) -> MemoryRows<'_> {
        MemoryRows {
            accounts: &mut self.accounts,
            sessions: &mut self.sessions,
        }
    }

    fn check_rule(
        &mut self,
        issuer: &str,
        rule: Option<&AccountRule<'_>>,
        started_at_change: Option<i64>,
    ) -> Result<Option<RuleRefusal>, AuditError> {
        check_rule(&mut self.rows(), issuer, rule, started_at_change)
    }

    /// Cancel every sign-in, mark every group and delete every session.
    fn end_everything(&mut self, limits: &ConsoleLimits, now: i64) -> ConsoleRevoke {
        let done = ConsoleRevoke {
            sessions: self
                .sessions
                .values()
                .filter(|s| !limits.session_ended(s, now))
                .count(),
        };
        self.cancelled += 1;
        self.accounts.mark_every_group();
        self.sessions.clear();
        done
    }

    fn create_session(
        &mut self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        let inner = self;
        if inner.sessions.contains_key(&session.id_sha256) {
            return Err(AuditError::Storage(
                "a console session with this id is already stored".into(),
            ));
        }
        // Worked out on the live sessions first, so a refusal changes nothing.
        let live: Vec<&ConsoleSession> = inner
            .sessions
            .values()
            .filter(|s| !limits.session_ended(s, now))
            .collect();
        let mut mine: Vec<&ConsoleSession> = live
            .iter()
            .copied()
            .filter(|s| s.issuer == session.issuer && s.subject == session.subject)
            .collect();
        mine.sort_unstable_by_key(|s| lru_key(s));
        let ending = (mine.len() + 1).saturating_sub(limits.max_sessions_per_subject.max(1));
        if live.len() - ending >= limits.max_sessions {
            return Ok(SessionPut::Full);
        }
        let ended: Vec<[u8; 32]> = mine[..ending].iter().map(|s| s.id_sha256).collect();
        inner.sessions.retain(|_, s| !limits.session_ended(s, now));
        for id in &ended {
            inner.sessions.remove(id);
        }
        inner.sessions.insert(session.id_sha256, session.clone());
        Ok(SessionPut::Created { ended: ended.len() })
    }
}

impl MemoryConsole {
    pub(crate) fn touch_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError> {
        let mut inner = self.inner.lock()?;
        let Some(s) = inner.sessions.get_mut(id_sha256) else {
            return Ok(None);
        };
        if limits.session_ended(s, now) {
            inner.sessions.remove(id_sha256);
            return Ok(None);
        }
        if now.saturating_sub(s.last_seen) >= limits.touch_every_seconds {
            s.last_seen = now;
        }
        Ok(Some(s.clone()))
    }

    pub(crate) fn delete_session(&self, id_sha256: &[u8; 32]) -> Result<bool, AuditError> {
        Ok(self.inner.lock()?.sessions.remove(id_sha256).is_some())
    }

    pub(crate) fn step_up_session(
        &self,
        id_sha256: &[u8; 32],
        sign_in: &ConsoleSignIn,
        up: &StepUpRequest<'_>,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError> {
        let mut inner = self.inner.lock()?;
        if let Err(refused) = inner.use_sign_in(sign_in) {
            return Ok(refused.into());
        }
        let Some(s) = inner.sessions.get(id_sha256) else {
            return Ok(StepUp::Gone);
        };
        if limits.session_ended(s, now) {
            inner.sessions.remove(id_sha256);
            return Ok(StepUp::Gone);
        }
        if !same_account(s, up, rule) {
            return Ok(StepUp::OtherAccount);
        }
        if let Some(refusal) = inner.check_rule(up.issuer, rule, None)? {
            inner.sessions.remove(id_sha256);
            return Ok(refusal.into());
        }
        let Some((claims, role)) = up.grant else {
            inner.sessions.remove(id_sha256);
            return Ok(StepUp::NoRole);
        };
        let Some(s) = inner.sessions.get_mut(id_sha256) else {
            return Ok(StepUp::Gone);
        };
        let raised = raised_auth_time(s.auth_time, up.auth_time, now);
        let undo = StepUpUndo {
            auth_time: s.auth_time.replace(raised),
            acr: std::mem::replace(&mut s.acr, up.acr.map(str::to_owned)),
            claims: std::mem::replace(&mut s.claims, claims.clone()),
            role: std::mem::replace(&mut s.role, role.to_owned()),
            raised_auth_time: raised,
        };
        s.last_seen = now;
        Ok(StepUp::Raised { undo })
    }

    pub(crate) fn undo_step_up(
        &self,
        id_sha256: &[u8; 32],
        up: &StepUpRequest<'_>,
        undo: &StepUpUndo,
    ) -> Result<bool, AuditError> {
        let Some((claims, role)) = up.grant else {
            return Ok(false);
        };
        let mut inner = self.inner.lock()?;
        let Some(s) = inner.sessions.get_mut(id_sha256) else {
            return Ok(false);
        };
        if s.auth_time != Some(undo.raised_auth_time)
            || s.acr.as_deref() != up.acr
            || &s.claims != claims
            || s.role != role
        {
            return Ok(false);
        }
        s.auth_time = undo.auth_time;
        s.acr.clone_from(&undo.acr);
        s.claims.clone_from(&undo.claims);
        s.role.clone_from(&undo.role);
        Ok(true)
    }

    pub(crate) fn revoke_subject(
        &self,
        issuer: &str,
        subject: &str,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<ConsoleRevoke, AuditError> {
        let mut inner = self.inner.lock()?;
        inner.cancelled += 1;
        let mut live = 0;
        inner.sessions.retain(|_, s| {
            let mine = s.issuer == issuer && s.subject == subject;
            if mine && !limits.session_ended(s, now) {
                live += 1;
            }
            !mine
        });
        Ok(ConsoleRevoke { sessions: live })
    }

    pub(crate) fn revoke_all(
        &self,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<ConsoleRevoke, AuditError> {
        Ok(self.inner.lock()?.end_everything(limits, now))
    }

    pub(crate) fn apply_join_settings(
        &self,
        settings: Option<&JoinSettings>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleRevoke>, AuditError> {
        let mut inner = self.inner.lock()?;
        if inner.accounts.join.as_ref() == settings {
            return Ok(None);
        }
        inner.accounts.join = settings.cloned();
        Ok(Some(inner.end_everything(limits, now)))
    }

    /// Run `f` on the accounts, groups and sessions, and keep what it changed only when it
    /// succeeds, as the SQL stores roll back.
    pub(crate) fn account_write<R>(
        &self,
        f: impl Fn(&mut dyn AccountRows) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut inner = self.inner.lock()?;
        let mut accounts = inner.accounts.clone();
        let mut sessions = inner.sessions.clone();
        let done = f(&mut MemoryRows {
            accounts: &mut accounts,
            sessions: &mut sessions,
        })?;
        inner.accounts = accounts;
        inner.sessions = sessions;
        Ok(done)
    }

    /// Run `f` on the accounts and groups, to read them.
    pub(crate) fn account_read<R>(
        &self,
        f: impl Fn(&mut dyn AccountRows) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        f(&mut self.inner.lock()?.rows())
    }

    pub(crate) fn peek_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError> {
        Ok(self
            .inner
            .lock()?
            .sessions
            .get(id_sha256)
            .filter(|s| !limits.session_ended(s, now))
            .cloned())
    }

    pub(crate) fn live_sessions(
        &self,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<usize, AuditError> {
        Ok(self
            .inner
            .lock()?
            .sessions
            .values()
            .filter(|s| !limits.session_ended(s, now))
            .count())
    }

    pub(crate) fn prune(
        &self,
        limits: &ConsoleLimits,
        now: i64,
        max_rows: usize,
    ) -> Result<ConsolePrune, AuditError> {
        let mut inner = self.inner.lock()?;
        let mut marks: Vec<(i64, [u8; 32])> = inner
            .used_sign_ins
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(k, until)| (*until, *k))
            .collect();
        marks.sort_unstable();
        marks.truncate(max_rows);
        for (_, k) in &marks {
            inner.used_sign_ins.remove(k);
        }
        let mut sessions: Vec<(i64, [u8; 32])> = inner
            .sessions
            .values()
            .filter(|s| limits.session_ended(s, now))
            .map(|s| (s.last_seen, s.id_sha256))
            .collect();
        sessions.sort_unstable();
        sessions.truncate(max_rows);
        for (_, k) in &sessions {
            inner.sessions.remove(k);
        }
        Ok(ConsolePrune {
            used_sign_ins: marks.len(),
            sessions: sessions.len(),
        })
    }
}

/// `session` as it is stored under `rule`: with the rule's `external_id`.
pub(crate) fn session_for(
    session: &ConsoleSession,
    rule: Option<&AccountRule<'_>>,
) -> ConsoleSession {
    let mut session = session.clone();
    if let Some(rule) = rule {
        session.external_id = Some(rule.external_id.to_owned());
    }
    session
}

/// Whether the session `s` is the account's that a step-up names. An `external_id` that no
/// account can have is not another account's: `check_rule` refuses it, and the session ends.
pub(crate) fn same_account(
    s: &ConsoleSession,
    up: &StepUpRequest<'_>,
    rule: Option<&AccountRule<'_>>,
) -> bool {
    s.issuer == up.issuer
        && s.subject == up.subject
        && rule.is_none_or(|r| {
            s.external_id.as_deref() == Some(r.external_id) || Text::of(r.external_id).is_none()
        })
}

/// Why a sign-in makes no session and raises none, whoever signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignInRefusal {
    /// It started before a revocation or a change of the join settings.
    Cancelled,
    /// It is marked as used.
    Used,
}

impl From<SignInRefusal> for SessionPut {
    fn from(refusal: SignInRefusal) -> Self {
        match refusal {
            SignInRefusal::Cancelled => Self::SignInCancelled,
            SignInRefusal::Used => Self::SignInUsed,
        }
    }
}

impl From<SignInRefusal> for StepUp {
    fn from(refusal: SignInRefusal) -> Self {
        match refusal {
            SignInRefusal::Cancelled => Self::SignInCancelled,
            SignInRefusal::Used => Self::SignInUsed,
        }
    }
}

impl From<RuleRefusal> for SessionPut {
    fn from(refusal: RuleRefusal) -> Self {
        match refusal {
            RuleRefusal::Unknown => Self::AccountUnknown,
            RuleRefusal::Inactive => Self::AccountInactive,
            RuleRefusal::SignInAgain => Self::SignInAgain,
        }
    }
}

impl From<RuleRefusal> for StepUp {
    fn from(refusal: RuleRefusal) -> Self {
        match refusal {
            RuleRefusal::Unknown => Self::AccountUnknown,
            // A step-up is not checked against the counter, so the last one is never the answer
            // here. The session is gone in every case.
            RuleRefusal::Inactive | RuleRefusal::SignInAgain => Self::AccountInactive,
        }
    }
}

/// The stored form of the claims: canonical JSON text.
pub(crate) fn claims_text(claims: &Map<String, Value>) -> Result<String, AuditError> {
    Ok(serde_json::to_string(claims)?)
}

/// The claims read back.
pub(crate) fn claims_from_text(text: &str) -> Result<Map<String, Value>, AuditError> {
    Ok(serde_json::from_str(text)?)
}

/// A stored 32-byte digest read back.
pub(crate) fn digest32(v: &[u8], what: &str) -> Result<[u8; 32], AuditError> {
    v.try_into()
        .map_err(|_| AuditError::Storage(format!("a stored {what} is not 32 bytes")))
}
