//! The accounts and groups of console operators (ADR-0045): `console_accounts`,
//! `console_groups`, `console_group_members` and the one row of `console_scim_state`.
//!
//! **What a row says.** An account row says that a person may sign in to the console, or may
//! not. It never says what the person may do: a role comes only from the claims of an ID token,
//! and no code that works out a role reads these tables. A group says who has to sign in again
//! when it changes. Nothing here writes a role, a claim or a session.
//!
//! **Platform rows.** Accounts belong to the console's one provider, so the tables have no
//! `tenant` column and [`ConsoleAccountStore`] is implemented by the unscoped stores only, like
//! [`ConsoleSessionStore`](crate::ConsoleSessionStore). Every method takes the issuer: a row of
//! another issuer is not found and never changed.
//!
//! **Names.** `userName` and a group's `displayName` are compared without regard to case
//! (RFC 7643 sections 4.1.1 and 4.2), by [`name_key`]; `externalId` is compared exactly
//! (section 3.1). The name shown keeps its case.
//!
//! **Texts that cannot be stored.** A text of a call is stored, or looked up, only when it is not
//! empty, holds no NUL and has at most [`MAX_ACCOUNT_TEXT_BYTES`] bytes, as given and in lower
//! case. Postgres refuses any other one with an error, and that error would take back the block
//! or the sign-out of the same call. So the rules check each text before a store sees it: a
//! lookup takes a `Text`, and there is no other way to make one. Such a name or `external_id` is
//! a refused part of its call, such a member id names nobody, a search by such a text finds
//! nothing, and a sign-in with such an `external_id` is refused, because no later call could end
//! its session.
//!
//! **Signing someone out** is always three things in one transaction: every session with that
//! issuer and `external_id` is deleted; the one change counter goes up by one (once for each
//! transaction); and the new value is written on the account (`last_change`), also when the
//! person has no session at that moment. A sign-in carries the counter from its start
//! ([`console_sign_in_counters`](crate::ConsoleSessionStore::console_sign_in_counters)), and a
//! callback whose sign-in started below the account's `last_change` makes no session. So a sign-in in progress
//! cannot get past the change, and no clock is involved. `last_change` never goes down.
//!
//! Signing out everyone but a list does the same for every account of the issuer that is not on
//! the list, deletes every session of the issuer that belongs to no account on the list, and
//! writes the value to `unknown_change` too, which covers a person who has no row (they may
//! sign in under [`UnknownAccounts::Allow`]). A new row starts with `unknown_change` as its
//! `last_change`, so that a row made meanwhile does not let such a sign-in through. A create
//! that says a person may not sign in, and that finds no place for the row, does the same for
//! that one person: the sessions with the `external_id` go, and `unknown_change` goes up. A
//! deleted account has its row still, so its `last_change` goes up in place of `unknown_change`.
//!
//! Every write that leaves an account not usable ([`ConsoleAccount::usable`]) signs it out, and
//! so does an update that says `active: false` anywhere, also when a later `true` counts.
//!
//! **Refused calls.** A call that cannot be stored as a whole still takes away the access it
//! says to take away, in the same transaction. What it stores depends on its kind
//! ([`AccountUpdate::atomic`], [`GroupChange::atomic`]). An atomic one stores nothing of
//! itself. It may set a mark, which is not part of the resource: [`ConsoleAccount::held`] or
//! [`ConsoleGroup::incomplete`]. A mark alone never changes `updated_at`.
//!
//! **A look before a call.** A caller that looks at a row, writes a record and then gives access
//! can be overtaken by a call that takes the access away. So a call that gives access can name the
//! `last_change` that its caller saw ([`AccountUpdate::seen_last_change`],
//! [`NewAccount::seen_last_change`]). Every sign-out raises `last_change`, so another value says
//! that one came between, and the call gives nothing. A call that takes access away has no
//! condition, and waits for no other call. A create whose caller found no row does not look at
//! `unknown_change`: a refused create for the same person that came between, and stored no row,
//! does not stop it.
//!
//! **One set of rules.** The rules are here once, for every store: a store gives the rows
//! (`AccountRows`) in one transaction, and the functions of this module decide.
//! `plan_group_change` works out who is taken out of a group, for a change, a repeated create
//! and a delete alike.
//!
//! **Order on Postgres.** Every write here takes the `console_sessions` advisory lock first,
//! then group rows, account rows, the state row and session rows, each kind in the order of its
//! key (see `postgres/console.rs`). No write here touches a sign-in in progress.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

use crate::console::{ConsoleLimits, ConsoleSession};
use crate::error::AuditError;

/// The form in which `userName` and `displayName` are compared, and what the columns
/// `user_name_key` and `display_name_key` hold: Rust's `to_lowercase`, then Unicode's composed form
/// (NFC), so that an accented letter written as one character or as two is the same name. It is
/// worked out in code, not in SQL, because SQLite lowers ASCII letters only.
///
/// Every row in the tables was written with this form, so a change of it needs a migration.
pub fn name_key(name: &str) -> String {
    name.to_lowercase().nfc().collect()
}

/// Most bytes of a `userName`, a `displayName`, an `externalId` or an id that is stored or looked
/// up here, as given and as its [`name_key`] (lower case can be longer). These texts are in
/// indexes, and Postgres refuses an index row of more than 2704 bytes. The issuer is in the same
/// index row, so this leaves more than 1600 bytes for it. The limit is the same on every store:
/// they answer alike, and a SQLite file can be imported into Postgres.
pub const MAX_ACCOUNT_TEXT_BYTES: usize = 1024;

/// The [`AuditError::Overloaded`] of a write of an account or a group that waited too long for the
/// lock which orders such writes (Postgres): others are at work, and nothing was written.
pub const ACCOUNTS_BUSY: &str = "the lock of the console's accounts is busy";

/// A text of a call that every store can keep: not empty, without a NUL, and at most
/// [`MAX_ACCOUNT_TEXT_BYTES`] long, itself and its [`name_key`]. [`Text::of`] is the one check of
/// it and the one way to get a `Text`, and a lookup ([`By`]) takes only a `Text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Text<'a> {
    text: &'a str,
    key: String,
}

impl<'a> Text<'a> {
    /// `text`, or `None` when it cannot be stored.
    pub(crate) fn of(text: &'a str) -> Option<Self> {
        let fits = |t: &str| !t.is_empty() && t.len() <= MAX_ACCOUNT_TEXT_BYTES;
        if !fits(text) || text.contains('\0') {
            return None;
        }
        let key = name_key(text);
        fits(&key).then_some(Self { text, key })
    }

    /// The text as given.
    pub(crate) fn text(&self) -> &'a str {
        self.text
    }

    /// Its [`name_key`].
    pub(crate) fn key(&self) -> &str {
        &self.key
    }
}

/// Whether every store can keep `text` as a `userName`, a `displayName` or an `externalId`: the
/// check that a write makes itself, for a caller that has to know the answer before it.
pub fn is_storable_account_text(text: &str) -> bool {
    Text::of(text).is_some()
}

/// Whether an account may sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccountState {
    /// It may.
    Active,
    /// It may not, until the provider says so again.
    Inactive,
    /// The provider deleted it. The row stays, so that the block stays. Only a create of the
    /// same `external_id` brings it back.
    Deleted,
}

impl AccountState {
    /// The stored form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Inactive => "inactive",
            Self::Deleted => "deleted",
        }
    }

    pub(crate) fn from_text(text: &str) -> Result<Self, AuditError> {
        match text {
            "active" => Ok(Self::Active),
            "inactive" => Ok(Self::Inactive),
            "deleted" => Ok(Self::Deleted),
            _ => Err(AuditError::Storage(
                "a console account has a state this build does not know".into(),
            )),
        }
    }

    fn of(active: bool) -> Self {
        if active {
            Self::Active
        } else {
            Self::Inactive
        }
    }
}

/// What a person without an account row may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownAccounts {
    /// Not sign in.
    Refuse,
    /// Sign in.
    Allow,
}

impl UnknownAccounts {
    /// The stored form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refuse => "refuse",
            Self::Allow => "allow",
        }
    }

    pub(crate) fn from_text(text: &str) -> Result<Self, AuditError> {
        match text {
            "refuse" => Ok(Self::Refuse),
            "allow" => Ok(Self::Allow),
            _ => Err(AuditError::Storage(
                "console_scim_state has an unknown_accounts this build does not know".into(),
            )),
        }
    }
}

/// The account a sign-in or a step-up must be allowed for, checked in its transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountRule<'a> {
    /// The ID token's value of the claim that names the account. One that no account can have,
    /// because it cannot be stored ([`MAX_ACCOUNT_TEXT_BYTES`]), is refused as an unknown account
    /// under either value of `unknown`: no later call could end a session with it.
    pub external_id: &'a str,
    /// What applies when no row has that `external_id`.
    pub unknown: UnknownAccounts,
}

/// The settings that decide which account a sign-in belongs to. When they change, every session
/// and every sign-in in progress ends
/// ([`console_apply_join_settings`](crate::ConsoleSessionStore::console_apply_join_settings)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinSettings {
    /// The provider's issuer.
    pub issuer: String,
    /// The console's client id at the provider.
    pub client_id: String,
    /// The ID token claim that holds the account's `external_id`.
    pub join_claim: String,
    /// What a person without an account row may do.
    pub unknown_accounts: UnknownAccounts,
}

/// An account of a console operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleAccount {
    /// The SCIM id: a random UUID, a new one each time the account is created.
    pub id: String,
    /// The provider's issuer.
    pub issuer: String,
    /// The provider's id of the person, compared exactly.
    pub external_id: String,
    /// The user name, as last given.
    pub user_name: String,
    /// Whether it may sign in.
    pub state: AccountState,
    /// Blocked by a call that stored nothing: a refused atomic update
    /// ([`AccountUpdate::atomic`]), or a create of an account that was there
    /// ([`AccountCreate::Exists`]). `state` is what it was before that call, and the account may
    /// not sign in all the same. An accepted `active` of either value clears it, and so does a
    /// delete. A refused call never does.
    pub held: bool,
    /// The counter's value when the account was last signed out.
    pub last_change: i64,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds of the last change of the user name or the state. `held` alone does not
    /// change it.
    pub updated_at: i64,
}

impl ConsoleAccount {
    /// Whether the account may have a session: `active` and not held.
    pub fn usable(&self) -> bool {
        self.state == AccountState::Active && !self.held
    }
}

/// A group of accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleGroup {
    /// The SCIM id: a random UUID.
    pub id: String,
    /// The provider's issuer.
    pub issuer: String,
    /// The name, as last given.
    pub display_name: String,
    /// The provider's id of the group, compared exactly, when it gave one.
    pub external_id: Option<String>,
    /// A member may be missing: someone was named as one and is not stored. The next whole list
    /// ends the sessions of everyone who is not on it and clears the mark. Until then a rename
    /// or a delete ends the sessions of everyone.
    pub incomplete: bool,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds of the last change of a name, the `external_id` or the members.
    /// `incomplete` alone does not change it.
    pub updated_at: i64,
}

/// A group with its members that are not deleted, by id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleGroupWithMembers {
    /// The group.
    pub group: ConsoleGroup,
    /// Its members, ordered by id. A deleted account keeps its membership but is not here.
    pub members: Vec<ConsoleAccount>,
}

/// One page of a list, and how many rows the whole list has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    /// The rows of this page.
    pub rows: Vec<T>,
    /// The rows of the whole list.
    pub total: usize,
}

/// How many accounts of one issuer there are, by what they mean for a sign-in. Every account is in
/// exactly one of the four.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccountCounts {
    /// May sign in ([`ConsoleAccount::usable`]).
    pub active: usize,
    /// `active`, and [`held`](ConsoleAccount::held).
    pub held: usize,
    /// `inactive`, held or not.
    pub inactive: usize,
    /// `deleted`. Their rows stay, and count for [`AccountBounds::max_accounts`].
    pub deleted: usize,
}

impl AccountCounts {
    /// Every row of the issuer: what [`AccountBounds::max_accounts`] bounds.
    pub fn total(&self) -> usize {
        self.active + self.held + self.inactive + self.deleted
    }

    /// Those that may not sign in.
    pub fn blocked(&self) -> usize {
        self.held + self.inactive + self.deleted
    }

    /// Count `n` accounts of this state and mark.
    pub(crate) fn add(&mut self, state: AccountState, held: bool, n: usize) {
        *match (state, held) {
            (AccountState::Active, false) => &mut self.active,
            (AccountState::Active, true) => &mut self.held,
            (AccountState::Inactive, _) => &mut self.inactive,
            (AccountState::Deleted, _) => &mut self.deleted,
        } += n;
    }
}

/// How many groups one issuer has, and how many memberships in all of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GroupCounts {
    /// Its groups: what [`AccountBounds::max_groups`] bounds.
    pub groups: usize,
    /// The memberships of all its groups: what [`AccountBounds::max_members`] bounds. Those of
    /// deleted accounts are kept, so they count.
    pub members: usize,
}

/// The bounds of a write, given by the caller on each call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountBounds {
    /// Which sessions count as live in the answer.
    pub sessions: ConsoleLimits,
    /// Most accounts of one issuer, deleted ones included.
    pub max_accounts: usize,
    /// Most groups of one issuer.
    pub max_groups: usize,
    /// Most memberships of one issuer, over all its groups.
    pub max_members: usize,
}

/// An account to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccount {
    /// The provider's id of the person. A call without one names nobody: give an empty text, which
    /// cannot be stored.
    pub external_id: String,
    /// The user name. `None` when the call has none, or one that cannot be read: the call then
    /// counts as refused, as with `refused`.
    pub user_name: Option<String>,
    /// Whether it may sign in. `false` ends the access also when nothing is stored, so give it
    /// only when the call says so. For a value that cannot be read give `true` with `refused`,
    /// which lets nobody in.
    pub active: bool,
    /// The caller found another part of the call that it cannot accept. Then no account is
    /// created ([`AccountCreate::Refused`]).
    pub refused: bool,
    /// The [`last_change`](ConsoleAccount::last_change) of the person's row when the caller looked
    /// before this call, and 0 when it found no row. `None` for no condition. It counts only when
    /// a deleted account is to be created again as an active one: when the row has another value
    /// by then, the person was signed out meanwhile, and no account is created
    /// ([`AccountProblem::ChangedMeanwhile`]). A deleted row was signed out by its delete, so its
    /// value is never 0.
    pub seen_last_change: Option<i64>,
}

/// What [`ConsoleAccountStore::console_create_account`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountCreate {
    /// The account is stored, with a new id.
    Created {
        /// The account.
        account: ConsoleAccount,
        /// It was deleted before, and kept its memberships and its `last_change`.
        again: bool,
        /// The live sessions that ended (an inactive account has none).
        sessions: usize,
    },
    /// An account with this `external_id` that is not deleted is there: nothing of the call was
    /// stored, whether or not a part of it is refused. When the new one was to be inactive, the account is [`held`](ConsoleAccount::held)
    /// and signed out, and otherwise nothing changed.
    Exists {
        /// The account before the call.
        before: ConsoleAccount,
        /// The account now.
        after: ConsoleAccount,
        /// The live sessions that ended.
        sessions: usize,
    },
    /// A part of the call is refused, and no account that is not deleted has the `external_id`:
    /// nothing was stored.
    Refused {
        /// Why: [`Refused`](AccountProblem::Refused) for [`NewAccount::refused`] or a call
        /// without a user name, each text that cannot be stored, and
        /// [`ChangedMeanwhile`](AccountProblem::ChangedMeanwhile). Never empty.
        problems: Vec<AccountProblem>,
        /// The live sessions that ended: those of the person named by the `external_id`, when
        /// the new account was to be inactive. None for an `external_id` that cannot be stored,
        /// because no session has it.
        sessions: usize,
    },
    /// Another account that is not deleted has the user name: nothing was stored, and that
    /// account is as it was.
    UserNameTaken {
        /// The live sessions that ended, as for [`AccountCreate::Refused`].
        sessions: usize,
    },
    /// The issuer has [`AccountBounds::max_accounts`] rows: nothing was stored.
    Full {
        /// The live sessions that ended, as for [`AccountCreate::Refused`].
        sessions: usize,
    },
}

/// A change to an account. `None` leaves a value as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountUpdate {
    /// The provider's id of the person. It can only be the stored one.
    pub external_id: Option<String>,
    /// The user name.
    pub user_name: Option<String>,
    /// Whether it may sign in: every value the call gives, in its order; none when it gives
    /// none. The last one is stored when the call is accepted. Any `false` ends the sessions,
    /// also when a later one is `true`, and blocks the account when the call is refused. The
    /// caller turns two different values in one object, of which nobody can say which one is
    /// meant, into one `false`.
    pub active: Vec<bool>,
    /// The caller found another part of the call that it cannot accept.
    pub refused: bool,
    /// The call is applied as a whole or not at all (a SCIM `PATCH`, RFC 7644 section 3.5.2).
    /// A refused one that says `false` sets [`held`](ConsoleAccount::held). A refused one that
    /// is not atomic (a `PUT`) makes the account inactive.
    pub atomic: bool,
    /// The [`last_change`](ConsoleAccount::last_change) of the account when the caller looked
    /// before this call; `None` for no condition. It counts only when the last value of `active`
    /// is `true`: when the account has another value by then, the person was signed out meanwhile,
    /// and the call is refused ([`AccountProblem::ChangedMeanwhile`]). A `false` never depends on
    /// it.
    pub seen_last_change: Option<i64>,
}

/// Why a change to an account, or a create of one, was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountProblem {
    /// [`AccountUpdate::refused`] or [`NewAccount::refused`].
    Refused,
    /// The user name cannot be stored: it is empty, has a NUL, or is longer than
    /// [`MAX_ACCOUNT_TEXT_BYTES`].
    UserNameNotStorable,
    /// The `external_id` cannot be stored, for the same reasons.
    ExternalIdNotStorable,
    /// The `external_id` is not the stored one.
    ExternalIdChanged,
    /// Another account that is not deleted has the user name.
    UserNameTaken,
    /// The call gives access, and the person was signed out after the caller looked
    /// ([`AccountUpdate::seen_last_change`], [`NewAccount::seen_last_change`]). It is the last of
    /// the problems of a call.
    ChangedMeanwhile,
}

/// Whether the person was signed out between the look that found `seen` and now.
fn changed_since(seen: Option<i64>, last_change: i64) -> bool {
    seen.is_some_and(|seen| seen != last_change)
}

/// What [`ConsoleAccountStore::console_update_account`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountUpdated {
    /// The account before the call.
    pub before: ConsoleAccount,
    /// The account now.
    pub after: ConsoleAccount,
    /// Why the call is refused; empty when all of it is stored. A refused call that said
    /// `active: false` has blocked the account all the same.
    pub problems: Vec<AccountProblem>,
    /// The live sessions that ended.
    pub sessions: usize,
}

/// What [`ConsoleAccountStore::console_delete_account`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountDeleted {
    /// The account before the call.
    pub before: ConsoleAccount,
    /// The live sessions that ended.
    pub sessions: usize,
}

/// One change to the members of a group. An id names a member when it is the present id of an
/// account of the issuer that is not deleted, or that is deleted and still a stored member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberOp {
    /// The members are now these.
    Set {
        /// The accounts' ids.
        ids: Vec<String>,
        /// The list is known to be the whole one. When it is not (the call left it out, or a
        /// part of it cannot be read), the group is marked
        /// [`incomplete`](ConsoleGroup::incomplete), unless the change is atomic and refused.
        whole: bool,
    },
    /// These are members too.
    Add {
        /// The accounts' ids.
        ids: Vec<String>,
    },
    /// These are not members any more. Each is signed out, also when it was not a member.
    Remove {
        /// The accounts' ids.
        ids: Vec<String>,
    },
}

impl MemberOp {
    fn ids(&self) -> &[String] {
        match self {
            Self::Set { ids, .. } | Self::Add { ids } | Self::Remove { ids } => ids,
        }
    }
}

/// A change to a group. `None` leaves a value as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupChange {
    /// The name.
    pub display_name: Option<String>,
    /// The provider's id of the group.
    pub external_id: Option<String>,
    /// The changes to the members, applied in order.
    pub ops: Vec<MemberOp>,
    /// The caller found another part of the call that it cannot accept.
    pub refused: bool,
    /// A part of the call that the caller cannot read may name someone to add or to keep as a
    /// member. Then such a person may be missing afterwards, so the group is marked
    /// [`incomplete`](ConsoleGroup::incomplete), and the call counts as refused, as with
    /// `refused`. Leave it `false` when the part can only name people to take out, or names no
    /// member at all.
    ///
    /// Give every [`MemberOp::Set`] of such a call with `whole: false`. A list beside a part that
    /// cannot be read is not known to be the whole one, so it can only say which stored members
    /// have left. With `whole: true`, a marked group signs out everyone who is not on the list,
    /// the mark stays because of the unread part, and each repeat of the call signs all of them
    /// out again.
    pub unread_members: bool,
    /// The call is applied as a whole or not at all (a SCIM `PATCH`, RFC 7644 section 3.5.2).
    /// A refused one stores no member and no name. Whoever it takes out is signed out all the
    /// same and stays a stored member.
    pub atomic: bool,
}

/// Why a change to a group was refused, or not stored in full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupProblem {
    /// [`GroupChange::refused`] or [`GroupChange::unread_members`].
    Refused,
    /// The name cannot be stored: it is empty, has a NUL, or is longer than
    /// [`MAX_ACCOUNT_TEXT_BYTES`]. It is not the stored name, so the members are signed out as
    /// at any other new name that is refused.
    DisplayNameNotStorable,
    /// The `external_id` cannot be stored, for the same reasons and with the same effect.
    ExternalIdNotStorable,
    /// These ids name no member. An id that cannot be stored is one of them.
    UnknownMembers(Vec<String>),
    /// These members did not fit under [`AccountBounds::max_members`].
    MembersFull(Vec<String>),
    /// Another group without an `external_id` has the name.
    DisplayNameTaken,
    /// Another group has the `external_id`.
    ExternalIdTaken,
}

/// What [`ConsoleAccountStore::console_change_group`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupChanged {
    /// The group before the call.
    pub before: ConsoleGroup,
    /// The group now.
    pub after: ConsoleGroup,
    /// The stored members changed.
    pub members_changed: bool,
    /// What was refused or not stored; empty when all of it is stored. The sign-outs of a
    /// refused call have happened all the same.
    pub problems: Vec<GroupProblem>,
    /// The live sessions that ended.
    pub sessions: usize,
}

/// A group to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGroup {
    /// The name. For a call without one, or with one that cannot be read, give an empty text: it
    /// cannot be stored, so no group is made, and one that is there with the `external_id` signs
    /// its members out as at another name.
    pub display_name: String,
    /// The provider's id of the group.
    pub external_id: Option<String>,
    /// The ids of the member accounts; none when the call has no list, or one that cannot be
    /// read.
    pub members: Vec<String>,
    /// The caller found another part of the call that it cannot accept.
    pub refused: bool,
    /// A part of the call that the caller cannot read may name someone to add or to keep as a
    /// member. Then such a person may be missing afterwards, so the group is marked
    /// [`incomplete`](ConsoleGroup::incomplete), and the call counts as refused, as with
    /// `refused`. Leave it `false` when the part can only name people to take out, or names no
    /// member at all.
    pub unread_members: bool,
}

/// What [`ConsoleAccountStore::console_create_group`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupCreate {
    /// The group is stored.
    Created {
        /// The group.
        group: ConsoleGroup,
        /// What was refused or not stored; empty when all of it is stored.
        problems: Vec<GroupProblem>,
    },
    /// The group is there already: nothing of the call was stored. The stored members who are
    /// not on its list were signed out, or every member when its name is not exactly the stored
    /// one (everyone, on a group that was marked). The group is marked
    /// [`incomplete`](ConsoleGroup::incomplete) when the call names a member who is not stored,
    /// and otherwise the mark is as it was.
    Exists {
        /// The group before the call.
        before: ConsoleGroup,
        /// The group now.
        after: ConsoleGroup,
        /// The live sessions that ended.
        sessions: usize,
    },
    /// No group is there, and the name or the `external_id` cannot be stored, so there is nothing
    /// to keep the members in: nothing was changed.
    Refused {
        /// What is refused, one of the two at least.
        problems: Vec<GroupProblem>,
    },
    /// The issuer has [`AccountBounds::max_groups`] groups: nothing was changed.
    Full,
}

/// What [`ConsoleAccountStore::console_delete_group`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDeleted {
    /// The group before the call.
    pub before: ConsoleGroup,
    /// The live sessions that ended.
    pub sessions: usize,
}

/// The accounts and groups of console operators (see the [module docs](self)). Every write is
/// one transaction.
///
/// # Errors
///
/// Every method fails on a store fault: [`AuditError::Poisoned`] when a writer panicked holding
/// the store's lock, [`AuditError::Database`] when a query or the commit fails,
/// [`AuditError::Storage`] when a stored row is not one this build writes, and on Postgres
/// [`AuditError::LeaderFenced`] or [`AuditError::NotLeader`] on a node that does not lead. The
/// caller must never answer a fault as a success. A fault of which
/// [`AuditError::says_nothing_was_written`] is true changed nothing; after any other one the
/// change may have been made, or may still be made.
pub trait ConsoleAccountStore: Send + Sync {
    /// Create an account.
    ///
    /// One that is there and not deleted is only held when `new` is not active
    /// ([`AccountCreate::Exists`]). A deleted one is created again with a new id, whatever the
    /// cap says. Its `last_change` and its memberships stay. When a part of the call is refused,
    /// no account is made ([`AccountCreate::Refused`]). A `new` that is not active signs out the
    /// person with that `external_id` in every case, also when nothing is stored.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_create_account(
        &self,
        issuer: &str,
        new: &NewAccount,
        bounds: &AccountBounds,
        now: i64,
    ) -> Result<AccountCreate, AuditError>;

    /// Change the account `id`.
    ///
    /// `None` when no account of the issuer has the id, or it is deleted. When a part of the call
    /// is refused, only an `active: false` is acted on: the account is blocked, and the call
    /// answers why it was refused. `active` left out never changes whether the account may sign
    /// in.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_update_account(
        &self,
        issuer: &str,
        id: &str,
        update: &AccountUpdate,
        bounds: &AccountBounds,
        now: i64,
    ) -> Result<Option<AccountUpdated>, AuditError>;

    /// Delete the account `id`: the row and its memberships stay, and it may not sign in.
    /// `None` when no account of the issuer has the id, or it is deleted already.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_delete_account(
        &self,
        issuer: &str,
        id: &str,
        bounds: &AccountBounds,
        now: i64,
    ) -> Result<Option<AccountDeleted>, AuditError>;

    /// The account `id`, when it is not deleted.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_account(&self, issuer: &str, id: &str)
        -> Result<Option<ConsoleAccount>, AuditError>;

    /// The account with this user name, in any case, when it is not deleted.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_account_by_user_name(
        &self,
        issuer: &str,
        user_name: &str,
    ) -> Result<Option<ConsoleAccount>, AuditError>;

    /// The account with exactly this `external_id`, when it is not deleted.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_account_by_external_id(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<ConsoleAccount>, AuditError>;

    /// The row with exactly this `external_id`, also when it is deleted: whether a create finds
    /// the person, makes them again or makes them for the first time.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_account_row(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<ConsoleAccount>, AuditError>;

    /// The accounts of the issuer from `offset` on, at most `limit`, the oldest first (by
    /// `created_at`, then by id). Deleted ones only when `with_deleted` (the admin's list).
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_list_accounts(
        &self,
        issuer: &str,
        with_deleted: bool,
        offset: usize,
        limit: usize,
    ) -> Result<Page<ConsoleAccount>, AuditError>;

    /// How many accounts the issuer has, deleted ones included, by their state.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_count_accounts(&self, issuer: &str) -> Result<AccountCounts, AuditError>;

    /// Create a group with the members that are known and fit.
    ///
    /// A group is there already when one has this `external_id`, or, without one, when a group
    /// without one has this name ([`GroupCreate::Exists`]). Then nothing is stored.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_create_group(
        &self,
        issuer: &str,
        new: &NewGroup,
        bounds: &AccountBounds,
        now: i64,
    ) -> Result<GroupCreate, AuditError>;

    /// Change the group `id`, and sign out everyone the change takes out: whoever an operation
    /// removes, also when a later one adds them again; every member at a change of a name or
    /// an `external_id`; and, on a group marked [`incomplete`](ConsoleGroup::incomplete),
    /// everyone who is not on a whole list that is stored in full, or everyone at such a change.
    /// An add signs nobody out. `None` when no group of the issuer has the id.
    ///
    /// The mark is set when the call names someone to add or to keep who is not a stored member
    /// afterwards. For someone named twice, the last operation counts.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_change_group(
        &self,
        issuer: &str,
        id: &str,
        change: &GroupChange,
        bounds: &AccountBounds,
        now: i64,
    ) -> Result<Option<GroupChanged>, AuditError>;

    /// Delete the group `id` with its memberships, and sign out its members, or everyone when
    /// it is marked [`incomplete`](ConsoleGroup::incomplete). `None` when no group of the
    /// issuer has the id.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_delete_group(
        &self,
        issuer: &str,
        id: &str,
        bounds: &AccountBounds,
        now: i64,
    ) -> Result<Option<GroupDeleted>, AuditError>;

    /// The group `id` with its members that are not deleted.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_group(
        &self,
        issuer: &str,
        id: &str,
    ) -> Result<Option<ConsoleGroupWithMembers>, AuditError>;

    /// The group `id` without its members.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_group_row(&self, issuer: &str, id: &str)
        -> Result<Option<ConsoleGroup>, AuditError>;

    /// The groups with this name, in any case, the oldest first. Only groups with an
    /// `external_id` can share a name.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_groups_by_display_name(
        &self,
        issuer: &str,
        display_name: &str,
    ) -> Result<Vec<ConsoleGroup>, AuditError>;

    /// The group with exactly this `external_id`.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_group_by_external_id(
        &self,
        issuer: &str,
        external_id: &str,
    ) -> Result<Option<ConsoleGroup>, AuditError>;

    /// The groups of the issuer from `offset` on, at most `limit`, the oldest first (by
    /// `created_at`, then by id).
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_list_groups(
        &self,
        issuer: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Page<ConsoleGroup>, AuditError>;

    /// The groups of each of the accounts `ids`, the oldest first, by the account's id. An
    /// account that is in no group is left out, and so is a deleted one: its memberships are
    /// kept, not shown.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_groups_of_accounts(
        &self,
        issuer: &str,
        ids: &[String],
    ) -> Result<BTreeMap<String, Vec<ConsoleGroup>>, AuditError>;

    /// How many members each of the groups `ids` shows ([`ConsoleGroupWithMembers::members`]),
    /// by the group's id. A group that shows none is left out.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_group_sizes(
        &self,
        issuer: &str,
        ids: &[String],
    ) -> Result<BTreeMap<String, usize>, AuditError>;

    /// How many groups the issuer has, and how many memberships.
    ///
    /// # Errors
    ///
    /// A store fault (see [`ConsoleAccountStore`]).
    fn console_count_groups(&self, issuer: &str) -> Result<GroupCounts, AuditError>;
}

/// Why the account rule refuses a sign-in or a step-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleRefusal {
    /// No row, and [`UnknownAccounts::Refuse`], or an `external_id` that no row can have.
    Unknown,
    /// The account is not usable.
    Inactive,
    /// The sign-in started before the account was last signed out.
    SignInAgain,
}

/// Check `rule` for the account of `issuer` with its `external_id`: why it refuses, or `None`
/// (and always `None` without a rule). `started_at_change` is the counter when the sign-in
/// started, `None` for a step-up: when the account was signed out since, its session is gone.
pub(crate) fn check_rule(
    rows: &mut dyn AccountRows,
    issuer: &str,
    rule: Option<&AccountRule<'_>>,
    started_at_change: Option<i64>,
) -> Result<Option<RuleRefusal>, AuditError> {
    let Some(rule) = rule else {
        return Ok(None);
    };
    // Nobody can have it, so a call could never end the session, whatever `unknown` says.
    let Some(external_id) = Text::of(rule.external_id) else {
        return Ok(Some(RuleRefusal::Unknown));
    };
    let signed_out_at = match rows.find_account(issuer, By::ExternalId(&external_id), false)? {
        Some(a) if !a.usable() => return Ok(Some(RuleRefusal::Inactive)),
        Some(a) => a.last_change,
        None if rule.unknown == UnknownAccounts::Refuse => return Ok(Some(RuleRefusal::Unknown)),
        None => rows.unknown_change()?,
    };
    Ok(started_at_change
        .filter(|started| *started < signed_out_at)
        .map(|_| RuleRefusal::SignInAgain))
}

/// Which row to find.
#[derive(Debug, Clone, Copy)]
pub(crate) enum By<'a> {
    /// The id.
    Id(&'a Text<'a>),
    /// The name in any case: an account that is not deleted, or a group without an
    /// `external_id`.
    Name(&'a Text<'a>),
    /// The `external_id`.
    ExternalId(&'a Text<'a>),
}

/// Whom to sign out: accounts by id, with their `external_id`s.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Whom<'a> {
    /// These.
    Only(&'a BTreeMap<String, String>),
    /// Every account, and every session, of the issuer but these.
    AllBut(&'a BTreeMap<String, String>),
    /// The person with this `external_id`, who has no row.
    NoRow(&'a str),
}

/// [`Whom`] as a store writes it.
pub(crate) struct WhomParts<'a> {
    /// The ids of the accounts listed.
    pub(crate) ids: BTreeSet<&'a str>,
    /// The `external_id`s listed, of accounts and of sessions.
    pub(crate) external_ids: BTreeSet<&'a str>,
    /// Those listed stay, and every other one of the issuer goes.
    pub(crate) all_but: bool,
    /// `unknown_change` goes up too: someone without a row is signed out.
    pub(crate) without_a_row: bool,
}

impl<'a> Whom<'a> {
    pub(crate) fn parts(self) -> WhomParts<'a> {
        let (list, all_but) = match self {
            Self::Only(list) => (list, false),
            Self::AllBut(list) => (list, true),
            Self::NoRow(external_id) => {
                return WhomParts {
                    ids: BTreeSet::new(),
                    external_ids: BTreeSet::from([external_id]),
                    all_but: false,
                    without_a_row: true,
                }
            }
        };
        WhomParts {
            ids: list.keys().map(String::as_str).collect(),
            external_ids: list.values().map(String::as_str).collect(),
            all_but,
            without_a_row: all_but,
        }
    }
}

/// The rows of one store inside one transaction: single statements with no rule in them. Every
/// method that names an issuer reaches rows of that issuer only.
pub(crate) trait AccountRows {
    /// The account, in any state for an id or an `external_id`. `lock` when it is read to be
    /// changed.
    fn find_account(
        &mut self,
        issuer: &str,
        by: By<'_>,
        lock: bool,
    ) -> Result<Option<ConsoleAccount>, AuditError>;
    /// The accounts with these ids, in any state, by id.
    fn accounts_by_id(
        &mut self,
        issuer: &str,
        ids: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, ConsoleAccount>, AuditError>;
    /// How many account rows the issuer has, with or without the deleted ones.
    fn count_accounts(&mut self, issuer: &str, with_deleted: bool) -> Result<usize, AuditError>;
    fn count_by_state(&mut self, issuer: &str) -> Result<AccountCounts, AuditError>;
    fn list_accounts(
        &mut self,
        issuer: &str,
        with_deleted: bool,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<ConsoleAccount>, AuditError>;
    fn insert_account(&mut self, account: &ConsoleAccount) -> Result<(), AuditError>;
    /// Write the row that has the id `id`: every column but the issuer, the `external_id` and
    /// `last_change`. With another id in `account`, its memberships move to that id.
    fn write_account(&mut self, id: &str, account: &ConsoleAccount) -> Result<(), AuditError>;

    fn find_group(
        &mut self,
        issuer: &str,
        by: By<'_>,
        lock: bool,
    ) -> Result<Option<ConsoleGroup>, AuditError>;
    /// Every group with this name in any case, with an `external_id` or without one.
    fn groups_by_name(
        &mut self,
        issuer: &str,
        name: &Text<'_>,
    ) -> Result<Vec<ConsoleGroup>, AuditError>;
    /// The groups of each of these accounts that is not deleted, the oldest first. No entry for
    /// an account without one.
    fn groups_of(
        &mut self,
        issuer: &str,
        accounts: &[&str],
    ) -> Result<BTreeMap<String, Vec<ConsoleGroup>>, AuditError>;
    /// How many members that are not deleted each of these groups has. No entry for one without.
    fn count_shown_members(
        &mut self,
        issuer: &str,
        groups: &[&str],
    ) -> Result<BTreeMap<String, usize>, AuditError>;
    fn count_groups(&mut self, issuer: &str) -> Result<usize, AuditError>;
    fn list_groups(
        &mut self,
        issuer: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<ConsoleGroup>, AuditError>;
    fn insert_group(&mut self, group: &ConsoleGroup) -> Result<(), AuditError>;
    /// Write the names, the mark and `updated_at` of the group.
    fn write_group(&mut self, group: &ConsoleGroup) -> Result<(), AuditError>;
    /// Delete the group and its memberships.
    fn delete_group(&mut self, issuer: &str, id: &str) -> Result<(), AuditError>;
    /// The ids of the group's members, deleted accounts included.
    fn member_ids(&mut self, group: &str) -> Result<BTreeSet<String>, AuditError>;
    /// How many memberships the groups of the issuer have.
    fn count_members(&mut self, issuer: &str) -> Result<usize, AuditError>;
    fn add_members(&mut self, group: &str, accounts: &[String]) -> Result<(), AuditError>;
    fn remove_members(&mut self, group: &str, accounts: &[String]) -> Result<(), AuditError>;

    /// `unknown_change`, 0 without a row.
    fn unknown_change(&mut self) -> Result<i64, AuditError>;
    /// Sign out `whom` (see the [module docs](self)): the counter goes up once, its new value
    /// is written on the accounts (and to `unknown_change` for [`Whom::AllBut`] and
    /// [`Whom::NoRow`]), and the sessions are deleted. The counter's new value, and how many of
    /// the sessions were live.
    fn sign_out(
        &mut self,
        issuer: &str,
        whom: Whom<'_>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<(i64, usize), AuditError>;
}

/// The account `by`, in any state for an id or an `external_id`. `None` for a text that cannot
/// be stored, with no lookup.
fn find_account(
    rows: &mut dyn AccountRows,
    issuer: &str,
    by: Option<By<'_>>,
    lock: bool,
) -> Result<Option<ConsoleAccount>, AuditError> {
    by.map_or(Ok(None), |by| rows.find_account(issuer, by, lock))
}

/// The group `by`, as [`find_account`] finds an account.
pub(crate) fn find_group(
    rows: &mut dyn AccountRows,
    issuer: &str,
    by: Option<By<'_>>,
    lock: bool,
) -> Result<Option<ConsoleGroup>, AuditError> {
    by.map_or(Ok(None), |by| rows.find_group(issuer, by, lock))
}

/// Sign out one account; the live sessions that ended.
fn sign_out_one(
    rows: &mut dyn AccountRows,
    account: &mut ConsoleAccount,
    bounds: &AccountBounds,
    now: i64,
) -> Result<usize, AuditError> {
    let one = BTreeMap::from([(account.id.clone(), account.external_id.clone())]);
    let (change, sessions) =
        rows.sign_out(&account.issuer, Whom::Only(&one), &bounds.sessions, now)?;
    account.last_change = change;
    Ok(sessions)
}

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

/// What a create that stores nothing still does, `found` being the deleted row with its
/// `external_id`: the block cannot be stored, but the access can be taken away. The live
/// sessions that ended.
fn end_access_unstored(
    rows: &mut dyn AccountRows,
    issuer: &str,
    new: &NewAccount,
    found: Option<ConsoleAccount>,
    bounds: &AccountBounds,
    now: i64,
) -> Result<usize, AuditError> {
    if new.active {
        return Ok(0);
    }
    if let Some(mut old) = found {
        return sign_out_one(rows, &mut old, bounds, now);
    }
    // No session has an `external_id` that cannot be stored: `check_rule` refuses the sign-in.
    let Some(external_id) = Text::of(&new.external_id) else {
        return Ok(0);
    };
    let whom = Whom::NoRow(external_id.text());
    Ok(rows.sign_out(issuer, whom, &bounds.sessions, now)?.1)
}

/// [`ConsoleAccountStore::console_create_account`] on `rows`.
pub(crate) fn create_account(
    rows: &mut dyn AccountRows,
    issuer: &str,
    new: &NewAccount,
    bounds: &AccountBounds,
    now: i64,
) -> Result<AccountCreate, AuditError> {
    let external_id = Text::of(&new.external_id);
    let by = external_id.as_ref().map(By::ExternalId);
    let found = find_account(rows, issuer, by, true)?;
    if let Some(before) = found
        .as_ref()
        .filter(|a| a.state != AccountState::Deleted)
        .cloned()
    {
        let mut after = before.clone();
        let mut sessions = 0;
        if !new.active {
            // The call stores nothing, so the block is a mark beside the account.
            after.held = true;
            if after != before {
                rows.write_account(&before.id, &after)?;
            }
            sessions = sign_out_one(rows, &mut after, bounds, now)?;
        }
        return Ok(AccountCreate::Exists {
            before,
            after,
            sessions,
        });
    }
    let user_name = new.user_name.as_deref().map(Text::of);
    let mut problems = Vec::new();
    if new.refused || user_name.is_none() {
        problems.push(AccountProblem::Refused);
    }
    if external_id.is_none() {
        problems.push(AccountProblem::ExternalIdNotStorable);
    }
    if user_name == Some(None) {
        problems.push(AccountProblem::UserNameNotStorable);
    }
    if new.active
        && found
            .as_ref()
            .is_some_and(|old| changed_since(new.seen_last_change, old.last_change))
    {
        problems.push(AccountProblem::ChangedMeanwhile);
    }
    let (Some(_), Some(Some(user_name)), true) = (&external_id, user_name, problems.is_empty())
    else {
        let sessions = end_access_unstored(rows, issuer, new, found, bounds, now)?;
        return Ok(AccountCreate::Refused { problems, sessions });
    };
    let again = found.is_some();
    if rows
        .find_account(issuer, By::Name(&user_name), false)?
        .is_some()
    {
        let sessions = end_access_unstored(rows, issuer, new, found, bounds, now)?;
        return Ok(AccountCreate::UserNameTaken { sessions });
    }
    if !again && rows.count_accounts(issuer, true)? >= bounds.max_accounts {
        let sessions = end_access_unstored(rows, issuer, new, found, bounds, now)?;
        return Ok(AccountCreate::Full { sessions });
    }
    let last_change = match &found {
        Some(old) => old.last_change,
        // A sign-in that started before everyone was last signed out does not get in through a
        // row made after that.
        None => rows.unknown_change()?,
    };
    let mut account = ConsoleAccount {
        id: new_id(),
        issuer: issuer.to_owned(),
        external_id: new.external_id.clone(),
        user_name: user_name.text().to_owned(),
        state: AccountState::of(new.active),
        held: false,
        last_change,
        created_at: now,
        updated_at: now,
    };
    match &found {
        Some(old) => rows.write_account(&old.id, &account)?,
        None => rows.insert_account(&account)?,
    }
    let sessions = if account.usable() {
        0
    } else {
        sign_out_one(rows, &mut account, bounds, now)?
    };
    Ok(AccountCreate::Created {
        account,
        again,
        sessions,
    })
}

/// What an update makes of an account.
struct AccountPlan {
    after: ConsoleAccount,
    sign_out: bool,
    problems: Vec<AccountProblem>,
}

/// What `update` makes of the account `before`; `name_taken` says whether another account that
/// is not deleted has the user name it gives.
fn plan_account_update(
    before: &ConsoleAccount,
    update: &AccountUpdate,
    name_taken: bool,
) -> AccountPlan {
    let mut problems = Vec::new();
    if update.refused {
        problems.push(AccountProblem::Refused);
    }
    match &update.external_id {
        Some(e) if Text::of(e).is_none() => problems.push(AccountProblem::ExternalIdNotStorable),
        Some(e) if *e != before.external_id => problems.push(AccountProblem::ExternalIdChanged),
        _ => {}
    }
    match &update.user_name {
        Some(name) if Text::of(name).is_none() => {
            problems.push(AccountProblem::UserNameNotStorable);
        }
        _ if name_taken => problems.push(AccountProblem::UserNameTaken),
        _ => {}
    }
    if update.active.last() == Some(&true)
        && changed_since(update.seen_last_change, before.last_change)
    {
        problems.push(AccountProblem::ChangedMeanwhile);
    }
    let mut after = before.clone();
    let says_false = update.active.contains(&false);
    let sign_out = if problems.is_empty() {
        if let Some(name) = &update.user_name {
            after.user_name.clone_from(name);
        }
        if let Some(active) = update.active.last() {
            after.state = AccountState::of(*active);
            after.held = false;
        }
        says_false || (!after.usable() && after != *before)
    } else if says_false {
        if update.atomic {
            // A refused PATCH leaves the resource as it was, so the block is a mark beside it.
            after.held = true;
        } else {
            after.state = AccountState::Inactive;
        }
        true
    } else {
        false
    };
    AccountPlan {
        after,
        sign_out,
        problems,
    }
}

/// [`ConsoleAccountStore::console_update_account`] on `rows`.
pub(crate) fn update_account(
    rows: &mut dyn AccountRows,
    issuer: &str,
    id: &str,
    update: &AccountUpdate,
    bounds: &AccountBounds,
    now: i64,
) -> Result<Option<AccountUpdated>, AuditError> {
    let id = Text::of(id);
    let Some(before) = find_account(rows, issuer, id.as_ref().map(By::Id), true)?
        .filter(|a| a.state != AccountState::Deleted)
    else {
        return Ok(None);
    };
    let name = update.user_name.as_deref().and_then(Text::of);
    let name_taken = find_account(rows, issuer, name.as_ref().map(By::Name), false)?
        .is_some_and(|a| a.id != before.id);
    let AccountPlan {
        mut after,
        sign_out,
        problems,
    } = plan_account_update(&before, update, name_taken);
    if after != before {
        if (&after.user_name, after.state) != (&before.user_name, before.state) {
            after.updated_at = now;
        }
        rows.write_account(&before.id, &after)?;
    }
    let sessions = if sign_out {
        sign_out_one(rows, &mut after, bounds, now)?
    } else {
        0
    };
    Ok(Some(AccountUpdated {
        before,
        after,
        problems,
        sessions,
    }))
}

/// [`ConsoleAccountStore::console_delete_account`] on `rows`.
pub(crate) fn delete_account(
    rows: &mut dyn AccountRows,
    issuer: &str,
    id: &str,
    bounds: &AccountBounds,
    now: i64,
) -> Result<Option<AccountDeleted>, AuditError> {
    let id = Text::of(id);
    let Some(before) = find_account(rows, issuer, id.as_ref().map(By::Id), true)?
        .filter(|a| a.state != AccountState::Deleted)
    else {
        return Ok(None);
    };
    let mut after = ConsoleAccount {
        state: AccountState::Deleted,
        held: false,
        updated_at: now,
        ..before.clone()
    };
    rows.write_account(&before.id, &after)?;
    let sessions = sign_out_one(rows, &mut after, bounds, now)?;
    Ok(Some(AccountDeleted { before, sessions }))
}

/// What [`plan_group_change`] works from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GroupFacts<'a> {
    /// The group as stored.
    pub(crate) group: &'a ConsoleGroup,
    /// Its members as stored, deleted accounts included.
    pub(crate) members: &'a BTreeSet<String>,
    /// The accounts of the issuer, in any state, among the members and the ids of the change.
    pub(crate) accounts: &'a BTreeMap<String, ConsoleAccount>,
    /// How many members the group may have: the cap less the memberships of the other groups.
    pub(crate) max_members: usize,
    /// Another group of the issuer without an `external_id` has the name of the change.
    pub(crate) display_name_taken: bool,
    /// Another group of the issuer has the `external_id` of the change.
    pub(crate) external_id_taken: bool,
}

/// What a change makes of a group, and whom it signs out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupPlan {
    /// The names and the mark, `updated_at` as it was.
    pub(crate) group: ConsoleGroup,
    /// The members now.
    pub(crate) members: BTreeSet<String>,
    /// The accounts to sign out.
    pub(crate) signed_out: BTreeSet<String>,
    /// Sign out everyone but these, and whoever is in `signed_out` as well.
    pub(crate) everyone_but: Option<BTreeSet<String>>,
    /// What is refused or not stored.
    pub(crate) problems: Vec<GroupProblem>,
}

/// The one place that works out who is taken out of a group (ADR-0045 sections 3 and 5). The
/// operations are applied in order, and everyone whom one of them takes out is signed out,
/// whatever comes after it and whether or not the change is refused.
///
/// The mark `incomplete` says that someone the provider counts in may not be stored. A change
/// sets it when the last operation that names an id adds or keeps it and the id is no member
/// afterwards. A whole list that is stored in full clears it, and signs out everyone else.
pub(crate) fn plan_group_change(facts: &GroupFacts<'_>, change: &GroupChange) -> GroupPlan {
    let stored = facts.group;
    let was_member = |id: &str| facts.members.contains(id);
    let is_account = |id: &str| facts.accounts.contains_key(id);
    // An id that can be a member: a deleted account only while its membership is stored.
    let can_be_member = |id: &str| {
        facts
            .accounts
            .get(id)
            .is_some_and(|a| a.state != AccountState::Deleted || was_member(id))
    };

    let mut members = facts.members.clone();
    let mut signed_out = BTreeSet::new();
    let mut unknown: Vec<String> = Vec::new();
    // Whom the call wants as a member: for each id, the last operation that names it counts.
    let mut wanted: BTreeSet<&String> = BTreeSet::new();
    for op in &change.ops {
        match op {
            MemberOp::Set { ids, .. } => {
                let (named, not_known): (Vec<&String>, Vec<&String>) =
                    ids.iter().partition(|id| can_be_member(id));
                let named: BTreeSet<String> = named.into_iter().cloned().collect();
                signed_out.extend(members.difference(&named).cloned());
                members = named;
                unknown.extend(not_known.into_iter().cloned());
                wanted = ids.iter().collect();
            }
            MemberOp::Add { ids } => {
                for id in ids {
                    if can_be_member(id) {
                        members.insert(id.clone());
                    } else {
                        unknown.push(id.clone());
                    }
                }
                wanted.extend(ids);
            }
            MemberOp::Remove { ids } => {
                for id in ids {
                    if is_account(id) {
                        members.remove(id);
                        signed_out.insert(id.clone());
                    } else {
                        unknown.push(id.clone());
                    }
                    wanted.remove(id);
                }
            }
        }
    }

    let mut problems = Vec::new();
    if change.refused || change.unread_members {
        problems.push(GroupProblem::Refused);
    }
    if !unknown.is_empty() {
        problems.push(GroupProblem::UnknownMembers(unknown));
    }

    // A new name or a new `external_id`: a role mapping may read either.
    let new_external_id = change
        .external_id
        .as_ref()
        .filter(|e| stored.external_id.as_ref() != Some(e));
    let new_name = change
        .display_name
        .as_ref()
        .filter(|n| **n != stored.display_name);
    let renamed = new_external_id.is_some() || new_name.is_some();
    if renamed {
        signed_out.extend(facts.members.iter().cloned());
        signed_out.extend(members.iter().cloned());
    }
    let external_id = match new_external_id {
        Some(new) if Text::of(new).is_none() => {
            problems.push(GroupProblem::ExternalIdNotStorable);
            stored.external_id.clone()
        }
        Some(_) if facts.external_id_taken => {
            problems.push(GroupProblem::ExternalIdTaken);
            stored.external_id.clone()
        }
        Some(new) => Some(new.clone()),
        None => stored.external_id.clone(),
    };
    let display_name = match new_name {
        Some(new) if Text::of(new).is_none() => {
            problems.push(GroupProblem::DisplayNameNotStorable);
            stored.display_name.clone()
        }
        // A name is used once among the groups without an `external_id`.
        Some(_) if external_id.is_none() && facts.display_name_taken => {
            problems.push(GroupProblem::DisplayNameTaken);
            stored.display_name.clone()
        }
        Some(new) => new.clone(),
        None => stored.display_name.clone(),
    };

    // The members that fit, in the order in which the change names them. A stored member keeps
    // its place, also when the cap was lowered below it.
    let kept = members.iter().filter(|id| was_member(id)).count();
    let mut room = facts.max_members.saturating_sub(kept);
    let mut left_over = Vec::new();
    let mut seen = BTreeSet::new();
    for id in change.ops.iter().flat_map(MemberOp::ids) {
        if !members.contains(id) || was_member(id) || !seen.insert(id) {
            continue;
        }
        if room > 0 {
            room -= 1;
        } else {
            left_over.push(id.clone());
        }
    }
    for id in &left_over {
        members.remove(id);
    }
    let did_not_fit: BTreeSet<String> = left_over.iter().cloned().collect();
    if !left_over.is_empty() {
        problems.push(GroupProblem::MembersFull(left_over));
    }

    // A refused atomic change leaves the resource as it was. The sign-outs stand.
    let refused_as_a_whole = change.atomic && !problems.is_empty();
    let mut group = stored.clone();
    let mut everyone_but: Option<BTreeSet<String>> = None;
    if refused_as_a_whole {
        members.clone_from(facts.members);
    } else {
        group.display_name = display_name;
        group.external_id = external_id;
        for op in &change.ops {
            let MemberOp::Set { ids, whole } = op else {
                continue;
            };
            if !whole {
                group.incomplete = true;
            } else if ids
                .iter()
                .all(|id| can_be_member(id) && !did_not_fit.contains(id))
            {
                if group.incomplete {
                    // Whoever was missing in the store and is not on the list has left.
                    let list: BTreeSet<String> = ids.iter().cloned().collect();
                    everyone_but = Some(match everyone_but {
                        Some(kept) => kept.intersection(&list).cloned().collect(),
                        None => list,
                    });
                }
                group.incomplete = false;
            }
        }
    }
    if renamed && stored.incomplete {
        everyone_but = Some(BTreeSet::new());
    }
    if change.unread_members || wanted.iter().any(|id| !members.contains(*id)) {
        group.incomplete = true;
    }
    GroupPlan {
        group,
        members,
        signed_out,
        everyone_but,
        problems,
    }
}

/// The plan of `change` for the stored `group`, from `rows`: the plan, the stored members, and
/// the accounts named.
#[allow(clippy::type_complexity)]
fn plan_stored(
    rows: &mut dyn AccountRows,
    group: &ConsoleGroup,
    change: &GroupChange,
    bounds: &AccountBounds,
) -> Result<
    (
        GroupPlan,
        BTreeSet<String>,
        BTreeMap<String, ConsoleAccount>,
    ),
    AuditError,
> {
    let issuer = group.issuer.as_str();
    let members = rows.member_ids(&group.id)?;
    let external_id = change.external_id.as_deref().and_then(Text::of);
    let by = external_id.as_ref().map(By::ExternalId);
    let external_id_taken = find_group(rows, issuer, by, false)?.is_some_and(|g| g.id != group.id);
    let name = change.display_name.as_deref().and_then(Text::of);
    let by = name.as_ref().map(By::Name);
    let display_name_taken = find_group(rows, issuer, by, false)?.is_some_and(|g| g.id != group.id);
    // An id that cannot be stored names nobody: it is not looked up, so it stays unknown.
    let named = change.ops.iter().flat_map(MemberOp::ids);
    let mut ids = members.clone();
    ids.extend(named.filter(|id| Text::of(id).is_some()).cloned());
    let accounts = rows.accounts_by_id(issuer, &ids)?;
    let of_others = rows.count_members(issuer)?.saturating_sub(members.len());
    let plan = plan_group_change(
        &GroupFacts {
            group,
            members: &members,
            accounts: &accounts,
            max_members: bounds.max_members.saturating_sub(of_others),
            display_name_taken,
            external_id_taken,
        },
        change,
    );
    Ok((plan, members, accounts))
}

/// Sign out whom `plan` says; the live sessions that ended.
fn sign_out_planned(
    rows: &mut dyn AccountRows,
    issuer: &str,
    plan: &GroupPlan,
    accounts: &BTreeMap<String, ConsoleAccount>,
    bounds: &AccountBounds,
    now: i64,
) -> Result<usize, AuditError> {
    let with_external_ids = |ids: &mut dyn Iterator<Item = &String>| {
        ids.map(|id| match accounts.get(id) {
            Some(a) => Ok((id.clone(), a.external_id.clone())),
            None => Err(AuditError::Storage(
                "a console group has a member that is no account".into(),
            )),
        })
        .collect::<Result<BTreeMap<String, String>, AuditError>>()
    };
    let (_, sessions) = match &plan.everyone_but {
        Some(kept) => {
            let kept = with_external_ids(&mut kept.difference(&plan.signed_out))?;
            rows.sign_out(issuer, Whom::AllBut(&kept), &bounds.sessions, now)?
        }
        None if plan.signed_out.is_empty() => return Ok(0),
        None => {
            let out = with_external_ids(&mut plan.signed_out.iter())?;
            rows.sign_out(issuer, Whom::Only(&out), &bounds.sessions, now)?
        }
    };
    Ok(sessions)
}

/// Plan `change` for the stored group `before`, write it and sign out whom it takes out.
fn apply_group_change(
    rows: &mut dyn AccountRows,
    before: ConsoleGroup,
    change: &GroupChange,
    bounds: &AccountBounds,
    now: i64,
) -> Result<GroupChanged, AuditError> {
    let (plan, stored, accounts) = plan_stored(rows, &before, change, bounds)?;
    let members_changed = plan.members != stored;
    let mut after = plan.group.clone();
    if members_changed
        || (&after.display_name, &after.external_id) != (&before.display_name, &before.external_id)
    {
        after.updated_at = now;
    }
    if after != before {
        rows.write_group(&after)?;
    }
    if members_changed {
        let gone: Vec<String> = stored.difference(&plan.members).cloned().collect();
        let new: Vec<String> = plan.members.difference(&stored).cloned().collect();
        rows.remove_members(&before.id, &gone)?;
        rows.add_members(&before.id, &new)?;
    }
    let sessions = sign_out_planned(rows, &before.issuer, &plan, &accounts, bounds, now)?;
    Ok(GroupChanged {
        before,
        after,
        members_changed,
        problems: plan.problems,
        sessions,
    })
}

/// [`ConsoleAccountStore::console_change_group`] on `rows`.
pub(crate) fn change_group(
    rows: &mut dyn AccountRows,
    issuer: &str,
    id: &str,
    change: &GroupChange,
    bounds: &AccountBounds,
    now: i64,
) -> Result<Option<GroupChanged>, AuditError> {
    let id = Text::of(id);
    let Some(before) = find_group(rows, issuer, id.as_ref().map(By::Id), true)? else {
        return Ok(None);
    };
    apply_group_change(rows, before, change, bounds, now).map(Some)
}

/// The change a repeated create of a stored group is: a refused atomic one with its name and its
/// list. It stores nothing and signs out the stored members who are not on the list, or every
/// member at another name. The same name and the same members end nothing. The group was found
/// by the `external_id` of the call, or has none like the call, so that is no change.
fn repeated_create(new: &NewGroup) -> GroupChange {
    GroupChange {
        display_name: Some(new.display_name.clone()),
        external_id: None,
        ops: vec![MemberOp::Set {
            ids: new.members.clone(),
            whole: true,
        }],
        refused: true,
        unread_members: new.unread_members,
        atomic: true,
    }
}

/// [`ConsoleAccountStore::console_create_group`] on `rows`.
pub(crate) fn create_group(
    rows: &mut dyn AccountRows,
    issuer: &str,
    new: &NewGroup,
    bounds: &AccountBounds,
    now: i64,
) -> Result<GroupCreate, AuditError> {
    let name = Text::of(&new.display_name);
    let external_id = new.external_id.as_deref().map(Text::of);
    // Another group than the one meant is never found: a call with an `external_id`, also one
    // that cannot be stored, is not about a group that has none.
    let by = match &external_id {
        Some(e) => e.as_ref().map(By::ExternalId),
        None => name.as_ref().map(By::Name),
    };
    if let Some(before) = find_group(rows, issuer, by, true)? {
        let done = apply_group_change(rows, before, &repeated_create(new), bounds, now)?;
        return Ok(GroupCreate::Exists {
            before: done.before,
            after: done.after,
            sessions: done.sessions,
        });
    }
    let mut problems = Vec::new();
    if external_id == Some(None) {
        problems.push(GroupProblem::ExternalIdNotStorable);
    }
    if name.is_none() {
        problems.push(GroupProblem::DisplayNameNotStorable);
    }
    if !problems.is_empty() {
        if new.refused || new.unread_members {
            problems.insert(0, GroupProblem::Refused);
        }
        return Ok(GroupCreate::Refused { problems });
    }
    if rows.count_groups(issuer)? >= bounds.max_groups {
        return Ok(GroupCreate::Full);
    }
    let empty = ConsoleGroup {
        id: new_id(),
        issuer: issuer.to_owned(),
        display_name: new.display_name.clone(),
        external_id: new.external_id.clone(),
        incomplete: false,
        created_at: now,
        updated_at: now,
    };
    let change = GroupChange {
        ops: vec![MemberOp::Set {
            ids: new.members.clone(),
            whole: true,
        }],
        refused: new.refused,
        unread_members: new.unread_members,
        ..GroupChange::default()
    };
    let (plan, _, _) = plan_stored(rows, &empty, &change, bounds)?;
    rows.insert_group(&plan.group)?;
    let members: Vec<String> = plan.members.into_iter().collect();
    rows.add_members(&plan.group.id, &members)?;
    Ok(GroupCreate::Created {
        group: plan.group,
        problems: plan.problems,
    })
}

/// [`ConsoleAccountStore::console_delete_group`] on `rows`. It signs out whom an empty whole
/// list would: the members, or everyone when the group is marked.
pub(crate) fn delete_group(
    rows: &mut dyn AccountRows,
    issuer: &str,
    id: &str,
    bounds: &AccountBounds,
    now: i64,
) -> Result<Option<GroupDeleted>, AuditError> {
    let id = Text::of(id);
    let Some(before) = find_group(rows, issuer, id.as_ref().map(By::Id), true)? else {
        return Ok(None);
    };
    let nobody = GroupChange {
        ops: vec![MemberOp::Set {
            ids: Vec::new(),
            whole: true,
        }],
        ..GroupChange::default()
    };
    let (plan, _, accounts) = plan_stored(rows, &before, &nobody, bounds)?;
    rows.delete_group(issuer, &before.id)?;
    let sessions = sign_out_planned(rows, issuer, &plan, &accounts, bounds, now)?;
    Ok(Some(GroupDeleted { before, sessions }))
}

/// The account `by`, when it is not deleted.
pub(crate) fn read_account(
    rows: &mut dyn AccountRows,
    issuer: &str,
    by: Option<By<'_>>,
) -> Result<Option<ConsoleAccount>, AuditError> {
    Ok(find_account(rows, issuer, by, false)?.filter(|a| a.state != AccountState::Deleted))
}

/// [`ConsoleAccountStore::console_group`] on `rows`.
pub(crate) fn read_group(
    rows: &mut dyn AccountRows,
    issuer: &str,
    id: &str,
) -> Result<Option<ConsoleGroupWithMembers>, AuditError> {
    let id = Text::of(id);
    let Some(group) = find_group(rows, issuer, id.as_ref().map(By::Id), false)? else {
        return Ok(None);
    };
    let ids = rows.member_ids(&group.id)?;
    let members = rows
        .accounts_by_id(issuer, &ids)?
        .into_values()
        .filter(|a| a.state != AccountState::Deleted)
        .collect();
    Ok(Some(ConsoleGroupWithMembers { group, members }))
}

/// Those of `ids` that every store can look up. Any other one names nothing.
pub(crate) fn storable(ids: &[String]) -> Vec<&str> {
    ids.iter()
        .filter_map(|id| Text::of(id).map(|t| t.text()))
        .collect()
}

/// Implement [`ConsoleAccountStore`] for a store with two methods of its own: `account_write`,
/// which runs a closure on the store's [`AccountRows`] in one write transaction and commits it,
/// and `account_read`, which runs one on a snapshot.
macro_rules! impl_console_account_store {
    ($store:ty) => {
        impl crate::console_accounts::ConsoleAccountStore for $store {
            fn console_create_account(
                &self,
                issuer: &str,
                new: &crate::console_accounts::NewAccount,
                bounds: &crate::console_accounts::AccountBounds,
                now: i64,
            ) -> Result<crate::console_accounts::AccountCreate, crate::error::AuditError> {
                self.account_write(|rows| {
                    crate::console_accounts::create_account(rows, issuer, new, bounds, now)
                })
            }

            fn console_update_account(
                &self,
                issuer: &str,
                id: &str,
                update: &crate::console_accounts::AccountUpdate,
                bounds: &crate::console_accounts::AccountBounds,
                now: i64,
            ) -> Result<Option<crate::console_accounts::AccountUpdated>, crate::error::AuditError>
            {
                self.account_write(|rows| {
                    crate::console_accounts::update_account(rows, issuer, id, update, bounds, now)
                })
            }

            fn console_delete_account(
                &self,
                issuer: &str,
                id: &str,
                bounds: &crate::console_accounts::AccountBounds,
                now: i64,
            ) -> Result<Option<crate::console_accounts::AccountDeleted>, crate::error::AuditError>
            {
                self.account_write(|rows| {
                    crate::console_accounts::delete_account(rows, issuer, id, bounds, now)
                })
            }

            fn console_account(
                &self,
                issuer: &str,
                id: &str,
            ) -> Result<Option<crate::console_accounts::ConsoleAccount>, crate::error::AuditError>
            {
                self.account_read(|rows| {
                    let id = crate::console_accounts::Text::of(id);
                    let by = id.as_ref().map(crate::console_accounts::By::Id);
                    crate::console_accounts::read_account(rows, issuer, by)
                })
            }

            fn console_account_by_user_name(
                &self,
                issuer: &str,
                user_name: &str,
            ) -> Result<Option<crate::console_accounts::ConsoleAccount>, crate::error::AuditError>
            {
                self.account_read(|rows| {
                    let name = crate::console_accounts::Text::of(user_name);
                    let by = name.as_ref().map(crate::console_accounts::By::Name);
                    crate::console_accounts::read_account(rows, issuer, by)
                })
            }

            fn console_account_by_external_id(
                &self,
                issuer: &str,
                external_id: &str,
            ) -> Result<Option<crate::console_accounts::ConsoleAccount>, crate::error::AuditError>
            {
                self.account_read(|rows| {
                    let external_id = crate::console_accounts::Text::of(external_id);
                    let by = external_id
                        .as_ref()
                        .map(crate::console_accounts::By::ExternalId);
                    crate::console_accounts::read_account(rows, issuer, by)
                })
            }

            fn console_account_row(
                &self,
                issuer: &str,
                external_id: &str,
            ) -> Result<Option<crate::console_accounts::ConsoleAccount>, crate::error::AuditError>
            {
                self.account_read(
                    |rows| match crate::console_accounts::Text::of(external_id) {
                        Some(e) => rows.find_account(
                            issuer,
                            crate::console_accounts::By::ExternalId(&e),
                            false,
                        ),
                        None => Ok(None),
                    },
                )
            }

            fn console_list_accounts(
                &self,
                issuer: &str,
                with_deleted: bool,
                offset: usize,
                limit: usize,
            ) -> Result<
                crate::console_accounts::Page<crate::console_accounts::ConsoleAccount>,
                crate::error::AuditError,
            > {
                self.account_read(|rows| {
                    Ok(crate::console_accounts::Page {
                        rows: rows.list_accounts(issuer, with_deleted, offset, limit)?,
                        total: rows.count_accounts(issuer, with_deleted)?,
                    })
                })
            }

            fn console_count_accounts(
                &self,
                issuer: &str,
            ) -> Result<crate::console_accounts::AccountCounts, crate::error::AuditError> {
                self.account_read(|rows| rows.count_by_state(issuer))
            }

            fn console_create_group(
                &self,
                issuer: &str,
                new: &crate::console_accounts::NewGroup,
                bounds: &crate::console_accounts::AccountBounds,
                now: i64,
            ) -> Result<crate::console_accounts::GroupCreate, crate::error::AuditError> {
                self.account_write(|rows| {
                    crate::console_accounts::create_group(rows, issuer, new, bounds, now)
                })
            }

            fn console_change_group(
                &self,
                issuer: &str,
                id: &str,
                change: &crate::console_accounts::GroupChange,
                bounds: &crate::console_accounts::AccountBounds,
                now: i64,
            ) -> Result<Option<crate::console_accounts::GroupChanged>, crate::error::AuditError>
            {
                self.account_write(|rows| {
                    crate::console_accounts::change_group(rows, issuer, id, change, bounds, now)
                })
            }

            fn console_delete_group(
                &self,
                issuer: &str,
                id: &str,
                bounds: &crate::console_accounts::AccountBounds,
                now: i64,
            ) -> Result<Option<crate::console_accounts::GroupDeleted>, crate::error::AuditError>
            {
                self.account_write(|rows| {
                    crate::console_accounts::delete_group(rows, issuer, id, bounds, now)
                })
            }

            fn console_group(
                &self,
                issuer: &str,
                id: &str,
            ) -> Result<
                Option<crate::console_accounts::ConsoleGroupWithMembers>,
                crate::error::AuditError,
            > {
                self.account_read(|rows| crate::console_accounts::read_group(rows, issuer, id))
            }

            fn console_group_row(
                &self,
                issuer: &str,
                id: &str,
            ) -> Result<Option<crate::console_accounts::ConsoleGroup>, crate::error::AuditError>
            {
                self.account_read(|rows| {
                    let id = crate::console_accounts::Text::of(id);
                    let by = id.as_ref().map(crate::console_accounts::By::Id);
                    crate::console_accounts::find_group(rows, issuer, by, false)
                })
            }

            fn console_groups_by_display_name(
                &self,
                issuer: &str,
                display_name: &str,
            ) -> Result<Vec<crate::console_accounts::ConsoleGroup>, crate::error::AuditError> {
                self.account_read(
                    |rows| match crate::console_accounts::Text::of(display_name) {
                        Some(name) => rows.groups_by_name(issuer, &name),
                        None => Ok(Vec::new()),
                    },
                )
            }

            fn console_group_by_external_id(
                &self,
                issuer: &str,
                external_id: &str,
            ) -> Result<Option<crate::console_accounts::ConsoleGroup>, crate::error::AuditError>
            {
                self.account_read(|rows| {
                    let external_id = crate::console_accounts::Text::of(external_id);
                    let by = external_id
                        .as_ref()
                        .map(crate::console_accounts::By::ExternalId);
                    crate::console_accounts::find_group(rows, issuer, by, false)
                })
            }

            fn console_list_groups(
                &self,
                issuer: &str,
                offset: usize,
                limit: usize,
            ) -> Result<
                crate::console_accounts::Page<crate::console_accounts::ConsoleGroup>,
                crate::error::AuditError,
            > {
                self.account_read(|rows| {
                    Ok(crate::console_accounts::Page {
                        rows: rows.list_groups(issuer, offset, limit)?,
                        total: rows.count_groups(issuer)?,
                    })
                })
            }

            fn console_groups_of_accounts(
                &self,
                issuer: &str,
                ids: &[String],
            ) -> Result<
                std::collections::BTreeMap<String, Vec<crate::console_accounts::ConsoleGroup>>,
                crate::error::AuditError,
            > {
                let ids = crate::console_accounts::storable(ids);
                self.account_read(|rows| rows.groups_of(issuer, &ids))
            }

            fn console_group_sizes(
                &self,
                issuer: &str,
                ids: &[String],
            ) -> Result<std::collections::BTreeMap<String, usize>, crate::error::AuditError> {
                let ids = crate::console_accounts::storable(ids);
                self.account_read(|rows| rows.count_shown_members(issuer, &ids))
            }

            fn console_count_groups(
                &self,
                issuer: &str,
            ) -> Result<crate::console_accounts::GroupCounts, crate::error::AuditError> {
                self.account_read(|rows| {
                    Ok(crate::console_accounts::GroupCounts {
                        groups: rows.count_groups(issuer)?,
                        members: rows.count_members(issuer)?,
                    })
                })
            }
        }
    };
}
pub(crate) use impl_console_account_store;

/// The accounts, groups and state of the memory store.
#[derive(Debug, Default, Clone)]
pub(crate) struct MemoryAccounts {
    accounts: BTreeMap<String, ConsoleAccount>,
    groups: BTreeMap<String, ConsoleGroup>,
    /// `(group, account)`.
    members: BTreeSet<(String, String)>,
    pub(crate) change_counter: i64,
    pub(crate) unknown_change: i64,
    pub(crate) join: Option<JoinSettings>,
}

impl MemoryAccounts {
    /// Mark every group `incomplete`.
    pub(crate) fn mark_every_group(&mut self) {
        for g in self.groups.values_mut() {
            g.incomplete = true;
        }
    }
}

/// [`AccountRows`] of the memory store: its accounts and its sessions, under the one lock.
pub(crate) struct MemoryRows<'a> {
    pub(crate) accounts: &'a mut MemoryAccounts,
    pub(crate) sessions: &'a mut HashMap<[u8; 32], ConsoleSession>,
}

/// The oldest first, as the SQL stores order a list.
fn page<T: Clone>(
    mut rows: Vec<&T>,
    key: impl Fn(&T) -> (i64, &str),
    offset: usize,
    limit: usize,
) -> Vec<T> {
    rows.sort_by(|a, b| key(a).cmp(&key(b)));
    rows.into_iter().skip(offset).take(limit).cloned().collect()
}

impl MemoryRows<'_> {
    fn groups_where(&self, keep: impl Fn(&ConsoleGroup) -> bool) -> Vec<&ConsoleGroup> {
        self.accounts.groups.values().filter(|g| keep(g)).collect()
    }

    /// Whether `account` is an account of the issuer that is not deleted.
    fn is_shown(&self, issuer: &str, account: &str) -> bool {
        self.accounts
            .accounts
            .get(account)
            .is_some_and(|a| a.issuer == issuer && a.state != AccountState::Deleted)
    }
}

impl AccountRows for MemoryRows<'_> {
    fn find_account(
        &mut self,
        issuer: &str,
        by: By<'_>,
        _lock: bool,
    ) -> Result<Option<ConsoleAccount>, AuditError> {
        Ok(self
            .accounts
            .accounts
            .values()
            .find(|a| {
                a.issuer == issuer
                    && match by {
                        By::Id(id) => a.id == id.text(),
                        By::Name(name) => {
                            a.state != AccountState::Deleted && name_key(&a.user_name) == name.key()
                        }
                        By::ExternalId(e) => a.external_id == e.text(),
                    }
            })
            .cloned())
    }

    fn accounts_by_id(
        &mut self,
        issuer: &str,
        ids: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, ConsoleAccount>, AuditError> {
        Ok(ids
            .iter()
            .filter_map(|id| self.accounts.accounts.get(id))
            .filter(|a| a.issuer == issuer)
            .map(|a| (a.id.clone(), a.clone()))
            .collect())
    }

    fn count_accounts(&mut self, issuer: &str, with_deleted: bool) -> Result<usize, AuditError> {
        Ok(self
            .list_accounts(issuer, with_deleted, 0, usize::MAX)?
            .len())
    }

    fn count_by_state(&mut self, issuer: &str) -> Result<AccountCounts, AuditError> {
        let mut counts = AccountCounts::default();
        for a in self.accounts.accounts.values() {
            if a.issuer == issuer {
                counts.add(a.state, a.held, 1);
            }
        }
        Ok(counts)
    }

    fn list_accounts(
        &mut self,
        issuer: &str,
        with_deleted: bool,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<ConsoleAccount>, AuditError> {
        let rows = self
            .accounts
            .accounts
            .values()
            .filter(|a| a.issuer == issuer && (with_deleted || a.state != AccountState::Deleted))
            .collect();
        Ok(page(rows, |a| (a.created_at, &a.id), offset, limit))
    }

    fn insert_account(&mut self, account: &ConsoleAccount) -> Result<(), AuditError> {
        self.accounts
            .accounts
            .insert(account.id.clone(), account.clone());
        Ok(())
    }

    fn write_account(&mut self, id: &str, account: &ConsoleAccount) -> Result<(), AuditError> {
        let Some(old) = self.accounts.accounts.remove(id) else {
            return Err(AuditError::Storage(
                "the console account to change is gone".into(),
            ));
        };
        self.accounts.accounts.insert(
            account.id.clone(),
            ConsoleAccount {
                issuer: old.issuer,
                external_id: old.external_id,
                last_change: old.last_change,
                ..account.clone()
            },
        );
        if account.id != id {
            let moved = std::mem::take(&mut self.accounts.members);
            self.accounts.members = moved
                .into_iter()
                .map(|(g, a)| {
                    if a == id {
                        (g, account.id.clone())
                    } else {
                        (g, a)
                    }
                })
                .collect();
        }
        Ok(())
    }

    fn find_group(
        &mut self,
        issuer: &str,
        by: By<'_>,
        _lock: bool,
    ) -> Result<Option<ConsoleGroup>, AuditError> {
        Ok(self
            .groups_where(|g| {
                g.issuer == issuer
                    && match by {
                        By::Id(id) => g.id == id.text(),
                        By::Name(name) => {
                            g.external_id.is_none() && name_key(&g.display_name) == name.key()
                        }
                        By::ExternalId(e) => g.external_id.as_deref() == Some(e.text()),
                    }
            })
            .first()
            .map(|g| (*g).clone()))
    }

    fn groups_by_name(
        &mut self,
        issuer: &str,
        name: &Text<'_>,
    ) -> Result<Vec<ConsoleGroup>, AuditError> {
        let rows =
            self.groups_where(|g| g.issuer == issuer && name_key(&g.display_name) == name.key());
        Ok(page(rows, |g| (g.created_at, &g.id), 0, usize::MAX))
    }

    fn groups_of(
        &mut self,
        issuer: &str,
        accounts: &[&str],
    ) -> Result<BTreeMap<String, Vec<ConsoleGroup>>, AuditError> {
        let mut found = BTreeMap::new();
        for account in accounts.iter().filter(|a| self.is_shown(issuer, a)) {
            let rows = self.groups_where(|g| {
                g.issuer == issuer
                    && self
                        .accounts
                        .members
                        .contains(&(g.id.clone(), (*account).to_owned()))
            });
            if !rows.is_empty() {
                let rows = page(rows, |g| (g.created_at, &g.id), 0, usize::MAX);
                found.insert((*account).to_owned(), rows);
            }
        }
        Ok(found)
    }

    fn count_shown_members(
        &mut self,
        issuer: &str,
        groups: &[&str],
    ) -> Result<BTreeMap<String, usize>, AuditError> {
        let mut found = BTreeMap::new();
        for (group, account) in &self.accounts.members {
            let asked = groups.contains(&group.as_str());
            let of_issuer = self.accounts.groups.get(group);
            if asked
                && of_issuer.is_some_and(|g| g.issuer == issuer)
                && self.is_shown(issuer, account)
            {
                *found.entry(group.clone()).or_default() += 1;
            }
        }
        Ok(found)
    }

    fn count_groups(&mut self, issuer: &str) -> Result<usize, AuditError> {
        Ok(self.groups_where(|g| g.issuer == issuer).len())
    }

    fn list_groups(
        &mut self,
        issuer: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<ConsoleGroup>, AuditError> {
        let rows = self.groups_where(|g| g.issuer == issuer);
        Ok(page(rows, |g| (g.created_at, &g.id), offset, limit))
    }

    fn insert_group(&mut self, group: &ConsoleGroup) -> Result<(), AuditError> {
        self.accounts.groups.insert(group.id.clone(), group.clone());
        Ok(())
    }

    fn write_group(&mut self, group: &ConsoleGroup) -> Result<(), AuditError> {
        self.insert_group(group)
    }

    fn delete_group(&mut self, issuer: &str, id: &str) -> Result<(), AuditError> {
        if self.accounts.groups.get(id).map(|g| g.issuer.as_str()) != Some(issuer) {
            return Err(AuditError::Storage(
                "the console group to delete is gone".into(),
            ));
        }
        self.accounts.groups.remove(id);
        self.accounts.members.retain(|(g, _)| g != id);
        Ok(())
    }

    fn member_ids(&mut self, group: &str) -> Result<BTreeSet<String>, AuditError> {
        Ok(self
            .accounts
            .members
            .iter()
            .filter(|(g, _)| g == group)
            .map(|(_, a)| a.clone())
            .collect())
    }

    fn count_members(&mut self, issuer: &str) -> Result<usize, AuditError> {
        Ok(self
            .accounts
            .members
            .iter()
            .filter(|(g, _)| {
                self.accounts
                    .groups
                    .get(g)
                    .is_some_and(|g| g.issuer == issuer)
            })
            .count())
    }

    fn add_members(&mut self, group: &str, accounts: &[String]) -> Result<(), AuditError> {
        self.accounts
            .members
            .extend(accounts.iter().map(|a| (group.to_owned(), a.clone())));
        Ok(())
    }

    fn remove_members(&mut self, group: &str, accounts: &[String]) -> Result<(), AuditError> {
        for a in accounts {
            self.accounts.members.remove(&(group.to_owned(), a.clone()));
        }
        Ok(())
    }

    fn unknown_change(&mut self) -> Result<i64, AuditError> {
        Ok(self.accounts.unknown_change)
    }

    fn sign_out(
        &mut self,
        issuer: &str,
        whom: Whom<'_>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<(i64, usize), AuditError> {
        let parts = whom.parts();
        let listed_go = !parts.all_but;
        self.accounts.change_counter += 1;
        let change = self.accounts.change_counter;
        if parts.without_a_row {
            self.accounts.unknown_change = change;
        }
        for a in self.accounts.accounts.values_mut() {
            if a.issuer == issuer && parts.ids.contains(a.id.as_str()) == listed_go {
                a.last_change = change;
            }
        }
        let mut live = 0;
        self.sessions.retain(|_, s| {
            let listed = s
                .external_id
                .as_deref()
                .is_some_and(|e| parts.external_ids.contains(e));
            let goes = s.issuer == issuer && listed == listed_go;
            if goes && !limits.session_ended(s, now) {
                live += 1;
            }
            !goes
        });
        Ok((change, live))
    }
}

#[cfg(test)]
mod tests;
