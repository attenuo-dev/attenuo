//! The lease store's traits, one per concern, in two families (ADR-0039 section 7, "One way
//! into the store").
//!
//! **What a request holds: the tenant-scoped traits.** A request reaches the store for one
//! tenant only, through a [`TenantScoped`](crate::TenantScoped) handle, which implements:
//!
//! - [`LeaseRegistry`]: leases, their tree, revocation (one lease or a selector), chain
//!   bindings and subjects.
//! - [`RunState`]: what a delegation run has accumulated under its chain id: taint labels,
//!   the span index of the untrusted results it read, and the MCP sessions it opened.
//! - [`ApprovalStore`]: human approvals, from the pending request to the decision that
//!   consumes the grant.
//! - [`RunLimits`]: run-limit counters and the charge log, per-user windows, and the limits
//!   kept per hop for display.
//! - [`LeaseTree`]: reads of the lease tree.
//!
//! None of their methods names a tenant: the handle passes its own. [`TenantLeaseStore`] is the
//! first four together and [`TenantServerStore`] adds [`LeaseTree`] and [`NoticeOutbox`]; the
//! decision pipeline and the notifiers take those.
//!
//! **What a store implements: the tenant-taking traits.** The stores implement
//! [`LeaseRegistryIn`], [`RunStateIn`], [`ApprovalStoreIn`], [`RunLimitsIn`] and
//! [`LeaseTreeIn`]: the same methods, each with the tenant as its first argument, and the same
//! answers within that tenant. A lease, approval, counter, window, session, label, span or hop
//! limit of one tenant is unknown to every other tenant, and a write of one tenant never
//! changes a row of another. [`StoreRetention`] (the maintenance passes, platform work with no
//! scoped twin) takes the tenant too: a pass deletes only rows of the tenant it names.
//!
//! So a store has no method that reads or writes a lease-store table without a tenant: code
//! that holds the unscoped store must name one on every call, and code that holds a handle
//! cannot name one at all. (Builds with the `testing` feature also give every store the
//! scoped traits for the default tenant, so that the existing tests keep calling the stores
//! directly; a build without it, the release build, has no such methods.)
//!
//! [`LeaseStore`] is the four tenant-taking traits and [`StoreRetention`] together; [`ServerStore`]
//! adds [`ReplayStore`], [`LeaseTreeIn`], [`NoticeOutbox`], [`NodeMarker`],
//! [`ConsoleSessionStore`] (the console's sessions and the marks of used
//! sign-ins, platform rows) and
//! [`ConsoleAccountStore`] (the accounts and groups of its operators, platform rows), and is
//! what the server holds. [`MemoryLeaseStore`](crate::MemoryLeaseStore),
//! [`SqliteLeaseStore`](crate::SqliteLeaseStore) and the Postgres store implement every trait.

use std::collections::BTreeMap;
use std::fmt::Debug;

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::{Charge, LeaseId, TenantId, WindowCharge};
use time::OffsetDateTime;

use crate::approval::{Approval, ApprovalState, ApprovalTake, Approver, Holder, LeaseCnf};
use crate::budget::{ChargeOutcome, CounterSummary, HopLimit};
use crate::console::ConsoleSessionStore;
use crate::console_accounts::ConsoleAccountStore;
use crate::delegated_keys::DelegatedKeysIn;
use crate::error::AuditError;
use crate::hmac_keys::RunLimitKeysIn;
use crate::key_rows::KeyRowsIn;
use crate::lease::{
    IssuedLease, LeasePrune, LeaseRow, LeaseSelector, LeaseStatus, LeaseSubtree, RunLabel,
    RunStatePrune, SelectorRevocation, SessionBinding, SessionPrune,
};
use crate::replay::ReplayStore;
use crate::spans::SpanHit;
use crate::sqlite::{NewNotice, OutboxNotice, SpanCountMismatch};
use crate::user_connections::UserConnectionsIn;
use crate::window::WindowPrune;
#[cfg(doc)]
use crate::{
    lease::{run_state_prunable, session_prunable, tree_prunable},
    spans::{MAX_SEQS_PER_PROBE, MAX_SPANS_PER_RUN},
    window::window_prunable,
};

/// The whole lease store as a store implements it: [`LeaseRegistryIn`], [`RunStateIn`],
/// [`ApprovalStoreIn`], [`RunLimitsIn`] and [`StoreRetention`] together, every method taking
/// the tenant. Implemented for every type that implements all five, so there is nothing to
/// implement here. A request never holds one: it holds a [`TenantLeaseStore`].
///
/// # Errors
///
/// Every method can fail on a store fault, which each method's own `# Errors` section calls
/// that: [`AuditError::Poisoned`] when a writer panicked holding one of the store's locks,
/// and, for a store on a database, [`AuditError::Database`] when a query or commit fails,
/// [`AuditError::Serde`], [`AuditError::TimeFormat`] or [`AuditError::TimeParse`] when a
/// stored value cannot be written or read back, [`AuditError::Storage`] when a stored figure
/// is out of range or the store is not as it must be, and [`AuditError::Corrupt`] when a
/// row cannot be read back. The refusals a method makes on purpose (an unknown lease, a
/// conflicting binding, an approval that is not pending) are listed on that method.
pub trait LeaseStore:
    LeaseRegistryIn + RunStateIn + ApprovalStoreIn + RunLimitsIn + StoreRetention
{
}

impl<T> LeaseStore for T where
    T: LeaseRegistryIn + RunStateIn + ApprovalStoreIn + RunLimitsIn + StoreRetention + ?Sized
{
}

/// The part of the lease store a request reaches for one tenant: [`LeaseRegistry`],
/// [`RunState`], [`ApprovalStore`] and [`RunLimits`], none of which names a tenant.
/// Implemented for every type that implements the four, so there is nothing to implement
/// here. A [`TenantScoped`](crate::TenantScoped) handle on a [`LeaseStore`] is one (ADR-0039
/// section 7): the decision pipeline takes `Arc<dyn TenantLeaseStore>`.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait TenantLeaseStore: LeaseRegistry + RunState + ApprovalStore + RunLimits {}

impl<T> TenantLeaseStore for T where T: LeaseRegistry + RunState + ApprovalStore + RunLimits + ?Sized
{}

/// Registry of leases and their revocation state: the revocation half of accountability
/// (see [`crate::lease`]). Leases form a tree through their parent link; revoking one revokes
/// everything delegated from it, and a lease the store does not know counts as inactive. The
/// registry also keeps what the issuer records per lease: the chain binding and the
/// originating user's subject.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait LeaseRegistry: Send + Sync {
    /// Record a lease. Registering an id that already exists overwrites its parent and expiry
    /// but never clears a revocation. Issuing a token uses
    /// [`register_issued`](Self::register_issued) instead, which writes the lease with its
    /// records in one transaction.
    ///
    /// Refused when `parent` or any lease above it is revoked, checked in the same transaction
    /// (or under the same lock) as the write, so a lease is never left unrevoked under a
    /// revoked ancestor, whichever of the register and a revocation of an ancestor comes
    /// first. The walk up the parent links reads one lease by id per step and stops at a root
    /// or at a lease the store does not know. An unknown or expired ancestor is not refused
    /// here: the caller checks the whole chain at its own `now` before it registers (the
    /// server does, before it mints), and the store is not stricter than that.
    ///
    /// # Errors
    ///
    /// [`AuditError::LeaseRevoked`] naming the nearest revoked ancestor;
    /// [`AuditError::UnknownLease`] when `lease` belongs to a tree that
    /// [`prune_leases`](StoreRetention::prune_leases) has started deleting; or a store fault
    /// (see [`LeaseStore`]).
    fn register(
        &self,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// Register the lease of a token the server just issued together with everything recorded
    /// with it, in one transaction (one lock hold in memory): what
    /// [`register`](Self::register), [`record_resources`](Self::record_resources),
    /// [`record_cnf`](Self::record_cnf), [`record_originating_user`](Self::record_originating_user)
    /// and [`bind`](Self::bind) would write one by one, with the same rules (a revoked
    /// ancestor refuses, the records are write-once). Every issuing path uses this, never
    /// the single methods.
    ///
    /// Nothing is written unless everything is. So a lease never exists, not even for a
    /// moment, without its records: a revocation by user
    /// ([`revoke_selected`](Self::revoke_selected) with [`LeaseSelector::Subject`]) either
    /// commits before this call, and the lease is a grant made after it, or after it, and
    /// finds the lease with its subject and revokes it. A failure at any point, the refusals
    /// below included, leaves the store as it was.
    ///
    /// A lease id is issued once. Issuing a known id again is a no-op when every field equals
    /// what the store holds (parent, expiry and every record), and is refused otherwise; it
    /// never overwrites, unlike [`register`](Self::register).
    ///
    /// Required, with no default: a default made of the single methods would leave a lease
    /// without its subject between two of them, which a revocation by user would miss.
    ///
    /// # Errors
    ///
    /// [`AuditError::LeaseRevoked`] naming the nearest revoked ancestor (as
    /// [`register`](Self::register)); [`AuditError::UnknownLease`] when the lease belongs to a
    /// tree that [`prune_leases`](StoreRetention::prune_leases) has started deleting;
    /// [`AuditError::BindingConflict`] when the lease is already known with anything different
    /// (parent, expiry, binding, resources, `cnf` or originating user, or no records at all); [`AuditError::Storage`]
    /// when the `cnf` thumbprint is not a SHA-256; [`AuditError::TenantQuotaExceeded`] when
    /// the tenant holds its quota of live leases at [`IssuedLease::issued_at`]
    /// ([`crate::quota`]; never for the same issue again); or a store fault (see
    /// [`LeaseStore`]).
    fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError>;

    /// Revoke `lease` and every lease descended from it. Returns how many leases changed from
    /// unrevoked to revoked (already-revoked ones are not counted again).
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `lease`, so a typo cannot pass
    /// for a successful revocation, or a store fault (see [`LeaseStore`]).
    fn revoke(&self, lease: &LeaseId, reason: &str, now: OffsetDateTime)
        -> Result<u64, AuditError>;

    /// Set the expiry of `lease` to `new_expires_at` (a heartbeat). The caller computes the
    /// new value and is responsible for capping it (token expiry, parent lease); the store
    /// only refuses leases it must not revive. An expired but unrevoked lease may be renewed.
    /// Revocation state and the parent link are untouched.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `lease` or its tree is being
    /// deleted by [`prune_leases`](StoreRetention::prune_leases),
    /// [`AuditError::LeaseRevoked`] when it is revoked, [`AuditError::TenantQuotaExceeded`]
    /// when the lease is not live at `now`, `new_expires_at` is after `now`, and the tenant
    /// holds its quota of live leases ([`crate::quota`]: the renewal would make one more), or
    /// a store fault (see [`LeaseStore`]).
    fn renew(
        &self,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// Known, not revoked, and `expires_at > now`.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): an unknown lease is `Ok(false)`, not an error.
    fn is_active(&self, lease: &LeaseId, now: OffsetDateTime) -> Result<bool, AuditError>;

    /// Record which chain `lease` was issued for: the digest of the chain up to and including
    /// the hop that holds the lease (`DelegationChain::prefix_digest`). Write-once: binding a
    /// lease again to the same value is a no-op, to a different value an error.
    ///
    /// The issuer binds every lease it registers, through
    /// [`register_issued`](Self::register_issued). A chain is accepted only if every hop's
    /// prefix digest equals its lease's binding ([`check_all`](Self::check_all) reads them,
    /// [`LeaseStatus::first_hop_not_issued`] compares), whether it came in a signed token or
    /// without one (an AuthZEN body chain): lease ids are not secret, and a live one vouches
    /// only for the chain it was issued for. So a lease that was registered and never bound is
    /// live, and no chain that names it is accepted.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `lease`,
    /// [`AuditError::BindingConflict`] when it is already bound to a different value, or a store
    /// fault (see [`LeaseStore`]).
    fn bind(&self, lease: &LeaseId, binding: &str) -> Result<(), AuditError>;

    /// The binding recorded by [`bind`](Self::bind), or `None` (unknown or never bound).
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): an unknown or unbound lease is `Ok(None)`.
    fn binding(&self, lease: &LeaseId) -> Result<Option<String>, AuditError>;

    /// Record the RFC 8707 resources the token `lease` was issued for is bound to (ADR-0032),
    /// so that a chain presented without its token (an AuthZEN body chain from a PEP) is held
    /// to them as the token would be. The issuer records them for every lease whose token is
    /// bound, with the lease ([`register_issued`](Self::register_issued)); an empty list
    /// records nothing. Write-once, like
    /// [`bind`](Self::bind): the same list again is a no-op, a different one an error.
    ///
    /// Required, with no default: a store that kept no resources would make a bound token's
    /// chain look unbound.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `lease`,
    /// [`AuditError::BindingConflict`] when other resources are already recorded, or a store
    /// fault (see [`LeaseStore`]).
    fn record_resources(&self, lease: &LeaseId, resources: &[String]) -> Result<(), AuditError>;

    /// The resources [`record_resources`](Self::record_resources) recorded for `lease`, sorted
    /// as given; empty when none were (an unbound token, or an unknown lease).
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]).
    fn resources(&self, lease: &LeaseId) -> Result<Vec<String>, AuditError>;

    /// Record the proof-of-possession binding (`cnf`) of the token `lease` was issued for
    /// (ADR-0033): the DPoP key thumbprint (`jkt`), the TLS client certificate thumbprint
    /// (`x5t#S256`), or `None` for a bearer token. Only the thumbprint is stored, never key
    /// material. The issuer records it for every lease it registers, `None` included, with the
    /// lease ([`register_issued`](Self::register_issued)), so that a decision for a chain presented without its
    /// token (an AuthZEN body chain from a PEP) knows whether the hop's token is bound.
    /// Write-once, like [`bind`](Self::bind): the same value again is a no-op, another one
    /// (also `None` after a binding, or the other way round) an error.
    ///
    /// Required, with no default: a store that kept nothing would let such a chain open an
    /// approval no request of the bound hop can tell from its own.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `lease`,
    /// [`AuditError::BindingConflict`] when another value is already recorded,
    /// [`AuditError::Storage`] when the thumbprint is not a SHA-256 (43 base64url
    /// characters), or a store fault (see [`LeaseStore`]).
    fn record_cnf(
        &self,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError>;

    /// What [`record_cnf`](Self::record_cnf) recorded for `lease`:
    /// [`LeaseCnf::Unrecorded`] when nothing was (a lease issued before schema version 8, or
    /// an unknown lease), never "bound to nothing".
    ///
    /// # Errors
    ///
    /// A store fault (see [`LeaseStore`]), also for a row that does not read back as a value
    /// `record_cnf` writes.
    fn lease_cnf(&self, lease: &LeaseId) -> Result<LeaseCnf, AuditError>;

    /// Record the originating user's subject (`sub` of the chain's originating-user block) of
    /// the token `lease` was issued for, so [`LeaseSelector::Subject`] can find it. The issuer
    /// records it for every lease it registers, with the lease
    /// ([`register_issued`](Self::register_issued)). Write-once, like [`bind`](Self::bind):
    /// recording the same subject again is a no-op, a different one an error.
    /// Leases registered before the store kept subjects have none and are never matched by a
    /// subject selector.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `lease`,
    /// [`AuditError::BindingConflict`] when a different subject is already recorded, or a store
    /// fault (see [`LeaseStore`]).
    fn record_subject(&self, lease: &LeaseId, subject: &str) -> Result<(), AuditError>;

    /// [`record_subject`](Self::record_subject), together with the originating user's IdP
    /// `issuer`, in one write. Per-user windows are keyed by issuer and subject
    /// ([`crate::window`]), so a lease recorded this way lets the admin lease tree find its
    /// run's windows ([`originating_user`](Self::originating_user)). Write-once: the same
    /// pair again is a no-op; a different subject, or an issuer other than the one recorded,
    /// is an error. A lease whose subject was recorded without an issuer (before issuers were
    /// kept) accepts the same subject and stays without one. The default records the subject
    /// only, for a store that keeps no issuers.
    ///
    /// # Errors
    ///
    /// As [`record_subject`](Self::record_subject).
    fn record_originating_user(
        &self,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        let _ = issuer;
        self.record_subject(lease, subject)
    }

    /// The originating user recorded by
    /// [`record_originating_user`](Self::record_originating_user), as `(issuer, subject)`.
    /// `None` for an unknown lease, one without a subject, and one whose subject was recorded
    /// without an issuer (by [`record_subject`](Self::record_subject), or before the store kept
    /// issuers, schema version 4). The default keeps no issuers and answers `None`.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]).
    fn originating_user(&self, lease: &LeaseId) -> Result<Option<(String, String)>, AuditError> {
        let _ = lease;
        Ok(None)
    }

    /// The subject recorded by [`record_subject`](Self::record_subject), or `None`.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): an unknown lease or one without a subject is
    /// `Ok(None)`.
    fn subject(&self, lease: &LeaseId) -> Result<Option<String>, AuditError>;

    /// [`subject`](Self::subject) for many leases at once: the recorded subject of each lease
    /// in `leases` that has one. Leases with no recorded subject (unknown, or registered before
    /// subjects were kept) are absent from the map. The stores answer with one lock (the file
    /// store with `IN (...)` queries), so a lease tree of thousands of nodes costs no query per
    /// node; the default asks [`subject`](Self::subject) once per lease.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]), the first one met; unknown leases are left out of
    /// the map.
    fn subjects(&self, leases: &[&LeaseId]) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        let mut out = BTreeMap::new();
        for lease in leases {
            if let Some(s) = self.subject(lease)? {
                out.insert((*lease).clone(), s);
            }
        }
        Ok(out)
    }

    /// What [`revoke_selected`](Self::revoke_selected) would do now, without writing:
    /// `matched` is every unrevoked lease the selector names, `revoked` every unrevoked lease
    /// a revocation would change (the matches and their descendants). Read in one
    /// transaction.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): a selector that matches nothing is an empty result.
    fn preview_selected(&self, selector: &LeaseSelector) -> Result<SelectorRevocation, AuditError>;

    /// Revoke every unrevoked lease `selector` names, each with the cascade of
    /// [`revoke`](Self::revoke), in one transaction. Returns the matches and every lease that
    /// changed from unrevoked to revoked. Matching nothing is not an error (an empty result):
    /// a selector names a set, and an empty set is a valid answer during an incident.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]), in which case nothing is revoked: a selector that
    /// matches nothing is an empty result.
    fn revoke_selected(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError>;

    /// Classify every lease, and read the binding of each ([`LeaseStatus::bindings`]). A lease
    /// that is both revoked and expired is reported as revoked.
    ///
    /// The state and the binding of a lease are one read: one lock hold in memory, one statement
    /// on a database. A caller that holds a chain to its leases needs both to be of one moment,
    /// and a decision pays for one lease read, not two.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): unknown leases are reported in
    /// [`LeaseStatus::unknown`], not as an error.
    fn check_all(
        &self,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError>;
}

/// What a delegation run accumulates, keyed by its chain id (the lease of the run's first
/// hop): the taint labels and span index of the untrusted results it read (ADR-0009), and the
/// MCP sessions opened by its callers, which [`LeaseSelector::Session`] revokes by.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait RunState: Send + Sync {
    /// Record that the MCP session whose id hashes to `session` was opened through the proxy
    /// to upstream `server` by a caller of the chain `chain_id` (the lease of the chain's
    /// first hop), at `now`, so [`LeaseSelector::Session`] can find the chain. `session` is the
    /// SHA-256 of the `Mcp-Session-Id` in lowercase hex (`attenuo_proxy::session::session_digest`;
    /// the audit tag of the session is its first 12 characters): raw session ids are never
    /// stored. Write-once per `(session, server)`: returns `true` when the binding is new and
    /// `false` when one was already recorded, whatever its chain, which is then kept.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `chain_id`, or a store fault (see
    /// [`LeaseStore`]). A binding already recorded for `(session, server)` is `Ok(false)`.
    fn record_session(
        &self,
        session: &str,
        server: &str,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError>;

    /// The bindings [`record_session`](Self::record_session) recorded for the session digest
    /// `session`, ordered by server; empty for an unknown session.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): an unknown session is an empty list.
    fn sessions(&self, session: &str) -> Result<Vec<SessionBinding>, AuditError>;

    /// Add an output label to the taint state of the delegation run `chain_id` (the lease of
    /// the run's first hop; ADR-0009). The run's lease must be known; the check and the write
    /// are one transaction.
    /// The store keeps one label per source, the one with the smallest `seq`, so reading the
    /// taint state costs the same however many results the run reads (every result is in the
    /// audit log as a `tool_result` record). Labels are never removed: taint only grows. A label
    /// with [`left_out`](RunLabel::left_out) sets it on the one kept, whichever `seq` is smaller,
    /// and nothing clears it.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `chain_id`, or a store fault (see
    /// [`LeaseStore`]), including a `label.seq` the file store cannot hold
    /// ([`AuditError::Storage`]).
    fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError>;

    /// The taint state of the run `chain_id`: the first label of each source, ordered by
    /// `seq`. Empty for a run that has read nothing untrusted. Callers must treat an error as
    /// tainted (fail closed).
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]), which the caller must read as tainted.
    fn labels(&self, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError>;

    /// Add the fingerprints of one untrusted result to the span index of the run `chain_id`
    /// (ADR-0009 phase 2, [`crate::spans`]), tagged with `seq`, the audit `seq` of the result's
    /// `tool_result` record. The run's lease must be known. Keeps at most [`MAX_SPANS_PER_RUN`] per
    /// run, evicting the oldest results' sets first; the check, the eviction and the write are one
    /// transaction. When another result's set is evicted, or `spans` alone is more than the run may
    /// hold, the same transaction sets [`RunLabel::left_out`] on every label the run has, so the
    /// result's own label is added first. Nothing is written for an empty `spans`.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when the store has no row for `chain_id`, or a store fault (see
    /// [`LeaseStore`]), including a `seq` the file store cannot hold ([`AuditError::Storage`]).
    fn add_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError>;

    /// Add the fingerprints of a message an upstream sent on its own (not a result) to the
    /// span index of the run `chain_id`, tagged with `seq`, as [`add_spans`](Self::add_spans)
    /// does, except that it evicts nothing: only the first of `spans` (distinct) that fit while
    /// the run holds at most [`MESSAGE_SPAN_ROOM`](crate::spans::MESSAGE_SPAN_ROOM) are kept, so
    /// messages never push a result's fingerprints out. Returns how many were kept (0 when the
    /// run's index is that full already). When one is left out, [`RunLabel::left_out`] is set as
    /// there. The check and the write are one transaction.
    ///
    /// # Errors
    ///
    /// As [`add_spans`](Self::add_spans).
    fn add_message_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError>;

    /// Look `probes` up in the span index of the run `chain_id`: one [`SpanHit`] per probe and
    /// stored result that holds it, at most [`MAX_SEQS_PER_PROBE`] per probe (the lowest
    /// `seq`s), ordered by probe, then `seq`. Empty for a run with no index. One lookup per
    /// probe, so callers bound and deduplicate `probes`. Callers must treat an error as a
    /// match (fail closed).
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]), which the caller must read as a match.
    fn find_spans(
        &self,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError>;

    /// Every run whose recorded span count differs from the rows of its span index, ordered by
    /// run. A store that keeps no separate count (the memory store) has none, the default. The
    /// SQLite store compares `run_span_counts` with `run_spans` in one read, on a read-only
    /// connection of its own for a file in WAL mode, so the store's other calls do not wait
    /// for it (`crates/attenuo-audit/src/sqlite/span_counts.rs`). `GET /admin/audit/verify`
    /// reports any as `span_counts_ok: false`, a verdict apart from the chain's `ok`.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]).
    fn span_count_mismatches(&self) -> Result<Vec<SpanCountMismatch>, AuditError> {
        Ok(Vec::new())
    }
}

/// Human approvals of gated calls (ADR-0009): created pending, granted or declined by an
/// approver, then consumed once by the decision that retries the call.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait ApprovalStore: Send + Sync {
    /// Store a pending approval (ADR-0009). `approval.state` is ignored (stored as pending);
    /// `approval.expires_at` is lowered to the expiry of `approval.lease`, which must be known
    /// and live; the check and the write are one transaction. When a pending, unexpired approval
    /// for the same run, lease and call hash already exists, nothing is written and that one is
    /// returned with `false`, so an agent that repeats a gated call gets the same approval id.
    /// Otherwise, when the run already has [`crate::MAX_PENDING_APPROVALS_PER_RUN`] pending,
    /// unexpired approvals, nothing is written and the approval is refused (SR-92). Returns the
    /// stored approval and whether it is new.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownLease`] when `approval.lease` is unknown, [`AuditError::LeaseRevoked`]
    /// when it is revoked, [`AuditError::ApprovalExpired`] when it has expired,
    /// [`AuditError::TooManyPendingApprovals`] when the run is at the cap,
    /// [`AuditError::TenantQuotaExceeded`] when the tenant holds its quota of pending
    /// approvals ([`crate::quota`]; never for a call that joins its pending approval), or a
    /// store fault (see [`LeaseStore`]).
    fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError>;

    /// One approval by id, or `None`.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): an unknown id is `Ok(None)`.
    fn approval(&self, id: &str) -> Result<Option<Approval>, AuditError>;

    /// The approvals of the run `chain_id` for the call `call_hash` in `state`, in no set
    /// order, expired ones included. The SQLite store reads them through its `(chain_id,
    /// call_hash, state)` index; the default lists the run in `state` and filters.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]).
    fn approvals_for_call(
        &self,
        chain_id: &LeaseId,
        call_hash: &str,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        Ok(self
            .approvals(Some(chain_id), Some(state), None, usize::MAX)?
            .into_iter()
            .map(|(_, a)| a)
            .filter(|a| a.call_hash == call_hash)
            .collect())
    }

    /// Approvals newest first, each with its position, at most `limit`: only those of the run
    /// `chain_id` and in `state` when given, and only those positioned below `before` when
    /// given.
    ///
    /// The position is a number the store gives an approval when it creates it: larger than
    /// that of every approval the store has ever created, including removed and pruned ones,
    /// so no position is given twice, and kept until the approval is removed.
    /// Passing the position of the last approval of one call as `before` of the next lists
    /// the following ones (keyset paging, used by `GET /admin/approvals`): every approval
    /// that existed when the first call was made is listed exactly once, whatever is created
    /// in between (it sorts above the first page), and the state filter is applied before
    /// `limit`, so a filtered page is never cut short by approvals in other states.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): an unknown run is an empty list.
    fn approvals(
        &self,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError>;

    /// Grant (`grant = true`) or decline a pending approval; the checks and the write are one
    /// transaction.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownApproval`] when no approval has this id,
    /// [`AuditError::ApprovalNotPending`] when it was already decided or consumed,
    /// [`AuditError::ApprovalExpired`] when it or its lease has expired,
    /// [`AuditError::LeaseRevoked`] when its lease is revoked, [`AuditError::UnknownLease`] when
    /// its lease is gone, or a store fault (see [`LeaseStore`]).
    fn decide_approval(
        &self,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError>;

    /// Find a granted, unexpired approval for `call_hash` made by the hop holding `lease` in
    /// the run `chain_id` whose holder binding the request's `holder` satisfies
    /// ([`Holder::satisfies`]), and mark it consumed by `decision_id`, in one transaction, so
    /// two concurrent retries cannot both use it. The lease must be live.
    /// [`ApprovalTake::Nothing`] when there is no such approval for the call;
    /// [`ApprovalTake::OtherHolder`] when there is one but it was asked for with a binding
    /// `holder` lacks, and then nothing is consumed (ADR-0027).
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): a dead lease or no usable approval is
    /// `Ok(ApprovalTake::Nothing)`.
    fn take_approval(
        &self,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError>;

    /// [`take_approval`](Self::take_approval) for one approval named by `id` (the `jti` of a
    /// presented approval token): mark it consumed by `decision_id` only if it is granted,
    /// unexpired, of the run `chain_id`, of the hop holding `lease` (which must be live), for
    /// `call_hash`, and `holder` satisfies its holder binding, in one transaction.
    /// [`ApprovalTake::OtherHolder`] when only the holder binding is missing (nothing is
    /// consumed); [`ApprovalTake::Nothing`] otherwise (unknown, pending, declined, already
    /// consumed, expired, another call or hop, or a dead lease).
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): every refusal listed above is an `Ok`.
    #[allow(clippy::too_many_arguments)]
    fn take_approval_by_id(
        &self,
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError>;

    /// Undo [`take_approval`](Self::take_approval) (or
    /// [`take_approval_by_id`](Self::take_approval_by_id)) for a decision that did not go through
    /// (denied anyway, or its audit append failed): an approval consumed by `decision_id` is
    /// granted again. Anything else is left alone.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): an unknown id or an approval not consumed by
    /// `decision_id` is left alone and is `Ok(())`.
    fn restore_approval(&self, id: &str, decision_id: &str) -> Result<(), AuditError>;

    /// Delete an approval whose request could not be recorded.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]): removing an unknown id is `Ok(())`.
    fn remove_approval(&self, id: &str) -> Result<(), AuditError>;

    /// Approvals still in state `pending` (expired or not), oldest first (in the order they
    /// were created), at most `limit`. The server's notifier reads them at start to watch for
    /// their expiry again. The read must be bounded by `limit`, not by the number of pending
    /// approvals: the SQLite store reads them in one query with `LIMIT`, the memory store
    /// keeps at most `limit` of them while it scans.
    ///
    /// Required, with no default: [`approvals`](Self::approvals) lists newest first, so a
    /// default built on it would read every pending approval to find the oldest.
    ///
    /// # Errors
    ///
    /// A store fault (see [`LeaseStore`]), including a row that cannot be read back as an
    /// approval ([`AuditError::Storage`] for an unknown state or method,
    /// [`AuditError::TimeParse`] for a bad timestamp).
    fn pending_approvals(&self, limit: usize) -> Result<Vec<Approval>, AuditError>;
}

/// Run limits (ADR-0010): the counters a decision charges and refunds, with the charge log,
/// the per-user windows (run limits phase 3), and the limits of each hop kept for display.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait RunLimits: Send + Sync {
    /// Run limits (ADR-0010): what the counter of each charge holds now, in order. A counter
    /// never charged holds 0. The charges' `amount` and `max` are ignored. Reading does not
    /// look at the leases, so the counters of a revoked or expired lease can still be read.
    /// Callers must deny a limited call when this fails (`budget_error`).
    ///
    /// # Errors
    ///
    /// A charge whose capability index does not fit the counter key ([`AuditError::Storage`]), or a
    /// store fault (see [`LeaseStore`]).
    fn budget_used(&self, charges: &[Charge]) -> Result<Vec<u64>, AuditError>;

    /// Charge one allowed call (ADR-0010): check every charge against its counter and either
    /// apply all of them, logged under `decision_id`, or none (`Exhausted`, naming the first
    /// that would go over its `max`), in one transaction. An empty `charges` writes nothing.
    /// A decision id that already has charges is refused, so a decision is charged once.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when `decision_id` already has charges or a charge's figures do not
    /// fit the store, or a store fault (see [`LeaseStore`]); nothing is charged then. A charge that
    /// would go over its `max` is not an error but `Ok(ChargeOutcome::Exhausted { .. })`.
    fn charge(
        &self,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError>;

    /// [`charge`](Self::charge), except that a store which would sync the commit of a `sum`
    /// charge itself (a file store below `durability = "full"`, design 3.4) may commit it
    /// unsynced and leave the sync to the caller. The `bool` says whether it did: then the
    /// caller must not act on the charge (forward the call) before an
    /// [`AuditSink::append_synced`](crate::AuditSink::append_synced) on a sink with the same
    /// [`sync_file`](Self::sync_file) has returned, since that sync covers this commit too.
    /// The default charges and syncs as `charge` does and returns `false`.
    ///
    /// # Errors
    ///
    /// As [`charge`](Self::charge).
    fn charge_sync_deferred(
        &self,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.charge(decision_id, charges, at).map(|o| (o, false))
    }

    /// The database file whose sync makes this store's commits durable (canonical path), when
    /// [`charge_sync_deferred`](Self::charge_sync_deferred) can leave a sync to a sink sharing
    /// it. `None` (the default) for a store that never defers.
    fn sync_file(&self) -> Option<&std::path::Path> {
        None
    }

    /// Return what `decision_id` charged to every counter it charged, at most once, in one
    /// transaction, run-usage counters included. Returns how many token-limit counters were
    /// restored (run usage is not counted, so a decision that charged only usage returns 0).
    /// A `distinct` value is freed, and counted, only when no other unrefunded decision used
    /// it (SR-62; see [`crate::budget`]). Used by the pipeline when a charged decision's audit
    /// append fails, and by the operator refund (`POST /admin/budgets/refund`).
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownCharge`] when `decision_id` charged nothing (or its charge was pruned),
    /// [`AuditError::ChargeRefunded`] when it was already refunded, or a store fault (see
    /// [`LeaseStore`]).
    fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError>;

    /// Per-user windows (run limits phase 3, [`crate::window`]): what the window counter of
    /// each charge holds now, in order. A window never charged holds 0. The charges' `amount`
    /// is ignored. Callers decide on the worst case when this fails. The default keeps no
    /// windows and fails, so a store without them is read as the worst case.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when the store keeps no windows (the default) or a counter does
    /// not fit, or a store fault (see [`LeaseStore`]).
    fn window_used(&self, windows: &[WindowCharge]) -> Result<Vec<u64>, AuditError> {
        let _ = windows;
        Err(AuditError::Storage(
            "this lease store keeps no per-user windows".into(),
        ))
    }

    /// [`charge`](Self::charge) (or, with `defer`,
    /// [`charge_sync_deferred`](Self::charge_sync_deferred)) together with the per-user
    /// window charges of the same decision, in one transaction: either everything is applied,
    /// logged under `decision_id`, or nothing. A window charge never refuses (it saturates at
    /// [`WindowCharge::MAX`]) and never adds a sync of its own. A refund returns the window
    /// charges with the rest. The default refuses any window charge, and otherwise is
    /// `charge` or `charge_sync_deferred`.
    ///
    /// # Errors
    ///
    /// As [`charge`](Self::charge), plus [`AuditError::Storage`] when `windows` is not empty
    /// and the store keeps no windows (the default).
    fn charge_windowed(
        &self,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        if !windows.is_empty() {
            return Err(AuditError::Storage(
                "this lease store keeps no per-user windows".into(),
            ));
        }
        if defer {
            self.charge_sync_deferred(decision_id, charges, at)
        } else {
            self.charge(decision_id, charges, at).map(|o| (o, false))
        }
    }

    /// Keep the limited capabilities of the hop whose lease is `lease`, as issued (ADR-0010),
    /// for the admin console. Display only: enforcement reads the limits from the token. The
    /// default keeps nothing.
    ///
    /// # Errors
    ///
    /// A store that keeps the limits fails on a store fault (see [`LeaseStore`]) or when `limits`
    /// cannot be serialized ([`AuditError::Storage`]). The default cannot fail.
    fn record_hop_limits(&self, lease: &LeaseId, limits: &[HopLimit]) -> Result<(), AuditError> {
        let _ = (lease, limits);
        Ok(())
    }

    /// What [`record_hop_limits`](Self::record_hop_limits) kept for `lease`. `None` when
    /// nothing was kept (a hop without limits, a lease issued before this was recorded, or a
    /// store that keeps none, the default).
    ///
    /// # Errors
    ///
    /// A store that keeps the limits fails on a store fault (see [`LeaseStore`]) or when the kept
    /// value no longer deserializes ([`AuditError::Storage`]). The default cannot fail.
    fn hop_limits(&self, lease: &LeaseId) -> Result<Option<Vec<HopLimit>>, AuditError> {
        let _ = lease;
        Ok(None)
    }

    /// Every counter under `lease`, grouped ([`CounterSummary`]): its limits' counters and,
    /// for a run's root lease, the run's usage. Empty when nothing was charged, and by default.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]). The default cannot fail.
    fn budget_summary(&self, lease: &LeaseId) -> Result<Vec<CounterSummary>, AuditError> {
        let _ = lease;
        Ok(Vec::new())
    }
}

/// Retention of the lease store: one bounded pass at a time, each in one write transaction,
/// over the session bindings, the lease registry, the run state (charge log, counters,
/// approvals) and the per-user windows. Each pass deletes only what can no longer be used.
///
/// Platform work: a [`TenantScoped`](crate::TenantScoped) handle does not offer it. Every pass
/// names its tenant and looks only at that tenant's rows, judged by that tenant's rows only
/// (a lease of another tenant never keeps a row alive, and never lets one go); where a pass
/// resumes is kept per tenant. A job that prunes the whole store runs a pass for each tenant.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait StoreRetention: Send + Sync {
    /// One pass of session retention: look at up to `max_rows` session bindings, in the order
    /// they were recorded and continuing after the last binding the previous pass looked at,
    /// and delete those [`session_prunable`] at `now` with `retention` as the grace period.
    /// When a pass reaches the last binding it reports `wrapped`, and the next pass starts
    /// from the first again. One transaction per pass, so a pass never deletes a binding whose
    /// chain a concurrent renewal has just revived. A pruned session resolves to no chain,
    /// like a session that was never recorded: [`LeaseSelector::Session`] matches nothing and
    /// [`sessions`](RunState::sessions) is empty.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]); the pass's transaction is then rolled back and
    /// nothing is deleted.
    fn prune_sessions(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError>;

    /// One pass of lease retention: look at leases in the order they were registered,
    /// continuing after the last lease the previous pass looked at, and delete every lease
    /// tree whose top is among them and that is [`tree_prunable`] at `now` with `retention` as
    /// the grace period. A tree is the top lease (one with no parent, or whose parent the
    /// store does not know) and everything delegated from it; it is deleted whole, with the
    /// subjects, chain bindings, session bindings, hop limits, run labels and span indexes of
    /// its leases. Leases that are not tops are skipped (their tree is decided at its top),
    /// but count as examined. When a pass reaches the last lease it reports `wrapped`, and the
    /// next pass starts from the first again.
    ///
    /// A pass touches at most `max_rows` lease rows (see [`LeasePrune`]): those its window
    /// looks at, those it reads walking a tree from a prunable top, and those it deletes. A
    /// tree that does not fit is carried over and finished first by the following passes:
    /// walked to the end before anything of it is deleted, then deleted children before
    /// parents, the top last, so no lease is ever left whose parent row is gone and the top
    /// (in every chain of the tree) is there until the end. One write transaction per pass.
    /// Between passes, a renewal or a new registration of a lease of a tree being walked, a
    /// revocation of one, or a child registered under one, abandons the walk (the tree is
    /// decided again from its top on a later sweep, so a late revocation still restarts the
    /// grace period); once deleting has started, renewing or registering again a lease of the
    /// tree is refused as [`AuditError::UnknownLease`], so no part of it is live again.
    /// Every lease of such a tree is inactive throughout: a check reads it as revoked or
    /// expired until its row goes, then as unknown. A pruned lease reads as unknown, which
    /// every check treats as inactive (`lease_unknown`); selectors no longer match it.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]); the pass's transaction is then rolled back and
    /// nothing is deleted.
    fn prune_leases(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError>;

    /// One pass of run-state retention: look at up to `max_rows` rows of run-limit state and
    /// approvals, continuing after the last row the previous pass looked at, and delete what
    /// [`run_state_prunable`] allows at `now` with `retention` as the grace period. The tables
    /// are walked in a fixed order, each in insertion order: the charge log (decided per
    /// charged decision: every lease it charged must be gone from the registry, and its charge
    /// and any refund older than `retention`), then the counters (a counter goes once its
    /// lease is gone and no charge under that lease is left in the log, so a counter outlives
    /// its newest charge by at least `retention`), then the approvals (gone once neither their
    /// lease nor their run's chain id is in the registry and their creation, decision and
    /// expiry are all older than `retention`). Nothing of a lease the registry still holds is
    /// ever deleted, whatever its age; the lease registry itself waits
    /// [`prune_leases`](Self::prune_leases)' retention after a run ended. When a pass reaches
    /// the end of the approvals it reports `wrapped`, and the next pass starts again with the
    /// charge log. One write transaction per pass. A refund of a pruned charge is refused as
    /// [`AuditError::UnknownCharge`], like a decision that charged nothing.
    ///
    /// # Errors
    ///
    /// Only a store fault (see [`LeaseStore`]); the pass's transaction is then rolled back and
    /// nothing is deleted.
    fn prune_run_state(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<RunStatePrune, AuditError>;

    /// One pass of per-user window retention: delete up to `max_rows` window counters, and
    /// the charges logged against them, whose window ended more than `retention` before
    /// `now` ([`window_prunable`]). Open windows are never touched.
    /// One write transaction per pass. The default keeps nothing and reports `wrapped`.
    ///
    /// # Errors
    ///
    /// A store fault (see [`LeaseStore`]); the default never fails.
    fn prune_user_windows(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<WindowPrune, AuditError> {
        let _ = (tenant, now, retention, max_rows);
        Ok(WindowPrune {
            wrapped: true,
            ..WindowPrune::default()
        })
    }
}

/// Reads of the lease tree beside [`LeaseRegistry`]: one lease's row, the parents of many,
/// and the subtree a revocation would touch. The admin routes, renewal and the revocation
/// notifier use them.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait LeaseTree: Send + Sync {
    /// One lease's row, if known. The row of a revoked lease is answered also while the key its
    /// reason is sealed under cannot be used: see [`LeaseRow::revoke_reason`]. So it is by
    /// [`rows`](Self::rows) and [`subtree`](Self::subtree).
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or a query or
    /// timestamp fault ([`AuditError::Database`], [`AuditError::TimeParse`]) reading the row;
    /// [`AuditError::Sealing`] of kind `Refused` for a stored reason that may not be read. An
    /// unknown lease is `Ok(None)`.
    fn get(&self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError>;

    /// The rows of the known leases among `leases`, for one view: unknown ids are absent. Once
    /// a key of a reason cannot be used no key is asked for again, so the view waits for the
    /// key service once, however many leases it shows.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    fn rows(&self, leases: &[&LeaseId]) -> Result<BTreeMap<LeaseId, LeaseRow>, AuditError>;

    /// When one lease stops being active, if it is known and whether or not it is revoked. The
    /// reason of a revocation is not read, so no key is used and none can fail it.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get), but for the reason. An unknown lease is `Ok(None)`.
    fn expires_at(&self, lease: &LeaseId) -> Result<Option<OffsetDateTime>, AuditError>;

    /// The parent of each known lease in `leases` (`None` for a root). Unknown ids are absent
    /// from the result. A long list must not hold writers back. The SQLite store reads with
    /// one `SELECT id, parent ... WHERE id IN (...)` per 200 leases, so `n` leases cost about
    /// `n / 200` queries, takes its lock per query, and does not take the write gate.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] from a query.
    fn parents(
        &self,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError>;

    /// What revoking `lease` would touch, without changing anything; `None` for an unknown
    /// lease. A dry run of [`revoke`](LeaseRegistry::revoke): `would_revoke` must be the count
    /// a revocation run now would return (the SQLite store reads the subtree through the
    /// same recursive query over `leases_parent_idx`). `nodes` holds at most `max_nodes`
    /// leases (at least 1), found breadth-first; `would_revoke` counts the whole subtree
    /// regardless of the cap.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or a query or
    /// timestamp fault ([`AuditError::Database`], [`AuditError::TimeParse`]) reading the subtree;
    /// [`AuditError::Sealing`] of kind `Refused` for a stored reason that may not be read. An
    /// unknown lease is `Ok(None)`.
    fn subtree(
        &self,
        lease: &LeaseId,
        max_nodes: usize,
    ) -> Result<Option<LeaseSubtree>, AuditError>;
}

/// [`LeaseRegistry`] as a store implements it: every method takes the tenant first and acts
/// within it. A lease of another tenant is unknown here, as an id that does not exist: it is
/// not a parent, not found by a selector, not revoked or renewed, and no record is written to
/// it. A lease id is unique in the whole store, so a write naming an id another tenant holds is
/// refused and changes nothing.
pub trait LeaseRegistryIn: Send + Sync {
    /// [`LeaseRegistry::register`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::register`].
    fn register(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// [`LeaseRegistry::register_issued`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::register_issued`].
    fn register_issued(&self, tenant: &TenantId, issued: &IssuedLease) -> Result<(), AuditError>;

    /// [`LeaseRegistry::revoke`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::revoke`].
    fn revoke(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError>;

    /// [`LeaseRegistry::renew`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::renew`].
    fn renew(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// [`LeaseRegistry::is_active`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::is_active`].
    fn is_active(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError>;

    /// [`LeaseRegistry::bind`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::bind`].
    fn bind(&self, tenant: &TenantId, lease: &LeaseId, binding: &str) -> Result<(), AuditError>;

    /// [`LeaseRegistry::binding`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::binding`].
    fn binding(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError>;

    /// [`LeaseRegistry::record_resources`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::record_resources`].
    fn record_resources(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        resources: &[String],
    ) -> Result<(), AuditError>;

    /// [`LeaseRegistry::resources`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::resources`].
    fn resources(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Vec<String>, AuditError>;

    /// [`LeaseRegistry::record_cnf`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::record_cnf`].
    fn record_cnf(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError>;

    /// [`LeaseRegistry::lease_cnf`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::lease_cnf`].
    fn lease_cnf(&self, tenant: &TenantId, lease: &LeaseId) -> Result<LeaseCnf, AuditError>;

    /// [`LeaseRegistry::record_subject`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::record_subject`].
    fn record_subject(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        subject: &str,
    ) -> Result<(), AuditError>;

    /// [`LeaseRegistry::record_originating_user`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::record_originating_user`].
    fn record_originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        let _ = issuer;
        self.record_subject(tenant, lease, subject)
    }

    /// [`LeaseRegistry::originating_user`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::originating_user`].
    fn originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<(String, String)>, AuditError> {
        let _ = (tenant, lease);
        Ok(None)
    }

    /// [`LeaseRegistry::subject`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::subject`].
    fn subject(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError>;

    /// [`LeaseRegistry::subjects`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::subjects`].
    fn subjects(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        let mut out = BTreeMap::new();
        for lease in leases {
            if let Some(s) = self.subject(tenant, lease)? {
                out.insert((*lease).clone(), s);
            }
        }
        Ok(out)
    }

    /// [`LeaseRegistry::preview_selected`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::preview_selected`].
    fn preview_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
    ) -> Result<SelectorRevocation, AuditError>;

    /// [`LeaseRegistry::revoke_selected`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::revoke_selected`].
    fn revoke_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError>;

    /// [`LeaseRegistry::check_all`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::check_all`].
    fn check_all(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError>;

    /// Each tenant's quotas of live leases and pending approvals ([`crate::quota`]), which
    /// the store checks in [`register_issued`](Self::register_issued), in
    /// [`renew`](Self::renew) of a lease that is not live, and in
    /// [`ApprovalStoreIn::create_approval`], in the transaction (or under the lock) of the
    /// write: one more past a cap is refused with [`AuditError::TenantQuotaExceeded`] and
    /// nothing is written. The platform sets them; a tenant's scoped handle cannot reach
    /// them.
    ///
    /// Required, with no default: a store that kept no quotas would let every tenant past
    /// its caps without a word.
    fn tenant_quotas(&self) -> &crate::TenantQuotas;

    /// Whether `tenant` has room for one more of `kind` at `now`, by a read of its rows:
    /// [`AuditError::TenantQuotaExceeded`] when it holds as many as its cap already. For a
    /// caller about to spend something a refusal cannot give back (a single-use credential)
    /// before the write: a read, not a reservation, so the count in the write's transaction
    /// still decides. No read for a tenant with no cap of `kind` (the default tenant has
    /// none).
    ///
    /// # Errors
    ///
    /// [`AuditError::TenantQuotaExceeded`] as above, and what the read fails with.
    fn check_quota(
        &self,
        tenant: &TenantId,
        kind: crate::QuotaKind,
        now: OffsetDateTime,
    ) -> Result<(), AuditError>;
}

/// [`RunState`] as a store implements it: every method takes the tenant first and acts within
/// it. A session binding is keyed by `(tenant, session, server)`, so two tenants may bind the
/// same session digest to the same server, each to its own chain; a chain of another tenant is
/// an unknown lease.
pub trait RunStateIn: Send + Sync {
    /// [`RunState::record_session`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunState::record_session`].
    fn record_session(
        &self,
        tenant: &TenantId,
        session: &str,
        server: &str,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError>;

    /// [`RunState::sessions`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunState::sessions`].
    fn sessions(&self, tenant: &TenantId, session: &str)
        -> Result<Vec<SessionBinding>, AuditError>;

    /// [`RunState::add_label`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunState::add_label`].
    fn add_label(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        label: &RunLabel,
    ) -> Result<(), AuditError>;

    /// [`RunState::labels`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunState::labels`].
    fn labels(&self, tenant: &TenantId, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError>;

    /// [`RunState::add_spans`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunState::add_spans`].
    fn add_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError>;

    /// [`RunState::add_message_spans`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunState::add_message_spans`].
    fn add_message_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError>;

    /// [`RunState::find_spans`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunState::find_spans`].
    fn find_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError>;

    /// [`RunState::span_count_mismatches`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunState::span_count_mismatches`].
    fn span_count_mismatches(
        &self,
        tenant: &TenantId,
    ) -> Result<Vec<SpanCountMismatch>, AuditError> {
        let _ = tenant;
        Ok(Vec::new())
    }
}

/// [`ApprovalStore`] as a store implements it: every method takes the tenant first and acts
/// within it. An approval of another tenant is unknown here, as an id that does not exist, and
/// a lease of another tenant is an unknown lease.
pub trait ApprovalStoreIn: Send + Sync {
    /// [`ApprovalStore::create_approval`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::create_approval`].
    fn create_approval(
        &self,
        tenant: &TenantId,
        approval: &Approval,
    ) -> Result<(Approval, bool), AuditError>;

    /// [`ApprovalStore::approval`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::approval`].
    fn approval(&self, tenant: &TenantId, id: &str) -> Result<Option<Approval>, AuditError>;

    /// [`ApprovalStore::approvals_for_call`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::approvals_for_call`].
    fn approvals_for_call(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        call_hash: &str,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        Ok(self
            .approvals(tenant, Some(chain_id), Some(state), None, usize::MAX)?
            .into_iter()
            .map(|(_, a)| a)
            .filter(|a| a.call_hash == call_hash)
            .collect())
    }

    /// [`ApprovalStore::approvals`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::approvals`].
    fn approvals(
        &self,
        tenant: &TenantId,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError>;

    /// [`ApprovalStore::decide_approval`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::decide_approval`].
    fn decide_approval(
        &self,
        tenant: &TenantId,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError>;

    /// [`ApprovalStore::take_approval`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::take_approval`].
    #[allow(clippy::too_many_arguments)]
    fn take_approval(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError>;

    /// [`ApprovalStore::take_approval_by_id`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::take_approval_by_id`].
    #[allow(clippy::too_many_arguments)]
    fn take_approval_by_id(
        &self,
        tenant: &TenantId,
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError>;

    /// [`ApprovalStore::restore_approval`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::restore_approval`].
    fn restore_approval(
        &self,
        tenant: &TenantId,
        id: &str,
        decision_id: &str,
    ) -> Result<(), AuditError>;

    /// [`ApprovalStore::remove_approval`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::remove_approval`].
    fn remove_approval(&self, tenant: &TenantId, id: &str) -> Result<(), AuditError>;

    /// [`ApprovalStore::pending_approvals`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::pending_approvals`].
    fn pending_approvals(
        &self,
        tenant: &TenantId,
        limit: usize,
    ) -> Result<Vec<Approval>, AuditError>;
}

/// [`RunLimits`] as a store implements it: every method takes the tenant first and acts within
/// it. Counters, charges and windows of another tenant are not read, charged or refunded; the
/// per-user window of the same issuer and subject is a different window in each tenant
/// ([`crate::window`]).
pub trait RunLimitsIn: Send + Sync {
    /// [`RunLimits::budget_used`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::budget_used`].
    fn budget_used(&self, tenant: &TenantId, charges: &[Charge]) -> Result<Vec<u64>, AuditError>;

    /// [`RunLimits::charge`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::charge`].
    fn charge(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError>;

    /// [`RunLimits::charge_sync_deferred`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::charge_sync_deferred`].
    fn charge_sync_deferred(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.charge(tenant, decision_id, charges, at)
            .map(|o| (o, false))
    }

    /// [`RunLimits::sync_file`]: the store's own, the same for every tenant.
    fn sync_file(&self) -> Option<&std::path::Path> {
        None
    }

    /// [`RunLimits::refund`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::refund`].
    fn refund(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        at: OffsetDateTime,
    ) -> Result<u64, AuditError>;

    /// [`RunLimits::window_used`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::window_used`].
    fn window_used(
        &self,
        tenant: &TenantId,
        windows: &[WindowCharge],
    ) -> Result<Vec<u64>, AuditError> {
        let _ = (tenant, windows);
        Err(AuditError::Storage(
            "this lease store keeps no per-user windows".into(),
        ))
    }

    /// [`RunLimits::charge_windowed`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::charge_windowed`].
    fn charge_windowed(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        if !windows.is_empty() {
            return Err(AuditError::Storage(
                "this lease store keeps no per-user windows".into(),
            ));
        }
        if defer {
            self.charge_sync_deferred(tenant, decision_id, charges, at)
        } else {
            self.charge(tenant, decision_id, charges, at)
                .map(|o| (o, false))
        }
    }

    /// [`RunLimits::record_hop_limits`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::record_hop_limits`].
    fn record_hop_limits(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        limits: &[HopLimit],
    ) -> Result<(), AuditError> {
        let _ = (tenant, lease, limits);
        Ok(())
    }

    /// [`RunLimits::hop_limits`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::hop_limits`].
    fn hop_limits(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<Vec<HopLimit>>, AuditError> {
        let _ = (tenant, lease);
        Ok(None)
    }

    /// [`RunLimits::budget_summary`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::budget_summary`].
    fn budget_summary(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Vec<CounterSummary>, AuditError> {
        let _ = (tenant, lease);
        Ok(Vec::new())
    }
}

/// [`LeaseTree`] as a store implements it: every method takes the tenant first and reads
/// within it. A lease of another tenant is unknown here, and is never a parent, child or
/// ancestor of a lease of this tenant.
pub trait LeaseTreeIn: Send + Sync {
    /// [`LeaseTree::get`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseTree::get`].
    fn get(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError>;

    /// [`LeaseTree::rows`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseTree::rows`].
    fn rows(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, LeaseRow>, AuditError>;

    /// [`LeaseTree::expires_at`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseTree::expires_at`].
    fn expires_at(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<OffsetDateTime>, AuditError>;

    /// [`LeaseTree::parents`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseTree::parents`].
    fn parents(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError>;

    /// [`LeaseTree::subtree`] within `tenant`.
    ///
    /// # Errors
    ///
    /// As [`LeaseTree::subtree`].
    fn subtree(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        max_nodes: usize,
    ) -> Result<Option<LeaseSubtree>, AuditError>;
}

/// The notice outbox (`[approvals.notify]`, `[leases.notify]`): one row per notice one of the
/// server's notifiers is to deliver, kept in the store so that a restart neither loses a
/// notice still queued nor forgets an approval still waiting for its expiry. `event_id` is
/// unique, so a notice is stored once. The rows of the two notifiers are told apart by the
/// prefix of their `kind` (`approval.` or `lease.`): the methods ending in `_of` see only the
/// rows of one prefix, the others every row.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait NoticeOutbox: Send + Sync {
    /// Store a notice to deliver. `Ok(None)` when a notice with this `event_id` is already
    /// stored (open, delivered or given up): it is not stored again.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the insert fails. A duplicate `event_id` is `Ok(None)`, not an
    /// error.
    fn outbox_insert(
        &self,
        n: NewNotice<'_>,
        now: OffsetDateTime,
    ) -> Result<Option<i64>, AuditError>;

    /// The open notices whose `kind` starts with `prefix` (one notifier's rows) with an id
    /// in `(after, through]`, oldest first, at most `limit`. The notifier reads the rows left
    /// open by the last process in batches of this, so that none is dropped for lack of room
    /// in its queue, and never past the last row that was open at start (`through`,
    /// [`outbox_last_open_id_of`](Self::outbox_last_open_id_of)), so that a notice stored
    /// since, and queued directly, is not read a second time.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the query fails or a row has the wrong shape.
    fn outbox_open_between_of(
        &self,
        prefix: &str,
        after: i64,
        through: i64,
        limit: usize,
    ) -> Result<Vec<OutboxNotice>, AuditError>;

    /// The id of the newest open notice whose `kind` starts with `prefix`, or `None` when
    /// none is open. A store must give notice ids that increase in commit order and must never
    /// prune an open notice, so that a notice stored after this was read has a higher id. The
    /// SQLite store meets this with its row ids: one write at a time, and a new row gets an id
    /// above every id in the table.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the query fails.
    fn outbox_last_open_id_of(&self, prefix: &str) -> Result<Option<i64>, AuditError>;

    /// How many notices whose `kind` starts with `prefix` are open.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the query fails.
    fn outbox_open_count_of(&self, prefix: &str) -> Result<u64, AuditError>;

    /// Mark notice `id` delivered. `false` when it was not open (already settled, or pruned).
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the update fails. A notice that is not open is `Ok(false)`.
    fn outbox_delivered(&self, id: i64, now: OffsetDateTime) -> Result<bool, AuditError>;

    /// Mark notice `id` given up after `attempts` failed attempts. `false` when it was not
    /// open.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the update fails. A notice that is not open is `Ok(false)`.
    fn outbox_given_up(
        &self,
        id: i64,
        attempts: u32,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError>;

    /// Record a failed attempt of notice `id`: `attempts` so far, the next try at `next`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the update fails. A notice that is not open is left alone and is
    /// `Ok(())`.
    fn outbox_retry(&self, id: i64, attempts: u32, next: OffsetDateTime) -> Result<(), AuditError>;

    /// Delete the notices whose `kind` starts with `prefix` that were delivered or given up
    /// before `before`, so that each notifier applies its own `outbox_retention_seconds` to
    /// its own rows. Returns how many.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the delete fails.
    fn outbox_prune_of(&self, prefix: &str, before: OffsetDateTime) -> Result<u64, AuditError>;
}

/// [`NoticeOutbox`] as a store implements it: every method takes the tenant whose notifier's
/// rows it reads or writes (schema 17, plan PR 12). A row belongs to one tenant: a call reads,
/// settles and prunes only the rows of its tenant, and a row of another tenant is answered as
/// one that does not exist (a settle of it is `Ok(false)`). `event_id` stays unique in the
/// whole table. A request never holds one: it holds a [`TenantScoped`](crate::TenantScoped)
/// handle, whose [`NoticeOutbox`] passes its tenant to every call.
///
/// # Errors
///
/// As [`NoticeOutbox`].
pub trait NoticeOutboxIn: Send + Sync {
    /// [`NoticeOutbox::outbox_insert`] for `tenant`: the row is stored as the tenant's.
    ///
    /// # Errors
    ///
    /// As [`NoticeOutbox::outbox_insert`].
    fn outbox_insert(
        &self,
        tenant: &TenantId,
        n: NewNotice<'_>,
        now: OffsetDateTime,
    ) -> Result<Option<i64>, AuditError>;

    /// [`NoticeOutbox::outbox_open_between_of`] over `tenant`'s rows.
    ///
    /// # Errors
    ///
    /// As [`NoticeOutbox::outbox_open_between_of`].
    fn outbox_open_between_of(
        &self,
        tenant: &TenantId,
        prefix: &str,
        after: i64,
        through: i64,
        limit: usize,
    ) -> Result<Vec<OutboxNotice>, AuditError>;

    /// [`NoticeOutbox::outbox_last_open_id_of`] over `tenant`'s rows.
    ///
    /// # Errors
    ///
    /// As [`NoticeOutbox::outbox_last_open_id_of`].
    fn outbox_last_open_id_of(
        &self,
        tenant: &TenantId,
        prefix: &str,
    ) -> Result<Option<i64>, AuditError>;

    /// [`NoticeOutbox::outbox_open_count_of`] over `tenant`'s rows.
    ///
    /// # Errors
    ///
    /// As [`NoticeOutbox::outbox_open_count_of`].
    fn outbox_open_count_of(&self, tenant: &TenantId, prefix: &str) -> Result<u64, AuditError>;

    /// [`NoticeOutbox::outbox_delivered`] of `tenant`'s row `id`; `false` for a row of another
    /// tenant.
    ///
    /// # Errors
    ///
    /// As [`NoticeOutbox::outbox_delivered`].
    fn outbox_delivered(
        &self,
        tenant: &TenantId,
        id: i64,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError>;

    /// [`NoticeOutbox::outbox_given_up`] of `tenant`'s row `id`; `false` for a row of another
    /// tenant.
    ///
    /// # Errors
    ///
    /// As [`NoticeOutbox::outbox_given_up`].
    fn outbox_given_up(
        &self,
        tenant: &TenantId,
        id: i64,
        attempts: u32,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError>;

    /// [`NoticeOutbox::outbox_retry`] of `tenant`'s row `id`; a row of another tenant is left
    /// alone.
    ///
    /// # Errors
    ///
    /// As [`NoticeOutbox::outbox_retry`].
    fn outbox_retry(
        &self,
        tenant: &TenantId,
        id: i64,
        attempts: u32,
        next: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// [`NoticeOutbox::outbox_prune_of`] over `tenant`'s rows.
    ///
    /// # Errors
    ///
    /// As [`NoticeOutbox::outbox_prune_of`].
    fn outbox_prune_of(
        &self,
        tenant: &TenantId,
        prefix: &str,
        before: OffsetDateTime,
    ) -> Result<u64, AuditError>;
}

/// The server's liveness marker, `dpop_max_iat`: the largest DPoP proof `iat` the running
/// server may accept before it moves the marker further. The next server on the same store
/// reads it before it writes its own, and so knows which proofs the previous process could
/// have accepted (the DPoP restart fence of `attenuo-server`). The value only ever grows.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait NodeMarker: Send + Sync {
    /// The stored `dpop_max_iat` second, or `None` when no server has written one (a new
    /// file, a file written by a build from before the marker, or an in-memory store).
    ///
    /// # Errors
    ///
    /// [`AuditError::Database`] when the row cannot be read, and [`AuditError::Storage`] when it
    /// is not a decimal integer (the file was changed outside attenuo).
    fn dpop_max_iat(&self) -> Result<Option<i64>, AuditError>;

    /// Move `dpop_max_iat` to `until`, or keep the stored value when it is later, and
    /// return the value now stored. The read and the write must be one atomic step, and when
    /// this returns `Ok` the returned value must be durable. The SQLite store uses one small
    /// `IMMEDIATE` transaction under the file's write gate, committed with
    /// `synchronous=FULL`.
    ///
    /// # Errors
    ///
    /// As [`dpop_max_iat`](Self::dpop_max_iat), and [`AuditError::Database`] when the
    /// write or the commit fails (nothing is changed then).
    fn extend_dpop_max_iat(&self, until: i64) -> Result<i64, AuditError>;
}

/// The part of [`ServerStore`] a request reaches for one tenant: [`TenantLeaseStore`] with
/// [`LeaseTree`] and [`NoticeOutbox`] (and `Debug`), without the platform's [`StoreRetention`],
/// [`ReplayStore`] and [`NodeMarker`]. Implemented for every type that implements them, so
/// there is nothing to implement here. A [`TenantScoped`](crate::TenantScoped) handle on a
/// [`ServerStore`] is one (ADR-0039 section 7): the notifiers take
/// `Arc<dyn TenantServerStore>`.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait TenantServerStore: TenantLeaseStore + LeaseTree + NoticeOutbox + Debug {}

impl<T> TenantServerStore for T where T: TenantLeaseStore + LeaseTree + NoticeOutbox + Debug + ?Sized
{}

/// Everything the server keeps beside the audit log: [`LeaseStore`], [`ReplayStore`],
/// [`LeaseTreeIn`], [`NoticeOutboxIn`], [`NodeMarker`], [`ConsoleSessionStore`],
/// [`ConsoleAccountStore`], [`KeyRowsIn`], [`DelegatedKeysIn`], [`RunLimitKeysIn`] and
/// [`UserConnectionsIn`] together (and `Debug`, which the server's notifiers print). Implemented for every type that implements all of them, so
/// there is nothing to implement here; the server holds one `Arc<dyn ServerStore>`.
///
/// # Errors
///
/// Store faults are listed on [`LeaseStore`].
pub trait ServerStore:
    LeaseStore
    + ReplayStore
    + LeaseTreeIn
    + NoticeOutboxIn
    + NodeMarker
    + ConsoleSessionStore
    + ConsoleAccountStore
    + KeyRowsIn
    + DelegatedKeysIn
    + RunLimitKeysIn
    + UserConnectionsIn
    + Debug
{
    /// Tests: the store as [`Any`](std::any::Any), so that the test access below can reach
    /// the SQLite store. Not in a build without the `testing` feature, so code outside the
    /// tests cannot get the concrete store back from the trait object.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    fn as_any(&self) -> &dyn std::any::Any;
}

impl<T> ServerStore for T
where
    T: LeaseStore
        + ReplayStore
        + LeaseTreeIn
        + NoticeOutboxIn
        + NodeMarker
        + ConsoleSessionStore
        + ConsoleAccountStore
        + KeyRowsIn
        + DelegatedKeysIn
        + RunLimitKeysIn
        + UserConnectionsIn
        + Debug
        + 'static,
{
    #[cfg(any(test, feature = "testing"))]
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Tests: the SQLite store's test access, reached through the trait object the server holds.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
impl dyn ServerStore {
    /// Tests: [`SqliteLeaseStore::with_connection`](crate::SqliteLeaseStore::with_connection).
    ///
    /// # Errors
    ///
    /// As [`SqliteLeaseStore::with_connection`](crate::SqliteLeaseStore::with_connection).
    pub fn with_connection<R>(
        &self,
        f: impl FnOnce(&mut rusqlite::Connection) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.sqlite().with_connection(f)
    }

    /// Tests: the SQLite store's [`outbox_open`](crate::SqliteLeaseStore::outbox_open).
    ///
    /// # Errors
    ///
    /// As the SQLite store's [`outbox_open`](crate::SqliteLeaseStore::outbox_open).
    pub fn outbox_open(&self, limit: usize) -> Result<Vec<OutboxNotice>, AuditError> {
        self.sqlite().outbox_open(limit)
    }

    /// Tests: the SQLite store's
    /// [`outbox_last_open_id`](crate::SqliteLeaseStore::outbox_last_open_id).
    ///
    /// # Errors
    ///
    /// As the SQLite store's [`outbox_last_open_id`](crate::SqliteLeaseStore::outbox_last_open_id).
    pub fn outbox_last_open_id(&self) -> Result<Option<i64>, AuditError> {
        self.sqlite().outbox_last_open_id()
    }

    /// Tests: the SQLite store's [`outbox_open_count`](crate::SqliteLeaseStore::outbox_open_count).
    ///
    /// # Errors
    ///
    /// As the SQLite store's [`outbox_open_count`](crate::SqliteLeaseStore::outbox_open_count).
    pub fn outbox_open_count(&self) -> Result<u64, AuditError> {
        self.sqlite().outbox_open_count()
    }

    /// Tests: the SQLite store's
    /// [`before_next_register`](crate::SqliteLeaseStore::before_next_register).
    pub fn before_next_register(&self, f: impl FnOnce() + Send + 'static) {
        self.sqlite().before_next_register(f);
    }

    /// Tests: the SQLite store's
    /// [`in_next_issue`](crate::SqliteLeaseStore::in_next_issue).
    pub fn in_next_issue(&self, f: impl FnOnce() -> Result<(), AuditError> + Send + 'static) {
        self.sqlite().in_next_issue(f);
    }

    fn sqlite(&self) -> &crate::SqliteLeaseStore {
        self.as_any()
            .downcast_ref()
            .expect("the test access is that of the SQLite lease store")
    }
}

/// Tests only (`testing` feature): every store also answers the scoped traits, for the default
/// tenant, so that the tests written before tenants keep calling a store directly. A build
/// without the feature (the release build) has none of this, so shipped code that holds the
/// unscoped store must name a tenant on every call.
#[cfg(any(test, feature = "testing"))]
mod default_tenant {
    use super::*;

    fn default() -> TenantId {
        TenantId::default_tenant()
    }

    impl<S: LeaseRegistryIn + ?Sized> LeaseRegistry for S {
        fn register(
            &self,
            lease: &LeaseId,
            parent: Option<&LeaseId>,
            expires_at: OffsetDateTime,
        ) -> Result<(), AuditError> {
            <S as LeaseRegistryIn>::register(self, &default(), lease, parent, expires_at)
        }

        fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError> {
            <S as LeaseRegistryIn>::register_issued(self, &default(), issued)
        }

        fn revoke(
            &self,
            lease: &LeaseId,
            reason: &str,
            now: OffsetDateTime,
        ) -> Result<u64, AuditError> {
            <S as LeaseRegistryIn>::revoke(self, &default(), lease, reason, now)
        }

        fn renew(
            &self,
            lease: &LeaseId,
            new_expires_at: OffsetDateTime,
            now: OffsetDateTime,
        ) -> Result<(), AuditError> {
            <S as LeaseRegistryIn>::renew(self, &default(), lease, new_expires_at, now)
        }

        fn is_active(&self, lease: &LeaseId, now: OffsetDateTime) -> Result<bool, AuditError> {
            <S as LeaseRegistryIn>::is_active(self, &default(), lease, now)
        }

        fn bind(&self, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
            <S as LeaseRegistryIn>::bind(self, &default(), lease, binding)
        }

        fn binding(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
            <S as LeaseRegistryIn>::binding(self, &default(), lease)
        }

        fn record_resources(
            &self,
            lease: &LeaseId,
            resources: &[String],
        ) -> Result<(), AuditError> {
            <S as LeaseRegistryIn>::record_resources(self, &default(), lease, resources)
        }

        fn resources(&self, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
            <S as LeaseRegistryIn>::resources(self, &default(), lease)
        }

        fn record_cnf(
            &self,
            lease: &LeaseId,
            cnf: Option<&attenuo_token::Confirmation>,
        ) -> Result<(), AuditError> {
            <S as LeaseRegistryIn>::record_cnf(self, &default(), lease, cnf)
        }

        fn lease_cnf(&self, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
            <S as LeaseRegistryIn>::lease_cnf(self, &default(), lease)
        }

        fn record_subject(&self, lease: &LeaseId, subject: &str) -> Result<(), AuditError> {
            <S as LeaseRegistryIn>::record_subject(self, &default(), lease, subject)
        }

        fn record_originating_user(
            &self,
            lease: &LeaseId,
            issuer: &str,
            subject: &str,
        ) -> Result<(), AuditError> {
            <S as LeaseRegistryIn>::record_originating_user(
                self,
                &default(),
                lease,
                issuer,
                subject,
            )
        }

        fn originating_user(
            &self,
            lease: &LeaseId,
        ) -> Result<Option<(String, String)>, AuditError> {
            <S as LeaseRegistryIn>::originating_user(self, &default(), lease)
        }

        fn subject(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
            <S as LeaseRegistryIn>::subject(self, &default(), lease)
        }

        fn subjects(&self, leases: &[&LeaseId]) -> Result<BTreeMap<LeaseId, String>, AuditError> {
            <S as LeaseRegistryIn>::subjects(self, &default(), leases)
        }

        fn preview_selected(
            &self,
            selector: &LeaseSelector,
        ) -> Result<SelectorRevocation, AuditError> {
            <S as LeaseRegistryIn>::preview_selected(self, &default(), selector)
        }

        fn revoke_selected(
            &self,
            selector: &LeaseSelector,
            reason: &str,
            now: OffsetDateTime,
        ) -> Result<SelectorRevocation, AuditError> {
            <S as LeaseRegistryIn>::revoke_selected(self, &default(), selector, reason, now)
        }

        fn check_all(
            &self,
            leases: &[&LeaseId],
            now: OffsetDateTime,
        ) -> Result<LeaseStatus, AuditError> {
            <S as LeaseRegistryIn>::check_all(self, &default(), leases, now)
        }
    }

    impl<S: RunStateIn + ?Sized> RunState for S {
        fn record_session(
            &self,
            session: &str,
            server: &str,
            chain_id: &LeaseId,
            now: OffsetDateTime,
        ) -> Result<bool, AuditError> {
            <S as RunStateIn>::record_session(self, &default(), session, server, chain_id, now)
        }

        fn sessions(&self, session: &str) -> Result<Vec<SessionBinding>, AuditError> {
            <S as RunStateIn>::sessions(self, &default(), session)
        }

        fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError> {
            <S as RunStateIn>::add_label(self, &default(), chain_id, label)
        }

        fn labels(&self, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
            <S as RunStateIn>::labels(self, &default(), chain_id)
        }

        fn add_spans(
            &self,
            chain_id: &LeaseId,
            seq: u64,
            spans: &[Fingerprint],
        ) -> Result<(), AuditError> {
            <S as RunStateIn>::add_spans(self, &default(), chain_id, seq, spans)
        }

        fn add_message_spans(
            &self,
            chain_id: &LeaseId,
            seq: u64,
            spans: &[Fingerprint],
        ) -> Result<usize, AuditError> {
            <S as RunStateIn>::add_message_spans(self, &default(), chain_id, seq, spans)
        }

        fn find_spans(
            &self,
            chain_id: &LeaseId,
            probes: &[Fingerprint],
        ) -> Result<Vec<SpanHit>, AuditError> {
            <S as RunStateIn>::find_spans(self, &default(), chain_id, probes)
        }

        fn span_count_mismatches(&self) -> Result<Vec<SpanCountMismatch>, AuditError> {
            <S as RunStateIn>::span_count_mismatches(self, &default())
        }
    }

    impl<S: ApprovalStoreIn + ?Sized> ApprovalStore for S {
        fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError> {
            <S as ApprovalStoreIn>::create_approval(self, &default(), approval)
        }

        fn approval(&self, id: &str) -> Result<Option<Approval>, AuditError> {
            <S as ApprovalStoreIn>::approval(self, &default(), id)
        }

        fn approvals_for_call(
            &self,
            chain_id: &LeaseId,
            call_hash: &str,
            state: ApprovalState,
        ) -> Result<Vec<Approval>, AuditError> {
            <S as ApprovalStoreIn>::approvals_for_call(self, &default(), chain_id, call_hash, state)
        }

        fn approvals(
            &self,
            chain_id: Option<&LeaseId>,
            state: Option<ApprovalState>,
            before: Option<u64>,
            limit: usize,
        ) -> Result<Vec<(u64, Approval)>, AuditError> {
            <S as ApprovalStoreIn>::approvals(self, &default(), chain_id, state, before, limit)
        }

        fn decide_approval(
            &self,
            id: &str,
            grant: bool,
            approver: &Approver,
            now: OffsetDateTime,
        ) -> Result<Approval, AuditError> {
            <S as ApprovalStoreIn>::decide_approval(self, &default(), id, grant, approver, now)
        }

        fn take_approval(
            &self,
            chain_id: &LeaseId,
            lease: &LeaseId,
            call_hash: &str,
            holder: Holder<'_>,
            decision_id: &str,
            now: OffsetDateTime,
        ) -> Result<ApprovalTake, AuditError> {
            <S as ApprovalStoreIn>::take_approval(
                self,
                &default(),
                chain_id,
                lease,
                call_hash,
                holder,
                decision_id,
                now,
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn take_approval_by_id(
            &self,
            id: &str,
            chain_id: &LeaseId,
            lease: &LeaseId,
            call_hash: &str,
            holder: Holder<'_>,
            decision_id: &str,
            now: OffsetDateTime,
        ) -> Result<ApprovalTake, AuditError> {
            <S as ApprovalStoreIn>::take_approval_by_id(
                self,
                &default(),
                id,
                chain_id,
                lease,
                call_hash,
                holder,
                decision_id,
                now,
            )
        }

        fn restore_approval(&self, id: &str, decision_id: &str) -> Result<(), AuditError> {
            <S as ApprovalStoreIn>::restore_approval(self, &default(), id, decision_id)
        }

        fn remove_approval(&self, id: &str) -> Result<(), AuditError> {
            <S as ApprovalStoreIn>::remove_approval(self, &default(), id)
        }

        fn pending_approvals(&self, limit: usize) -> Result<Vec<Approval>, AuditError> {
            <S as ApprovalStoreIn>::pending_approvals(self, &default(), limit)
        }
    }

    impl<S: RunLimitsIn + ?Sized> RunLimits for S {
        fn budget_used(&self, charges: &[Charge]) -> Result<Vec<u64>, AuditError> {
            <S as RunLimitsIn>::budget_used(self, &default(), charges)
        }

        fn charge(
            &self,
            decision_id: &str,
            charges: &[Charge],
            at: OffsetDateTime,
        ) -> Result<ChargeOutcome, AuditError> {
            <S as RunLimitsIn>::charge(self, &default(), decision_id, charges, at)
        }

        fn charge_sync_deferred(
            &self,
            decision_id: &str,
            charges: &[Charge],
            at: OffsetDateTime,
        ) -> Result<(ChargeOutcome, bool), AuditError> {
            <S as RunLimitsIn>::charge_sync_deferred(self, &default(), decision_id, charges, at)
        }

        fn sync_file(&self) -> Option<&std::path::Path> {
            <S as RunLimitsIn>::sync_file(self)
        }

        fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError> {
            <S as RunLimitsIn>::refund(self, &default(), decision_id, at)
        }

        fn window_used(&self, windows: &[WindowCharge]) -> Result<Vec<u64>, AuditError> {
            <S as RunLimitsIn>::window_used(self, &default(), windows)
        }

        fn charge_windowed(
            &self,
            decision_id: &str,
            charges: &[Charge],
            windows: &[WindowCharge],
            at: OffsetDateTime,
            defer: bool,
        ) -> Result<(ChargeOutcome, bool), AuditError> {
            <S as RunLimitsIn>::charge_windowed(
                self,
                &default(),
                decision_id,
                charges,
                windows,
                at,
                defer,
            )
        }

        fn record_hop_limits(
            &self,
            lease: &LeaseId,
            limits: &[HopLimit],
        ) -> Result<(), AuditError> {
            <S as RunLimitsIn>::record_hop_limits(self, &default(), lease, limits)
        }

        fn hop_limits(&self, lease: &LeaseId) -> Result<Option<Vec<HopLimit>>, AuditError> {
            <S as RunLimitsIn>::hop_limits(self, &default(), lease)
        }

        fn budget_summary(&self, lease: &LeaseId) -> Result<Vec<CounterSummary>, AuditError> {
            <S as RunLimitsIn>::budget_summary(self, &default(), lease)
        }
    }

    impl<S: LeaseTreeIn + ?Sized> LeaseTree for S {
        fn get(&self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
            <S as LeaseTreeIn>::get(self, &default(), lease)
        }

        fn rows(&self, leases: &[&LeaseId]) -> Result<BTreeMap<LeaseId, LeaseRow>, AuditError> {
            <S as LeaseTreeIn>::rows(self, &default(), leases)
        }

        fn expires_at(&self, lease: &LeaseId) -> Result<Option<OffsetDateTime>, AuditError> {
            <S as LeaseTreeIn>::expires_at(self, &default(), lease)
        }

        fn parents(
            &self,
            leases: &[&LeaseId],
        ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError> {
            <S as LeaseTreeIn>::parents(self, &default(), leases)
        }

        fn subtree(
            &self,
            lease: &LeaseId,
            max_nodes: usize,
        ) -> Result<Option<LeaseSubtree>, AuditError> {
            <S as LeaseTreeIn>::subtree(self, &default(), lease, max_nodes)
        }
    }

    impl<S: NoticeOutboxIn + ?Sized> NoticeOutbox for S {
        fn outbox_insert(
            &self,
            n: NewNotice<'_>,
            now: OffsetDateTime,
        ) -> Result<Option<i64>, AuditError> {
            <S as NoticeOutboxIn>::outbox_insert(self, &default(), n, now)
        }

        fn outbox_open_between_of(
            &self,
            prefix: &str,
            after: i64,
            through: i64,
            limit: usize,
        ) -> Result<Vec<OutboxNotice>, AuditError> {
            <S as NoticeOutboxIn>::outbox_open_between_of(
                self,
                &default(),
                prefix,
                after,
                through,
                limit,
            )
        }

        fn outbox_last_open_id_of(&self, prefix: &str) -> Result<Option<i64>, AuditError> {
            <S as NoticeOutboxIn>::outbox_last_open_id_of(self, &default(), prefix)
        }

        fn outbox_open_count_of(&self, prefix: &str) -> Result<u64, AuditError> {
            <S as NoticeOutboxIn>::outbox_open_count_of(self, &default(), prefix)
        }

        fn outbox_delivered(&self, id: i64, now: OffsetDateTime) -> Result<bool, AuditError> {
            <S as NoticeOutboxIn>::outbox_delivered(self, &default(), id, now)
        }

        fn outbox_given_up(
            &self,
            id: i64,
            attempts: u32,
            now: OffsetDateTime,
        ) -> Result<bool, AuditError> {
            <S as NoticeOutboxIn>::outbox_given_up(self, &default(), id, attempts, now)
        }

        fn outbox_retry(
            &self,
            id: i64,
            attempts: u32,
            next: OffsetDateTime,
        ) -> Result<(), AuditError> {
            <S as NoticeOutboxIn>::outbox_retry(self, &default(), id, attempts, next)
        }

        fn outbox_prune_of(&self, prefix: &str, before: OffsetDateTime) -> Result<u64, AuditError> {
            <S as NoticeOutboxIn>::outbox_prune_of(self, &default(), prefix, before)
        }
    }
}

/// Whether `$ty` implements `$tr`, as a constant: the inherent constant applies only when the
/// bound holds, and the trait's otherwise (the way the `impls` crate asks it).
#[cfg(any(test, not(feature = "testing")))]
macro_rules! implements {
    ($ty:ty: $tr:path) => {{
        struct Probe<T: ?Sized>(core::marker::PhantomData<T>);
        // Only one of the two constants is read for a given type.
        #[allow(dead_code)]
        trait Fallback {
            const YES: bool = false;
        }
        impl<T: ?Sized> Fallback for Probe<T> {}
        #[allow(dead_code)]
        impl<T: ?Sized + $tr> Probe<T> {
            const YES: bool = true;
        }
        <Probe<$ty>>::YES
    }};
}

/// Whether any of the scoped traits (the tenant-less methods) is implemented by `$ty`.
#[cfg(any(test, not(feature = "testing")))]
macro_rules! any_scoped {
    ($ty:ty) => {
        implements!($ty: LeaseRegistry)
            || implements!($ty: RunState)
            || implements!($ty: ApprovalStore)
            || implements!($ty: RunLimits)
            || implements!($ty: LeaseTree)
            || implements!($ty: crate::DelegatedKeys)
            || implements!($ty: crate::pending::RecordedChanges)
            || implements!($ty: crate::pending::PendingRecords)
    };
}

// The shim above is for tests only. A build without the `testing` feature (the release build:
// no shipped crate turns it on) fails to compile here if a raw store answers a tenant-less
// method, so code that holds a raw store must name the tenant on every call. A doctest cannot
// show this: the crate's dev-dependencies turn `testing` on for its doctests and tests.
#[cfg(not(any(test, feature = "testing")))]
const _: () = {
    assert!(
        !any_scoped!(crate::lease::MemoryLeaseStore),
        "the memory store answers a tenant-less method outside tests"
    );
    assert!(
        !any_scoped!(crate::sqlite::SqliteLeaseStore),
        "the SQLite store answers a tenant-less method outside tests"
    );
    assert!(
        !any_scoped!(dyn LeaseStore),
        "a raw `dyn LeaseStore` answers a tenant-less method outside tests"
    );
    assert!(
        !any_scoped!(dyn ServerStore),
        "a raw `dyn ServerStore` answers a tenant-less method outside tests"
    );
};

#[cfg(all(not(any(test, feature = "testing")), feature = "postgres"))]
const _: () = assert!(
    !any_scoped!(crate::postgres::PostgresLeaseStore),
    "the Postgres store answers a tenant-less method outside tests"
);

/// The probe of the check above sees the shim when it is there, so the check's `false` is the
/// shim's absence and not a probe that never answers `true`.
#[cfg(test)]
mod shim_probe {
    use super::*;

    #[test]
    fn the_probe_sees_the_shim_in_a_test_build() {
        assert!(implements!(crate::lease::MemoryLeaseStore: LeaseRegistry));
        assert!(any_scoped!(crate::lease::MemoryLeaseStore));
        assert!(any_scoped!(crate::sqlite::SqliteLeaseStore));
        assert!(any_scoped!(dyn ServerStore));
        // A type with none of the traits: false.
        assert!(!any_scoped!(String));
        // The scoped handle has them in every build.
        assert!(implements!(crate::TenantScoped<crate::lease::MemoryLeaseStore>: LeaseRegistry));
    }
}
