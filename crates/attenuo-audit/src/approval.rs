//! Pending approvals (output labelling, ADR-0009).
//!
//! When the policy answers `approval_required` for a call, the server stores an [`Approval`]
//! bound to the delegation run (`chain_id`), the calling hop's lease and the call hash
//! (`ToolCall::call_hash`). The originating user or an operator then grants or declines it, and
//! the agent retries the identical call, which consumes a granted approval once. Instead of
//! relying on the identical-retry lookup, a retry may present the signed approval token
//! (`attenuo-approval+jwt`) the grant returned; the server then takes the approval by its id
//! ([`crate::ApprovalStore::take_approval_by_id`]), with the same checks.
//!
//! Approvals live in the lease store, next to the leases they are bound to, so that every
//! state change checks the lease in the same transaction. The life of one approval:
//!
//! ```text
//! pending --grant--> granted --retry of the same call--> consumed
//!    \--decline--> declined
//! ```
//!
//! **Holder binding (ADR-0027).** An approval also keeps the holder binding the request that
//! asked for it proved: the calling hop's DPoP key (`jkt`) or TLS client certificate
//! (`x5t_s256`), or neither for a bearer hop or a PEP's unsigned chain. Only a request that
//! proved the same binding can consume it ([`Holder`]), on the identical-retry path and by id
//! alike; another request leaves it granted ([`ApprovalTake::OtherHolder`]). An approval
//! stored before this, or asked for without a binding, can be consumed as before.
//!
//! Expiry is not a state: an approval whose `expires_at` has passed can no longer be granted
//! or consumed, whatever its state says. Nor is revocation: a revoked or expired lease makes
//! every approval bound to it unusable, because grant and consume both check the lease.

use attenuo_core::{DelegationChain, LeaseId, UntrustedArg};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::error::AuditError;
use crate::lease::LeaseRow;

/// Most approvals one delegation run may have pending (unexpired, of a hop whose lease is not
/// revoked) at once (SR-92, SR-97). Past it,
/// [`crate::ApprovalStore::create_approval`] refuses a new one with
/// [`AuditError::TooManyPendingApprovals`], and the gated call is denied with no approval to
/// grant, as when the store fails. A repeat of a call that already has a pending approval
/// reuses it and is not refused.
///
/// Why 32: pending approvals are an operator-facing queue, not a work queue. Each one waits
/// for a person to read it, is used once, and expires after `[approvals] ttl_seconds`, so a
/// run that needs more than a few dozen answers at once is not one a person can follow call
/// by call. The cap bounds what one run adds to the approvals table, the notice queue and
/// the expiry watcher, so it cannot push other runs' approvals out of the operator's view.
pub const MAX_PENDING_APPROVALS_PER_RUN: usize = 32;

/// Where an approval is in its life (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// Waiting for the user or an operator.
    Pending,
    /// Granted; the next identical call of the run may use it, once.
    Granted,
    /// Declined; it can no longer be granted or used.
    Declined,
    /// Used by a call (single use).
    Consumed,
}

impl ApprovalState {
    /// The wire string: `pending`, `granted`, `declined` or `consumed`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ApprovalState::Pending => "pending",
            ApprovalState::Granted => "granted",
            ApprovalState::Declined => "declined",
            ApprovalState::Consumed => "consumed",
        }
    }

    /// Parse the wire string.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when `s` is not one of the four wire strings (a stored row the store
    /// cannot read back).
    pub fn parse(s: &str) -> Result<Self, AuditError> {
        Ok(match s {
            "pending" => ApprovalState::Pending,
            "granted" => ApprovalState::Granted,
            "declined" => ApprovalState::Declined,
            "consumed" => ApprovalState::Consumed,
            other => {
                return Err(AuditError::Storage(format!(
                    "unknown approval state `{other}`"
                )))
            }
        })
    }
}

impl std::fmt::Display for ApprovalState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the approver authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMethod {
    /// An ID token from the originating user's IdP (`POST /approvals/{id}`): `by = "user"`.
    IdToken,
    /// The admin bearer (`POST /admin/approvals/{id}`): `by = "operator"`.
    AdminToken,
}

impl ApprovalMethod {
    /// The wire string: `id_token` or `admin_token`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ApprovalMethod::IdToken => "id_token",
            ApprovalMethod::AdminToken => "admin_token",
        }
    }

    /// What Cedar sees as `context.approval.by`: `user` or `operator`.
    pub fn by(&self) -> &'static str {
        match self {
            ApprovalMethod::IdToken => "user",
            ApprovalMethod::AdminToken => "operator",
        }
    }

    /// Parse the wire string.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when `s` is neither `id_token` nor `admin_token` (a stored row the
    /// store cannot read back).
    pub fn parse(s: &str) -> Result<Self, AuditError> {
        match s {
            "id_token" => Ok(ApprovalMethod::IdToken),
            "admin_token" => Ok(ApprovalMethod::AdminToken),
            other => Err(AuditError::Storage(format!(
                "unknown approval method `{other}`"
            ))),
        }
    }
}

/// Who granted or declined an approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approver {
    /// The user's `sub`, or `urn:attenuo:admin` for an operator.
    pub subject: String,
    /// How the approver authenticated: an ID token, or the admin token.
    pub method: ApprovalMethod,
}

/// One output label of the run when the approval was requested: what the approver sees next
/// to the call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalLabel {
    /// `<server>/<tool>` whose result labelled the run.
    pub source: String,
    /// Audit `seq` of that result's `tool_result` record.
    pub seq: u64,
}

/// A stored approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// Approval id (a UUID), returned in the `-32008` error data as `approval_id`.
    pub id: String,
    /// The delegation run: the lease of its first hop.
    pub chain_id: LeaseId,
    /// The lease of the hop that made the call. Only that hop's retry can use the approval.
    pub lease: LeaseId,
    /// `ToolCall::call_hash` of the gated call.
    pub call_hash: String,
    /// The gated call's MCP server, exactly as decided.
    pub server: String,
    /// The gated call's tool name.
    pub tool: String,
    /// The gated call's arguments, exactly as decided.
    pub arguments: Value,
    /// The run's output labels when the call was gated.
    pub labels: Vec<ApprovalLabel>,
    /// The call's arguments that matched an untrusted result of the run, or were not looked up
    /// (ADR-0009 phase 2), as in the gated decision's `labels.untrusted_args`. Empty when there
    /// are none, and for approvals stored before phase 2.
    pub untrusted_args: Vec<UntrustedArg>,
    /// How many more arguments of the call matched, or were not looked up, and have no entry in
    /// `untrusted_args`: the gated decision's `labels.untrusted_args_left_out`.
    pub untrusted_args_left_out: u64,
    /// The run's span index may not hold all that the run has read: the gated decision's
    /// `labels.index_incomplete`. False for an approval stored before schema version 30.
    pub index_incomplete: bool,
    /// Id of the decision record that answered `approval_required`.
    pub decision_id: String,
    /// The delegation chain that made the call: whose run it is (`originating_user`) and what
    /// the audit records of the approval name.
    pub chain: DelegationChain,
    /// When the call was gated and the approval stored.
    pub created_at: OffsetDateTime,
    /// `min(created_at + [approvals] ttl, lease expiry)`. After this the approval can no
    /// longer be granted or used.
    pub expires_at: OffsetDateTime,
    /// Where the approval is in its life: pending, granted, declined or consumed.
    pub state: ApprovalState,
    /// Set once granted or declined.
    pub approver: Option<Approver>,
    /// When it was granted or declined.
    pub decided_at: Option<OffsetDateTime>,
    /// Id of the decision record that consumed it.
    pub consumed_by: Option<String>,
    /// `cnf.jkt` of the calling hop's token when the request that asked for the approval
    /// proved possession of its key (DPoP). Only a request with a proof by the same key can
    /// consume the approval, and the approval token carries it as `cnf.jkt`.
    pub jkt: Option<String>,
    /// `cnf.x5t#S256` of the calling hop's token when the request that asked for the approval
    /// showed that certificate (RFC 8705 §3). Only a request that shows the same certificate
    /// can consume the approval, and the approval token carries it as `cnf.x5t#S256`. At most
    /// one of `jkt` and `x5t_s256` is set.
    pub x5t_s256: Option<String>,
}

impl Approval {
    /// `expires_at` has passed.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    /// The holder binding the request that asked for the approval proved.
    pub fn holder(&self) -> Holder<'_> {
        Holder {
            jkt: self.jkt.as_deref(),
            x5t_s256: self.x5t_s256.as_deref(),
        }
    }
}

/// What the rules of an approval's life ([`rules`]) read of it: the columns every store keeps
/// clear, and the `call_hash` column, which holds the call hash itself or, when the tenant's
/// values are sealed, a keyed tag of it ([`crate::value_seal`]). So a store applies the rules
/// inside its transaction, where it opens no sealed value.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ApprovalFacts<'a> {
    pub(crate) id: &'a str,
    pub(crate) chain_id: &'a LeaseId,
    pub(crate) lease: &'a LeaseId,
    /// The `call_hash` column: compared with every value it can have for a call.
    pub(crate) call_hash: &'a str,
    pub(crate) created_at: OffsetDateTime,
    pub(crate) expires_at: OffsetDateTime,
    pub(crate) state: ApprovalState,
    pub(crate) jkt: Option<&'a str>,
    pub(crate) x5t_s256: Option<&'a str>,
}

impl<'a> ApprovalFacts<'a> {
    /// The facts of an approval at hand (a store that seals nothing).
    pub(crate) fn of(a: &'a Approval) -> Self {
        Self {
            id: &a.id,
            chain_id: &a.chain_id,
            lease: &a.lease,
            call_hash: &a.call_hash,
            created_at: a.created_at,
            expires_at: a.expires_at,
            state: a.state,
            jkt: a.jkt.as_deref(),
            x5t_s256: a.x5t_s256.as_deref(),
        }
    }

    /// `expires_at` has passed.
    pub(crate) fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    /// Whether the `call_hash` column is one of `accepted`: the values it can have for the
    /// call asked about.
    pub(crate) fn is_for_call(&self, accepted: &[String]) -> bool {
        accepted.iter().any(|c| c == self.call_hash)
    }
}

/// The holder binding a request proved for the token it presented: the thumbprint of the
/// DPoP key it proved possession of (`jkt`), or of the TLS client certificate it showed
/// (`x5t_s256`), or neither (a bearer token, a PEP's unsigned AuthZEN chain).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Holder<'a> {
    /// `cnf.jkt` of a DPoP-bound token whose proof the request carried.
    pub jkt: Option<&'a str>,
    /// `cnf.x5t#S256` of a certificate-bound token whose certificate the request showed.
    pub x5t_s256: Option<&'a str>,
}

impl Holder<'_> {
    /// No binding proved.
    pub const NONE: Holder<'static> = Holder {
        jkt: None,
        x5t_s256: None,
    };

    /// Did a request that proved `self` prove every binding `approval` was asked for with?
    /// An approval asked for without one is satisfied by any request. Thumbprints are
    /// compared in constant time.
    pub fn satisfies(&self, approval: &Approval) -> bool {
        self.satisfies_facts(&ApprovalFacts::of(approval))
    }

    /// [`satisfies`](Self::satisfies) for the clear columns of a stored approval.
    pub(crate) fn satisfies_facts(&self, approval: &ApprovalFacts<'_>) -> bool {
        let one = |wanted: Option<&str>, proved: Option<&str>| match wanted {
            None => true,
            Some(w) => {
                proved.is_some_and(|p| attenuo_token::constant_time_eq(w.as_bytes(), p.as_bytes()))
            }
        };
        // Both are checked, so a row with both set (never written) needs both: fail closed.
        let key = one(approval.jkt, self.jkt);
        let cert = one(approval.x5t_s256, self.x5t_s256);
        key && cert
    }

    /// Did a request that proved `self` prove exactly the bindings `approval` was asked for
    /// with, no more and no fewer? Unlike [`Holder::satisfies`], an approval asked for without
    /// a binding matches only a request that proved none. A declined approval blocks asking
    /// again only for its own holder (ADR-0029), so a request without a binding, for example
    /// a PEP's unsigned chain, cannot block the calls of the hop's DPoP key or certificate,
    /// nor the other way round. Thumbprints are compared in constant time.
    pub fn is_holder_of(&self, approval: &Approval) -> bool {
        let one = |wanted: Option<&str>, proved: Option<&str>| match (wanted, proved) {
            (None, None) => true,
            (Some(w), Some(p)) => attenuo_token::constant_time_eq(w.as_bytes(), p.as_bytes()),
            _ => false,
        };
        let key = one(approval.jkt.as_deref(), self.jkt);
        let cert = one(approval.x5t_s256.as_deref(), self.x5t_s256);
        key && cert
    }

    /// Did a request that proved `self` prove exactly the binding `cnf` of a hop's token
    /// (ADR-0033): the same kind and thumbprint, or nothing for a token bound to nothing?
    /// Thumbprints are compared in constant time.
    pub fn proves(&self, cnf: Option<&attenuo_token::Confirmation>) -> bool {
        let same = |p: &str, w: &str| attenuo_token::constant_time_eq(w.as_bytes(), p.as_bytes());
        match (cnf, self.jkt, self.x5t_s256) {
            (None, None, None) => true,
            (Some(attenuo_token::Confirmation::Jkt(w)), Some(p), None) => same(p, w),
            (Some(attenuo_token::Confirmation::X5tS256(w)), None, Some(p)) => same(p, w),
            _ => false,
        }
    }
}

/// What the lease store knows of the proof-of-possession binding (`cnf`) of the token a lease
/// was issued for ([`crate::LeaseRegistry::lease_cnf`], ADR-0033). Only the thumbprint is
/// kept, never key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseCnf {
    /// Nothing is recorded: the lease was issued before schema version 8, or the store does
    /// not know it. The token's binding is then unknown.
    Unrecorded,
    /// The token's `cnf` as issued: `None` for a bearer token.
    Recorded(Option<attenuo_token::Confirmation>),
}

/// Refuse to record a `cnf` whose value is not a SHA-256 thumbprint (43 base64url
/// characters): the store keeps thumbprints only, never a key or a certificate.
pub(crate) fn check_cnf(cnf: Option<&attenuo_token::Confirmation>) -> Result<(), AuditError> {
    match cnf {
        Some(c) if !c.is_well_formed() => Err(AuditError::Storage(format!(
            "cnf `{}` is not a SHA-256 thumbprint",
            c.member()
        ))),
        _ => Ok(()),
    }
}

impl Approval {
    /// The one of `candidates` (approvals for one call, as
    /// [`crate::ApprovalStore::approvals_for_call`] reads them) that
    /// [`crate::ApprovalStore::take_approval`] would take at `now` for the hop `lease` of the
    /// run `chain_id` and for `holder`. Nothing is taken, and whether the lease is live is not
    /// looked at.
    ///
    /// # Errors
    ///
    /// The id that [`ApprovalTake::OtherHolder`] would name: there is a usable approval, and
    /// `holder` did not prove its binding.
    pub fn to_take<'a>(
        candidates: &'a [Approval],
        chain_id: &LeaseId,
        lease: &LeaseId,
        holder: Holder<'_>,
        now: OffsetDateTime,
    ) -> Result<Option<&'a Approval>, String> {
        let usable = candidates
            .iter()
            .map(ApprovalFacts::of)
            .enumerate()
            .filter(|(_, a)| rules::usable_by_hop(a, chain_id, lease, now));
        match rules::pick(usable, holder) {
            Ok(i) => Ok(candidates.get(i)),
            Err(ApprovalTake::OtherHolder(id)) => Err(id),
            Err(_) => Ok(None),
        }
    }
}

/// What taking an approval for a call found ([`crate::ApprovalStore::take_approval`],
/// [`crate::ApprovalStore::take_approval_by_id`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalTake {
    /// A usable approval the request's holder binding satisfies, now consumed.
    Consumed(Box<Approval>),
    /// No usable approval for this call (none granted, expired, another call or hop, a dead
    /// lease).
    Nothing,
    /// A usable approval exists (the one with this id, the oldest when several) but it was
    /// asked for with a holder binding the request did not prove. Nothing was consumed: the
    /// approval stays granted for its holder.
    OtherHolder(String),
}

impl ApprovalTake {
    /// The consumed approval, if one was.
    pub fn consumed(self) -> Option<Approval> {
        match self {
            ApprovalTake::Consumed(a) => Some(*a),
            ApprovalTake::Nothing | ApprovalTake::OtherHolder(_) => None,
        }
    }
}

/// Checks shared by every store, over the clear columns of an approval ([`ApprovalFacts`]).
pub(crate) mod rules {
    use super::*;

    /// The lease `lease` must be known and live for an approval bound to it to be created,
    /// granted or used.
    pub(crate) fn live_lease(
        lease: &LeaseId,
        row: Option<&LeaseRow>,
        now: OffsetDateTime,
    ) -> Result<OffsetDateTime, AuditError> {
        match row {
            None => Err(AuditError::UnknownLease(lease.0.clone())),
            Some(r) if r.revoked_at.is_some() => Err(AuditError::LeaseRevoked(lease.0.clone())),
            Some(r) if r.expires_at <= now => Err(AuditError::ApprovalExpired(lease.0.clone())),
            Some(r) => Ok(r.expires_at),
        }
    }

    /// May `a` be granted or declined at `now`?
    pub(crate) fn decidable(a: &ApprovalFacts<'_>, now: OffsetDateTime) -> Result<(), AuditError> {
        if a.state != ApprovalState::Pending {
            return Err(AuditError::ApprovalNotPending {
                id: a.id.to_owned(),
                state: a.state.as_str(),
            });
        }
        if a.is_expired(now) {
            return Err(AuditError::ApprovalExpired(a.id.to_owned()));
        }
        Ok(())
    }

    /// Is `a` a granted, unexpired approval for this call of this hop? `calls` holds the
    /// values its `call_hash` column can have for the call.
    pub(crate) fn usable(
        a: &ApprovalFacts<'_>,
        chain_id: &LeaseId,
        lease: &LeaseId,
        calls: &[String],
        now: OffsetDateTime,
    ) -> bool {
        usable_by_hop(a, chain_id, lease, now) && a.is_for_call(calls)
    }

    /// [`usable`] for some call of this hop: what the clear columns say with no key.
    pub(crate) fn usable_by_hop(
        a: &ApprovalFacts<'_>,
        chain_id: &LeaseId,
        lease: &LeaseId,
        now: OffsetDateTime,
    ) -> bool {
        a.state == ApprovalState::Granted
            && a.chain_id == chain_id
            && a.lease == lease
            && !a.is_expired(now)
    }

    /// Refuse a new approval for the run `chain_id` that already has `pending` pending,
    /// unexpired approvals ([`MAX_PENDING_APPROVALS_PER_RUN`]).
    pub(crate) fn below_pending_cap(chain_id: &LeaseId, pending: usize) -> Result<(), AuditError> {
        if pending >= MAX_PENDING_APPROVALS_PER_RUN {
            return Err(AuditError::TooManyPendingApprovals {
                chain_id: chain_id.0.clone(),
                max: MAX_PENDING_APPROVALS_PER_RUN,
            });
        }
        Ok(())
    }

    /// Is `a` a pending, unexpired approval of the run `chain_id` whose hop's lease is not
    /// revoked (one that counts towards [`MAX_PENDING_APPROVALS_PER_RUN`])? `lease` is the
    /// store's row for `a.lease`. An approval of a revoked hop can never be consumed, so it
    /// does not hold a place: revoking a child that filled the run's places frees them at once
    /// (SR-97).
    pub(crate) fn counts_as_pending(
        a: &ApprovalFacts<'_>,
        lease: Option<&LeaseRow>,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> bool {
        a.chain_id == chain_id && holds_a_place(a, lease, now)
    }

    /// Is `a` a pending, unexpired approval whose hop's lease is known and not revoked: one
    /// that counts towards its run's cap ([`counts_as_pending`]) and its tenant's quota of
    /// pending approvals ([`crate::quota`])? `lease` is the store's row for `a.lease`.
    pub(crate) fn holds_a_place(
        a: &ApprovalFacts<'_>,
        lease: Option<&LeaseRow>,
        now: OffsetDateTime,
    ) -> bool {
        a.state == ApprovalState::Pending
            && !a.is_expired(now)
            && lease.is_some_and(|r| r.revoked_at.is_none())
    }

    /// Is `a` a pending, unexpired approval for this call of this hop, asked for with the same
    /// holder binding (one a repeated gated call should reuse instead of creating another)?
    /// A gated call with another binding gets an approval of its own, which only it can use.
    /// `calls` holds the values the `call_hash` column can have for the call of `new`.
    pub(crate) fn reusable(
        a: &ApprovalFacts<'_>,
        new: &Approval,
        calls: &[String],
        now: OffsetDateTime,
    ) -> bool {
        reusable_by_hop(a, new, now) && a.is_for_call(calls)
    }

    /// [`reusable`] for some call of this hop: what the clear columns say with no key.
    pub(crate) fn reusable_by_hop(
        a: &ApprovalFacts<'_>,
        new: &Approval,
        now: OffsetDateTime,
    ) -> bool {
        a.state == ApprovalState::Pending
            && a.chain_id == &new.chain_id
            && a.lease == &new.lease
            && a.jkt == new.jkt.as_deref()
            && a.x5t_s256 == new.x5t_s256.as_deref()
            && !a.is_expired(now)
    }

    /// Take one of `candidates` (each [`usable`] for the call) for a request that proved
    /// `holder`: the oldest one asked for with exactly that binding, else the oldest one it
    /// satisfies (an unbound one), else [`ApprovalTake::OtherHolder`] naming the oldest
    /// candidate, else [`ApprovalTake::Nothing`]. So a bound hop spends its own approval
    /// before an unbound one of the same call. Returns the index to consume.
    pub(crate) fn pick<'a>(
        candidates: impl IntoIterator<Item = (usize, ApprovalFacts<'a>)>,
        holder: Holder<'_>,
    ) -> Result<usize, ApprovalTake> {
        let mut all: Vec<(usize, ApprovalFacts<'_>)> = candidates.into_iter().collect();
        all.sort_by_key(|(_, a)| a.created_at);
        // `satisfies` compares the values (in constant time); then the same kinds is exact.
        let exact = |a: &ApprovalFacts<'_>| {
            holder.satisfies_facts(a)
                && a.jkt.is_some() == holder.jkt.is_some()
                && a.x5t_s256.is_some() == holder.x5t_s256.is_some()
        };
        let found = all
            .iter()
            .find(|(_, a)| exact(a))
            .or_else(|| all.iter().find(|(_, a)| holder.satisfies_facts(a)));
        if let Some((i, _)) = found {
            return Ok(*i);
        }
        Err(match all.first() {
            Some((_, a)) => ApprovalTake::OtherHolder(a.id.to_owned()),
            None => ApprovalTake::Nothing,
        })
    }
}
