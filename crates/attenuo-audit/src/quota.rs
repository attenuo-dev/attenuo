//! Each tenant's quotas of live leases and pending approvals (ADR-0039 section 8, "Live
//! leases, pending approvals").
//!
//! [`TenantQuotas`] holds, for each tenant other than the default, the most live leases and
//! the most pending approvals it may hold at once. The platform sets them (the server puts the
//! caps of the tenants it serves, from `[tenancy] max_live_leases` and `max_pending_approvals`
//! and the tenant's own `[limits]`, and the platform's caps for a tenant it serves before its
//! own are set). The store checks them itself, in the same transaction (or under the same
//! lock) as the write that would add one more, so that two writes at once cannot both pass at
//! the cap:
//!
//! - **Live leases**: an issuance ([`register_issued`](crate::LeaseRegistry::register_issued)),
//!   and a renewal that makes a lease live again (an expired, unrevoked lease renewed past
//!   `now`). A lease is live while it is not revoked and its expiry is after `now`.
//! - **Pending approvals**: a new approval
//!   ([`create_approval`](crate::ApprovalStore::create_approval)); a repeated gated call that
//!   joins its pending approval adds none and is never refused. An approval counts while it
//!   is pending, unexpired, and the lease of its hop is known and not revoked (as the per-run
//!   cap counts, SR-92 and SR-97).
//!
//! One more past the cap is refused with [`AuditError::TenantQuotaExceeded`], and nothing is
//! written. The counts are read from the rows each time, through the partial indexes of
//! schema 16 (the unrevoked leases' `(tenant, expires_at)` and the pending approvals'), never
//! kept in memory: a renewal, a revocation (a cascade too), an expiry, a prune and a takeover
//! need no bookkeeping to keep them right. `LeaseRegistryIn::check_quota` reads the same count
//! without writing, for a caller to refuse before it spends something it cannot give back.
//!
//! The default tenant has no quota: it is the platform's own, as it has no share of any other
//! limit. A tenant with no entry of its own gets the caps set for every tenant
//! ([`TenantQuotas::serve`]'s `others`), never none.
//!
//! The quotas are shared by clones ([`Clone`] gives a handle on the same caps): on Postgres the
//! audit log's change units write with a lease store of their own, which the server gives the
//! lease store's quotas (`PostgresAudit::with_tenant_quotas`).

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use attenuo_core::TenantId;
use time::OffsetDateTime;

use crate::error::AuditError;

/// Which quota refused a write. More may come: a match outside this crate needs an arm for
/// the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum QuotaKind {
    /// The live leases of one tenant (`max_live_leases`).
    LiveLeases,
    /// The pending approvals of one tenant (`max_pending_approvals`).
    PendingApprovals,
}

impl QuotaKind {
    /// The name of the cap, as the config names it.
    pub fn key(self) -> &'static str {
        match self {
            Self::LiveLeases => "max_live_leases",
            Self::PendingApprovals => "max_pending_approvals",
        }
    }

    /// What is counted, for people.
    pub fn counted(self) -> &'static str {
        match self {
            Self::LiveLeases => "live leases",
            Self::PendingApprovals => "pending approvals",
        }
    }

    /// The part of the advisory lock key that serializes the writes counted against this
    /// quota (Postgres).
    #[cfg(feature = "postgres")]
    pub(crate) fn lock_part(self) -> &'static str {
        match self {
            Self::LiveLeases => "leases",
            Self::PendingApprovals => "approvals",
        }
    }
}

impl std::fmt::Display for QuotaKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.key())
    }
}

/// The quotas of one tenant: `None` is no cap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TenantQuota {
    /// The most live leases the tenant may hold.
    pub max_live_leases: Option<u64>,
    /// The most pending approvals the tenant may hold.
    pub max_pending_approvals: Option<u64>,
}

impl TenantQuota {
    /// The quotas `max_live_leases` and `max_pending_approvals` (`None`: no cap).
    pub fn new(max_live_leases: Option<u64>, max_pending_approvals: Option<u64>) -> Self {
        Self {
            max_live_leases,
            max_pending_approvals,
        }
    }

    /// No cap at all.
    pub fn none() -> Self {
        Self::default()
    }

    /// The cap of `kind`.
    pub fn cap(&self, kind: QuotaKind) -> Option<u64> {
        match kind {
            QuotaKind::LiveLeases => self.max_live_leases,
            QuotaKind::PendingApprovals => self.max_pending_approvals,
        }
    }
}

#[derive(Debug, Default)]
struct Caps {
    /// The quotas of each tenant the platform set one for.
    by_tenant: BTreeMap<TenantId, TenantQuota>,
    /// The quotas of every other tenant but the default.
    others: TenantQuota,
}

/// Each tenant's quotas (see the [module docs](self)). A clone is a handle on the same caps.
#[derive(Debug, Clone, Default)]
pub struct TenantQuotas {
    caps: Arc<RwLock<Caps>>,
}

impl TenantQuotas {
    /// No quota for any tenant.
    pub fn new() -> Self {
        Self::default()
    }

    /// Put in force the quotas of `tenants`, each with its own, and `others` for every tenant
    /// not named (but the default, which never has one). Replaces what was set before.
    pub fn serve(&self, tenants: &[(TenantId, TenantQuota)], others: TenantQuota) {
        let by_tenant = tenants
            .iter()
            .filter(|(t, _)| !t.is_default())
            .map(|(t, q)| (t.clone(), *q))
            .collect();
        let mut caps = self.caps.write().unwrap_or_else(PoisonError::into_inner);
        caps.by_tenant = by_tenant;
        caps.others = others;
    }

    /// The quotas of `tenant`: none for the default tenant, its own when the platform set
    /// them, else those of every other tenant.
    pub fn of(&self, tenant: &TenantId) -> TenantQuota {
        if tenant.is_default() {
            return TenantQuota::none();
        }
        let caps = self.caps.read().unwrap_or_else(PoisonError::into_inner);
        caps.by_tenant.get(tenant).copied().unwrap_or(caps.others)
    }

    /// The cap of `kind` for `tenant` (see [`of`](Self::of)).
    pub fn cap(&self, tenant: &TenantId, kind: QuotaKind) -> Option<u64> {
        self.of(tenant).cap(kind)
    }
}

/// Refuse one more of `kind` for `tenant` when `count`, the count with it, is past `max`.
pub(crate) fn within(
    tenant: &str,
    kind: QuotaKind,
    max: Option<u64>,
    count: u64,
) -> Result<(), AuditError> {
    match max {
        Some(max) if count > max => Err(AuditError::TenantQuotaExceeded {
            tenant: tenant.to_owned(),
            quota: kind,
            max,
        }),
        _ => Ok(()),
    }
}

/// The text bounds of the whole second of `now` and of the second after it, as the stores
/// write a time in UTC (RFC 3339, whole seconds first, `Z` last): `(floor, next)`, each
/// `YYYY-MM-DDTHH:MM:SS`. A stored UTC time at or after `next` (compared as text, byte by
/// byte) is after `now`; one below `floor` is before it; one in between is in the second of
/// `now` and is compared with `now` itself. So a count of the times after `now` reads through
/// an index on the text and parses only the times of one second. A time written with another
/// offset does not sort as time and is always compared with `now` itself. A `Z` time written
/// with a lowercase `t` (RFC 3339 allows it; the server never writes one) sorts after every
/// `T` of its day, so it is counted as live until its day ends: an over-count, on the safe
/// side.
pub(crate) fn second_bounds(now: OffsetDateTime) -> (String, String) {
    let whole = |t: OffsetDateTime| {
        let t = t.to_offset(time::UtcOffset::UTC);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        )
    };
    let floor = now.replace_nanosecond(0).unwrap_or(now);
    (whole(floor), whole(floor + time::Duration::SECOND))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(name: &str) -> TenantId {
        TenantId::parse(name).unwrap()
    }

    #[test]
    fn the_default_tenant_has_no_quota_and_others_have_theirs_or_the_platforms() {
        let q = TenantQuotas::new();
        let a = tenant("alpha");
        let b = tenant("beta");
        assert_eq!(q.of(&a), TenantQuota::none());
        q.serve(
            &[
                (a.clone(), TenantQuota::new(Some(3), None)),
                (
                    TenantId::default_tenant(),
                    TenantQuota::new(Some(1), Some(1)),
                ),
            ],
            TenantQuota::new(Some(10), Some(5)),
        );
        assert_eq!(q.cap(&a, QuotaKind::LiveLeases), Some(3));
        assert_eq!(q.cap(&a, QuotaKind::PendingApprovals), None);
        assert_eq!(q.of(&b), TenantQuota::new(Some(10), Some(5)));
        assert_eq!(q.of(&TenantId::default_tenant()), TenantQuota::none());
        // A clone is a handle on the same caps.
        let shared = q.clone();
        q.serve(&[], TenantQuota::none());
        assert_eq!(shared.of(&a), TenantQuota::none());
    }

    #[test]
    fn one_past_the_cap_is_refused() {
        assert!(within("alpha", QuotaKind::LiveLeases, Some(2), 2).is_ok());
        assert!(within("alpha", QuotaKind::LiveLeases, None, u64::MAX).is_ok());
        match within("alpha", QuotaKind::PendingApprovals, Some(2), 3) {
            Err(AuditError::TenantQuotaExceeded { tenant, quota, max }) => {
                assert_eq!(
                    (tenant.as_str(), quota, max),
                    ("alpha", QuotaKind::PendingApprovals, 2)
                );
            }
            other => panic!("{other:?}"),
        }
    }

    /// The bounds order every stored time of the second of `now` and around it as the times
    /// themselves are ordered, fractions included (`.` sorts before `Z`).
    #[test]
    fn second_bounds_split_the_stored_times_around_now() {
        let now = time::macros::datetime!(2026-03-04 05:06:07.5 UTC);
        let (floor, next) = second_bounds(now);
        assert_eq!(floor, "2026-03-04T05:06:07");
        assert_eq!(next, "2026-03-04T05:06:08");
        let fmt = |t: OffsetDateTime| {
            t.format(&time::format_description::well_known::Rfc3339)
                .unwrap()
        };
        for (t, after) in [
            (time::macros::datetime!(2026-03-04 05:06:06.9 UTC), false),
            (time::macros::datetime!(2026-03-04 05:06:07 UTC), false),
            (time::macros::datetime!(2026-03-04 05:06:07.25 UTC), false),
            (time::macros::datetime!(2026-03-04 05:06:07.75 UTC), true),
            (time::macros::datetime!(2026-03-04 05:06:08 UTC), true),
            (time::macros::datetime!(2026-03-05 00:00:00 UTC), true),
        ] {
            let s = fmt(t);
            let sure_after = s.as_str() >= next.as_str();
            let sure_before = s.as_str() < floor.as_str();
            assert!(!(sure_after && sure_before), "{s}");
            if sure_after {
                assert!(after, "{s}");
            } else if sure_before {
                assert!(!after, "{s}");
            } else {
                assert!(s.starts_with(&floor), "{s}");
                assert_eq!(t > now, after, "{s}");
            }
        }
    }
}
