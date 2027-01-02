//! The names tenants were served under (ADR-0039 section 12): the table `tenant_names` of
//! both stores (schema 18), one row per name, `served` or `retired`.
//!
//! **Why a table.** At a start every tenant is new to the process, so a guard against giving
//! an old tenant's name to someone else must remember which names were served. A name gets a
//! `served` row the first time a tenant directory of that name is seen; a missing directory
//! never changes the row. A name is retired only by an explicit act of a platform operator
//! ([`AuditTenancy::tenant_name_retire`](crate::AuditTenancy::tenant_name_retire)), which
//! also marks the tenant's export cursors inactive and withdraws the delegated token keys made
//! under the name; a retired name is not served again unless the operator confirms it for the
//! same party ([`NameCounts::digest`]), and not while such a key is in force
//! ([`NameCounts::keys_in_force`]).
//!
//! **Who writes.** The table is the platform's: on Postgres only a transaction in the
//! platform scope reads or writes it, and a role that is not a member of the schema's owner
//! may insert a name as `served` and move a row from `served` to `retired` only. Serving a
//! retired name again is the owner's step there, and the store refuses it
//! ([`AuditTenancy::tenant_name_reuse`](crate::AuditTenancy::tenant_name_reuse)). SQLite has
//! no roles: the server moves a name both ways, and its guards refuse only a delete, a rename
//! and a second insert. The memory store keeps its names in memory.

use attenuo_core::TenantId;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::AuditError;

/// The tool of the record that retires a tenant's name, written to the tenant's own chain and
/// to the platform chain.
pub const TOOL_TENANT_RETIRED: &str = "tenant.retired";

/// The reason of the `deny` that follows the allowed [`TOOL_TENANT_RETIRED`] record in each chain
/// that may hold one of a retire that was not made.
pub const TENANT_NOT_RETIRED: &str = "admin_action_not_audited";

/// The reason of the allowed [`TOOL_TENANT_RETIRED`] record, in both chains, of a tenant whose chain
/// had no signature of its own when it was retired ([`ChainSigned::signed_through`]): the operator
/// said so in the request. Any other retire has the reason of every operator's action.
pub const TENANT_RETIRED_UNSIGNED: &str = "admin_action_chain_unsigned";

/// The tool of the record that serves a retired name again, written to the platform chain and
/// to the tenant's own chain.
pub const TOOL_TENANT_NAME_REUSED: &str = "tenant.name_reused";

/// The code of the refusal to serve a name again while a delegated token key made under it is in
/// force ([`NameCounts::keys_in_force`]).
pub const TENANT_NAME_KEYS_IN_FORCE: &str = "tenant_name_keys_in_force";

/// The most rows [`AuditTenancy::tenant_names`](crate::AuditTenancy::tenant_names) reads: a
/// store that holds more refuses the read (fail closed) rather than leave a name out.
pub const TENANT_NAMES_MAX: usize = 100_000;

/// The state of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NameState {
    /// A tenant was served under it, and it was not retired.
    Served,
    /// A platform operator retired it.
    Retired,
}

impl NameState {
    /// The value of the `state` column.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Served => "served",
            Self::Retired => "retired",
        }
    }

    /// The state of a `state` column's value.
    ///
    /// # Errors
    ///
    /// [`AuditError::Corrupt`] for a value that is neither (the tables' checks refuse one).
    pub fn parse(s: &str) -> Result<Self, AuditError> {
        match s {
            "served" => Ok(Self::Served),
            "retired" => Ok(Self::Retired),
            other => Err(AuditError::Corrupt {
                seq: 0,
                detail: format!("tenant_names: state {other:?} is neither served nor retired"),
            }),
        }
    }
}

/// One row of `tenant_names`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantName {
    /// The name.
    pub tenant: TenantId,
    /// Its state.
    pub state: NameState,
    /// When the state last changed.
    pub changed_at: OffsetDateTime,
    /// The id of the record that changed it last, when one did: the platform chain's
    /// `tenant.retired` or `tenant.name_reused` record. `None` for a name inserted as served.
    pub record_id: Option<String>,
}

/// What a retired name would take over if it were served again: its chain and the rows the
/// store keeps under the name. [`digest`](Self::digest) is what an operator confirms.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NameCounts {
    /// The seq of the head of the name's chain, 0 for none.
    pub head_seq: u64,
    /// The entries the name's chain holds (above its newest anchor).
    pub entries: u64,
    /// Leases not revoked and not expired.
    pub live_leases: u64,
    /// Pending approvals of a lease not revoked and not expired.
    pub pending_approvals: u64,
    /// MCP session bindings.
    pub lease_sessions: u64,
    /// Budget counters.
    pub budget_counters: u64,
    /// Per-user windows.
    pub user_windows: u64,
    /// Notices neither delivered nor given up.
    pub open_notices: u64,
    /// Export cursors still active.
    pub active_export_cursors: u64,
    /// Until when a token of the name's last delegated token key could verify, Unix seconds:
    /// the latest `verify_until` of the rows of [`DelegatedKeysIn`](crate::DelegatedKeysIn) that
    /// are not withdrawn and did not end an hour ago or longer. `None` when there is none, and
    /// not in the JSON then, which is as it was without this count. A retire withdraws them
    /// all, so there is none after it; a name that has one is not served again
    /// ([`NameCounts::keys_in_force`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegated_keys_until: Option<i64>,
    /// The connections of users at tools, sealed as they are: they are counted without a key.
    pub user_connections: u64,
}

/// How far a tenant's chain is signed
/// ([`AuditTenancy::tenant_chain_signed`](crate::AuditTenancy::tenant_chain_signed)).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainSigned {
    /// The seq of the chain's head, 0 for a chain with no record.
    pub head_seq: u64,
    /// The seq of the newest entry that a checkpoint or an anchor of the tenant's own part of the
    /// chain covers, 0 for the checkpoint of a chain that had no record then (of its genesis hash),
    /// `None` when it has none: nothing the tenant's keys signed is in the store then.
    /// What an import brought says nothing here: the source store's key signed it.
    pub signed_through: Option<u64>,
}

/// What a confirmation binds beside the name and the counts ([`NameCounts::digest`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ConfirmBinding<'a> {
    /// The record id of the retire the name's row names (`""` when it names none): a
    /// confirmation is for one retire on one store, and cannot be worked out before it.
    pub retired_by: &'a str,
    /// The digest of the directory's files that would be served (`""` when they do not
    /// load): a confirmation taken for some files does not serve others.
    pub files: &'a str,
}

impl NameCounts {
    /// The refusal to serve `tenant` again while a delegated token key made under the name is in
    /// force: whoever is served under it would trust that key. `None` when there is none.
    pub fn keys_in_force(&self, tenant: &TenantId) -> Option<AuditError> {
        self.delegated_keys_until.map(|until| {
            let until = OffsetDateTime::from_unix_timestamp(until)
                .ok()
                .and_then(|t| t.format(&Rfc3339).ok())
                .unwrap_or_else(|| until.to_string());
            AuditError::Tenancy {
                code: TENANT_NAME_KEYS_IN_FORCE,
                detail: format!(
                    "a delegated token key made under the name {tenant} is in force until {until} \
                     and was not withdrawn; the name can be served again an hour after that"
                ),
            }
        })
    }

    /// The digest an operator confirms to serve `tenant` again: the SHA-256, in lower-case
    /// hex, of the JSON `{"tenant": <name>, "retired_by": <id>, "files": <digest>, "counts":
    /// <the counts>}` with the members in that order and the counts' in the order above. Any
    /// change of a count, of the retire or of the files makes another digest. It binds no
    /// hash of the chain, and the counts of live leases and pending approvals fall as they
    /// expire, so a confirmation also goes stale with time.
    pub fn digest(&self, tenant: &TenantId, bound: ConfirmBinding<'_>) -> String {
        #[derive(Serialize)]
        struct Confirmed<'a> {
            tenant: &'a str,
            retired_by: &'a str,
            files: &'a str,
            counts: &'a NameCounts,
        }
        let json = serde_json::to_vec(&Confirmed {
            tenant: tenant.as_str(),
            retired_by: bound.retired_by,
            files: bound.files,
            counts: self,
        })
        .unwrap_or_default();
        hex::encode(Sha256::digest(&json))
    }
}

/// Refuse a name that is not a tenant's: `default` (it has no name row) and any name the
/// table's checks refuse. `platform` cannot be a [`TenantId`] parsed from text, but
/// [`TenantId::platform`] makes one, so it is refused here too.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] naming the tenant.
pub(crate) fn check_name(tenant: &TenantId) -> Result<(), AuditError> {
    if tenant.is_default() || tenant.is_platform() {
        return Err(AuditError::ChainNotServed(format!(
            "{tenant} has no row in tenant_names: only a tenant's own name has one"
        )));
    }
    Ok(())
}

/// The refusal of a retire of a name that has no `served` row.
pub(crate) fn not_served(tenant: &TenantId, found: Option<NameState>) -> AuditError {
    AuditError::Tenancy {
        code: match found {
            Some(NameState::Retired) => "tenant_name_retired",
            _ => "tenant_name_unknown",
        },
        detail: match found {
            Some(NameState::Retired) => format!("the name {tenant} is retired already"),
            _ => format!("the name {tenant} was never served"),
        },
    }
}

/// The refusal of a reuse of a name that is not retired.
pub(crate) fn not_retired(tenant: &TenantId, found: Option<NameState>) -> AuditError {
    AuditError::Tenancy {
        code: "tenant_name_not_retired",
        detail: match found {
            Some(_) => format!("the name {tenant} is served, not retired"),
            None => format!("the name {tenant} was never served"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_digest_changes_with_every_count_and_the_name() {
        let a = TenantId::parse("acme").unwrap();
        let b = TenantId::parse("beta").unwrap();
        let base = NameCounts::default();
        let bound = ConfirmBinding {
            retired_by: "r1",
            files: "f1",
        };
        let d = base.digest(&a, bound);
        assert_eq!(d.len(), 64);
        assert_ne!(d, base.digest(&b, bound));
        for other in [
            ConfirmBinding {
                retired_by: "r2",
                ..bound
            },
            ConfirmBinding {
                files: "f2",
                ..bound
            },
        ] {
            assert_ne!(d, base.digest(&a, other));
        }
        let bumps: [fn(&mut NameCounts); 11] = [
            |c| c.head_seq += 1,
            |c| c.entries += 1,
            |c| c.live_leases += 1,
            |c| c.pending_approvals += 1,
            |c| c.lease_sessions += 1,
            |c| c.budget_counters += 1,
            |c| c.user_windows += 1,
            |c| c.open_notices += 1,
            |c| c.active_export_cursors += 1,
            |c| c.delegated_keys_until = Some(1),
            |c| c.user_connections += 1,
        ];
        for bump in bumps {
            let mut c = base.clone();
            bump(&mut c);
            assert_ne!(c.digest(&a, bound), d);
        }
    }

    /// A name without delegated keys has no member for them in what its digest is made of.
    #[test]
    fn no_delegated_keys_are_no_member() {
        let mut c = NameCounts::default();
        let json = serde_json::to_string(&c).unwrap();
        assert!(
            json.ends_with("\"active_export_cursors\":0,\"user_connections\":0}"),
            "nothing between the last two counts: {json}"
        );
        let acme = TenantId::parse("acme").unwrap();
        assert!(c.keys_in_force(&acme).is_none());
        c.delegated_keys_until = Some(1_780_000_000);
        let Some(AuditError::Tenancy { code, detail }) = c.keys_in_force(&acme) else {
            panic!("a refusal");
        };
        assert_eq!(code, TENANT_NAME_KEYS_IN_FORCE);
        assert!(detail.contains("2026-05-28T20:26:40Z"), "{detail}");
    }

    #[test]
    fn default_and_platform_have_no_name_row() {
        assert!(check_name(&TenantId::default_tenant()).is_err());
        assert!(check_name(&TenantId::platform()).is_err());
        assert!(check_name(&TenantId::parse("acme").unwrap()).is_ok());
    }
}
