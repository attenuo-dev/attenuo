//! The series of the identity provider's listener. They are written only with `[admin_ui.scim]`,
//! so a server without the section writes the series it always wrote. The calls by route and
//! status are in `http_requests_total`, as those of every listener.
//!
//! No label holds a value of a call, an address or a name.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use attenuo_audit::{AccountCounts, GroupCounts};

use super::store_places::StorePlaces;
use crate::config::ConsoleScimSection;
use crate::metrics::{header_lines, AdminAuthFailure};

/// The labels of `scim_requests_rate_limited_total`: the two counts of a minute
/// ([`super::limits::Share`]) and the addresses with wrong tokens.
const LIMITS: [&str; 3] = ["takes_access_away", "other_calls", "wrong_tokens"];

/// The labels of `scim_accounts`, in the order of [`AccountCounts`]'s fields.
const STATES: [&str; 4] = ["active", "held", "inactive", "deleted"];

/// The labels of `scim_store_calls`, in the order of [`StorePlaces::now`].
const AT_THE_STORE: [&str; 2] = ["inside", "waiting"];

/// The counters of one server.
#[derive(Debug)]
pub(crate) struct ScimMetrics {
    tokens_refused: [AtomicU64; AdminAuthFailure::ALL.len()],
    rate_limited: [AtomicU64; LIMITS.len()],
    sessions_ended: AtomicU64,
    accounts: [AtomicUsize; STATES.len()],
    groups: AtomicUsize,
    members: AtomicUsize,
    max_accounts: usize,
    max_groups: usize,
    max_members: usize,
    store_places: StorePlaces,
}

impl ScimMetrics {
    pub(crate) fn new(section: &ConsoleScimSection, store_places: StorePlaces) -> Self {
        Self {
            tokens_refused: Default::default(),
            rate_limited: Default::default(),
            sessions_ended: AtomicU64::default(),
            accounts: Default::default(),
            groups: AtomicUsize::default(),
            members: AtomicUsize::default(),
            max_accounts: section.max_accounts,
            max_groups: section.max_groups,
            max_members: section.max_members,
            store_places,
        }
    }

    /// A call without a live token.
    pub(crate) fn token_refused(&self, why: AdminAuthFailure) {
        self.tokens_refused[why as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// A call past a limit, one of [`LIMITS`].
    pub(crate) fn rate_limited(&self, limit: &str) {
        if let Some(i) = LIMITS.iter().position(|l| *l == limit) {
            self.rate_limited[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Live console sessions that a call ended.
    pub(crate) fn sessions_ended(&self, sessions: usize) {
        self.sessions_ended
            .fetch_add(sessions as u64, Ordering::Relaxed);
    }

    /// The accounts now.
    pub(crate) fn accounts(&self, counts: AccountCounts) {
        for (gauge, n) in
            self.accounts
                .iter()
                .zip([counts.active, counts.held, counts.inactive, counts.deleted])
        {
            gauge.store(n, Ordering::Relaxed);
        }
    }

    /// The groups now.
    pub(crate) fn groups(&self, counts: GroupCounts) {
        self.groups.store(counts.groups, Ordering::Relaxed);
        self.members.store(counts.members, Ordering::Relaxed);
    }

    pub(crate) fn render_into(&self, out: &mut String) {
        let mut family = |name: &str, kind: &str, help: &str, samples: Vec<(String, u64)>| {
            header_lines(out, name, help, kind);
            for (labels, n) in samples {
                let _ = writeln!(out, "attenuo_{name}{labels} {n}");
            }
        };
        let label = |key: &str, value: &str| format!("{{{key}=\"{value}\"}}");
        let load = |c: &AtomicU64| c.load(Ordering::Relaxed);
        family(
            "scim_auth_failures_total",
            "counter",
            "Calls to the identity provider's listener refused because their bearer token is \
             missing, is none of [[admin_ui.scim.tokens]], or has expired, by reason (missing, \
             invalid, expired).",
            AdminAuthFailure::ALL
                .iter()
                .zip(&self.tokens_refused)
                .map(|(why, c)| (label("reason", why.label()), load(c)))
                .collect(),
        );
        family(
            "scim_requests_rate_limited_total",
            "counter",
            "Calls to the identity provider's listener answered 429, by limit \
             (takes_access_away and other_calls: [admin_ui.scim] requests_per_minute, counted \
             apart; wrong_tokens: a wrong token from an address that sent too many).",
            LIMITS
                .iter()
                .zip(&self.rate_limited)
                .map(|(limit, c)| (label("limit", limit), load(c)))
                .collect(),
        );
        family(
            "scim_sessions_ended_total",
            "counter",
            "Live console sessions that the identity provider's calls ended.",
            vec![(String::new(), load(&self.sessions_ended))],
        );
        family(
            "scim_accounts",
            "gauge",
            "Console accounts of the identity provider, by state (active, held: active and \
             blocked by a call that was refused, inactive, deleted), as of the last change \
             this node made or the last time it began to lead.",
            STATES
                .iter()
                .zip(&self.accounts)
                .map(|(state, n)| (label("state", state), n.load(Ordering::Relaxed) as u64))
                .collect(),
        );
        family(
            "scim_accounts_max",
            "gauge",
            "[admin_ui.scim] max_accounts, which the accounts of every state count for.",
            vec![(String::new(), self.max_accounts as u64)],
        );
        let (inside, waiting) = self.store_places.now();
        family(
            "scim_store_calls",
            "gauge",
            "Calls of the identity provider at the store now, by state (inside, waiting: for one of \
             the few places there).",
            AT_THE_STORE
                .iter()
                .zip([inside, waiting])
                .map(|(state, n)| (label("state", state), n as u64))
                .collect(),
        );
        for (name, help, n) in [
            (
                "scim_groups",
                "Groups of console accounts, as of the last change this node made or the last time \
                 it began to lead.",
                self.groups.load(Ordering::Relaxed),
            ),
            (
                "scim_groups_max",
                "[admin_ui.scim] max_groups.",
                self.max_groups,
            ),
            (
                "scim_group_members",
                "Members of those groups. An account counts once for each group it is in, also when \
                 it is deleted.",
                self.members.load(Ordering::Relaxed),
            ),
            (
                "scim_group_members_max",
                "[admin_ui.scim] max_members.",
                self.max_members,
            ),
        ] {
            family(name, "gauge", help, vec![(String::new(), n as u64)]);
        }
    }

    #[cfg(test)]
    pub(crate) fn render(&self) -> String {
        let mut out = String::new();
        self.render_into(&mut out);
        out
    }
}
