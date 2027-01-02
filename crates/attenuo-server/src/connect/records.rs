//! The records of what users do on the pages, in the chain of their tenant (ADR-0046 section 8,
//! "Records"): `connect.connected`, `connect.not_stored`, `connect.disconnected`, `connect.ended`
//! and `connect.refused`.
//!
//! A record has the form of an operator's action. Its `originating_subject` is the user key, its
//! `reason` one of the words here, and its arguments are kept as a digest, as those of every
//! record are: the provider, the issuer, the user key, the id of the connection, and the name of
//! the account at the tool when it is known. The log line of a record has its id and that of the
//! connection, and names no user. `connect.not_stored` has the id of the `connect.connected` it
//! follows in `decision_id`.
//!
//! No token, code, `state`, `elicitationId` or cookie is in a record or in a line.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use attenuo_audit::{AuditError, ConnectionUser};
use attenuo_core::Decision;
use attenuo_proxy::records::{Admission, RecordWindow};
use serde_json::json;
use uuid::Uuid;

use crate::state::AppState;
use crate::tenant::TenantCtx;

/// A user's refused flows make one record for each reason in this time.
const REFUSED_EVERY: Duration = Duration::from_secs(60);

const CONNECTED: &str = "connect.connected";
const NOT_STORED: &str = "connect.not_stored";
const DISCONNECTED: &str = "connect.disconnected";
const ENDED: &str = "connect.ended";
const REFUSED: &str = "connect.refused";

/// Why a flow of a user who had signed in was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    /// The link was made for another user.
    LinkOfAnother,
    /// The flow belongs to another page session.
    AnotherSession,
    /// The ID token does not name the user as the runs do.
    NoUserKey,
}

impl Refused {
    fn reason(self) -> &'static str {
        match self {
            Refused::LinkOfAnother => "link_of_another_user",
            Refused::AnotherSession => "another_session",
            Refused::NoUserKey => "no_user_key",
        }
    }
}

/// What a record is about.
#[derive(Clone)]
pub(super) struct About {
    pub(super) provider: String,
    pub(super) user: ConnectionUser,
    /// The id of the connection.
    pub(super) connection: String,
    /// The name of the account at the tool, text from outside.
    pub(super) account: Option<String>,
}

/// What happened to a connection.
#[derive(Clone, Copy)]
pub(super) enum Event {
    /// The user signed in at the tool, and the connection is stored next.
    Connected,
    /// The connection that the record `announced` named was not stored, or that is not `known`.
    NotStored {
        announced: Uuid,
        known: bool,
        /// An older connection of the user may be gone, and it is not known which.
        older_may_be_gone: bool,
    },
    /// A new sign-in replaced it.
    Replaced,
    /// Its user ended it.
    Disconnected {
        /// Whether the tool is asked to end the login. `None` when that is not known yet: it is
        /// asked if the user has no newer login there once the request has its turn.
        tool_is_asked: Option<bool>,
    },
}

/// A record that was not written, or may not be.
#[derive(Debug)]
pub(super) struct Unwritten {
    /// Its id.
    pub(super) id: Uuid,
    /// Whether it may be in the log all the same.
    pub(super) may_be_in_log: bool,
}

#[cfg(test)]
thread_local! {
    /// Tests: the log seems not to know whether the next record that this thread's pages write is
    /// there.
    pub(crate) static LOSE_THE_RECORD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Tests: how much later it is for the records of refused flows.
    pub(crate) static LATER: std::cell::Cell<Duration> =
        const { std::cell::Cell::new(Duration::ZERO) };
}

/// The bound on `connect.refused`, and how many records could not be written.
pub(super) struct Records {
    refused: RecordWindow,
    unwritten: AtomicU64,
}

impl Records {
    pub(super) fn new() -> Self {
        Self {
            refused: RecordWindow::new(REFUSED_EVERY),
            unwritten: AtomicU64::new(0),
        }
    }

    /// How many records could not be written since the start.
    #[cfg(test)]
    pub(super) fn unwritten(&self) -> u64 {
        self.unwritten.load(Ordering::Relaxed)
    }

    /// Write the record of `event`, and wait until it is durable. One that cannot be written is
    /// logged and counted.
    ///
    /// # Errors
    ///
    /// [`Unwritten`].
    pub(super) async fn write(
        &self,
        state: &std::sync::Arc<AppState>,
        tenant: &TenantCtx,
        event: Event,
        about: &About,
    ) -> Result<Uuid, Unwritten> {
        let mut arguments = json!({
            "provider": about.provider,
            "issuer": about.user.issuer(),
            "user_key": about.user.key(),
            "connection": about.connection,
        });
        if let Some(account) = &about.account {
            arguments["account"] = json!(account);
        }
        let (tool, decision, reason) = match event {
            Event::Connected => (CONNECTED, Decision::Allow, "signed_in_at_tool"),
            Event::NotStored {
                known,
                older_may_be_gone,
                ..
            } => {
                arguments["older_may_be_gone"] = json!(older_may_be_gone);
                let reason = if known { "not_stored" } else { "not_known" };
                (NOT_STORED, Decision::Deny, reason)
            }
            Event::Replaced => {
                arguments["tool_is_asked"] = json!(false);
                (ENDED, Decision::Allow, "replaced")
            }
            Event::Disconnected { tool_is_asked } => {
                arguments["tool_is_asked"] = json!(tool_is_asked);
                (DISCONNECTED, Decision::Allow, "disconnected_by_user")
            }
        };
        let now = state.now();
        let subject = about.user.key().to_owned();
        let mut record = crate::routes::admin_record_by(
            subject,
            tool,
            decision,
            reason,
            Vec::new(),
            arguments,
            now,
        );
        if let Event::NotStored { announced, .. } = event {
            record.decision_id = Some(announced);
        }
        let id = record.id;
        let written = append(state, tenant, record).await;
        #[cfg(test)]
        let written = match LOSE_THE_RECORD.take() {
            true => Err(AuditError::OutcomeUnknown { found: false }),
            false => written,
        };
        let (tenant, connection) = (tenant.id(), &about.connection);
        let provider = &about.provider;
        match written {
            Ok(()) => {
                tracing::info!(%tenant, %provider, %connection, record = %id, reason, "{tool}");
                Ok(id)
            }
            Err(error) => {
                self.unwritten.fetch_add(1, Ordering::Relaxed);
                let may_be_in_log = error.may_be_in_log();
                tracing::error!(
                    %tenant, %provider, %connection, record = %id, reason, %error, may_be_in_log,
                    "{tool} was not audited"
                );
                Err(Unwritten { id, may_be_in_log })
            }
        }
    }

    /// Write that a flow of the user `subject` of `issuer` was refused: one record a minute for
    /// each user and reason. The next one says in its arguments and its log line how many were left
    /// out.
    pub(super) async fn refused(
        &self,
        state: &std::sync::Arc<AppState>,
        tenant: &TenantCtx,
        provider: Option<&str>,
        (issuer, subject): (&str, &str),
        why: Refused,
    ) {
        let reason = why.reason();
        // Each part with its length, so that no two users have one key.
        let name = tenant.id().as_str();
        let user = format!("{name}\0{}\0{issuer}{subject}", issuer.len());
        let now = std::time::Instant::now();
        #[cfg(test)]
        let now = now + LATER.get();
        let left_out = match self.refused.admit(&user, REFUSED, reason, now) {
            Admission::Record { suppressed_before } => suppressed_before,
            Admission::Suppress { .. } => return,
        };
        let arguments = json!({
            "provider": provider,
            "issuer": issuer,
            "user_key": subject,
            "left_out": left_out,
        });
        let now = state.now();
        let record = crate::routes::admin_record_by(
            subject.to_owned(),
            REFUSED,
            Decision::Deny,
            reason,
            Vec::new(),
            arguments,
            now,
        );
        let id = record.id;
        match append(state, tenant, record).await {
            Ok(()) => {
                self.refused.recorded(&user, REFUSED, reason, id);
                tracing::info!(tenant = %name, provider, record = %id, reason, left_out, "{REFUSED}");
            }
            Err(error) => {
                self.refused.forget(&user, REFUSED, reason);
                self.unwritten.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    tenant = %name, provider, record = %id, reason, %error,
                    may_be_in_log = error.may_be_in_log(),
                    "{REFUSED} was not audited"
                );
            }
        }
    }
}

/// Append `record` to the chain of `tenant`, synced to disk whatever `[audit] durability` says: a
/// connection may not outlive the record that names it.
async fn append(
    state: &std::sync::Arc<AppState>,
    tenant: &TenantCtx,
    record: attenuo_core::DecisionRecord,
) -> Result<(), AuditError> {
    let written = tenant.blocking(state, move |s, t| {
        s.metrics.time_audit_append(|| {
            attenuo_audit::AuditSink::append_synced(t.stores.audit.as_ref(), record)
        })
    });
    written.await.map(drop)
}
