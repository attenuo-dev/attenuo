//! The error type shared by the audit log, the lease store and the export verifier.

use attenuo_core::LeaseId;
use thiserror::Error;

/// Why a sealed value could not be written, read or looked up ([`AuditError::Sealing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SealingFault {
    /// The keys cannot be had now: the key service cannot be reached or refused attenuo's own
    /// credential, or the keys were dropped while the operation ran. A later try may succeed.
    Unavailable,
    /// The tenant's key was refused, is gone or is disabled: nothing of the tenant opens until
    /// the customer gives access back.
    Withdrawn,
    /// The key service refuses this one key of the tenant, as its row holds it, and nothing says
    /// that it refuses the tenant's others: the row may be damaged. What is sealed under the key
    /// is not known to be at fault.
    KeyRefused,
    /// The value, or its key, is not one that may be used: a broken envelope, a value of
    /// another cell, a tag that does not match, a clear value where only sealed ones may be, a
    /// sealed value with no key to open it, or a key that does not match its commitment.
    Refused,
    /// The tenant has no customer-held keys, and what was asked for is stored only sealed: a
    /// user's connection ([`UserConnectionsIn`](crate::UserConnectionsIn)). Nothing was written.
    /// It takes an `[encryption]` section, not a later try.
    NotConfigured,
}

impl SealingFault {
    /// Whether a key cannot be used, whatever it is for ([`AuditError::is_key_unusable`]). A
    /// tenant with no keys has none that could come back.
    pub(crate) fn is_unusable(self) -> bool {
        match self {
            Self::Unavailable | Self::Withdrawn | Self::KeyRefused => true,
            Self::Refused | Self::NotConfigured => false,
        }
    }
}

impl std::fmt::Display for SealingFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "the keys are not available",
            Self::Withdrawn => "the key was withdrawn",
            Self::KeyRefused => "the key service refuses the key",
            Self::Refused => "refused",
            Self::NotConfigured => "no customer-held keys",
        })
    }
}

/// Errors from the audit log and lease store.
#[derive(Debug, Error)]
pub enum AuditError {
    /// A call to the database the store keeps its rows in failed: a query, a statement, a
    /// commit. Its text, and its [`source`](std::error::Error::source), are the database's
    /// own error ([`DatabaseError`]). Every store answers its database's faults with this
    /// variant; the SQLite store's are `rusqlite` errors.
    #[error(transparent)]
    Database(DatabaseError),
    /// A stored or exported JSON value could not be encoded or decoded.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    /// A timestamp could not be written as RFC 3339.
    #[error("timestamp format error: {0}")]
    TimeFormat(#[from] time::error::Format),
    /// A stored timestamp could not be read back.
    #[error("timestamp parse error: {0}")]
    TimeParse(#[from] time::error::Parse),
    /// The database could not be set up as required (for example, WAL mode refused).
    #[error("audit storage error: {0}")]
    Storage(String),
    /// A lock protecting the store was poisoned by a panicking writer.
    #[error("audit store lock poisoned")]
    Poisoned,
    /// A stored row could not be read back as an entry (e.g. corrupted JSON).
    #[error("corrupt audit entry at seq {seq}: {detail}")]
    Corrupt {
        /// Sequence number of the unreadable row.
        seq: u64,
        /// What was wrong with it.
        detail: String,
    },
    /// An audit export could not be parsed.
    #[error("invalid audit export: {0}")]
    Export(String),
    /// A checkpoint was requested but no signing key was configured.
    #[error("no checkpoint signer is configured")]
    NoCheckpointSigner,
    /// The JWKS handed to checkpoint verification is malformed.
    #[error("invalid JWKS: {0}")]
    Jwks(String),
    /// A lease operation referred to an id the store has never seen.
    #[error("unknown lease `{0}`")]
    UnknownLease(String),
    /// A lease cannot be renewed because it has been revoked.
    #[error("lease `{0}` is revoked")]
    LeaseRevoked(String),
    /// A lease already carries a different chain binding (bindings are write-once).
    #[error("lease `{0}` is already bound to a different chain")]
    BindingConflict(String),
    /// No approval with this id is stored.
    #[error("unknown approval `{0}`")]
    UnknownApproval(String),
    /// The approval was already granted, declined or consumed.
    #[error("approval `{id}` is {state}, not pending")]
    ApprovalNotPending {
        /// The approval id.
        id: String,
        /// The state it is in instead, as its wire string.
        state: &'static str,
    },
    /// The approval (or the lease it is bound to) has expired.
    #[error("approval or lease `{0}` has expired")]
    ApprovalExpired(String),
    /// No run-limit charge is recorded for this decision id (ADR-0010).
    #[error("no budget charge is recorded for decision `{0}`")]
    UnknownCharge(String),
    /// What this decision charged was already refunded.
    #[error("the budget charge of decision `{0}` was already refunded")]
    ChargeRefunded(String),
    /// The run already has [`crate::MAX_PENDING_APPROVALS_PER_RUN`] pending approvals, so no
    /// new one is stored (SR-92).
    #[error("run `{chain_id}` already has {max} pending approvals")]
    TooManyPendingApprovals {
        /// The run (the lease of its first hop).
        chain_id: String,
        /// The cap, [`crate::MAX_PENDING_APPROVALS_PER_RUN`].
        max: usize,
    },
    /// Another holder has the database's single-writer fence
    /// ([`WriterFence`](crate::WriterFence)): another server process runs on this file.
    ///
    /// The pid is the one the lock file records: the last attenuo server that took the fence.
    /// Any process that can open the file can lock it without writing it, so the holder may
    /// be another program; the message says so rather than name a pid as the holder (SR-103).
    #[error(
        "{} is locked by another process: one server process per database file; stop the \
         other instance first (in Kubernetes, use `strategy: Recreate`). {}",
        lock.display(),
        holder.map_or_else(
            || "The lock file records no pid; find the holder with `fuser` or `lsof`.".to_string(),
            |p| format!(
                "The lock file records pid {p}, the last attenuo server that took it; if that \
                 process is gone, another program holds the lock (find it with `fuser` or `lsof`)."
            )
        )
    )]
    Fenced {
        /// The lock file, `<sqlite_path>.lock`.
        lock: std::path::PathBuf,
        /// The process id the lock file records, when it is readable: the last attenuo
        /// server that took the fence, not necessarily the current holder.
        holder: Option<u32>,
    },
    /// An append was shed instead of waiting without bound: the writer's queue was full, or
    /// the writer did not take the record within the append timeout (a hung disk, say). The
    /// record was not written and never will be, so the caller may undo what the decision
    /// charged; the decision fails closed.
    #[error("audit append shed: {0}")]
    Overloaded(&'static str),
    /// A prune of the log was refused by one of its guards
    /// ([`SqliteAudit::prune_through`](crate::SqliteAudit::prune_through)); nothing was
    /// written.
    #[error("prune refused ({guard}): {detail}")]
    PruneRefused {
        /// The guard that refused it.
        guard: crate::sqlite::PruneGuard,
        /// What it found, for people.
        detail: String,
    },
    /// The database file's schema version (`PRAGMA user_version`) is newer than this build
    /// knows: a newer attenuo wrote it. Nothing was read or written. Run the newer binary, or
    /// restore the backup taken before the upgrade; there is no downgrade.
    #[error(
        "the database has schema version {found}, written by a newer attenuo; this build reads \
         schema versions up to {supported}. Run the newer binary, or restore the backup taken \
         before upgrading: there is no downgrade"
    )]
    SchemaTooNew {
        /// The file's `user_version`.
        found: u32,
        /// [`SCHEMA_VERSION`](crate::SCHEMA_VERSION), the newest this build knows.
        supported: u32,
    },
    /// The database's directory is on a network filesystem
    /// ([`Filesystem::Network`](crate::Filesystem::Network)), where SQLite's WAL mode and the
    /// single-writer fence's lock are not reliable. The server refuses to start on it unless
    /// `[audit] allow_network_filesystem` is set.
    #[error(
        "{} is on a network filesystem ({fs}): SQLite in WAL mode needs every process on one \
         host, and file locks there may not keep a second writer out, so the audit log and \
         lease registry could be corrupted. Put sqlite_path on a local disk or a volume one \
         host mounts (a ReadWriteOnce volume), or set `[audit] allow_network_filesystem = \
         true` if only one host ever mounts this filesystem and its locking works.",
        dir.display()
    )]
    NetworkFilesystem {
        /// The directory that holds the database, after symbolic links are resolved.
        dir: std::path::PathBuf,
        /// The filesystem's usual name (`"nfs"`, `"cifs"`, `"9p"`, ...).
        fs: &'static str,
    },
    /// The issuer key is held by an external signer (ADR-0035) and it gave no usable signature
    /// for a checkpoint or an anchor, or none within the signing budget. Checkpoints are signed
    /// after the entries commit, so an append fails with this only when the log is at its tail
    /// bound ([`ordinary_tail_limit`](crate::ordinary_tail_limit),
    /// [`slack_tail_limit`](crate::slack_tail_limit)) and the signer could not catch up: that
    /// record is not written (fail closed). A record
    /// [`held_to_no_bound`](crate::held_to_no_bound) never fails so. A prune that cannot sign
    /// prunes nothing.
    #[error("checkpoint not signed: {0}")]
    Signer(attenuo_token::SignerError),
    /// The audit row at `seq` is not one this process may sign over. It committed the row and
    /// found it changed (or deleted with no verified prune anchor over it) before a checkpoint
    /// this process stored covered it; or, in a chain whose records are sealed, the row is one
    /// this server cannot have written there: a sealed one that does not open, a second one
    /// with its record id, or a clear one such a chain does not take. Something else wrote to
    /// the store. It is latched until the process restarts: no checkpoint at or past that row is
    /// signed and no prune runs. The append batch or prune that found it writes nothing, and
    /// every record of that batch fails with this error. Later appends go on to the bound of
    /// unsigned entries, and one refused there fails with this error too. A restart trusts a
    /// changed row as it is, so compare the store with a copy kept off the host and restore it
    /// first. When the stored form of the chain was what changed, `seq` is the next one after
    /// the last row that passed, and the log line names the reason.
    #[error(
        "the audit row at seq {seq} was changed, or not written by this server; no checkpoint or \
         prune at or past it is made until the server restarts"
    )]
    SignerLatched {
        /// The row found changed.
        seq: u64,
    },
    /// The commit of the append's batch failed in a way that leaves its outcome open (an I/O
    /// error, a full disk or a lost connection at the commit, a busy timeout at the commit, a
    /// writer that stopped after taking the record), and the store could not confirm that
    /// the batch is absent from the log (ADR-0037 section 10). The store looked the batch's
    /// first record id up before it answered. With `found`, the lookup found it: the batch
    /// committed and this record is in the log. Without, the lookup gave no answer, or found
    /// no row after the database ended the transaction itself (on SQLite, WAL recovery may
    /// still replay it): the record may be in the log, now or later. A plain write of the
    /// Postgres store (no record) whose `COMMIT` came with the not-replicated warning answers
    /// it too, without `found`: the change is in the primary, but a failover may lose it. Either way the caller denies, and must not undo what the decision
    /// charged or give an approval back ([`AuditError::may_be_in_log`]). The batch is never
    /// written again, so no record id is stored twice.
    #[error(
        "the audit commit failed and its outcome is not known ({}); the record may be in the \
         log, so nothing it charged is given back",
        if *found {
            "the lookup found its batch in the log"
        } else {
            "its absence could not be confirmed"
        }
    )]
    OutcomeUnknown {
        /// The lookup of the batch's first record id found it: the batch is in the log.
        found: bool,
    },
    /// The single-writer latch is closed (ADR-0038): a write transaction of this store found
    /// the log's head at `found`, not at `expected`, the head this store wrote last (or found
    /// when the latch was turned on), and not at a batch of its own whose commit had an
    /// unknown outcome. Another process wrote to the log. The append batch, signer pass or
    /// prune that found it writes nothing, and until the process restarts every append, pass
    /// and prune is refused with this error, before anything is written: the store never
    /// chains onto, overwrites or removes the other writer's rows. The record of a refused
    /// append is not in the log, so its caller may undo what it charged.
    #[error(
        "the audit log's head is at seq {found}, not at seq {expected} where this process \
         wrote it last: another process wrote to the log, so this process writes nothing more \
         until it restarts"
    )]
    SingleWriterLatched {
        /// The seq of the head this store wrote last.
        expected: u64,
        /// The seq of the head found instead.
        found: u64,
    },
    /// A write of the Postgres store was refused by the leader fence (ADR-0037 section 2,
    /// rule 3): this node does not lead at `epoch`, so it may write nothing. Either the
    /// database's epoch is no longer `epoch` (another node took over: this node was deposed,
    /// whether it had noticed or not), or the node holds no epoch at all (it is a standby, or
    /// it stopped itself because its lease could not be renewed in time). Nothing was written
    /// and the transaction was rolled back, so the caller may undo what it charged.
    #[error(
        "refused: this node is not the leader{} (a write is fenced by the database's leader \
         epoch); nothing was written",
        epoch.map_or_else(String::new, |e| format!(" at epoch {e}"))
    )]
    LeaderFenced {
        /// The epoch this handle wrote with, or `None` when it held none.
        epoch: Option<u64>,
    },
    /// A fenced read of the Postgres store (the lease checks, approval-token signing, the
    /// admin and export reads: ADR-0037 section 2, rule 4) was refused: in the snapshot it
    /// read, the database's epoch was not `epoch`, or the node holds no epoch. A node that is
    /// not the leader must not answer it, even when it has not noticed yet.
    #[error(
        "refused: this node is not the leader{}; the read is answered only by the leader",
        epoch.map_or_else(String::new, |e| format!(" at epoch {e}"))
    )]
    NotLeader {
        /// The epoch this handle read with, or `None` when it held none.
        epoch: Option<u64>,
    },
    /// The database lost commits that this node saw, or that were attested outside it (a
    /// checkpoint the sink acknowledged, an export cursor): a failover of Postgres to a
    /// standby that was behind, or a restore (ADR-0037 section 7). The node refuses to append
    /// and to lead until it restarts; follow the recovery runbook first.
    #[error("audit_rollback_detected: {0}")]
    RollbackDetected(String),
    /// The replication settings of the Postgres server are refused in the replication mode
    /// the operator attested (ADR-0037 section 7): the node does not lead while they hold.
    #[error("the Postgres replication settings are refused: {0}")]
    ReplicationRefused(String),
    /// A record the store cannot hold as it is: on Postgres, one with the character U+0000 in
    /// a string. Nothing was written. The record's content is at fault, not the store, so a
    /// server does not count it as a failing audit log (`/readyz`).
    #[error("audit record not storable: {0}")]
    Unstorable(String),
    /// A write under an id (a lease id, the lease of a run-limit counter or of hop limits)
    /// that another tenant of the store holds: ids are unique in the whole store, and the
    /// write is refused with nothing changed (ADR-0039). The ids are made by the server, so
    /// this is a fault, never an answer for a client: the server returns its internal error
    /// and says nothing about the other tenant.
    #[error("id `{0}` is held by another tenant of the store")]
    HeldByOtherTenant(String),
    /// What was asked of the audit chain of a tenant other than the default is not served for
    /// such a chain yet (ADR-0039 section 6; multi-tenancy plan PR 5, the parts after 5a), so
    /// it is refused rather than answered from the default chain. Nothing was written. No route
    /// of the server asks for it, so this is a fault, never an answer for a client.
    #[error("audit chain: {0}")]
    ChainNotServed(String),
    /// A key given to one audit chain of the store is a key of another: a tenant's chain
    /// given the store's signer or a key the store's chain trusts, or the store's chain given
    /// a key a tenant's chain signs with or trusts (ADR-0039 section 6; multi-tenancy plan
    /// PR 7). Nothing changed. The server refuses such a key before it reaches the store
    /// (`tenant_key_shared`), so this is a fault, never an answer for a client.
    #[error("audit chain key: {0}")]
    KeyOfAnotherChain(String),
    /// The tenant already holds its quota of live leases or of pending approvals
    /// ([`crate::TenantQuotas`], ADR-0039 section 8): an issuance, a renewal that makes a lease
    /// live again, or a new approval would take it past the cap. Nothing was written.
    #[error("tenant `{tenant}` already holds its quota of {} ({quota} = {max})", quota.counted())]
    TenantQuotaExceeded {
        /// The tenant.
        tenant: String,
        /// Which quota.
        quota: crate::QuotaKind,
        /// The cap.
        max: u64,
    },
    /// A record of a later format than the store's readers read
    /// ([`DecisionRecord::format_version`](attenuo_core::DecisionRecord::format_version) above
    /// the store's `min_reader_version`): appended, it would be read wrong or refused by a
    /// build the store still lets open. Nothing was written. The server writes such a record
    /// only on a store whose gate was raised first, so this is a fault, never an answer for a
    /// client.
    #[error(
        "audit record of format {needed} refused: the store's min_reader_version is \
         {min_reader_version}, so a build that reads only that version could open it"
    )]
    FormatGate {
        /// The format the record needs its readers to read.
        needed: u32,
        /// The store's `min_reader_version`.
        min_reader_version: u32,
    },
    /// The store's tenancy state refuses what was asked ([`crate::enable`]): the marker does
    /// not agree with the chains, a step of turning tenancy on cannot be taken, or the
    /// marker cannot be written. `code` is a short stable name for the refusal (for example
    /// `tenancy_marker_mismatch`); the message starts with it. Nothing was written by the
    /// call that failed.
    #[error("{code}: {detail}")]
    Tenancy {
        /// The refusal's name.
        code: &'static str,
        /// What was found, for people. It never holds key material.
        detail: String,
    },
    /// A value sealed under a customer-held key (ADR-0040) could not be written, read or
    /// looked up. The call changed nothing, but for a change unit that says it was applied
    /// ([`ChangeFailed::applied`](crate::ChangeFailed::applied)). Without
    /// customer-held keys only [`SealingFault::Refused`] is met, for a clear value that has the
    /// form of a sealed one; with them no server runs yet: `[encryption]` is refused at start.
    #[error("sealed value: {kind}: {detail}")]
    Sealing {
        /// Why.
        kind: SealingFault,
        /// The table, the column and the key id, for people. Never a value, a tag, an
        /// envelope or key material: the text goes into logs and diagnostics.
        detail: String,
    },
    /// A revocation revoked leases, or may have, and then failed with the error it holds: what it
    /// revoked stays revoked, and other leases it was for may be active. The same revocation is
    /// to be made again. A store answers this for a revocation by user of an encrypted tenant,
    /// whose keys can go away between two passes (ADR-0040 section 6); the server, for any
    /// revocation whose every try failed when one of them may have committed.
    #[error("a revocation did not finish, and what it revoked stays revoked: {error}")]
    RevokedInPart {
        /// The leases it is known to have revoked and that a record in the log, or one that waits
        /// to be chained, stands for.
        recorded: Vec<LeaseId>,
        /// The other leases it is known to have revoked, for the caller to record. Both are empty
        /// when it only may have revoked some.
        unrecorded: Vec<LeaseId>,
        /// What it failed with.
        #[source]
        error: Box<AuditError>,
    },
    /// The end of an account's console sessions
    /// ([`console_revoke_subject`](crate::ConsoleSessionStore::console_revoke_subject)) ended
    /// `ended`, and perhaps more, and then failed with `error`: what it ended stays ended, and
    /// other sessions of the account may be live. The same call is to be made again. Only an encrypted platform
    /// answers this (ADR-0040 section 6).
    #[error(
        "ending the console sessions of an account did not finish ({} ended and every sign-in in \
         progress cancelled, which stays so): {error}",
        ended.sessions
    )]
    SessionsEndedInPart {
        /// What is known to have been ended before the failure. A step whose commit was not
        /// confirmed (Postgres) is not counted, and may have ended more.
        ended: crate::ConsoleRevoke,
        /// The failure.
        #[source]
        error: Box<AuditError>,
    },
    /// A call deleted stored connections of users, or may have, and then failed: what it deleted
    /// stays deleted, and the same call is to be made again. Either not all were deleted
    /// ([`delete_user_connections`](crate::UserConnectionsIn::delete_user_connections)): others
    /// may be there. Or a sign-in replaced the user's older one, and was then taken back itself
    /// ([`put_user_connection`](crate::UserConnectionsIn::put_user_connection)). Or the answer to
    /// the commit of a deletion did not arrive, so that the connections may be gone, or may not.
    /// The caller records it in each case, also when `deleted` names none.
    #[error(
        "a change of a user's connections did not finish ({} deleted, which stays so{}): {error}",
        deleted.len(),
        left.map_or_else(String::new, |n| format!(
            "; {n} of the tenant are there whose user could not be told"
        ))
    )]
    ConnectionsDeletedInPart {
        /// Which are known to have been deleted, for the caller to record. A step whose commit
        /// was not confirmed is not in it, so an empty one does not say that none was deleted.
        deleted: Vec<crate::DeletedConnection>,
        /// How many connections of the tenant were looked at and stay, since it cannot be told
        /// whose they are: they may be the user's. `None` when it did not come to that.
        left: Option<usize>,
        /// The failure.
        #[source]
        error: Box<AuditError>,
    },
}

impl AuditError {
    /// Whether the record of an append that failed with this error may be in the log anyway
    /// ([`AuditError::OutcomeUnknown`]). A caller must then keep what it charged for the
    /// record (a run-limit charge, a consumed approval): a refund is right only for a record
    /// that is confirmed absent, which every other append error means (ADR-0037 section 10).
    pub fn may_be_in_log(&self) -> bool {
        matches!(self, AuditError::OutcomeUnknown { .. })
    }

    /// Whether a key of a sealed value cannot be used now ([`SealingFault::Unavailable`]), was
    /// withdrawn ([`SealingFault::Withdrawn`]) or is refused by the key service
    /// ([`SealingFault::KeyRefused`]), whatever the value is. A value that is itself refused is
    /// not that, nor is a tenant that has no keys ([`SealingFault::NotConfigured`]).
    pub fn is_key_unusable(&self) -> bool {
        matches!(self, AuditError::Sealing { kind, .. } if kind.is_unusable())
    }

    /// This error, of a revocation that had revoked `recorded`, which have their record, and
    /// `unrecorded`, which have none, or that may have revoked leases
    /// ([`AuditError::RevokedInPart`]). The leases this error names already come after them.
    #[must_use]
    pub fn after_a_revocation(
        self,
        mut recorded: Vec<LeaseId>,
        mut unrecorded: Vec<LeaseId>,
    ) -> Self {
        let error = match self {
            AuditError::RevokedInPart {
                recorded: r,
                unrecorded: u,
                error,
            } => {
                recorded.extend(r);
                unrecorded.extend(u);
                error
            }
            e => Box::new(e),
        };
        AuditError::RevokedInPart {
            recorded,
            unrecorded,
            error,
        }
    }

    /// Whether a write that failed with this error certainly changed nothing, and will not: the
    /// database answered that it took the transaction back, or the store refused the call before
    /// it began. `false` for every other error (a lost connection, an I/O error, a full disk, a
    /// commit that was not replicated): the write may be in the database, now or later. For a
    /// write of one transaction, such as those of
    /// [`ConsoleAccountStore`](crate::ConsoleAccountStore).
    pub fn says_nothing_was_written(&self) -> bool {
        match self {
            // `Poisoned`: the lock is taken before the transaction begins.
            AuditError::LeaderFenced { .. }
            | AuditError::NotLeader { .. }
            | AuditError::Poisoned => true,
            // The wait for the lock is the first thing that such a write does.
            AuditError::Overloaded(why) => *why == crate::ACCOUNTS_BUSY,
            #[cfg(feature = "postgres")]
            AuditError::Database(e) if crate::postgres::rolled_back(e) => true,
            AuditError::Database(e) => crate::sqlite::rolled_back(e),
            _ => false,
        }
    }

    /// Whether this says that what the store holds is damaged or was changed by another program,
    /// where a read finds so before it can check a row: a value of another type or form than the
    /// store writes, a chain this build does not serve, or a file or table the database itself
    /// calls corrupt. A later try finds the same, unlike after a fault of the database.
    pub(crate) fn is_damage(&self) -> bool {
        match self {
            Self::Corrupt { .. } | Self::ChainNotServed(_) => true,
            Self::Serde(_) | Self::TimeParse(_) => true,
            Self::Database(e) => {
                #[cfg(feature = "postgres")]
                if crate::postgres::says_damage(e) {
                    return true;
                }
                crate::sqlite::says_damage(e)
            }
            _ => false,
        }
    }

    /// Whether the store refused the record for its content before writing anything
    /// ([`AuditError::Unstorable`]): the store itself is fine.
    pub fn is_unstorable(&self) -> bool {
        matches!(self, AuditError::Unstorable(_))
    }
}

/// The error a store's database gave ([`AuditError::Database`]): which database, and its own
/// error, kept whole for the logs. The text is `<backend> error: <the database's text>`, and
/// the database's error is the [`source`](std::error::Error::source).
pub struct DatabaseError {
    backend: &'static str,
    source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

impl DatabaseError {
    /// `source`, an error of the database `backend` (a short name: `sqlite`).
    pub fn new(
        backend: &'static str,
        source: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        Self {
            backend,
            source: source.into(),
        }
    }

    /// The database that failed, as given to [`DatabaseError::new`].
    pub fn backend(&self) -> &'static str {
        self.backend
    }

    /// The database's own error, if it is an `E`.
    pub fn downcast_ref<E: std::error::Error + 'static>(&self) -> Option<&E> {
        self.source.downcast_ref()
    }
}

impl std::fmt::Display for DatabaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} error: {}", self.backend, self.source)
    }
}

impl std::fmt::Debug for DatabaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseError")
            .field("backend", &self.backend)
            .field("source", &self.source)
            .finish()
    }
}

impl std::error::Error for DatabaseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.source)
    }
}

impl<T> From<std::sync::PoisonError<T>> for AuditError {
    fn from(_: std::sync::PoisonError<T>) -> Self {
        AuditError::Poisoned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key that cannot be used is one of a tenant that has keys. A tenant that has none gets
    /// them by a change of the configuration, not by a call made again.
    #[test]
    fn a_tenant_without_keys_has_no_unusable_key() {
        for (kind, unusable) in [
            (SealingFault::Unavailable, true),
            (SealingFault::Withdrawn, true),
            (SealingFault::KeyRefused, true),
            (SealingFault::Refused, false),
            (SealingFault::NotConfigured, false),
        ] {
            let detail = String::new();
            let e = AuditError::Sealing { kind, detail };
            assert_eq!(e.is_key_unusable(), unusable, "{kind:?}");
        }
    }

    /// Only an answer that the transaction was taken back, or that it never began, says that
    /// nothing was written.
    #[test]
    fn only_a_certain_answer_says_that_nothing_was_written() {
        use rusqlite::ffi;
        for (code, certain) in [
            (ffi::SQLITE_CONSTRAINT, true),
            (ffi::SQLITE_CONSTRAINT_TRIGGER, true),
            (ffi::SQLITE_BUSY, true),
            (ffi::SQLITE_ERROR, true),
            (ffi::SQLITE_READONLY, true),
            (ffi::SQLITE_IOERR, false),
            (ffi::SQLITE_FULL, false),
            (ffi::SQLITE_CORRUPT, false),
            (ffi::SQLITE_NOMEM, false),
        ] {
            let e = rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
            assert_eq!(
                AuditError::from(e).says_nothing_was_written(),
                certain,
                "{code}"
            );
        }
        for (e, certain) in [
            (AuditError::LeaderFenced { epoch: None }, true),
            (AuditError::NotLeader { epoch: Some(1) }, true),
            (AuditError::Poisoned, true),
            (AuditError::Overloaded(crate::ACCOUNTS_BUSY), true),
            (AuditError::Overloaded("another reason"), false),
            (AuditError::OutcomeUnknown { found: false }, false),
            (AuditError::Storage("x".into()), false),
            (
                AuditError::Database(DatabaseError::new("sqlite", "no code")),
                false,
            ),
        ] {
            assert_eq!(e.says_nothing_was_written(), certain, "{e}");
        }
    }

    /// The same for what a Postgres server answers, and for a connection that is gone.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_postgres_error_says_it_only_with_the_code_of_a_rollback() {
        use crate::postgres::ServerError;
        let server = |severity: &str, code: &str| {
            let e = ServerError::for_tests(severity, code, "m");
            AuditError::Database(DatabaseError::new("postgres", e)).says_nothing_was_written()
        };
        for code in ["23505", "P0001", "42P01", "40001", "57014"] {
            assert!(server("ERROR", code), "{code}");
            assert!(!server("FATAL", code), "{code}");
        }
        for code in ["08006", "57P01", "58000", "XX000", "40003"] {
            assert!(!server("ERROR", code), "{code}");
        }
        let gone = std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "gone");
        let gone = AuditError::Database(DatabaseError::new("postgres", gone));
        assert!(!gone.says_nothing_was_written());
    }
    /// What says that the stored log is damaged, and what a fault of the database says.
    #[test]
    fn a_fault_of_the_database_is_no_damage() {
        use rusqlite::{ffi, types::Type, Error as E};
        let sqlite = |e: E| AuditError::Database(DatabaseError::new("sqlite", e));
        let code = |c| sqlite(E::SqliteFailure(ffi::Error::new(c), None));
        let time = time::OffsetDateTime::parse(
            "yesterday",
            &time::format_description::well_known::Rfc3339,
        );
        let json = serde_json::from_str::<u8>("{");
        let corrupt = AuditError::Corrupt {
            seq: 3,
            detail: "bad".into(),
        };
        for e in [
            corrupt,
            AuditError::ChainNotServed("acme".into()),
            AuditError::TimeParse(time.unwrap_err()),
            AuditError::Serde(json.unwrap_err()),
            sqlite(E::InvalidColumnType(4, "reason".into(), Type::Blob)),
            sqlite(E::IntegralValueOutOfRange(0, -1)),
            code(ffi::SQLITE_CORRUPT),
            code(ffi::SQLITE_NOTADB),
        ] {
            assert!(e.is_damage(), "{e}");
        }
        for e in [
            code(ffi::SQLITE_BUSY),
            code(ffi::SQLITE_FULL),
            code(ffi::SQLITE_IOERR),
            AuditError::Storage("the audit log is closed".into()),
            AuditError::Poisoned,
            AuditError::NoCheckpointSigner,
        ] {
            assert!(!e.is_damage(), "{e}");
        }
    }

    /// The same for the codes of a Postgres server.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_postgres_server_names_damage_by_its_code() {
        use crate::postgres::ServerError;
        let damage = |code: &str| {
            let e = ServerError::for_tests("ERROR", code, "m");
            AuditError::Database(DatabaseError::new("postgres", e)).is_damage()
        };
        assert!(damage("XX001") && damage("XX002"));
        for code in ["XX000", "57P01", "40001", "55P03", "53300", "42P01"] {
            assert!(!damage(code), "{code}");
        }
    }
}
