//! Tamper-evident decision log and lease registry for `attenuo`.
//!
//! Two concerns live here because they are the two halves of accountability:
//!
//! - **Audit log** ([`AuditSink`]): every [`DecisionRecord`](attenuo_core::DecisionRecord) is
//!   appended as an [`AuditEntry`] whose `entry_hash` covers its sequence number, the previous
//!   entry's hash and the record itself. Editing, reordering or deleting any stored entry breaks
//!   the chain, and [`AuditSink::verify_chain`] says where. [`MemoryAudit`] is for tests and
//!   single-process use; [`SqliteAudit`] persists to a file (or `:memory:`).
//! - **Leases** ([`LeaseStore`]): every delegation hop holds a lease. Revoking a lease revokes
//!   every lease delegated from it, and an unknown lease is treated as inactive so a store that
//!   lost data fails closed. [`MemoryLeaseStore`] and [`SqliteLeaseStore`] mirror the two sinks.
//!   The store also keeps run state, approvals and run-limit counters; [`LeaseStore`] is the sum
//!   of one trait per concern, listed in [`store`].
//!
//! Nothing here evaluates policy; the sibling crates call into this one after deciding.

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![warn(clippy::missing_errors_doc)]
#![warn(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

pub mod approval;
pub mod audit_store;
pub mod budget;
pub mod chain;
mod chain_book;
mod chain_engine;
pub mod chain_keys;
pub mod chain_share;
pub mod chains;
pub mod checkpoint;
pub mod console;
pub mod console_accounts;
pub mod delegated_keys;
pub mod enable;
pub mod enable_encryption;
pub mod encryption_rows;
pub mod error;
pub mod export;
pub mod fsutil;
mod hmac_keys;
pub mod key_bundle;
pub mod key_check;
pub mod key_history;
pub mod key_rows;
mod key_waits;
pub mod lease;
pub mod log;
pub mod memory;
pub mod names;
mod newer;
pub mod open_check;
mod opened_export;
mod opening;
mod pass_answers;
pub mod pending;
#[cfg(feature = "postgres")]
pub mod postgres;
mod prune;
pub mod query;
pub mod quota;
pub mod record_seal;
pub mod replaced_keys;
pub mod replay;
pub mod scoped;
pub mod seal;
mod sealed_approvals;
mod sealed_connections;
mod sealed_console;
pub mod sealed_log;
mod sealed_rows;
pub mod shipped;
pub mod spans;
pub mod sqlite;
pub mod store;
mod store_copy;
mod strict_json;
mod tenant_files;
pub mod tenant_import;
pub mod user_connections;
pub mod value_seal;
pub mod window;

pub use approval::{
    Approval, ApprovalLabel, ApprovalMethod, ApprovalState, ApprovalTake, Approver, Holder,
    LeaseCnf, MAX_PENDING_APPROVALS_PER_RUN,
};
pub use audit_store::{
    AuditExportCursors, AuditLog, AuditRetention, AuditStore, SignerSwap, StorageFlush,
    TenantAuditStore,
};
pub use budget::{ChargeOutcome, CounterSummary, HopLimit};
pub use chain::{
    genesis_v2, ChainMeta, ChainRef, CHAIN_GENESIS_VERSION, GENESIS_V2, IMPORTED_GENESIS_VERSION,
    IMPORTED_HEAD_MAX,
};
pub use chain_engine::{CONFIG_SUBJECT, KEY_DROP_TOOL};
pub use chain_share::{
    is_load, is_tenant_share, key_step, platform_work, BackgroundJob, ChainShare, ChainShares,
    InKeyPass, JobConnections, KeyPass, ShareHold, CHAIN_BUSY, CONNECTIONS_FULL, KEY_STEP_TRIES,
    QUOTA_BUSY, SHARE_FULL,
};
pub use chains::{
    stored_chain_tenant, tenant_chain, AuditChainsIn, ChainImport, ChainOwed, GiveKeys,
    NewestCheckpoint,
};
pub use checkpoint::{
    verify_with_checkpoints, verify_with_checkpoints_in, version_problem, Anchor, BadAnchor,
    BadCheckpoint, Checkpoint, CheckpointGap, CheckpointKeys, CheckpointTrust, SignedVerifyReport,
    Start, ANCHOR_CONTEXT, ANCHOR_CONTEXT_V2, CHECKPOINT_CONTEXT, CHECKPOINT_CONTEXT_V2,
    PRUNE_TOOL,
};
pub use console::{
    ConsoleLimits, ConsolePrune, ConsoleRevoke, ConsoleSession, ConsoleSessionStore, ConsoleSignIn,
    SessionPut, SignInCounters, StepUp, StepUpRequest, StepUpUndo, CONSOLE_PRUNE_BATCH,
    USED_SIGN_IN_SECONDS,
};
pub use console_accounts::{
    is_storable_account_text, AccountBounds, AccountCounts, AccountCreate, AccountDeleted,
    AccountProblem, AccountRule, AccountState, AccountUpdate, AccountUpdated, ConsoleAccount,
    ConsoleAccountStore, ConsoleGroup, ConsoleGroupWithMembers, GroupChange, GroupChanged,
    GroupCounts, GroupCreate, GroupDeleted, GroupProblem, JoinSettings, MemberOp, NewAccount,
    NewGroup, Page, UnknownAccounts, ACCOUNTS_BUSY, MAX_ACCOUNT_TEXT_BYTES,
};
pub use delegated_keys::{DelegatedKeyRow, DelegatedKeys, DelegatedKeysIn};
pub use enable::{
    complete_enable, AuditTenancy, EnableCommand, EnableCommandError, EnableOutcome, EnablePoint,
    EnableReport, ImportRows, InForceMark, TenancyFacts, TenancyMarker, TenancyProgress,
    TenancyState, UnverifiedAnchor,
};
pub use enable_encryption::{
    enable_encryption_record, EncryptionCheck, EncryptionState, ENABLE_ENCRYPTION_SUBJECT_PREFIX,
    ENABLE_ENCRYPTION_TOOL,
};
pub use encryption_rows::{EncryptionRow, CONSOLE_ACCOUNT_TABLES, ENCRYPTION_TABLES};
pub use error::{AuditError, DatabaseError, SealingFault};
pub use export::{
    chain_of_export, checkpoint_line, entry_line, header_line, link_exports, parse_export,
    to_json_form, verify_export, verify_export_file, verify_export_file_in, verify_export_in,
    verify_export_with, Export, ExportChain, ExportFileReport, ExportHeader, ExportReport,
    LinkProblem, RecordFilter, VerifyOptions, EXPORT_FORMAT, EXPORT_FORMAT_V3, EXPORT_FORMAT_V4,
};
pub use hmac_keys::{run_limit_keys_open, RunLimitKeys, RunLimitKeysIn};
pub use key_bundle::{KeyBundle, KeyBundleError, KEY_BUNDLE_FORMAT};
pub use key_check::{KeyCheck, KeyRefusal};
pub use key_history::{
    KeyHistoryEvent, KeyHistoryIn, KeyHistoryRow, KEY_HISTORY_MAX, KEY_SOURCE_FILE,
};
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub use key_rows::SetValuesSealed;
pub use key_rows::{valid_node_id, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn, Rewrapped};
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub use lease::IssuedRecords;
pub use lease::{
    approval_last_touched, lease_end, run_state_prunable, session_prunable, tree_prunable,
    IssuedLease, LeaseNode, LeasePrune, LeaseRow, LeaseSelector, LeaseStatus, LeaseSubtree,
    MemoryLeaseStore, RunLabel, RunStatePrune, SelectorRevocation, SessionBinding, SessionPrune,
};
pub use log::{
    canonical_record_json, check_format_gate, compute_entry_hash, entry_hash_from_json,
    reads_sealed_records, verify_entries, verify_entries_in, AuditEntry, AuditSink, VerifyReport,
    ENTRY_HASH_VERSION, GENESIS_HASH, READER_VERSION,
};
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub use log::{read_as_for_tests, read_as_sealed_build_for_tests, SEALED_READER_VERSION};
pub use memory::MemoryAudit;
pub use names::{
    ChainSigned, ConfirmBinding, NameCounts, NameState, TenantName, TENANT_NAMES_MAX,
    TENANT_NAME_KEYS_IN_FORCE, TENANT_NOT_RETIRED, TENANT_RETIRED_UNSIGNED,
    TOOL_TENANT_NAME_REUSED, TOOL_TENANT_RETIRED,
};
pub use newer::NewerRecords;
pub use opened_export::{OpenedEnd, OpenedHeader, Unopened, OPENED_FORMAT};
pub use pending::{
    ChainOptions, ChangeFailed, ChangeUnit, PendingRecords, PendingRecordsIn, Recorded,
    RecordedChanges, RecordedChangesIn, TenantTwoStep, TwoStep,
};
#[cfg(feature = "postgres")]
pub use postgres::{
    CeilingWrite, ClockSkew, ClusterChange, ClusterStore, EndedSignIns, Fence, FenceScope,
    InForceDigests, InForceRecord, KeyCeiling, LeaderConfig, LeaderLease, LeaderRole, LeaseView,
    NodeRow, PasswordSource, PostgresAudit, PostgresConfig, PostgresLeaseStore, ReplicationMode,
    ReplicationReport, RollbackReference, RollbackVerdict, SignInsAtTakeover, SignInsEndedFor,
    StandbyState, TlsSetting, DEFAULT_MAX_CLOCK_SKEW, IN_FORCE_CONTEXT, IN_FORCE_DIGESTS_MAX,
    IN_FORCE_ENTRIES_MAX, KEY_CEILING_CONTEXT, KEY_CEILING_V2_CONTEXT, SIGN_INS_PLACE_KEY,
};
pub use prune::{
    AnchorState, PlanBound, PlanGuards, PruneExpect, PruneGuard, PruneLimits, PruneOutcome,
    PrunePlan, PruneStep, SinkProgress, StoredAnchor,
};
pub use query::{EntryFilter, Order};
pub use quota::{QuotaKind, TenantQuota, TenantQuotas};
pub use replay::{ReplayOutcome, ReplayStore, REPLAY_PRUNE_BATCH};
pub use scoped::TenantScoped;
pub use shipped::{
    checkpoint_sha256, cross_check, cross_check_anchors, cross_check_anchors_with,
    cross_check_with, parse_shipped, parse_shipped_anchors, AnchorCheckReport, CrossCheckOptions,
    CrossCheckReport, ShippedAnchor, ShippedCheckpoint, ShippedLine, ShippedMismatch,
    SHIPPED_ANCHOR_FORMAT, SHIPPED_FORMAT,
};
pub use spans::{SpanHit, MAX_SEQS_PER_PROBE, MAX_SPANS_PER_RUN, MESSAGE_SPAN_ROOM};
#[cfg(any(test, feature = "testing"))]
pub use sqlite::EXPORT_SYNCS;
pub use sqlite::{
    backup, backup_with_timeout, compact, BackupError, BackupReport, CompactError, CompactOptions,
    CompactReport, CompactState, SpaceCheck, SpacePlace, TableDigest, TenantChainWalk,
    AFTER_VACUUM_STEPS, BACKUP_BUSY_TIMEOUT, COMPACT_BUSY_TIMEOUT,
};
pub use sqlite::{
    backup_mark, BackupMark, BackupMarkAsk, BackupMarkReport, EndedAccess, RestoredAccess,
    RestoredStart, BACKUP_MARK_KEY,
};
pub use sqlite::{
    checkpoint_slack, held_to_no_bound, ordinary_tail_limit, slack_eligible, slack_tail_limit,
    ACCOUNT_DEACTIVATE_TOOL, ACCOUNT_DELETE_TOOL, ACCOUNT_REFUSED_CALL, CHECKPOINT_SLACK_MAX,
    GROUP_CHANGE_TOOL, GROUP_DELETE_TOOL, PROMOTE_NO_DRIFT, PROMOTE_TOOL, SIGNING_BUDGET,
    SLACK_TOOLS,
};
pub use sqlite::{
    single_writer_latch, Acknowledged, ForeignRow, SingleWriterAck, SingleWriterMarker,
    SingleWriterReport, ACKNOWLEDGE_REASON, ACKNOWLEDGE_SUBJECT, ACKNOWLEDGE_TOOL,
    FOREIGN_ROWS_SHOWN, SINGLE_WRITER_ACK_KEY, SINGLE_WRITER_MARKER_KEY,
};
pub use sqlite::{
    AppendStats, Durability, Filesystem, NewNotice, OutboxNotice, SchemaState, SignerStats,
    SingleWriterLatch, SpanCountMismatch, SqliteAudit, SqliteEncryptionStep, SqliteLeaseStore,
    WalCheckpoint, WalStats, WriterFence, CHECKPOINT_PRESYNC_LEAD, DEFAULT_APPEND_QUEUE,
    DEFAULT_APPEND_TIMEOUT, DEFAULT_WAL_CHECKPOINT_INTERVAL, SCHEMA_VERSION,
    WAL_CHECKPOINT_COMMITS, WAL_WRITER_BACKSTOP_FRAMES,
};
#[cfg(feature = "testing")]
#[doc(hidden)]
pub use sqlite::{CommitFault, WalRound, WalTimings};
pub use sqlite::{ExportCursor, ExportDrop, ExportProgress, ExportSinkSpec, ExportStart};
pub use store::{
    ApprovalStore, ApprovalStoreIn, LeaseRegistry, LeaseRegistryIn, LeaseStore, LeaseTree,
    LeaseTreeIn, NodeMarker, NoticeOutbox, NoticeOutboxIn, RunLimits, RunLimitsIn, RunState,
    RunStateIn, ServerStore, StoreRetention, TenantLeaseStore, TenantServerStore,
};
pub use strict_json::strict_json;
pub use tenant_files::TenantFileKey;
pub use user_connections::{
    ConnectionChange, ConnectionCredential, ConnectionOfUser, ConnectionPage, ConnectionRef,
    ConnectionState, ConnectionUser, CredentialKind, DeletedConnection, ListedConnection,
    ListedUser, NewConnectionId, ProviderDeletion, PutConnection, PutError, UserConnection,
    UserConnectionsIn, MAX_CONNECTIONS_DELETED, MAX_CONNECTIONS_LISTED, MAX_CONNECTION_DATA,
    MAX_CONNECTION_DATA_DEPTH, MAX_CONNECTION_TOKEN,
};
pub use window::{window_prunable, WindowPrune};
