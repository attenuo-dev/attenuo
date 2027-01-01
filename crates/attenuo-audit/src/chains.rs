//! One audit chain per tenant: what a store answers for the chain of a tenant other than the
//! default (ADR-0039 section 6; multi-tenancy plan PR 5, part 5a).
//!
//! The default tenant's chain is the store's log as it always was, reached through
//! [`AuditSink`](crate::AuditSink) and [`AuditLog`](crate::AuditLog). Every other tenant's
//! chain is reached through [`AuditChainsIn`], whose methods take the tenant first, as the
//! lease store's tenant-taking traits do (`crate::store`). A request never calls them: it holds
//! a [`TenantScoped`](crate::TenantScoped) handle, which sends its own tenant's appends,
//! reads and verifies here, and refuses with [`AuditError::ChainNotServed`] what a tenant's
//! chain does not serve yet (the export cursors, the key changes of the store's signer).
//!
//! What a tenant's chain is bound to (its genesis, the `tenant` field of its records, the
//! version 2 checkpoints) is in [`crate::chain`], and so is the form of an imported chain
//! ([`ChainMeta`]), which [`AuditChainsIn::chain_import`] writes.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use attenuo_core::{Decision, DecisionRecord, LeaseId, RecordKind, TenantId};
use time::OffsetDateTime;

use crate::audit_store::{AuditExportCursors, AuditRetention};
use crate::chain::{ChainMeta, ChainRef, IMPORTED_HEAD_MAX};
use crate::checkpoint::{
    verify_with_checkpoints_in, Anchor, Checkpoint, CheckpointKeys, SignedVerifyReport, Start,
};
use crate::error::AuditError;
use crate::log::{AuditEntry, VerifyReport};
use crate::pending::ChainOptions;
use crate::prune::{AnchorState, StoredAnchor};
use crate::query::{EntryFilter, Order};
use crate::record_seal::PageEntry;

/// What one chain may still owe the checkpoint sink ([`AuditChainsIn::chains_owed`]).
#[derive(Debug, Clone, Default)]
pub struct ChainOwed {
    /// Its prune anchors not known as shipped, oldest first.
    pub anchors: Vec<StoredAnchor>,
    /// Its newest checkpoint, unless a delivery of it or of a later one is recorded.
    pub checkpoint: Option<Checkpoint>,
    /// How far the sink is noted to have the chain (SQLite): the seq of a checkpoint that the
    /// chain holds and that verifies. The server's own count of what it delivered goes on from
    /// there. `None` on Postgres, where a prune reads the recorded deliveries itself.
    pub delivered: Option<u64>,
}

/// The newest checkpoint stored for one chain, and whether it verifies
/// ([`AuditChainsIn::chain_newest_checkpoint`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewestCheckpoint {
    /// The entry whose hash it signs.
    pub seq: u64,
    /// The key it names as its signer. Nothing proves the name when it does not verify.
    pub kid: String,
    /// Why it does not verify under the keys asked about; `None` when it does.
    pub refused: Option<String>,
}

/// The schema step that adds the notes of what the checkpoint sink delivered on SQLite
/// (`sink_notes`); on Postgres it does nothing.
pub(crate) const SINK_NOTES_STEP: u32 = 27;

/// The keys one chain gets from [`AuditChainsIn::chains_give_keys`].
#[derive(Debug)]
pub struct GiveKeys {
    /// The chain's tenant, not the default one.
    pub tenant: TenantId,
    /// The key that signs it and the keys it trusts; `None`: it has none from now on.
    pub keys: Option<(attenuo_token::DetachedSigner, crate::CheckpointTrust)>,
    /// The chain has this signer object already, when the signer in force has its `kid`: that
    /// signer stays and only the trust is put in force again. A chain refused its keys is left
    /// as it is then, and its caller closes it.
    pub kept: bool,
}

/// The chains of the tenants other than the default (see the module docs). Every method but
/// [`chains_owed`](Self::chains_owed) refuses the default tenant ([`tenant_chain`]): its chain
/// is the store's log itself.
pub trait AuditChainsIn: Send + Sync {
    /// Append `record` to the chain of `tenant`, as an append to the log does: chained onto
    /// the chain's head in one transaction, under the chain's own bound of unsigned entries
    /// (but for a record [`held_to_no_bound`](crate::held_to_no_bound)),
    /// with the slack only when `opts.slack` is set and the record may use it, durable at once
    /// when `opts.synced` is set. The record's `tenant` field is set to the tenant; a record
    /// that names another tenant is refused. A chain's first append starts it from the
    /// tenant's genesis ([`crate::chain::genesis_v2`]).
    ///
    /// # Errors
    ///
    /// As [`AuditSink::append`](crate::AuditSink::append), [`AuditError::OutcomeUnknown`]
    /// included; [`AuditError::ChainNotServed`] for the default tenant, for a record of another
    /// tenant, and where this release does not serve a tenant's chain yet (a store without a
    /// signer for tenant chains at the bound, a store whose single-writer latch is on).
    fn chain_append(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
        opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError>;

    /// Each tenant's share of the writer ([`crate::chain_share`]): the caps the platform sets,
    /// which [`chain_append`](Self::chain_append) holds each append of a chain to.
    fn chain_shares(&self) -> &crate::chain_share::ChainShares;

    /// The newest entry of the chain of `tenant`, `None` for a chain never written.
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_head(&self, tenant: &TenantId) -> Result<Option<AuditEntry>, AuditError>;

    /// Up to `limit` entries of the chain of `tenant` with `seq >= from_seq`, in order.
    ///
    /// # Errors
    ///
    /// A store fault, [`AuditError::Corrupt`] for a row that does not decode;
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_range(
        &self,
        tenant: &TenantId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// Walk the chain of `tenant` from its genesis and report the first break: a seq out of
    /// order, a link that is not the entry before's, a hash that does not recompute, a record
    /// that does not name the tenant. A chain that holds an anchor (a prune, which this
    /// release does not make for a tenant's chain) is reported broken at its first seq.
    ///
    /// # Errors
    ///
    /// A store fault other than a corrupt row; [`AuditError::ChainNotServed`] for the default
    /// tenant.
    fn chain_verify(&self, tenant: &TenantId) -> Result<VerifyReport, AuditError>;

    /// [`chain_verify`](Self::chain_verify), and every checkpoint of the chain checked against
    /// `keys`: each must be a version 2 checkpoint of the tenant ([`CheckpointKeys::verify_in`])
    /// naming the hash of the entry at its seq. An anchor of the chain is reported bad.
    ///
    /// # Errors
    ///
    /// As [`chain_verify`](Self::chain_verify).
    fn chain_verify_signed(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError>;

    /// Sign a checkpoint of the head of the chain of `tenant` at `now`, if the head has none,
    /// and store it: a version 2 checkpoint, signed by the store's checkpoint signer (the
    /// platform's key until each tenant has its own, plan PR 7). The entry at the head is
    /// checked first, as for the default chain. The stored one when the head has one.
    ///
    /// # Errors
    ///
    /// [`AuditError::NoCheckpointSigner`] without a signer; [`AuditError::Corrupt`] when the
    /// head does not hold together or a stored checkpoint disagrees; a signer's or the store's
    /// fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_checkpoint_signed(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Checkpoint, AuditError>;

    /// The checkpoints of the chain of `tenant` with `from <= seq <= to`, in order, as stored
    /// (each a version 2 checkpoint of the tenant).
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_checkpoints_between(
        &self,
        tenant: &TenantId,
        from: u64,
        to: u64,
    ) -> Result<Vec<Checkpoint>, AuditError>;

    /// The timer's checkpoint of the chain of `tenant`: [`chain_checkpoint_signed`] at `now`
    /// when the head is past the chain's newest checkpoint, `None` otherwise (an empty chain
    /// included), as [`AuditLog::checkpoint_if_new`](crate::AuditLog::checkpoint_if_new) for
    /// the default chain.
    ///
    /// # Errors
    ///
    /// As [`chain_checkpoint_signed`](Self::chain_checkpoint_signed).
    ///
    /// [`chain_checkpoint_signed`]: Self::chain_checkpoint_signed
    fn chain_checkpoint_if_new(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Option<Checkpoint>, AuditError>;

    /// Ask the store's signer for every checkpoint the chain of `tenant` owes now and wait for
    /// the pass that serves it, at most [`SIGNING_BUDGET`](crate::SIGNING_BUDGET), as
    /// [`AuditLog::settle_checkpoints`](crate::AuditLog::settle_checkpoints) for the default
    /// chain. `Ok` for a store that signs no checkpoints.
    ///
    /// # Errors
    ///
    /// The signer's error for this chain, a timeout, or a store fault;
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_settle_checkpoints(&self, tenant: &TenantId) -> Result<(), AuditError>;

    /// Up to `limit` checkpoints of the chain of `tenant` with `seq < before`, newest first,
    /// as [`AuditLog::checkpoints_before`](crate::AuditLog::checkpoints_before).
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_checkpoints_before(
        &self,
        tenant: &TenantId,
        before: u64,
        limit: usize,
    ) -> Result<Vec<Checkpoint>, AuditError>;

    /// The first checkpoint of the chain of `tenant` at or after `seq`, as
    /// [`AuditLog::checkpoint_covering`](crate::AuditLog::checkpoint_covering).
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_checkpoint_covering(
        &self,
        tenant: &TenantId,
        seq: u64,
    ) -> Result<Option<Checkpoint>, AuditError>;

    /// The `kid`s that signed a checkpoint of the chain of `tenant`, as
    /// [`AuditLog::signing_kids`](crate::AuditLog::signing_kids) for the default chain (a
    /// tenant's chain has no anchors yet). On Postgres only the checkpoints that verify under
    /// a key the handle trusts.
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_signing_kids(&self, tenant: &TenantId) -> Result<BTreeSet<String>, AuditError>;

    /// The timer's checkpoints of every tenant's chain at once: a checkpoint of the head, at
    /// `now`, of each chain whose head is past its newest checkpoint, the platform chain's
    /// among them, asked of the store's signer together and waited for at most
    /// [`SIGNING_BUDGET`](crate::SIGNING_BUDGET).
    /// The signer serves them in turn, a few chains a pass, so a chain waits at most one
    /// round of passes. The number of chains whose head was checkpointed (0 when none moved).
    /// The default chain is not among them: its timer is
    /// [`AuditLog::checkpoint_if_new`](crate::AuditLog::checkpoint_if_new).
    ///
    /// # Errors
    ///
    /// [`AuditError::NoCheckpointSigner`] when a chain moved and the store has no signer; the
    /// error of the first chain (in tenant order) whose pass failed, a timeout, or a store
    /// fault. The chains served before the error keep their checkpoints.
    fn chains_checkpoint_if_new(&self, now: OffsetDateTime) -> Result<usize, AuditError>;

    /// A checkpoint of the head, at `now`, of each chain of `tenants` whose head has none, asked of
    /// the store's signer together and waited for at most [`SIGNING_BUDGET`](crate::SIGNING_BUDGET)
    /// for all of them, however many they are. For a chain that is about to lose its key: nothing
    /// signs it after that.
    ///
    /// A chain with no record is signed at seq 0, its genesis hash, so that it too shows which key
    /// it had.
    ///
    /// The answer for each of `tenants`, in their order: `Ok` when the head it had when this was
    /// called is signed; [`AuditError::NoCheckpointSigner`] for a chain with no key now, which
    /// nothing signs, whether its head has a checkpoint or not; the error of its own pass; a
    /// timeout. A chain whose signer refuses holds up none of the others. One whose signer does not
    /// answer uses up the time they share. `Ok` for each on a store that signs no checkpoints.
    ///
    /// # Errors
    ///
    /// A fault of the read of the chains' heads: nothing was asked of the signer.
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chains_checkpoint_heads(
        &self,
        tenants: &[TenantId],
        now: OffsetDateTime,
    ) -> Result<Vec<Result<(), AuditError>>, AuditError>;

    /// What the log holds of each chain of `tenants` that the checkpoint sink may not have, in
    /// their order, the default tenant's chain among them when it is named. A checkpoint or
    /// anchor recorded as delivered to the store's sink is left out, and one whose delivery
    /// cannot be told is not. On Postgres a signed row says so. On SQLite it is a note
    /// ([`chain_note_delivered`](Self::chain_note_delivered)), which proves nothing and counts
    /// only when it names a checkpoint the chain holds.
    ///
    /// Only what verifies under the chain's own trust is answered, and of a tenant's chain only
    /// what names the tenant: never a checkpoint or an anchor of an imported section, whose
    /// source shipped it. `store_keys` is what the default chain is judged under on a store
    /// that is given no trust for it (SQLite); Postgres goes by the trust put in force.
    ///
    /// # Errors
    ///
    /// A fault of a shared read, and the fence's refusal: it says nothing of any chain. The
    /// error of one chain's own read is in that chain's place.
    fn chains_owed(
        &self,
        tenants: &[TenantId],
        store_keys: &CheckpointKeys,
    ) -> Result<Vec<Result<ChainOwed, AuditError>>, AuditError>;

    /// The newest checkpoint the store holds for the chain of `tenant`, the default tenant's
    /// chain among them, and whether it verifies under `keys` as a checkpoint of that chain: the
    /// keys of an imported chain's source count for its imported section only. `None` for a chain
    /// with no checkpoint, and on a store that compares the keys in another way before it serves
    /// (Postgres, by the digests in force) or keeps no checkpoint (the memory store).
    ///
    /// # Errors
    ///
    /// A store fault.
    fn chain_newest_checkpoint(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<Option<NewestCheckpoint>, AuditError> {
        let _ = (tenant, keys);
        Ok(None)
    }

    /// Note that the store's checkpoint sink delivered the checkpoint at `seq`, which signs
    /// `head_hash`, of the chain of `tenant`, the default tenant's chain among them. On SQLite
    /// one row for each chain and sink keeps the newest. A store that records deliveries in
    /// another way, as Postgres does, or that has no sink, does nothing.
    ///
    /// # Errors
    ///
    /// A store fault: the delivery is then not known after a restart, and the checkpoint is
    /// sent once more.
    fn chain_note_delivered(
        &self,
        tenant: &TenantId,
        seq: u64,
        head_hash: &str,
        at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let _ = (tenant, seq, head_hash, at);
        Ok(())
    }

    /// Audit retention of the chain of `tenant` (plan PR 5, part 5c): a view of that chain
    /// that answers every method of [`AuditRetention`] for it alone, as the store answers them
    /// for the default chain. A prune of the chain writes its prune record into the chain,
    /// signs its "before" checkpoint and its anchor as version 2 checkpoints and anchors of
    /// the tenant, deletes only the tenant's rows under the tenant's own anchor, and reads the
    /// tenant's own live runs; the other chains are not read or changed. The view's
    /// `write_export` writes the chain's records, its checkpoints and its anchor, as the
    /// default chain's export does, in the same format.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for the default tenant, and on a store that keeps no
    /// signed log (the memory store). The view of the platform chain refuses every prune
    /// with it: nothing may take its first record, which binds the platform key.
    fn chain_retention<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn AuditRetention + 'a>, AuditError>;

    /// The `[[audit.export]]` cursors of the chain of `tenant` (plan PR 12): a view that
    /// answers every method of [`AuditExportCursors`] for that tenant's sinks and that chain
    /// alone, as the store answers them for the default chain's sinks. Its rows are keyed by
    /// the tenant and the sink's name (`tenant_export_cursors`), so two tenants, and a tenant
    /// and the platform, may name a sink alike. Its head, floor and records are the chain's;
    /// a prune of the chain is held back by, and moves, the tenant's active cursors only.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for the default tenant (its cursors are the store's
    /// own), and on a store that keeps no export cursors (the memory store).
    fn chain_export_cursors<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn AuditExportCursors + 'a>, AuditError>;

    /// Sign the checkpoints and anchors of the chain of `tenant` with `signer` from now on, and
    /// with no other key (plan PR 7, [`crate::chain_keys`]): `Some` puts the chain under its
    /// own key; `None` leaves it with no key, so nothing of it is signed and its appends stop
    /// at its bound (a tenant whose key cannot be read: fail closed). What is stored already
    /// is kept. The swap waits for a transaction that is storing a checkpoint or anchor of a
    /// tenant's chain, as [`AuditLog::set_checkpoint_signer`](crate::AuditLog) does. A chain
    /// first put under its own key here trusts that key alone until
    /// [`chain_apply_trust`](Self::chain_apply_trust). Returns the `kid` of the chain's own
    /// key it replaces, if it had one.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for the default tenant: its key is the store's signer.
    /// [`AuditError::KeyOfAnotherChain`] once own keys are required, for a key another chain
    /// signs with or trusts ([`chain_check_kids`](Self::chain_check_kids)): nothing changes.
    /// [`AuditError::ChainNotServed`] for a key the chain trusts as a source store's key, or
    /// one that signed a row of its imported section, read from the store: it vouches for that
    /// section only, never for the tenant's own rows. A store fault reading those keys.
    fn chain_set_signer(
        &self,
        tenant: &TenantId,
        signer: Option<attenuo_token::DetachedSigner>,
    ) -> Result<Option<String>, AuditError>;

    /// The `kid` of the key that signs the chain of `tenant` now: its own key; `None` for a
    /// chain with no key, for the default tenant, and on a store that signs nothing; the
    /// store's signer for a chain it signs ([`crate::chain_keys`], own keys not required).
    fn chain_signer_kid(&self, tenant: &TenantId) -> Option<String>;

    /// Put `plan` in force for the chain of `tenant` alone: from now on a checkpoint or anchor
    /// of that chain counts only when it verifies under a key of `plan` or the chain's own
    /// signer, with no ceiling ([`crate::chain_keys`]). Reads only the keys that signed the
    /// chain's imported section, and on Postgres the key ceilings stored for that chain
    /// (schema 20): a key the chain's keys no longer list is trusted for the rows of that
    /// chain at or below the lowest ceiling of the rows signed for it by a key `plan` trusts
    /// for every row, over bytes that name the chain. A ceiling `plan` holds of another chain
    /// (the default chain's among them) is left out with its key. Nothing for the default
    /// tenant, whose trust is the store's
    /// ([`AuditLog::apply_checkpoint_trust`](crate::AuditLog)).
    /// On SQLite and in memory, where every stored checkpoint counts for the bound and only a
    /// verify checks signatures, the trust is kept and answered by
    /// [`chain_trust`](Self::chain_trust); they keep no key ceilings, so a key under a ceiling
    /// is left out there.
    ///
    /// # Errors
    ///
    /// [`AuditError::KeyOfAnotherChain`] once own keys are required, for a key of `plan` that
    /// another chain signs with or trusts ([`chain_check_kids`](Self::chain_check_kids)):
    /// nothing changes. [`AuditError::ChainNotServed`] for a `plan` that holds for every row,
    /// and not as a source store's key, a key that signed a row of the chain's imported
    /// section, or that marks the chain's signer as a source's key: nothing changes. A store
    /// fault reading those keys.
    fn chain_apply_trust(
        &self,
        tenant: &TenantId,
        plan: crate::CheckpointTrust,
    ) -> Result<(), AuditError>;

    /// Give each chain of `chains` its keys, one after another in that order, and answer for
    /// each: what [`chain_set_signer`](Self::chain_set_signer) and then
    /// [`chain_apply_trust`](Self::chain_apply_trust) do for it; on SQLite and on Postgres as
    /// one change of the chains' keys. A chain refused its keys is closed at once (no signer, no
    /// trusted key), before the next one is given its own, unless [`GiveKeys::kept`] is set. On
    /// Postgres what these steps read of the store is read for many chains together.
    ///
    /// One answer for each of `chains`, in their order: the errors of the two calls.
    fn chains_give_keys(&self, chains: Vec<GiveKeys>) -> Vec<Result<(), AuditError>>;

    /// What the chain of `tenant` trusts now: its own trust, the store's for a chain never
    /// given keys (own keys not required), nothing for a chain with no keys.
    fn chain_trust(&self, tenant: &TenantId) -> crate::CheckpointTrust;

    /// Every `kid` a tenant's chain that was given keys signs with or trusts (its own signer
    /// is among what it trusts), across every tenant: the keys a key of the store's own chain
    /// must not be ([`crate::TenantScoped`] refuses one). Empty when no chain was given keys.
    fn chain_kids(&self) -> BTreeSet<String>;

    /// Whether `kids` may be given to the chain of `tenant` (the default tenant: the store's
    /// own chain): once own keys are required, no key serves two chains, so a `kid` another
    /// chain signs with or trusts is refused. For a tenant's chain that is the store's own
    /// signer and the keys the store's chain trusts, and every key of another tenant's chain;
    /// for the store's own chain, every key of a tenant's chain. Every entry point that gives a
    /// chain a key checks it: [`chain_set_signer`](Self::chain_set_signer),
    /// [`chain_apply_trust`](Self::chain_apply_trust), and the store's own
    /// `set_checkpoint_signer`, `prepare_checkpoint_signer`, `plan_checkpoint_trust`,
    /// `listed_checkpoint_trust` and `trust_checkpoint_keys`
    /// ([`AuditLog`](crate::AuditLog)). Each change holds the others off from its check to its
    /// swap, but for the two steps of a prepared signer swap and of a planned trust, whose
    /// caller holds its own lock across them (the server's keyring lock).
    ///
    /// # Errors
    ///
    /// [`AuditError::KeyOfAnotherChain`] naming the key and the chain that holds it.
    fn chain_check_kids(&self, tenant: &TenantId, kids: &[String]) -> Result<(), AuditError>;

    /// Whether [`chains_require_own_keys`](Self::chains_require_own_keys) was called: then no
    /// key serves two chains ([`crate::TenantScoped`] refuses one), where before a chain never
    /// given keys was the store signer's and trusted the store's keys.
    fn chains_own_keys_required(&self) -> bool;

    /// From now on, a tenant's chain that was never given keys has none
    /// ([`crate::chain_keys`]): the store's signer signs no tenant's chain and the store's keys
    /// count for none. The server requires this of every store it opens. It cannot be undone.
    fn chains_require_own_keys(&self);

    /// The form of the chain of `tenant` as its `chain_meta` row gives it: `None` for a chain
    /// that has no row yet (never written), [`ChainMeta::NATIVE`] for a chain the store
    /// started, an imported form for a chain [`chain_import`](Self::chain_import) wrote. The
    /// memory store keeps no imported chain: every chain it holds is native.
    ///
    /// # Errors
    ///
    /// A store fault, [`AuditError::Corrupt`] for a row that is not a form this build reads;
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_meta(&self, tenant: &TenantId) -> Result<Option<ChainMeta>, AuditError>;

    /// Write `import`, the retained chain of a single-tenant store, as the chain of `tenant`,
    /// in one transaction, as it was stored: nothing re-hashed or re-signed (ADR-0039 section
    /// 6, point 15; the tenancy design, section 4.1). The chain's `chain_meta` row says it is
    /// imported: version 1, its `base_seq` the `through_seq` of the newest anchor (0 when the
    /// source was never pruned), its `v2_from_seq` one past the imported head, so the tenant's
    /// first record of its own, and every checkpoint from it on, is version 2.
    ///
    /// Before anything is written, `import` is checked as `check_import` says and verified
    /// under `keys` (the source's public keys): the hash chain from the genesis or from the
    /// newest anchor, every checkpoint and every anchor. The check is only as good as `keys`:
    /// the caller passes the source's keys alone, taken out of band (never from the source's
    /// file), and an import signed by a key the chain already trusts for its own rows, or by
    /// its own signer, is refused (`refuse_own_kid`). The chain then needs the source's keys
    /// for its imported section only ([`crate::CheckpointTrust::with_source_keys`]): until it
    /// has them, its prunes, and its exports that reach into the section, are refused. After the rows are written they are
    /// read back in the same transaction: the head, and the number of rows, checkpoints and
    /// anchors of the tenant. The tenant must hold nothing of a chain yet. The tables' guards
    /// hold the same rules in the database: on Postgres the imported `chain_meta` row, and every
    /// row, checkpoint and anchor below `v2_from_seq`, may be written only by a member of the
    /// schema owner's role; on SQLite, which has no roles, only before the chain has a row of
    /// its own tenant.
    ///
    /// The import's marker in `audit_meta`, and the copy of what is not the chain (leases,
    /// approvals, counters), are not written here.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for the default tenant, for an import that is refused
    /// (nothing is written; the reason says why), and on the memory store, which keeps no
    /// signed log; a store fault, the whole transaction rolled back.
    fn chain_import(
        &self,
        tenant: &TenantId,
        import: &ChainImport,
        keys: &CheckpointKeys,
    ) -> Result<ChainMeta, AuditError>;

    /// Up to `limit` entries of the chain of `tenant` with `lo <= seq <= hi` that match
    /// `filter`, in `order`, as [`AuditLog::entries_matching`](crate::AuditLog::entries_matching)
    /// for the default chain: above the chain's newest anchor (a prune's rows are gone to a
    /// reader from its commit on), at or below its head, every row decoded and matched again.
    /// Only that tenant's rows are read, and a row whose record names another tenant is an
    /// error, never an answer.
    ///
    /// # Errors
    ///
    /// As [`AuditLog::entries_matching`](crate::AuditLog::entries_matching);
    /// [`AuditError::Corrupt`] for a row whose record does not name the tenant;
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_entries_matching(
        &self,
        tenant: &TenantId,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// For each of `tenants`, in their order, up to `limit` entries of its chain that are allowed
    /// administrative records of `tool`, newest first: those
    /// [`chain_entries_matching`](Self::chain_entries_matching) reads with that filter. Most
    /// chains have none, which a store finds out for many of them at once. By default, read
    /// one chain after another.
    ///
    /// # Errors
    ///
    /// As [`chain_entries_matching`](Self::chain_entries_matching), for any of the chains.
    fn chains_newest_admin(
        &self,
        tenants: &[TenantId],
        tool: &str,
        limit: usize,
    ) -> Result<Vec<Vec<AuditEntry>>, AuditError> {
        let filter = EntryFilter {
            kinds: vec![attenuo_core::RecordKind::Admin],
            decision: Some(attenuo_core::Decision::Allow),
            tool: Some(tool.to_owned()),
            ..EntryFilter::default()
        };
        let newest =
            |t| self.chain_entries_matching(t, 1, SEQ_MAX, &filter, Order::Descending, limit);
        tenants.iter().map(newest).collect()
    }

    /// The record of `entry`, an entry of the chain of `tenant`, opened when it is sealed, as
    /// [`AuditLog::open_entry`](crate::AuditLog::open_entry).
    ///
    /// # Errors
    ///
    /// As [`AuditLog::open_entry`](crate::AuditLog::open_entry);
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_open_entry(
        &self,
        tenant: &TenantId,
        entry: &AuditEntry,
    ) -> Result<DecisionRecord, AuditError>;

    /// Whether an entry of the chain of `tenant` with `from <= seq <= through` is sealed, as
    /// [`AuditLog::holds_sealed`](crate::AuditLog::holds_sealed).
    ///
    /// # Errors
    ///
    /// A store fault; [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_holds_sealed(
        &self,
        tenant: &TenantId,
        from: u64,
        through: u64,
    ) -> Result<bool, AuditError>;

    /// The records of `entries`, entries of the chain of `tenant`, for one answer, as
    /// [`AuditLog::open_page`](crate::AuditLog::open_page).
    ///
    /// # Errors
    ///
    /// As [`AuditLog::open_page`](crate::AuditLog::open_page); [`AuditError::ChainNotServed`]
    /// for the default tenant.
    fn chain_open_page(
        &self,
        tenant: &TenantId,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError>;

    /// Whether this log seals the records it writes to the chain of `tenant`, as
    /// [`AuditLog::seals_records`](crate::AuditLog::seals_records).
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for the default tenant.
    fn chain_seals_records(&self, tenant: &TenantId) -> Result<bool, AuditError>;

    /// The entry of the chain of `tenant` whose record has id `id`, above the chain's newest
    /// anchor, as [`AuditLog::entry_by_record_id`](crate::AuditLog::entry_by_record_id). The
    /// same id in another chain is not found here.
    ///
    /// # Errors
    ///
    /// As [`chain_entries_matching`](Self::chain_entries_matching).
    fn chain_entry_by_record_id(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<AuditEntry>, AuditError>;

    /// The first entry of the chain of `tenant` after `after` of `kind` with this `tool` and
    /// `decision`, above the chain's newest anchor, as
    /// [`AuditLog::first_entry_after`](crate::AuditLog::first_entry_after).
    ///
    /// # Errors
    ///
    /// As [`chain_entries_matching`](Self::chain_entries_matching).
    fn chain_first_entry_after(
        &self,
        tenant: &TenantId,
        after: u64,
        kind: RecordKind,
        tool: &str,
        decision: &Decision,
    ) -> Result<Option<AuditEntry>, AuditError>;

    /// The issuance record of each lease of `leases` in the run `chain_id` of the chain of
    /// `tenant`, above the chain's newest anchor, as
    /// [`AuditLog::issuance_records`](crate::AuditLog::issuance_records).
    ///
    /// # Errors
    ///
    /// As [`chain_entries_matching`](Self::chain_entries_matching).
    fn chain_issuance_records(
        &self,
        tenant: &TenantId,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError>;
}

/// The tenant a stored chain's name is kept under: `platform` (which [`TenantId::parse`]
/// refuses as reserved), or a name `parse` takes. For readers of the chains a store holds,
/// such as the heads a SQLite store loads at its open, and of what a store signed for one of
/// them. Never for a name a request carries.
///
/// # Errors
///
/// The name is neither. `default` is neither: `parse` refuses it as reserved, and the default
/// chain is kept in tables of its own.
pub fn stored_chain_tenant(name: &str) -> Result<TenantId, attenuo_core::tenant::TenantIdError> {
    if name == attenuo_core::tenant::PLATFORM {
        Ok(TenantId::platform())
    } else {
        TenantId::parse(name)
    }
}

/// `entries`, read for the tenant chain `chain` (named with its stored form), each checked to
/// be a record of that chain at its seq ([`ChainRef::check_record_at`]): a read of a tenant's
/// chain never answers with a row of another chain, even if a statement lost its tenant filter
/// (the filter is the first layer, this the second). A record of the imported section of an
/// imported chain names no tenant; every other names the chain's tenant.
///
/// # Errors
///
/// [`AuditError::Corrupt`] at the first entry whose record is not one of `chain` at its seq.
pub(crate) fn own_entries(
    chain: &ChainRef,
    entries: Vec<AuditEntry>,
) -> Result<Vec<AuditEntry>, AuditError> {
    if let Some(e) = entries
        .iter()
        .find(|e| chain.check_record_at(e.seq, &e.record).is_err())
    {
        return Err(AuditError::Corrupt {
            seq: e.seq,
            detail: format!("a row read for {chain} is not a record of it"),
        });
    }
    Ok(entries)
}

/// The retained chain of a single-tenant store, as it was stored, for
/// [`AuditChainsIn::chain_import`]: its entries above its newest anchor, the checkpoints it
/// keeps and its anchors, oldest first. Each is of the source's default chain: records that
/// name no tenant, version 1 checkpoints and anchors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainImport {
    /// Every retained entry, in seq order, from one past the newest anchor's `through_seq`
    /// (seq 1 when there is no anchor) to the head.
    pub entries: Vec<AuditEntry>,
    /// The checkpoints the source keeps, from the newest anchor's `through_seq` (seq 0 for a
    /// source never pruned) to the head.
    pub checkpoints: Vec<Checkpoint>,
    /// The source's anchors, oldest first, each `done`.
    pub anchors: Vec<StoredAnchor>,
}

/// A refused import of the chain of `tenant` ([`AuditChainsIn::chain_import`]): nothing was
/// written.
pub(crate) fn import_refused(tenant: &TenantId, why: impl std::fmt::Display) -> AuditError {
    AuditError::ChainNotServed(format!(
        "the import of a chain for tenant `{tenant}` is refused: {why}"
    ))
}

/// Check `import` as the chain of `tenant` and verify it under `keys`, before anything is
/// written ([`AuditChainsIn::chain_import`]); the form it will have, and the chain named with
/// it. The import is taken only when a key of `keys` authenticates all of it: its head carries
/// a version 1 checkpoint whose signature verifies under `keys`, so no entry is outside what
/// the source signed. Refused:
///
/// - the default tenant, and an import with no entry (a source with no record has nothing to
///   import: the tenant starts its own chain);
/// - an empty `keys`: nothing could authenticate the import;
/// - an anchor that is not a version 1 anchor (`tenant` set), not `done`, through seq 0, out
///   of order, not linked to the one before it (`previous_through_seq`), or whose prune
///   record is not past its boundary;
/// - entries that do not run from one past the newest anchor (seq 1 without one) to the head
///   without a gap, and a head past [`IMPORTED_HEAD_MAX`];
/// - a record of a record format past the first, or that names a tenant: the imported section
///   is a single-tenant store's chain, written before any of these; two records with one id;
/// - a checkpoint that is version 2, below the newest anchor's `through_seq`, past the head,
///   or at a seq another checkpoint has;
/// - anything [`verify_with_checkpoints_in`] or, with anchors, the verify of a pruned chain
///   reports: a break, a checkpoint or anchor that does not verify under `keys`, the newest
///   anchor without its checkpoint at its boundary or its prune record;
/// - a head with no checkpoint that verifies under `keys` (no checkpoint at all, or entries
///   past the last one).
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] for each refusal ([`import_refused`]); a fault of the walk.
pub(crate) fn check_import(
    tenant: &TenantId,
    import: &ChainImport,
    keys: &CheckpointKeys,
) -> Result<(ChainMeta, ChainRef), AuditError> {
    tenant_chain(tenant)?;
    let refuse = |why: String| Err(import_refused(tenant, why));
    let Some(last) = import.entries.last() else {
        return refuse("it holds no entry".into());
    };
    if keys.is_empty() {
        return refuse("no key is given to verify it under".into());
    }
    let mut previous: Option<u64> = None;
    for s in &import.anchors {
        let a = &s.anchor;
        if a.tenant.is_some() {
            return refuse(format!(
                "the anchor through seq {} is not a version 1 anchor",
                a.through_seq
            ));
        }
        if s.state != AnchorState::Done {
            return refuse(format!(
                "the anchor through seq {} is still deleting its rows",
                a.through_seq
            ));
        }
        if a.through_seq == 0 {
            return refuse("an anchor is through seq 0, which prunes nothing".into());
        }
        if previous.is_some_and(|p| a.through_seq <= p) || a.previous_through_seq != previous {
            return refuse(format!(
                "the anchor through seq {} is out of order or does not name the one before it",
                a.through_seq
            ));
        }
        if a.prune_seq <= a.through_seq {
            return refuse(format!(
                "the anchor through seq {} names a prune record at or below its boundary",
                a.through_seq
            ));
        }
        previous = Some(a.through_seq);
    }
    let base_seq = previous.unwrap_or(0);
    let head = last.seq;
    if head > IMPORTED_HEAD_MAX {
        return refuse(format!(
            "its head at seq {head} is past seq {IMPORTED_HEAD_MAX}, the highest imported head"
        ));
    }
    let contiguous = import.entries.iter().enumerate().all(|(i, e)| {
        u64::try_from(i)
            .ok()
            .and_then(|i| base_seq.checked_add(i + 1))
            == Some(e.seq)
    });
    if !contiguous {
        return refuse(format!(
            "its entries do not run from seq {} to its head without a gap",
            base_seq + 1
        ));
    }
    if let Some(e) = import
        .entries
        .iter()
        .find(|e| e.format_version() != attenuo_core::RECORD_FORMAT_FIRST)
    {
        return refuse(format!(
            "the record at seq {} is of a record format past the first",
            e.seq
        ));
    }
    if let Some(e) = import.entries.iter().find(|e| e.record.tenant.is_some()) {
        return refuse(format!("the record at seq {} names a tenant", e.seq));
    }
    let mut ids = BTreeSet::new();
    if let Some(e) = import.entries.iter().find(|e| !ids.insert(e.record.id)) {
        return refuse(format!(
            "the record at seq {} has the id of an earlier record",
            e.seq
        ));
    }
    let mut seqs = BTreeSet::new();
    for cp in &import.checkpoints {
        if cp.tenant.is_some() {
            return refuse(format!(
                "the checkpoint at seq {} is not a version 1 checkpoint",
                cp.seq
            ));
        }
        if cp.seq < base_seq {
            return refuse(format!(
                "the checkpoint at seq {} is below the newest anchor, at seq {base_seq}",
                cp.seq
            ));
        }
        if cp.seq > head {
            return refuse(format!(
                "the checkpoint at seq {} is past the head, at seq {head}",
                cp.seq
            ));
        }
        if !seqs.insert(cp.seq) {
            return refuse(format!(
                "the checkpoint at seq {} is in the import twice",
                cp.seq
            ));
        }
    }
    // The head is at most IMPORTED_HEAD_MAX, so one past it is a seq.
    let meta = ChainMeta::imported(base_seq, head + 1).map_err(|e| import_refused(tenant, e))?;
    let chain = ChainRef::with_meta(tenant, meta).map_err(|e| import_refused(tenant, e))?;
    let entries = |after: Option<u64>| {
        import
            .entries
            .iter()
            .filter(move |e| after.is_none_or(|a| e.seq > a))
            .cloned()
            .map(Ok)
    };
    let report = if import.anchors.is_empty() {
        verify_with_checkpoints_in(
            &chain,
            entries(None),
            &import.checkpoints,
            keys,
            Start::Genesis,
        )?
    } else {
        crate::chain_engine::verify_pruned_in(
            &chain,
            entries,
            &import.checkpoints,
            &import.anchors,
            keys,
        )?
    };
    if !report.ok {
        return refuse(format!(
            "it does not verify under the keys given: {report:?}"
        ));
    }
    // A report whose last signed seq is the head has no unsigned tail.
    if report.last_signed_seq != Some(head) {
        return refuse(format!(
            "its head at seq {head} has no checkpoint that verifies under the keys given (the \
             last one that does is at {:?}, with {} entries after it)",
            report.last_signed_seq, report.unsigned_tail
        ));
    }
    Ok((meta, chain))
}

/// Refuse the import `import` into the chain of `tenant` when a checkpoint or anchor of it is
/// signed by a key the chain already trusts for its own rows: `trust` (what the chain trusts
/// now, [`AuditChainsIn::chain_trust`]) other than as a source store's key, or `signer` (the
/// `kid` of the chain's own signer). The source's keys must be keys the chain trusts for the
/// imported section only ([`crate::CheckpointTrust::with_source_keys`]); one it also trusts
/// for every row would vouch for the tenant's own section too.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] naming the key ([`import_refused`]).
pub(crate) fn refuse_own_kid(
    tenant: &TenantId,
    import: &ChainImport,
    trust: &crate::CheckpointTrust,
    signer: Option<&str>,
) -> Result<(), AuditError> {
    let own = |kid: &str| {
        signer == Some(kid) || (trust.kids().any(|k| k == kid) && !trust.is_source_only(kid))
    };
    let kids = import
        .checkpoints
        .iter()
        .map(|cp| cp.kid.as_str())
        .chain(import.anchors.iter().map(|a| a.anchor.kid.as_str()));
    for kid in kids {
        if own(kid) {
            return Err(import_refused(
                tenant,
                format!(
                    "the key `{kid}` that signed it is one the chain trusts for its own rows: a \
                     source's keys must be ones it trusts for the imported section only"
                ),
            ));
        }
    }
    Ok(())
}

/// Refuse a change of the keys of the chain of `tenant` that would let a source store's key
/// vouch for the tenant's own rows: `signer` (the chain's signer after the change) a key of
/// `imported` (the `kid`s that signed a checkpoint or anchor of its imported section, read from
/// the store) or a source's key of `trust` (what the chain trusts after the change); or a key of
/// `imported` that `trust` holds for every row and not as a source's key. Both orders are
/// covered: a signer or a trust given after the import is refused here, and an import signed
/// by the chain's signer or a key it trusts for every row by [`refuse_own_kid`]. A key of the
/// imported section may be trusted for that section only
/// ([`crate::CheckpointTrust::with_source_keys`]).
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] naming the key; nothing changes.
pub(crate) fn refuse_source_key_promoted(
    tenant: &TenantId,
    imported: &std::collections::BTreeSet<String>,
    trust: &crate::CheckpointTrust,
    signer: Option<&str>,
) -> Result<(), AuditError> {
    if let Some(kid) = signer.filter(|k| imported.contains(*k) || trust.is_source_only(k)) {
        return Err(AuditError::ChainNotServed(format!(
            "the key `{kid}` may not sign the chain of tenant `{tenant}`: it is a source's \
             key, which vouches for the chain's imported section only"
        )));
    }
    if let Some(kid) = imported
        .iter()
        .find(|k| trust.keys.contains_key(*k) && !trust.is_source_only(k))
    {
        return Err(AuditError::ChainNotServed(format!(
            "the chain of tenant `{tenant}` may not trust the key `{kid}` for every row: it \
             signed a row of the chain's imported section, so it may be trusted as a source's \
             key only"
        )));
    }
    Ok(())
}

/// The seq below which a checkpoint of a tenant's chain is not the store's to sign: one before
/// `v2_from_seq` of an imported chain (its imported section was signed by the source, and its
/// head is covered by the chain's first version 2 checkpoint), 0 otherwise. The newest
/// checkpoint the chain engine reads is never below it, so neither the bound of an append nor
/// the signer's targets reach into the imported section.
pub(crate) fn signed_floor(meta: ChainMeta) -> u64 {
    if meta.is_imported() {
        meta.v2_from_seq() - 1
    } else {
        0
    }
}

/// A checkpoint of the head is refused while the head is in the imported section of the
/// tenant chain `chain` (named with its stored form): that section's checkpoints are the
/// source's, and the store signs from the tenant's first record of its own on.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`].
pub(crate) fn refuse_imported_head(chain: &ChainRef, head: u64) -> Result<(), AuditError> {
    match chain.tenant() {
        Some(tenant) if chain.meta().is_imported() && head < chain.meta().v2_from_seq() => Err(
            not_served(tenant, "a checkpoint of the head of an imported section"),
        ),
        _ => Ok(()),
    }
}

/// What the head of a chain needs of the signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadNeeds {
    /// Nothing: it has a checkpoint.
    Nothing,
    /// A checkpoint.
    Checkpoint,
    /// The chain has no record. The timer signs none such: its head did not move.
    Empty,
    /// The chain has no key: nothing signs it, and on Postgres it cannot be told whether its head
    /// is signed.
    Key,
}

impl HeadNeeds {
    /// `head` is the chain's head, `signed` whether it has a checkpoint and `key` whether the chain
    /// has a key.
    pub(crate) fn of(head: u64, signed: impl FnOnce() -> bool, key: bool) -> Self {
        match (head, key) {
            (_, false) => Self::Key,
            (0, true) => Self::Empty,
            (_, true) if signed() => Self::Nothing,
            _ => Self::Checkpoint,
        }
    }
}

/// [`AuditChainsIn::chains_checkpoint_heads`] of a store whose chains need `heads`; `ask` asks its
/// signer for the heads of the chains it is given.
pub(crate) fn checkpoint_heads(
    tenants: &[TenantId],
    heads: Vec<(TenantId, HeadNeeds)>,
    ask: impl FnOnce(&[TenantId]) -> Result<Vec<Result<(), AuditError>>, AuditError>,
) -> Result<Vec<Result<(), AuditError>>, AuditError> {
    let heads: BTreeMap<TenantId, HeadNeeds> = heads.into_iter().collect();
    // A chain the store has no row of yet has no record, and the signer knows whether it has a key.
    let needs = |t: &TenantId| heads.get(t).copied().unwrap_or(HeadNeeds::Empty);
    // Whether the empty chain has its checkpoint at seq 0 is the signer's to see too.
    let asked = |t: &TenantId| matches!(needs(t), HeadNeeds::Checkpoint | HeadNeeds::Empty);
    let owed = tenants.iter().filter(|t| asked(t));
    let owed: Vec<TenantId> = owed.cloned().collect();
    let answers = if owed.is_empty() {
        Vec::new()
    } else {
        ask(&owed)?
    };
    let mut answers = answers.into_iter();
    let answer = |t| match needs(t) {
        HeadNeeds::Nothing => Ok(()),
        HeadNeeds::Key => Err(AuditError::NoCheckpointSigner),
        HeadNeeds::Checkpoint | HeadNeeds::Empty => {
            (answers.next()).unwrap_or_else(|| Err(AuditError::NoCheckpointSigner))
        }
    };
    Ok(tenants.iter().map(answer).collect())
}

/// The seq of the first of `checkpoints` and `anchors`, the rows of the imported section of
/// the tenant chain `chain` (named with its stored form: those below its `v2_from_seq`), that
/// does not verify under `keys` (what the store trusts for the chain,
/// [`AuditChainsIn::chain_trust`], with no ceiling); `None` when each one does, and for a chain
/// that is not imported. The anchors, and the checkpoint of the imported head at
/// `v2_from_seq - 1` (missing, it is reported at that seq), count only while `own_anchor` is
/// false: until the chain has an anchor of its own, it still starts at an imported one, and
/// its imported section is still there. The prune of every store
/// (through `chain_engine::PruneTx::imported_unverified`) and its export of a range that
/// reaches below `v2_from_seq` are refused on it ([`imported_unverified_refused`]): what the
/// store cannot check is never deleted, nor exported as if it were checked.
pub(crate) fn imported_unverified(
    chain: &ChainRef,
    checkpoints: &[Checkpoint],
    anchors: &[Anchor],
    own_anchor: bool,
    keys: &CheckpointKeys,
) -> Option<u64> {
    if !chain.meta().is_imported() {
        return None;
    }
    if let Some(cp) = checkpoints
        .iter()
        .find(|cp| keys.verify_in(chain, cp).is_err())
    {
        return Some(cp.seq);
    }
    if own_anchor {
        return None;
    }
    if let Some(a) = anchors
        .iter()
        .find(|a| keys.verify_anchor_in(chain, a).is_err())
    {
        return Some(a.through_seq);
    }
    // The checkpoint of the imported head vouches for the whole section: with none to judge,
    // nothing of it is checked. A prune past the section deletes it, and leaves the chain an
    // anchor of its own, so this holds until the section is gone.
    let head = chain.meta().v2_from_seq().saturating_sub(1);
    (!checkpoints.iter().any(|cp| cp.seq == head)).then_some(head)
}

/// The refusal of `what` (an export, a prune) of `chain` while the row at `seq` of its
/// imported section does not verify ([`imported_unverified`]).
pub(crate) fn imported_unverified_refused(chain: &ChainRef, seq: u64, what: &str) -> AuditError {
    AuditError::ChainNotServed(format!(
        "{what} of {} is refused: the checkpoint or anchor at seq {seq} of its imported \
         section is missing or does not verify under the keys trusted for the chain (trust the \
         source's keys for its imported section)",
        chain.describe()
    ))
}

/// A prune whose boundary is below `v2_from_seq` of the imported tenant chain `chain` (named
/// with its stored form) is refused: its anchor would be in the imported section, which the
/// store signs nothing of. The chain is pruned through its first version 2 checkpoint or
/// later, which takes the imported rows with it.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`].
pub(crate) fn refuse_imported_boundary(chain: &ChainRef, through: u64) -> Result<(), AuditError> {
    match chain.tenant() {
        Some(tenant) if chain.meta().is_imported() && through < chain.meta().v2_from_seq() => {
            Err(not_served(tenant, "a prune through the imported section"))
        }
        _ => Ok(()),
    }
}

/// The issuance record of each lease of `wanted` among `entries` (the issuance rows of one
/// run, in seq order): the earliest whose last lease it is, as the default chain's read
/// picks it.
pub(crate) fn issuance_of(entries: Vec<AuditEntry>, wanted: &[&LeaseId]) -> Vec<AuditEntry> {
    let wanted: BTreeSet<&LeaseId> = wanted.iter().copied().collect();
    let mut found: BTreeMap<LeaseId, AuditEntry> = BTreeMap::new();
    for entry in entries {
        let Some(last) = entry.record.leases.last() else {
            continue;
        };
        if wanted.contains(last) && !found.contains_key(last) {
            found.insert(last.clone(), entry);
        }
    }
    found.into_values().collect()
}

/// [`AuditChainsIn::chains_give_keys`] for a store: each of `chains` in turn, with the store's
/// two steps. `signer_kid` answers which key signs a chain now.
pub(crate) fn give_each(
    chains: Vec<GiveKeys>,
    signer_kid: impl Fn(&TenantId) -> Option<String>,
    set_signer: impl Fn(&TenantId, Option<attenuo_token::DetachedSigner>) -> Result<(), AuditError>,
    apply_trust: impl Fn(&TenantId, crate::CheckpointTrust) -> Result<(), AuditError>,
) -> Vec<Result<(), AuditError>> {
    let close = |tenant: &TenantId| {
        let unset = set_signer(tenant, None);
        unset.and(apply_trust(tenant, crate::CheckpointTrust::default()))
    };
    let give = |of: GiveKeys| {
        let GiveKeys { tenant, keys, kept } = of;
        let Some((signer, trust)) = keys else {
            return close(&tenant);
        };
        // The signer first: a chain first given keys trusts its signer from the start, so it
        // never has an entry with no signer (which would read as a chain with no key).
        let signs = kept && signer_kid(&tenant).as_deref() == Some(&signer.kid());
        let set = if signs {
            Ok(())
        } else {
            set_signer(&tenant, Some(signer))
        };
        let given = set.and_then(|()| apply_trust(&tenant, trust));
        if given.is_err() && !kept {
            if let Err(e) = close(&tenant) {
                tracing::error!(tenant = %tenant, error = %e, "the tenant's chain keys were not taken away");
            }
        }
        given
    };
    chains.into_iter().map(give).collect()
}

/// The last seq a store can hold.
const SEQ_MAX: u64 = i64::MAX.unsigned_abs();

/// The newest `limit` allowed administrative records of a chain whose stored tool is one of
/// `forms`, newest first. `read` answers those of one form, newest first and at most `limit`: a
/// tool may be stored in more than one form
/// ([`SealingSlot::stored_as`](crate::record_seal::SealingSlot::stored_as)), and an index finds
/// the rows of one. A read checks the kind, the decision and the tool of a row against its
/// record, so the entries need no second look at what the statement asked for.
pub(crate) fn newest_admin(
    forms: &[String],
    limit: usize,
    read: impl Fn(&str) -> Result<Vec<AuditEntry>, AuditError>,
) -> Result<Vec<AuditEntry>, AuditError> {
    let mut out = Vec::new();
    for form in forms {
        out.extend(read(form)?);
    }
    out.sort_by_key(|e| std::cmp::Reverse(e.seq));
    out.truncate(limit);
    Ok(out)
}

/// The chain of `tenant`, a tenant other than the default.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] for the default tenant: its chain is the log itself, never
/// reached through [`AuditChainsIn`].
pub fn tenant_chain(tenant: &TenantId) -> Result<ChainRef, AuditError> {
    if tenant.is_default() {
        return Err(AuditError::ChainNotServed(
            "the default tenant's chain is the store's log, not a tenant chain".into(),
        ));
    }
    Ok(ChainRef::of(tenant))
}

/// Refuse a prune of the platform chain. Its first record binds the platform key: a start
/// and a takeover refuse every platform key once that record is gone, so a prune would leave
/// the store unable to start. The platform chain is kept whole until that binding survives a
/// prune.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] for the platform chain.
pub(crate) fn refuse_platform_prune(tenant: &TenantId) -> Result<(), AuditError> {
    if tenant.is_platform() {
        return Err(AuditError::ChainNotServed(
            "the platform chain is not pruned: its first record binds the platform key, and a \
             start refuses every platform key once that record is gone"
                .into(),
        ));
    }
    Ok(())
}

/// `record` for the chain of `tenant` ([`ChainRef::stamp`]).
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] for a record that names another tenant.
pub(crate) fn stamped(
    chain: &ChainRef,
    record: DecisionRecord,
) -> Result<DecisionRecord, AuditError> {
    chain.stamp(record).map_err(AuditError::ChainNotServed)
}

/// The refusal of `what` for the chain of `tenant` (see [`AuditError::ChainNotServed`]).
pub(crate) fn not_served(tenant: &TenantId, what: &str) -> AuditError {
    AuditError::ChainNotServed(format!(
        "{what} is not served for the chain of tenant `{tenant}` yet"
    ))
}

#[cfg(test)]
mod tests {
    /// The body of the first `fn {name}` (with its arguments or its generics next) in
    /// `source`, to the brace that closes it at its own indent.
    fn body<'a>(source: &'a str, name: &str) -> &'a str {
        let start = [format!("fn {name}("), format!("fn {name}<")]
            .iter()
            .filter_map(|p| source.find(p.as_str()))
            .min()
            .unwrap_or_else(|| panic!("no fn {name}"));
        let line = source[..start].rfind('\n').map_or(0, |i| i + 1);
        let indent = &source[line..start];
        let indent = &indent[..indent.len() - indent.trim_start().len()];
        let close = format!("\n{indent}}}\n");
        let rest = &source[start..];
        &rest[..rest.find(&close).unwrap_or(rest.len())]
    }

    /// Every prune and every export of a tenant's chain checks its imported section under the
    /// keys the store trusts for the chain before it reads or deletes anything: the prune
    /// through the chain engine's `prune_prepare`, which every store's prune runs (its
    /// `PruneTx::refuse_imported_unverified` has no default), each store's export in its own
    /// `write_export`, before the anchor it starts from is read. A change that drops one of
    /// these calls fails here.
    #[test]
    fn every_prune_and_export_checks_the_imported_section() {
        let engine = include_str!("chain_engine.rs");
        let prepare = body(engine, "prune_prepare");
        let check = prepare
            .find("tx.refuse_imported_unverified()?")
            .expect("prune_prepare checks the imported section");
        assert!(check < prepare.find("guards_and_expect").unwrap());
        for (name, source, call) in [
            (
                "sqlite",
                include_str!("sqlite/tenant_retention.rs"),
                "imported_unverified_in(",
            ),
            (
                "postgres",
                include_str!("postgres/tenant_retention.rs"),
                "trust::refuse_imported_unverified(",
            ),
        ] {
            let export = body(source, "write_export");
            let check = export
                .find(call)
                .unwrap_or_else(|| panic!("{name}: write_export checks the imported section"));
            assert!(
                check < export.find("self.newest_anchor()").unwrap(),
                "{name}: the check comes first"
            );
            assert!(
                body(source, "refuse_imported_unverified").contains(call),
                "{name}: the prune's check is the export's"
            );
        }
    }
}
