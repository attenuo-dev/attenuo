//! The single-writer latch of a SQLite audit log (ADR-0038): the store remembers the head it
//! wrote last, and stops for good when it finds the log's head somewhere else.
//!
//! **Why.** The server assumes it is the only writer of its audit log. The single-writer fence
//! ([`WriterFence`](super::WriterFence)) keeps a second server off the same file at start-up,
//! but it is advisory: a process that does not take it (a server on a network filesystem whose
//! locks do not work, a tool run by hand, later a deposed leader of a cluster) can still append.
//! SQLite itself never lets the chain fork (each append reads the head inside its `IMMEDIATE`
//! transaction, and `seq` and `entry_hash` are unique), so before this latch the server simply
//! chained its next record onto the other writer's rows and went on, while its own in-memory
//! state (run locks, replay caches, the loaded policy) no longer covered every record.
//!
//! **What it remembers.** [`SingleWriter::enable`] takes the head as it is when the server
//! opens the log: a restart trusts the file. After that the remembered head moves only with
//! this store's own writes: every append it commits, and the prune record of a prune it
//! commits. (Tests may also write through the store's own connection with the
//! `with_connection` hook, which the `testing` feature gates; what it leaves is the store's
//! own only when no other connection committed while it ran.)
//!
//! **Where it checks.** Inside the write transaction, under the connection's lock and the
//! write gate, before the `COMMIT`: an append compares the head its batch chains onto (which
//! it read in that transaction anyway) with the remembered one, so there is no window between
//! the check and the write. A checkpoint signer pass and both transactions of a prune check
//! too, reading the head in their own transaction. A head that differs, and is not the end of
//! a batch of this store whose commit had an unknown outcome (see below), latches the store.
//!
//! **Latched.** The batch, pass or prune that found it writes nothing. From then on the store
//! refuses every append before it opens a transaction, and every signer pass and prune, with
//! [`AuditError::SingleWriterLatched`]. It never writes over, deletes or "repairs" the other
//! writer's rows, and never chains onto them, so the log keeps one chain and the other
//! writer's records stay as they are, for the operator to look at. Only a restart clears the
//! latch. It is logged once, at error level.
//!
//! **Commits with an unknown outcome** (ADR-0037 section 10). A batch whose `COMMIT` failed
//! and which the store could not show absent may be in the log, now or later. It is kept as
//! unsettled: its first link (the head it chained onto) and its last `(seq, entry_hash)`.
//! When a check finds the head at the last link of an unsettled batch that chained onto the
//! remembered head, the batch committed after all: it is this store's own, so the remembered
//! head moves to it and nothing latches. A batch committed later by this store takes the same
//! seqs, so once a commit succeeds the unsettled batches can no longer appear and are
//! forgotten. An entry hash covers the seq, the previous hash and the record, so a row of
//! another writer cannot match an unsettled batch's last link by chance.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use attenuo_core::TenantId;

use super::latch_marker::{self, MarkerState, MarkerThread, SingleWriterMarker};
use crate::error::{AuditError, SealingFault};
use crate::record_seal::{is_import_record, is_key_record, Ready};

/// Where the log's head was found, against where this store remembered it, when the
/// single-writer latch closed ([`AuditError::SingleWriterLatched`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SingleWriterLatch {
    /// The seq of the head this store wrote last (or found when it opened).
    pub expected: u64,
    /// The seq of the head found in the log instead.
    pub found: u64,
}

impl SingleWriterLatch {
    /// The error for the append, pass or prune that this latch refuses.
    pub(super) fn error(self) -> AuditError {
        AuditError::SingleWriterLatched {
            expected: self.expected,
            found: self.found,
        }
    }
}

/// A link of the chain: `(seq, entry_hash)`.
type Link = (u64, String);

/// A batch of this store whose commit had an unknown outcome: the head it chained onto, and
/// its own last entry.
#[derive(Debug)]
struct Unsettled {
    from: Link,
    to: Link,
}

#[derive(Debug, Default)]
struct State {
    /// The head this store wrote last; `None` while the latch is off.
    head: Option<Link>,
    /// The head of each tenant's chain this store wrote last, or found when it opened
    /// (ADR-0039 section 6; plan PR 5, part 5b). A chain not listed had no row then: its head
    /// is its genesis at seq 0.
    tenants: BTreeMap<TenantId, Link>,
    /// The unsettled batches of the tenants' chains, as [`State::unsettled`] for the default
    /// chain.
    tenant_unsettled: Vec<(TenantId, Unsettled)>,
    /// The database file, where the marker goes when the latch closes; `None` in memory.
    file: Option<PathBuf>,
    /// Batches whose commit had an unknown outcome since the last commit that succeeded.
    unsettled: Vec<Unsettled>,
    /// Set once, never cleared.
    latched: Option<SingleWriterLatch>,
}

/// The latch's state, in the store's `Inner`.
#[derive(Debug, Default)]
pub(super) struct SingleWriter {
    state: Mutex<State>,
    /// The thread that writes the marker ([`latch_marker::persist`]) while it runs.
    marker: Mutex<Option<MarkerThread>>,
    /// Whether the marker is written yet, and how many tries failed.
    marker_state: MarkerState,
    /// A marker whose thread could not start: the store's drop tries once itself.
    marker_left: Mutex<Option<(PathBuf, SingleWriterMarker)>>,
    /// The chains an acknowledgement found at open is not yet written into: none of them is
    /// signed, pruned or appended to until it is (`latch_marker.rs`, "Acknowledged").
    acks: Mutex<Acks>,
    /// What the acknowledgements' records are sealed with
    /// ([`Inner::ready_acknowledgements`](super::log::Inner::ready_acknowledgements)).
    ack_keys: Mutex<AckKeys>,
}

/// The keys of the chains that wait for an acknowledgement's record, or why they cannot be had,
/// as the newest append that asked for them got them. Kept only while an append that asked is
/// on its way ([`AckKeysHold`]).
#[derive(Debug, Default)]
struct AckKeys {
    appends: usize,
    ready: BTreeMap<crate::ChainRef, Result<Ready, AuditError>>,
}

/// Held by an append that got the acknowledgements' keys ready, until it returns: the last one
/// to go drops the keys.
pub(super) struct AckKeysHold<'a>(&'a SingleWriter);

impl Drop for AckKeysHold<'_> {
    fn drop(&mut self) {
        let mut keys = self.0.ack_keys();
        keys.appends -= 1;
        if keys.appends == 0 {
            keys.ready.clear();
        }
    }
}

/// Which chains wait for an acknowledgement's record.
#[derive(Debug, Default)]
enum Acks {
    /// None.
    #[default]
    None,
    /// Acknowledgements were found and not tried yet, or the store failed: every chain waits.
    All,
    /// These tenants' chains, each with why it could not take its record. The others go on.
    Held(BTreeMap<TenantId, AuditError>),
}

/// `e` again, for each write the chain refuses while it is held.
fn held_error(e: &AuditError) -> AuditError {
    match e {
        AuditError::Tenancy { code, detail } => AuditError::Tenancy {
            code,
            detail: detail.clone(),
        },
        e => crate::chain_engine::copy_error(e),
    }
}

/// How long dropping the store waits for the marker's thread to make its last try: that
/// try's busy timeout and some.
const MARKER_WAIT: Duration = Duration::from_secs(15);

impl Drop for SingleWriter {
    fn drop(&mut self) {
        self.stop_marker(MARKER_WAIT);
        let left = self
            .marker_left
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some((file, marker)) = left {
            latch_marker::last_try(&file, &marker, &self.marker_state);
        }
    }
}

impl SingleWriter {
    fn ack_keys(&self) -> MutexGuard<'_, AckKeys> {
        self.ack_keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tests: the chains whose keys are kept for an acknowledgement.
    #[cfg(test)]
    pub(super) fn ack_keys_kept(&self) -> usize {
        self.ack_keys().ready.len()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tests: [`enable_with`](Self::enable_with) with no tenant chain.
    #[cfg(test)]
    pub(super) fn enable(&self, head: Link, file: Option<PathBuf>) {
        self.enable_with(head, BTreeMap::new(), file);
    }

    /// Turn the latch on, remembering `head` as this store's own and the head of each tenant's
    /// chain in `tenants` (as the file holds them when the server opens it); a latch closes
    /// writes its marker into `file`.
    pub(super) fn enable_with(
        &self,
        head: Link,
        tenants: BTreeMap<TenantId, Link>,
        file: Option<PathBuf>,
    ) {
        let mut s = self.state();
        if s.latched.is_none() {
            s.head = Some(head);
            s.tenants = tenants;
            s.file = file;
            s.unsettled.clear();
            s.tenant_unsettled.clear();
        }
    }

    /// Start latched, as the marker found in the file says (a latch before a restart).
    pub(super) fn restore(&self, marker: &SingleWriterMarker) {
        let latch = SingleWriterLatch {
            expected: marker.expected_seq,
            found: marker.found_seq,
        };
        let mut s = self.state();
        if s.latched.is_some() {
            return;
        }
        s.latched = Some(latch);
        drop(s);
        tracing::error!(
            expected = latch.expected,
            found = latch.found,
            latched_at = %marker.at,
            "attenuo-audit: the audit log is latched: a server found that another process \
             wrote to it, and the latch stays closed across restarts. This server appends \
             nothing, so every decision that needs an audit record is denied. Stop every \
             server and tool that uses this database file, copy it, verify the copy, and when \
             you have decided the log is fit to go on, acknowledge it with `attenuo audit \
             single-writer --db <file> --acknowledge-head-seq <head>` while the server is \
             stopped. A marker that is not this server's own can be planted by anyone who can \
             write the file"
        );
    }

    /// Tests: wait at most `wait` for the marker's thread to write the marker (or stop).
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn wait_for_marker(&self, wait: Duration) {
        let guard = self.marker.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(t) = guard.as_ref() {
            let _ = t.done.recv_timeout(wait);
        }
    }

    /// Ask the marker's thread for its last try, and wait at most `wait` for it.
    fn stop_marker(&self, wait: Duration) {
        let thread = self
            .marker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = thread {
            let _ = t.stop.send(());
            let _ = t.done.recv_timeout(wait);
        }
    }

    /// Whether a latch's marker is not yet in the file (the thread keeps trying).
    pub(super) fn marker_unwritten(&self) -> bool {
        self.marker_state.unwritten.load(Ordering::Acquire)
    }

    /// Tests: how many tries to write the marker failed.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn marker_failed_tries(&self) -> u64 {
        self.marker_state.failed_tries.load(Ordering::Acquire)
    }

    /// Acknowledgements were found at open and are not yet in the log.
    pub(super) fn acks_found(&self) {
        self.set_acks(Acks::All);
    }

    fn set_acks(&self, acks: Acks) {
        *self.acks.lock().unwrap_or_else(PoisonError::into_inner) = acks;
    }

    /// Whether a write to `chain` (`None`: the default chain) must first try to write the
    /// acknowledgements found at open into the log.
    pub(super) fn ack_pending(&self, chain: Option<&TenantId>) -> bool {
        match &*self.acks.lock().unwrap_or_else(PoisonError::into_inner) {
            Acks::None => false,
            Acks::All => true,
            Acks::Held(held) => chain.is_some_and(|t| held.contains_key(t)),
        }
    }

    /// Refuse a write to `chain` while an acknowledgement for it is not in the log.
    ///
    /// # Errors
    ///
    /// Why the chain could not take it; [`AuditError::Storage`] when it was not tried yet.
    pub(super) fn refuse_if_ack_pending(&self, chain: Option<&TenantId>) -> Result<(), AuditError> {
        let why = match &*self.acks.lock().unwrap_or_else(PoisonError::into_inner) {
            Acks::None => return Ok(()),
            Acks::All => None,
            Acks::Held(held) => match chain.and_then(|t| held.get(t)) {
                None => return Ok(()),
                Some(why) => Some(held_error(why)),
            },
        };
        Err(why.unwrap_or_else(|| {
            AuditError::Storage(
                "the acknowledgement of a single-writer latch is not written into the audit \
                 log yet; it is written by the next append"
                    .into(),
            )
        }))
    }

    /// Where the latch closed, if it did.
    pub(super) fn latched(&self) -> Option<SingleWriterLatch> {
        self.state().latched
    }

    /// Refuse at once when latched; nothing to do otherwise.
    ///
    /// # Errors
    ///
    /// [`AuditError::SingleWriterLatched`] once the latch has closed.
    pub(super) fn refuse_if_latched(&self) -> Result<(), AuditError> {
        match self.latched() {
            Some(l) => Err(l.error()),
            None => Ok(()),
        }
    }

    /// The head found in a write transaction, `(seq, entry_hash)`: `Ok` when it is the one
    /// this store wrote last (or the end of an unsettled batch of its own that chained onto
    /// it, which becomes the head this store wrote last). Otherwise the latch closes. Always
    /// `Ok` while the latch is off.
    ///
    /// # Errors
    ///
    /// [`AuditError::SingleWriterLatched`] when the latch is closed, now or before.
    pub(super) fn check(&self, found: (u64, &str)) -> Result<(), AuditError> {
        let mut s = self.state();
        if let Some(l) = s.latched {
            return Err(l.error());
        }
        let Some(head) = s.head.clone() else {
            return Ok(());
        };
        if head.0 == found.0 && head.1 == found.1 {
            return Ok(());
        }
        let ours = s
            .unsettled
            .iter()
            .any(|u| u.from == head && u.to.0 == found.0 && u.to.1 == found.1);
        if ours {
            // A batch whose commit had an unknown outcome committed after all.
            s.head = Some((found.0, found.1.to_string()));
            s.unsettled.clear();
            return Ok(());
        }
        self.close(s, None, head, found)
    }

    /// [`check`](Self::check) for the chain of `tenant` (not the default): the head found in
    /// a write transaction is the one this store wrote last on that chain, or the chain's
    /// genesis at seq 0 when this store never saw a row of it.
    ///
    /// # Errors
    ///
    /// [`AuditError::SingleWriterLatched`] when the latch is closed, now or before.
    pub(super) fn check_chain(
        &self,
        tenant: &TenantId,
        found: (u64, &str),
    ) -> Result<(), AuditError> {
        let mut s = self.state();
        if let Some(l) = s.latched {
            return Err(l.error());
        }
        if s.head.is_none() {
            return Ok(());
        }
        let head = s
            .tenants
            .get(tenant)
            .cloned()
            .unwrap_or_else(|| (0, crate::chain::genesis_v2(tenant.as_str())));
        if head.0 == found.0 && head.1 == found.1 {
            return Ok(());
        }
        let ours = s
            .tenant_unsettled
            .iter()
            .any(|(t, u)| t == tenant && u.from == head && u.to.0 == found.0 && u.to.1 == found.1);
        if ours {
            s.tenants
                .insert(tenant.clone(), (found.0, found.1.to_string()));
            s.tenant_unsettled.retain(|(t, _)| t != tenant);
            return Ok(());
        }
        self.close(s, Some(tenant.clone()), head, found)
    }

    /// Close the latch: `head` was expected on `chain` (`None`: the default chain), `found`
    /// is what the store holds.
    fn close(
        &self,
        mut s: MutexGuard<'_, State>,
        chain: Option<TenantId>,
        head: Link,
        found: (u64, &str),
    ) -> Result<(), AuditError> {
        let latch = SingleWriterLatch {
            expected: head.0,
            found: found.0,
        };
        s.latched = Some(latch);
        let file = s.file.clone();
        drop(s);
        if let Some(file) = file {
            let marker = SingleWriterMarker {
                expected_seq: head.0,
                expected_hash: head.1,
                found_seq: found.0,
                found_hash: found.1.to_string(),
                at: super::fmt_time(time::OffsetDateTime::now_utc()).unwrap_or_default(),
                chain: chain.as_ref().map(|t| t.as_str().to_string()),
            };
            match latch_marker::persist(file.clone(), marker.clone(), &self.marker_state) {
                Some(t) => *self.marker.lock().unwrap_or_else(PoisonError::into_inner) = Some(t),
                None => {
                    *self
                        .marker_left
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some((file, marker));
                }
            }
        }
        tracing::error!(
            expected = latch.expected,
            found = latch.found,
            chain = chain.as_ref().map_or("default", |t| t.as_str()),
            "attenuo-audit: the audit log's head is not the one this server wrote last: \
             another process wrote to the audit database. This server appends nothing more, \
             so every decision that needs an audit record is denied, also after a restart. \
             Stop every server and tool that uses this database file, find the other writer, \
             copy the file and verify the copy; then acknowledge the latch with `attenuo audit \
             single-writer` while every server is stopped"
        );
        Err(latch.error())
    }

    /// This store committed a write whose last entry is `to`: the head it wrote last. The
    /// unsettled batches can no longer appear (their seqs are taken).
    pub(super) fn committed(&self, to: Link) {
        let mut s = self.state();
        if s.head.is_some() && s.latched.is_none() {
            s.head = Some(to);
            s.unsettled.clear();
        }
    }

    /// The commit of a batch from `from` (the head it chained onto) to `to` (its last entry)
    /// had an unknown outcome: it may be in the log.
    pub(super) fn unsettled(&self, from: Link, to: Link) {
        let mut s = self.state();
        if s.head.is_some() && s.latched.is_none() {
            s.unsettled.push(Unsettled { from, to });
        }
    }

    /// [`committed`](Self::committed) for the chain of `tenant`.
    pub(super) fn committed_chain(&self, tenant: &TenantId, to: Link) {
        let mut s = self.state();
        if s.head.is_some() && s.latched.is_none() {
            s.tenants.insert(tenant.clone(), to);
            s.tenant_unsettled.retain(|(t, _)| t != tenant);
        }
    }

    /// [`unsettled`](Self::unsettled) for the chain of `tenant`.
    pub(super) fn unsettled_chain(&self, tenant: &TenantId, from: Link, to: Link) {
        let mut s = self.state();
        if s.head.is_some() && s.latched.is_none() {
            s.tenant_unsettled
                .push((tenant.clone(), Unsettled { from, to }));
        }
    }

    /// Tests: a write through the store's own connection left `head`, and no other
    /// connection committed meanwhile: it is the store's own. Nothing changes when the head
    /// did not move.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn adopt(&self, head: Link) {
        let mut s = self.state();
        if s.latched.is_none() && s.head.as_ref().is_some_and(|h| *h != head) {
            s.head = Some(head);
            s.unsettled.clear();
        }
    }

    /// Whether the latch is on and still open.
    pub(super) fn watching(&self) -> bool {
        let s = self.state();
        s.head.is_some() && s.latched.is_none()
    }
}

impl super::log::Inner {
    /// An append batch's check, in its transaction before the `COMMIT`: the head it chained
    /// onto (its first entry's seq minus one and `prev_hash`, read in this transaction) is the
    /// one this store wrote last. A batch that took no record writes nothing and is not
    /// checked.
    ///
    /// # Errors
    ///
    /// [`AuditError::SingleWriterLatched`] when the latch is closed, now or before.
    pub(super) fn check_single_writer(
        &self,
        appended: &crate::chain_engine::Appended,
    ) -> Result<(), AuditError> {
        match appended.entries.first() {
            Some(first) => self.single.check((first.seq - 1, &first.prev_hash)),
            None => Ok(()),
        }
    }

    /// The check of a signer pass or a prune, in its own transaction under the connection's
    /// lock: the head read now is the one this store wrote last.
    ///
    /// # Errors
    ///
    /// [`AuditError::SingleWriterLatched`] when the latch is closed, now or before; a store
    /// fault reading the head.
    pub(super) fn check_single_writer_head(
        &self,
        conn: &rusqlite::Connection,
    ) -> Result<(), AuditError> {
        self.single.refuse_if_latched()?;
        if !self.single.watching() {
            return Ok(());
        }
        // Nothing is signed or pruned over an acknowledged foreign range before the record
        // of the acknowledgement is in the log.
        self.single.refuse_if_ack_pending(None)?;
        let (seq, hash) = super::log::head_link(conn)?;
        self.single.check((seq, &hash))
    }

    /// Write the acknowledgements found at open into the log: one record each, appended past
    /// the run-limit bound (the foreign range may be longer than it), and the row removed, in
    /// one transaction under the write gate. A tenant's chain that cannot take its records is
    /// left out and stays pending, its acknowledgements kept in the row; the other chains go
    /// on. The caller holds the connection's lock.
    ///
    /// # Errors
    ///
    /// A store fault; the latch, when another process wrote since the store opened. The row
    /// then stays and the next append tries again.
    pub(super) fn record_acknowledgements(
        &self,
        conn: &mut rusqlite::Connection,
    ) -> Result<(), AuditError> {
        use crate::chain_engine;
        self.single.refuse_if_latched()?;
        let gate = self.gate.hold();
        let mut tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let acks = latch_marker::read_acknowledgements(&tx)?;
        if acks.is_empty() {
            // An earlier try committed though its `COMMIT` failed.
            drop(tx);
            drop(gate);
            self.single.set_acks(Acks::None);
            return Ok(());
        }
        // One record per acknowledgement, in the chain it names: the default chain's first,
        // then each tenant's (ADR-0039 section 6), all in this transaction.
        let mut groups: Vec<(crate::ChainRef, Vec<attenuo_core::SingleWriterInfo>)> = Vec::new();
        for info in acks {
            let chain = chain_of(&info)?;
            match groups.iter_mut().find(|(c, _)| *c == chain) {
                Some((_, infos)) => infos.push(info),
                None => groups.push((chain, vec![info])),
            }
        }
        groups.sort_by_key(|(c, _)| c.tenant().is_some());
        let mut done = Vec::with_capacity(groups.len());
        let mut held = BTreeMap::new();
        let mut kept = Vec::new();
        for (chain, infos) in groups {
            // One tenant's chain that cannot take its records (an import that does not agree
            // with its marker, a row that does not read) stops no other chain: what it wrote
            // is undone, its acknowledgements stay in the row, and it alone takes nothing.
            let sp = tx.savepoint()?;
            let failed = match (self.acknowledge_in(&sp, &chain, &infos), chain.tenant()) {
                (Ok(appended), _) => {
                    sp.commit()?;
                    done.push((chain, appended));
                    continue;
                }
                (Err(e), Some(tenant)) if !chain_engine::is_latched(&e) => (tenant.clone(), e),
                (Err(e), _) => return Err(e),
            };
            // Rolled back here, not by the drop, which hides a failure: SQLite ends the whole
            // transaction on some faults (a full disk), and then nothing may be committed.
            let mut sp = sp;
            sp.rollback()?;
            drop(sp);
            let (tenant, e) = failed;
            tracing::error!(
                tenant = %tenant,
                error = %e,
                "attenuo-audit: the acknowledgement of a single-writer latch cannot be written \
                 into this tenant's audit chain: the chain takes no record until it can; the \
                 other chains go on"
            );
            held.insert(tenant, held_error(&e));
            kept.extend(infos);
        }
        if done.is_empty() {
            drop(tx);
            drop(gate);
            self.single.set_acks(Acks::Held(held));
            return Ok(());
        }
        if kept.is_empty() {
            latch_marker::remove_acknowledgements(&tx)?;
        } else {
            latch_marker::keep_acknowledgements(&tx, &kept)?;
        }
        if let Err(e) = tx.commit() {
            drop(gate);
            for (chain, appended) in &done {
                if let Some((from, to)) = super::log::batch_links(appended) {
                    match chain.tenant() {
                        None => self.single.unsettled(from, to),
                        Some(t) => self.single.unsettled_chain(t, from, to),
                    }
                }
            }
            return Err(e.into());
        }
        drop(gate);
        self.single.set_acks(if held.is_empty() {
            Acks::None
        } else {
            Acks::Held(held)
        });
        let mut records = 0;
        for (chain, appended) in &done {
            records += appended.entries.len();
            if !appended.entries.is_empty() {
                self.after_commit(conn, chain, appended);
            }
        }
        tracing::warn!(
            records,
            "attenuo-audit: an operator's acknowledgement of a single-writer latch is written \
             into the audit log; the log goes on from the acknowledged head, and its next \
             checkpoint signs the other writer's rows with this server's key"
        );
        Ok(())
    }
}

/// The chain an acknowledgement names.
fn chain_of(info: &attenuo_core::SingleWriterInfo) -> Result<crate::ChainRef, AuditError> {
    Ok(match &info.chain {
        None => crate::ChainRef::default_chain(),
        Some(t) => crate::ChainRef::of(&TenantId::parse(t).map_err(|e| {
            AuditError::Storage(format!(
                "an acknowledgement names the chain `{t}`, which is not a tenant's name ({e}); \
                 the file was changed outside attenuo"
            ))
        })?),
    })
}

impl super::log::Inner {
    /// Get the keys ready that the records of the acknowledgements found at open are sealed
    /// with, for the append of `record` to `chain` that writes them first. Nothing to do when
    /// none waits, or for a record that goes before them ([`Self::precedes_acknowledgements`]).
    /// No lock is held when the keys are asked for. The append keeps what comes back until it
    /// returns.
    ///
    /// A tenant's chain whose keys cannot be had keeps its acknowledgement and takes no record,
    /// and the others go on; when it is the default chain, every chain waits
    /// ([`Self::acknowledge_in`]).
    ///
    /// # Errors
    ///
    /// A store fault reading the acknowledgements.
    pub(super) fn ready_acknowledgements(
        &self,
        chain: &crate::ChainRef,
        record: &attenuo_core::DecisionRecord,
    ) -> Result<Option<AckKeysHold<'_>>, AuditError> {
        if !self.sealing.is_set()
            || !self.single.ack_pending(chain.tenant())
            || self.precedes_acknowledgements(chain, record)
        {
            return Ok(None);
        }
        let acks = latch_marker::read_acknowledgements(&*self.conn.lock()?)?;
        let mut ready = BTreeMap::new();
        for info in &acks {
            let chain = chain_of(info)?;
            if self.sealing.sealer(&chain).is_some() && !ready.contains_key(&chain) {
                let keys = self.sealing.ready(&chain);
                ready.insert(chain, keys);
            }
        }
        let mut keys = self.single.ack_keys();
        keys.appends += 1;
        keys.ready = ready;
        Ok(Some(AckKeysHold(&self.single)))
    }

    /// The keys [`Self::ready_acknowledgements`] got for `chain`.
    fn ready_for_acknowledgement(&self, chain: &crate::ChainRef) -> Result<Ready, AuditError> {
        match self.single.ack_keys().ready.get(chain) {
            Some(Ok(ready)) => Ok(ready.clone()),
            Some(Err(e)) => Err(crate::chain_engine::copy_error(e)),
            None if self.sealing.sealer(chain).is_none() => Ok(Ready::default()),
            None => Err(AuditError::Sealing {
                kind: SealingFault::Unavailable,
                detail: "the keys of the chain's acknowledgement are not ready; the next append \
                         asks for them"
                    .into(),
            }),
        }
    }

    /// Whether `record` is taken by `chain` while an acknowledgement waits there: in a chain
    /// whose records are sealed the record of a key, which the acknowledgement needs, and an
    /// imported chain's first own record, which has to be in before any key's.
    pub(super) fn precedes_acknowledgements(
        &self,
        chain: &crate::ChainRef,
        record: &attenuo_core::DecisionRecord,
    ) -> bool {
        (is_key_record(record) || is_import_record(record)) && self.sealing.sealer(chain).is_some()
    }

    /// Append the records of the acknowledgements `infos` to `chain` in `conn`, an open
    /// transaction, and check the head they chained onto.
    ///
    /// # Errors
    ///
    /// The chain cannot take them, or a store fault; the latch.
    fn acknowledge_in(
        &self,
        conn: &rusqlite::Connection,
        chain: &crate::ChainRef,
        infos: &[attenuo_core::SingleWriterInfo],
    ) -> Result<crate::chain_engine::Appended, AuditError> {
        use crate::chain_engine;
        let keys = self.ready_for_acknowledgement(chain)?;
        let mut chain_tx = super::tenant_chain::AnyTx::new(conn, chain);
        let every = self.checkpointing.as_ref().map(|c| c.every);
        let mut records = Vec::with_capacity(infos.len() + 1);
        // An imported chain's own section starts with its `tenant.import` record: put it
        // first, or the store would refuse the acknowledgement.
        if chain_engine::awaits_import_record(&mut chain_tx)? {
            let by = chain_engine::ChainTx::imported_by(&mut chain_tx)?;
            let now = time::OffsetDateTime::now_utc();
            records.push(keys.item(crate::tenant_import::first_own_record(by.as_ref(), now)?)?);
        }
        for info in infos {
            let record = chain
                .stamp(latch_marker::acknowledgement_record(info))
                .map_err(AuditError::Storage)?;
            records.push(keys.item(record)?);
        }
        let appended = chain_engine::append_in(
            &mut chain_tx,
            records,
            every,
            chain_engine::Bound::Unbounded,
        )
        .map_err(|(e, _)| e)?;
        match (chain.tenant(), appended.entries.first()) {
            (None, _) => self.check_single_writer(&appended)?,
            (Some(t), Some(first)) => self
                .single
                .check_chain(t, (first.seq - 1, &first.prev_hash))?,
            (Some(_), None) => {}
        }
        Ok(appended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(seq: u64, h: &str) -> Link {
        (seq, h.to_string())
    }

    #[test]
    fn off_until_enabled_and_sticky_once_latched() {
        let w = SingleWriter::default();
        assert!(w.check((9, "x")).is_ok(), "off: nothing is checked");
        w.enable(link(3, "c"), None);
        assert!(w.check((3, "c")).is_ok());
        let e = w.check((4, "d")).unwrap_err();
        assert!(matches!(
            e,
            AuditError::SingleWriterLatched {
                expected: 3,
                found: 4
            }
        ));
        // Sticky: the remembered head again, a commit, an enable: still latched.
        w.committed(link(4, "d"));
        w.enable(link(4, "d"), None);
        assert!(w.check((3, "c")).is_err());
        assert!(w.refuse_if_latched().is_err());
        assert_eq!(
            w.latched(),
            Some(SingleWriterLatch {
                expected: 3,
                found: 4
            })
        );
    }

    #[test]
    fn an_unsettled_batch_of_its_own_is_adopted_and_a_foreign_one_is_not() {
        let w = SingleWriter::default();
        w.enable(link(3, "c"), None);
        w.unsettled(link(3, "c"), link(5, "e"));
        // Same seq, another hash: not the batch.
        assert!(w.check((5, "x")).is_err());
        let w = SingleWriter::default();
        w.enable(link(3, "c"), None);
        w.unsettled(link(3, "c"), link(5, "e"));
        assert!(w.check((5, "e")).is_ok());
        assert!(w.check((5, "e")).is_ok(), "the batch is the head now");
        assert!(w.check((3, "c")).is_err(), "and the old head is not");
    }

    #[test]
    fn a_commit_forgets_the_unsettled_batches() {
        let w = SingleWriter::default();
        w.enable(link(3, "c"), None);
        w.unsettled(link(3, "c"), link(4, "d"));
        w.committed(link(4, "z"));
        assert!(w.check((4, "z")).is_ok());
        assert!(w.check((4, "d")).is_err());
    }
}
