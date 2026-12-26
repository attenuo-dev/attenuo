//! Tests: the chain engine over a store in memory, to check the engine's rules apart from
//! SQL, and the SQLite store's implementation of the transaction traits against it.
//!
//! A transaction is a copy of the whole store: what it writes replaces the store at commit,
//! and is dropped at rollback. The store has no leases and no `[[audit.export]]` sinks, so no
//! run is live and no sink holds a prune back. Its signer runs inline: a pass
//! ([`MemoryChain::sign_pass`]) runs right after each commit that owes a checkpoint and when an
//! append waits at the bound, as the SQLite store's passes do in its inline test mode.

use std::collections::BTreeMap;

use attenuo_core::DecisionRecord;
use serde_json::Value;

use super::{
    append_batch, append_in, owed_in, prune_commit, prune_prepare, prune_sign, sign_target,
    store_signed, Bound, ChainTx, CheckpointTx, Item, PruneStart, PruneTx, SealedRun,
};
use crate::chain::ChainRef;
use crate::checkpoint::{Anchor, Checkpoint};
use crate::error::AuditError;
use crate::log::{AuditEntry, GENESIS_HASH};
use crate::prune::{AnchorState, PruneExpect, PruneLimits, PruneOutcome, StoredAnchor};

/// The rows of a chain kept in memory: what the SQLite store keeps in `audit`, `checkpoints`
/// and `audit_anchors`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MemoryChain {
    /// Each entry with its `record_json`, by seq.
    pub(crate) entries: BTreeMap<u64, (AuditEntry, String)>,
    /// By seq.
    pub(crate) checkpoints: BTreeMap<u64, Checkpoint>,
    /// By `through_seq`.
    pub(crate) anchors: BTreeMap<u64, StoredAnchor>,
    /// The head the signer last saw ([`owed_in`]); not a row.
    pub(crate) observed: Option<u64>,
    /// The store's `min_reader_version`; `None` reads as 1, as a store migrated to schema 18
    /// writes it.
    pub(crate) min_reader_version: Option<u32>,
    /// The chain's form, for the tests of [`crate::opening`]; `None` for the default chain.
    pub(crate) form: Option<ChainRef>,
}

fn duplicate(what: &str, key: u64) -> AuditError {
    AuditError::Storage(format!("{what} {key} is stored already"))
}

impl ChainTx for MemoryChain {
    fn head_link(&mut self) -> Result<(u64, String), AuditError> {
        if let Some((seq, (e, _))) = self.entries.last_key_value() {
            return Ok((*seq, e.entry_hash.clone()));
        }
        let anchor = self
            .anchors
            .values()
            .max_by_key(|a| a.anchor.prune_seq)
            .map(|a| (a.anchor.prune_seq, a.anchor.prune_entry_hash.clone()));
        let checkpoint = self
            .checkpoints
            .last_key_value()
            .map(|(s, c)| (*s, c.head_hash.clone()));
        let link = match (anchor, checkpoint) {
            (Some(a), Some(c)) => Some(if c.0 > a.0 { c } else { a }),
            (a, _) => a,
        };
        Ok(link.unwrap_or((0, GENESIS_HASH.to_string())))
    }

    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        Ok(self.checkpoints.last_key_value().map_or(0, |(s, _)| *s))
    }

    fn first_signed_seq(&mut self) -> Result<u64, AuditError> {
        let own = self.form.as_ref().map(ChainRef::meta);
        Ok(own
            .filter(|m| m.is_imported())
            .map_or(0, |m| m.v2_from_seq()))
    }

    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError> {
        if self.entries.contains_key(&entry.seq)
            || self
                .entries
                .values()
                .any(|(e, _)| e.entry_hash == entry.entry_hash)
        {
            return Err(duplicate("entry", entry.seq));
        }
        self.entries
            .insert(entry.seq, (entry.clone(), record_json.to_string()));
        Ok(())
    }

    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        Ok(self.checkpoints.get(&seq).cloned())
    }

    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        if self.checkpoints.contains_key(&cp.seq) {
            return Ok(false);
        }
        self.checkpoints.insert(cp.seq, cp.clone());
        Ok(true)
    }

    fn min_reader_version(&mut self) -> Result<u32, AuditError> {
        Ok(self.min_reader_version.unwrap_or(1))
    }
}

impl CheckpointTx for MemoryChain {
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        Ok(self.entries.get(&seq).map(|(e, _)| e.clone()))
    }

    fn newest_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self.anchors.last_key_value().map(|(_, a)| a.clone()))
    }

    fn first_sealed_row(&mut self, after: u64, through: u64) -> Result<Option<u64>, AuditError> {
        Ok(self
            .entries
            .range(after + 1..=through)
            .find(|(_, (e, _))| e.is_sealed())
            .map(|(seq, _)| *seq))
    }
}

impl PruneTx for MemoryChain {
    /// The memory store keeps no imported chain.
    fn refuse_imported_unverified(&mut self) -> Result<(), AuditError> {
        Ok(())
    }

    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self.anchors.get(&through).cloned())
    }

    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        Ok(self
            .anchors
            .values()
            .find(|a| a.state == AnchorState::Deleting)
            .cloned())
    }

    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError> {
        self.entries
            .get(&seq)
            .map(|(e, _)| {
                let at = e
                    .record
                    .at
                    .format(&time::format_description::well_known::Rfc3339)?;
                Ok((e.entry_hash.clone(), at))
            })
            .transpose()
    }

    fn live_run_seq(&mut self) -> Result<Option<u64>, AuditError> {
        Ok(None)
    }

    fn export_prune_bound(&mut self, _head: u64) -> Result<Option<(u64, String)>, AuditError> {
        Ok(None)
    }

    fn record_prune_drops(
        &mut self,
        _through: u64,
        _through_hash: &str,
        _now: time::OffsetDateTime,
    ) -> Result<(), AuditError> {
        Ok(())
    }

    fn insert_anchor(&mut self, anchor: &Anchor, state: AnchorState) -> Result<(), AuditError> {
        if self.anchors.contains_key(&anchor.through_seq) {
            return Err(duplicate("anchor", anchor.through_seq));
        }
        self.anchors.insert(
            anchor.through_seq,
            StoredAnchor {
                anchor: anchor.clone(),
                state,
                shipped_at: None,
            },
        );
        Ok(())
    }
}

impl MemoryChain {
    /// What the SQLite writer does with a batch: [`append_batch`] over one copy of the store
    /// per transaction, with automatic checkpoints every `every` entries (0: none) signed by
    /// `signer` in a pass after each commit that owes one, and in a pass when the batch waits
    /// at the bound.
    pub(crate) fn append(
        &mut self,
        records: Vec<DecisionRecord>,
        slack: &[bool],
        every: u64,
        signer: &attenuo_token::DetachedSigner,
    ) -> Vec<Result<AuditEntry, AuditError>> {
        if self.observed.is_none() {
            self.observed = self.head_link().ok().map(|(seq, _)| seq);
        }
        let chain = std::cell::RefCell::new(self);
        append_batch(
            records.into_iter().map(Item::from).collect(),
            slack,
            |records, slack| {
                let mut chain = chain.borrow_mut();
                let mut tx = chain.clone();
                let appended = append_in(
                    &mut tx,
                    records,
                    (every > 0).then_some(every),
                    Bound::of(slack),
                )?;
                **chain = tx;
                if appended.owes {
                    let _ = chain.sign_pass(every, signer, None);
                }
                Ok((appended.entries, appended.rest))
            },
            // One thread, one copy of the store: a pass that answers has signed what the
            // bound needs, so a record waits at most once and the retry loop ends.
            || chain.borrow_mut().sign_pass(every, signer, None),
        )
    }

    /// One pass of the signer, as the SQLite store's: what is owed read in one copy, signed,
    /// then stored in another copy (kept only when every signature stored), with `signer`'s
    /// key as the one in force. `head_request` asks for a checkpoint of the head at that time.
    pub(crate) fn sign_pass(
        &mut self,
        every: u64,
        signer: &attenuo_token::DetachedSigner,
        head_request: Option<time::OffsetDateTime>,
    ) -> Result<(), AuditError> {
        let observed = self.observed;
        let (head, targets) = owed_in(
            &mut self.clone(),
            every,
            observed,
            head_request,
            SealedRun::Refuse,
        )?;
        let mut signed = Vec::new();
        let mut failed = None;
        for t in &targets {
            match sign_target(signer, t, None) {
                Ok(cp) => signed.push(cp),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        let mut tx = self.clone();
        let stored = signed
            .iter()
            .try_for_each(|cp| store_signed(&mut tx, cp, &signer.kid()).map(|_| ()));
        self.observed = Some(head);
        stored?;
        if !signed.is_empty() {
            let observed = self.observed;
            *self = tx;
            self.observed = observed;
        }
        failed.map_or(Ok(()), Err)
    }

    /// A prune as the SQLite store makes it: prepared in one copy, signed, committed in
    /// another copy (kept when it wrote), then the signer's pass for the "after" checkpoint.
    pub(crate) fn prune(
        &mut self,
        every: u64,
        signer: &attenuo_token::DetachedSigner,
        through: u64,
        archive_sha256: Option<String>,
        limits: &PruneLimits,
        record: impl FnOnce(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        let expect = PruneExpect::default();
        let prepared = match prune_prepare(
            &mut self.clone(),
            &ChainRef::default_chain(),
            SealedRun::Refuse,
            through,
            archive_sha256,
            &expect,
            limits,
        )? {
            PruneStart::Already(outcome) => return Ok(*outcome),
            PruneStart::Checked(p) => p.prepared(|arguments| Ok(record(arguments).into()))?,
        };
        let signed = prune_sign(&prepared, signer, limits.now)?;
        let mut tx = self.clone();
        let pruned = prune_commit(
            &mut tx,
            &ChainRef::default_chain(),
            &prepared,
            &signed,
            &expect,
            limits,
            &signer.kid(),
        )?;
        if !pruned.wrote() {
            return Ok(pruned.outcome);
        }
        *self = tx;
        let _ = self.sign_pass(every, signer, None);
        let mut outcome = pruned.outcome;
        outcome.checkpoint_after = self.checkpoints.get(&prepared.entry.seq).cloned();
        Ok(outcome)
    }

    /// The batched deletes of the prune that is deleting, all at once: the entries at or
    /// below its boundary, the checkpoints below it, and the anchor set done.
    pub(crate) fn finish_prune(&mut self) {
        let Some(through) = self
            .anchors
            .values()
            .find(|a| a.state == AnchorState::Deleting)
            .map(|a| a.anchor.through_seq)
        else {
            return;
        };
        self.entries.retain(|seq, _| *seq > through);
        self.checkpoints.retain(|seq, _| *seq >= through);
        if let Some(a) = self.anchors.get_mut(&through) {
            a.state = AnchorState::Done;
        }
    }
}

#[cfg(test)]
mod format_gate_tests {
    use attenuo_core::{
        AccessInfo, Decision, DecisionRecord, RecordKind, TenancyInfo, TenancyStep,
    };
    use time::OffsetDateTime;

    use super::*;
    use crate::chain_engine::{append_in, Bound, Item};

    pub(super) fn plain(i: u128) -> DecisionRecord {
        let chain = attenuo_core::DelegationChain {
            originating_user: attenuo_core::OriginatingUser {
                subject: "urn:attenuo:admin".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: OffsetDateTime::UNIX_EPOCH,
                attributes: Default::default(),
            },
            hops: Vec::new(),
        };
        let call = attenuo_core::ToolCall::new("attenuo", "admin.audit", serde_json::json!({}));
        let mut r = DecisionRecord::new(
            OffsetDateTime::UNIX_EPOCH,
            Decision::Allow,
            "admin_action",
            &chain,
            &call,
            Vec::new(),
        )
        .with_kind(RecordKind::Admin);
        r.id = uuid::Uuid::from_u128(i);
        r
    }

    pub(super) fn with_tenancy(i: u128) -> DecisionRecord {
        let mut r = plain(i);
        r.tenancy = Some(TenancyInfo {
            step: TenancyStep::PlatformStart,
            platform_genesis: "a".repeat(64),
            platform_kid: "k".into(),
            default_head_seq: Some(0),
            default_head_hash: Some(GENESIS_HASH.into()),
            platform_first_hash: None,
            marker: "b".repeat(64),
        });
        r
    }

    fn with_access(i: u128) -> DecisionRecord {
        let mut r = plain(i);
        r.access = Some(AccessInfo {
            tenant: "acme".into(),
            reason: "ticket".into(),
            expires_at: OffsetDateTime::UNIX_EPOCH,
            tenant_record_id: uuid::Uuid::from_u128(1),
            platform_record_id: uuid::Uuid::from_u128(2),
        });
        r
    }

    /// Rule 5 of the tenancy design: a record with a member of format 2 is never appended to
    /// a store whose `min_reader_version` is 1. The whole batch is refused, with the records
    /// back in order and nothing written, whichever member it carries and wherever in the
    /// batch it is; at `min_reader_version` 2 the same batch is appended.
    #[test]
    fn a_v2_member_is_refused_below_reader_version_2() {
        for v2 in [with_tenancy(10), with_access(10)] {
            let batch = [plain(1), v2.clone(), plain(2)].map(Item::from).to_vec();
            let mut chain = MemoryChain::default();
            let (err, back) = match append_in(&mut chain, batch.clone(), None, Bound::Ordinary) {
                Err(failure) => failure,
                Ok(_) => panic!("a format 2 record was appended below reader version 2"),
            };
            assert!(
                matches!(
                    err,
                    AuditError::FormatGate {
                        needed: 2,
                        min_reader_version: 1
                    }
                ),
                "{err:?}"
            );
            assert_eq!(back, batch);
            assert!(chain.entries.is_empty());

            chain.min_reader_version = Some(2);
            let appended = append_in(&mut chain, batch.clone(), None, Bound::Ordinary).unwrap();
            assert_eq!(appended.entries.len(), 3);
            assert_eq!(appended.entries[1].record, v2);
        }
    }

    /// A batch of records of the first format never reads the store's gate: a store that
    /// cannot answer it still takes them.
    #[test]
    fn records_of_the_first_format_never_read_the_gate() {
        struct NoGate(MemoryChain);
        impl ChainTx for NoGate {
            fn head_link(&mut self) -> Result<(u64, String), AuditError> {
                self.0.head_link()
            }
            fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
                self.0.newest_checkpoint_seq()
            }
            fn insert_entry(&mut self, e: &AuditEntry, json: &str) -> Result<(), AuditError> {
                self.0.insert_entry(e, json)
            }
            fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
                self.0.checkpoint_at(seq)
            }
            fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
                self.0.insert_checkpoint_if_absent(cp)
            }
            fn min_reader_version(&mut self) -> Result<u32, AuditError> {
                panic!("the gate was read for records of the first format")
            }
        }
        let mut tx = NoGate(MemoryChain::default());
        let appended = append_in(
            &mut tx,
            [plain(1), plain(2)].map(Item::from).to_vec(),
            Some(10),
            Bound::Ordinary,
        )
        .unwrap();
        assert_eq!(appended.head, 2);
    }
}

/// The records [`held_to_no_bound`](super::held_to_no_bound).
#[cfg(test)]
mod held_to_no_bound_tests {
    use attenuo_core::{Decision, DecisionRecord, RecordKind, TenancyInfo, TenancyStep};
    use time::OffsetDateTime;

    use super::format_gate_tests::{plain, with_tenancy};
    use super::*;

    /// A record as a tenant's chain, or the default one (`None`), stamps it.
    fn on(tenant: Option<&str>, mut r: DecisionRecord) -> DecisionRecord {
        r.tenant = tenant.map(str::to_owned);
        r
    }

    /// The record of `step` as the server writes it, on the chain it goes to.
    fn turned_on(i: u128, step: TenancyStep) -> DecisionRecord {
        let marker = crate::TenancyMarker::new("ops", OffsetDateTime::UNIX_EPOCH).unwrap();
        let info = TenancyInfo {
            step,
            ..with_tenancy(0).tenancy.unwrap()
        };
        let id = uuid::Uuid::from_u128(i);
        let r = crate::enable::enable_record(&marker, id, info, OffsetDateTime::UNIX_EPOCH);
        on(
            (step == TenancyStep::PlatformStart).then_some("platform"),
            r,
        )
    }

    /// The record of a retire on the chain of acme.
    fn retired(i: u128) -> DecisionRecord {
        let mut r = plain(i);
        r.tool = crate::TOOL_TENANT_RETIRED.into();
        on(Some("acme"), r)
    }

    /// A chain with `n` entries and no checkpoint, in a store that takes every format.
    fn unsigned(n: u128) -> MemoryChain {
        let mut chain = MemoryChain {
            min_reader_version: Some(2),
            ..MemoryChain::default()
        };
        let fill = (1..=n).map(|i| Item::from(plain(1000 + i))).collect();
        assert!(append_in(&mut chain, fill, None, Bound::Ordinary).is_ok());
        chain
    }

    /// Each append of `records` with a signer that never answers, a checkpoint owed every 4
    /// entries: whether each was written.
    fn written(chain: &mut MemoryChain, records: &[DecisionRecord], slack: bool) -> Vec<bool> {
        let n = records.len();
        append_batch(
            records.iter().cloned().map(Item::from).collect(),
            &vec![slack; n],
            |records, slack| {
                let done = append_in(chain, records, Some(4), Bound::of(slack))?;
                Ok((done.entries, done.rest))
            },
            || Err(AuditError::Storage("no signature".into())),
        )
        .into_iter()
        .map(|r| match r {
            Ok(_) => true,
            Err(AuditError::Storage(e)) if e == "no signature" => false,
            Err(e) => panic!("{e}"),
        })
        .collect()
    }

    /// The record of the retire of a tenant whose chain nothing signed, on the chain of acme.
    fn retired_unsigned(i: u128) -> DecisionRecord {
        let mut r = retired(i);
        r.reason = crate::TENANT_RETIRED_UNSIGNED.into();
        r
    }

    /// The `deny` that follows the record of a retire that was not made, on the chain of acme.
    fn not_retired(i: u128) -> DecisionRecord {
        let mut r = retired(i);
        r.decision = Decision::Deny;
        r.reason = crate::TENANT_NOT_RETIRED.into();
        r
    }

    /// The record of a retired name served again on the chain of acme.
    fn reused(i: u128) -> DecisionRecord {
        let mut r = retired(i);
        r.tool = crate::TOOL_TENANT_NAME_REUSED.into();
        r
    }

    /// The record that a setting of the config file drops a key of the chain of `tenant`.
    fn key_dropped(i: u128, tenant: Option<&str>) -> DecisionRecord {
        let mut r = plain(i);
        r.tool = crate::KEY_DROP_TOOL.into();
        r.originating_subject = crate::CONFIG_SUBJECT.into();
        on(tenant, r)
    }

    /// The default chain's record of turning tenancy on, a tenant chain's records of a retire,
    /// of one not made and of a reuse, and the record of a dropped key on either are written at the bound of unsigned entries and far past
    /// it, with the slack asked for or not; an ordinary record is refused there before them and
    /// after them.
    #[test]
    fn a_record_held_to_no_bound_is_written_whatever_the_tail() {
        let at = u128::from(crate::ordinary_tail_limit(4)) - 1;
        for tail in [at, at + 1, 100] {
            for record in [
                turned_on(1, TenancyStep::DefaultMark),
                retired(1),
                retired_unsigned(1),
                not_retired(1),
                reused(1),
                key_dropped(1, None),
                key_dropped(1, Some("acme")),
            ] {
                for slack in [false, true] {
                    let mut chain = unsigned(tail);
                    assert_eq!(written(&mut chain, &[plain(2)], false), [false], "{tail}");
                    let own = std::slice::from_ref(&record);
                    assert_eq!(written(&mut chain, own, slack), [true], "{tail}");
                    assert_eq!(written(&mut chain, &[plain(3)], false), [false], "{tail}");
                    assert_eq!(chain.entries.len() as u128, tail + 1);
                }
            }
        }
    }

    /// A record that differs from one held to no bound in one member the rule names is held to
    /// the ordinary bound: written one short of it, refused at it.
    #[test]
    fn a_record_that_only_looks_like_one_held_to_no_bound_is_held_to_it() {
        type Edit = fn(&mut DecisionRecord);
        let of_a_tenant: [(&str, Edit); 12] = [
            ("the other decision", |r| {
                r.decision = match r.decision {
                    Decision::Deny => Decision::Allow,
                    _ => Decision::Deny,
                };
            }),
            ("an operator of the tenant", |r| {
                r.originating_subject = "urn:attenuo:admin:t:acme:ops".into();
            }),
            ("a longer subject", |r| {
                r.originating_subject = "urn:attenuo:admin:oidc:acme:ops".into();
            }),
            ("no name", |r| {
                r.originating_subject = "urn:attenuo:admin:".into();
            }),
            ("an agent", |r| r.originating_subject = "alice".into()),
            ("a near operator", |r| {
                r.originating_subject = "urn:attenuo:administrator".into();
            }),
            ("reason", |r| r.reason = "other".into()),
            ("server", |r| r.server = "github".into()),
            ("kind", |r| r.kind = RecordKind::Decision),
            ("tool", |r| r.tool = "tenant.retire".into()),
            ("the platform chain", |r| r.tenant = Some("platform".into())),
            ("the default chain", |r| r.tenant = None),
        ];
        let of_a_step: [(&str, Edit); 11] = [
            ("the platform chain", |r| r.tenant = Some("platform".into())),
            ("deny", |r| r.decision = Decision::Deny),
            ("reason", |r| r.reason = "other".into()),
            ("server", |r| r.server = "github".into()),
            ("kind", |r| r.kind = RecordKind::Decision),
            ("tool", |r| r.tool = "tenancy.enabled".into()),
            ("subject", |r| {
                r.originating_subject = "urn:attenuo:admin".into();
            }),
            ("operator", |r| {
                r.originating_subject = "urn:attenuo:cli:An Operator".into();
            }),
            ("no member", |r| r.tenancy = None),
            ("another member", |r| r.session_id = Some("s".into())),
            ("chain", |r| r.tenant = Some("acme".into())),
        ];
        // A `deny` of a reuse stays ordinary with the reason of a retire not made, too.
        // So does a reuse with the reason of the retire of a chain nothing signed.
        let other_reuses: [(&str, Edit); 2] = [
            ("a denied reuse", |r| {
                r.decision = Decision::Deny;
                r.reason = crate::TENANT_NOT_RETIRED.into();
            }),
            ("a reuse of an unsigned chain", |r| {
                r.reason = crate::TENANT_RETIRED_UNSIGNED.into();
            }),
        ];
        // The same tool in a request of an operator, a keys reload, is an ordinary record.
        let of_a_key: [(&str, Edit); 7] = [
            ("the platform chain", |r| r.tenant = Some("platform".into())),
            ("deny", |r| r.decision = Decision::Deny),
            ("reason", |r| r.reason = "other".into()),
            ("server", |r| r.server = "github".into()),
            ("kind", |r| r.kind = RecordKind::Decision),
            ("tool", |r| r.tool = "admin.keys.reload_other".into()),
            ("an operator", |r| {
                r.originating_subject = "urn:attenuo:admin:config".into();
            }),
        ];
        let step = turned_on(1, TenancyStep::DefaultMark);
        let cases = (of_a_tenant.map(|(what, edit)| (what, edit, retired(1))))
            .into_iter()
            .chain(of_a_tenant.map(|(what, edit)| (what, edit, retired_unsigned(1))))
            .chain(of_a_tenant.map(|(what, edit)| (what, edit, not_retired(1))))
            .chain(of_a_tenant.map(|(what, edit)| (what, edit, reused(1))))
            .chain(other_reuses.map(|(what, edit)| (what, edit, reused(1))))
            .chain(of_a_step.map(|(what, edit)| (what, edit, step.clone())))
            .chain(of_a_key.map(|(what, edit)| (what, edit, key_dropped(1, None))))
            .chain(of_a_key.map(|(what, edit)| (what, edit, key_dropped(1, Some("acme")))));
        let at = u128::from(crate::ordinary_tail_limit(4)) - 1;
        for (what, edit, mut record) in cases {
            assert!(crate::held_to_no_bound(&record));
            edit(&mut record);
            assert!(!crate::held_to_no_bound(&record), "{what}");
            let own = std::slice::from_ref(&record);
            assert_eq!(written(&mut unsigned(at - 1), own, false), [true], "{what}");
            assert_eq!(written(&mut unsigned(at), own, true), [false], "{what}");
        }
    }

    /// The platform chain's record of turning tenancy on is an ordinary one. It is the first entry
    /// of its chain, which the smallest bound takes.
    #[test]
    fn the_platform_chains_first_record_is_held_to_the_bound() {
        let first = turned_on(1, TenancyStep::PlatformStart);
        assert!(!crate::held_to_no_bound(&first));
        let own = std::slice::from_ref(&first);
        let at = u128::from(crate::ordinary_tail_limit(4)) - 1;
        assert_eq!(written(&mut unsigned(at), own, false), [false]);
        let mut empty = unsigned(0);
        let done = append_in(&mut empty, vec![first.into()], Some(1), Bound::Ordinary);
        assert!(done.is_ok_and(|a| a.entries.len() == 1 && a.rest.is_empty()));
    }

    /// Every form of a platform operator's subject qualifies, also of one named as the forms of a
    /// tenant's operator and of a console sign-in begin.
    #[test]
    fn each_form_of_a_platform_operator_may_retire_past_the_bound() {
        for who in ["", ":ops", ":t", ":oidc", ":oidc:unknown", ":oidc:0f3a"] {
            for mut record in [retired(1), retired_unsigned(1), not_retired(1), reused(1)] {
                record.originating_subject = format!("urn:attenuo:admin{who}");
                assert!(crate::held_to_no_bound(&record), "{who}");
            }
        }
    }

    /// In a batch with other records, one held to no bound is written wherever it stands, and
    /// the ordinary ones stop at the bound, also when it is the only record left over.
    #[test]
    fn a_record_held_to_no_bound_is_written_out_of_a_mixed_batch() {
        let at = u128::from(crate::ordinary_tail_limit(4)) - 1;
        let own = || retired(1);
        for (free, batch, expected) in [
            (0, vec![own(), plain(2)], vec![true, false]),
            (0, vec![plain(2), own()], vec![false, true]),
            (0, vec![plain(2), own(), plain(3)], vec![false, true, false]),
            (1, vec![plain(2), own()], vec![true, true]),
            (1, vec![own(), plain(2)], vec![true, false]),
            (1, vec![plain(2), plain(3), own()], vec![true, false, true]),
            (2, vec![plain(2), own(), plain(3)], vec![true, true, false]),
        ] {
            let mut chain = unsigned(at - free);
            assert_eq!(written(&mut chain, &batch, false), expected, "{free}");
            let seqs: Vec<u64> = chain.entries.keys().copied().collect();
            assert_eq!(seqs, (1..=seqs.len() as u64).collect::<Vec<_>>());
        }
    }
}
