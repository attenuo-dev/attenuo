//! The chain engine (`chain_engine.rs`) over the SQLite store and over the store in memory
//! (`chain_engine::memory`) gives the same answers and the same rows: random batches, with
//! and without slack records, across checkpoint boundaries, with the signer going down and
//! coming back, and prunes, refused and made.
//!
//! The SQLite side goes through the store's own paths (the writer's batch commit, with its
//! retry record by record and its wait at the bound, the signer's passes, run inline, and
//! `prune_through`), so this checks the
//! SQLite implementation of the transaction traits against the memory one. Signatures are
//! Ed25519 under one fixed key, so equal rows mean equal bytes.
//!
//! Both sides run the same engine, so this shows that the two adapters agree, not that the
//! engine's rules are right: a change to a rule (a guard, the slack, the order of the steps)
//! changes both sides alike and passes here. The golden runs (`golden_tests.rs` and
//! `golden_edge_tests.rs`) pin the rules against values recorded on the code from before the
//! engine was split out.

use std::sync::{Arc, Mutex};

use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain, LeaseId,
    OriginatingUser, RecordKind, ToolCall,
};
use proptest::prelude::*;
use time::macros::datetime;
use time::OffsetDateTime;

use super::log::SqliteAudit;
use crate::audit_store::AuditRetention;
use crate::chain_engine::memory::MemoryChain;
use crate::checkpoint::{Anchor, Checkpoint};
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::prune::{AnchorState, PruneLimits, StoredAnchor};

#[path = "../../tests/proptest_seed/mod.rs"]
#[allow(dead_code, unreachable_pub)]
mod proptest_seed;

/// An external signer with a fixed key that can be switched off.
struct Switch {
    key: ring::signature::Ed25519KeyPair,
    up: Mutex<bool>,
}

impl attenuo_token::ExternalSigner for Switch {
    fn backend(&self) -> &'static str {
        "switch"
    }
    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        use ring::signature::KeyPair as _;
        attenuo_token::VerifyingKey::from_ed25519(
            self.key.public_key().as_ref().try_into().unwrap(),
        )
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        if *self.up.lock().unwrap() {
            Ok(self.key.sign(message).as_ref().to_vec())
        } else {
            Err(attenuo_token::SignerError::new(
                "switch",
                attenuo_token::SignerErrorKind::Unavailable,
                "switched off",
            ))
        }
    }
}

fn signer() -> (Arc<Switch>, attenuo_token::Issuer) {
    let switch = Arc::new(Switch {
        key: ring::signature::Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap(),
        up: Mutex::new(true),
    });
    let issuer = attenuo_token::Issuer::with_external_signer(
        attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        },
        switch.clone(),
    )
    .unwrap();
    (switch, issuer)
}

const T0: OffsetDateTime = datetime!(2026-10-23 12:00 UTC);
/// A day after every record: old enough for a prune with no minimum age.
const NOW: OffsetDateTime = datetime!(2026-10-24 12:00 UTC);

/// What a record of a batch is.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// An agent's decision: never slack-eligible.
    Ordinary,
    /// An operator's lease revocation: slack-eligible.
    Revocation,
    /// The server's own record of a widening reload: not slack-eligible.
    Reload,
}

fn record(i: u64, kind: Kind) -> DecisionRecord {
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "user:prop".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: T0,
            attributes: Default::default(),
        },
        AgentId::new("agent:planner"),
        CapabilitySet::from_iter([Capability::new("github", "*")]),
        T0,
        time::Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let call = ToolCall::new("github", "read_file", serde_json::json!({ "i": i }));
    let mut r = DecisionRecord::new(
        T0 + time::Duration::seconds(i64::try_from(i).unwrap()),
        Decision::Allow,
        "policy_allow",
        &chain,
        &call,
        vec![],
    );
    r.id = uuid::Uuid::from_u128(u128::from(i));
    let own = |r: &mut DecisionRecord, kind: RecordKind, tool: &str| {
        let call = ToolCall::new("attenuo", tool, serde_json::json!({ "i": i }));
        r.kind = kind;
        r.server = "attenuo".into();
        r.tool = call.tool.clone();
        r.arguments_digest = call.arguments_digest();
        r.chain_id = None;
        r.reason = "admin_action".into();
        r.originating_subject = "urn:attenuo:admin:ops".into();
    };
    match kind {
        Kind::Ordinary => {}
        Kind::Revocation => own(&mut r, RecordKind::LeaseRevoke, "admin.lease.revoke"),
        Kind::Reload => own(&mut r, RecordKind::Admin, "admin.policies.reload"),
    }
    r
}

fn prune_record(i: u64) -> impl FnOnce(&serde_json::Value) -> DecisionRecord {
    move |arguments| {
        let call = ToolCall::new("attenuo", crate::checkpoint::PRUNE_TOOL, arguments.clone());
        let mut r = record(i, Kind::Reload);
        r.kind = RecordKind::Admin;
        r.at = NOW;
        r.tool = call.tool.clone();
        r.arguments_digest = call.arguments_digest();
        r.originating_subject = "urn:attenuo:admin".into();
        r
    }
}

#[derive(Debug, Clone)]
enum Op {
    /// A batch: each record's kind and whether it was appended with the slack.
    Append {
        records: Vec<(Kind, bool)>,
        sync: bool,
    },
    /// The signer up or down.
    Signer(bool),
    /// A prune through this seq (usually refused: not at a checkpoint).
    PruneAt { through: u64, recent: bool },
    /// A prune through the `n`-th stored checkpoint (modulo their count), oldest first.
    PruneAtCheckpoint { n: usize, digest: bool },
    /// The prune's batched deletes, to the end.
    Finish,
}

fn op() -> impl Strategy<Value = Op> {
    let kind = prop_oneof![
        3 => Just(Kind::Ordinary),
        3 => Just(Kind::Revocation),
        1 => Just(Kind::Reload),
    ];
    prop_oneof![
        8 => (prop::collection::vec((kind, any::<bool>()), 1..7), prop::bool::weighted(0.2))
            .prop_map(|(records, sync)| Op::Append { records, sync }),
        3 => any::<bool>().prop_map(Op::Signer),
        1 => (0u64..40, prop::bool::weighted(0.2))
            .prop_map(|(through, recent)| Op::PruneAt { through, recent }),
        2 => (0usize..8, any::<bool>()).prop_map(|(n, digest)| Op::PruneAtCheckpoint { n, digest }),
        1 => Just(Op::Finish),
    ]
}

fn limits(recent: bool) -> PruneLimits {
    PruneLimits {
        min_age: if recent {
            time::Duration::days(3650)
        } else {
            time::Duration::ZERO
        },
        sink: None,
        now: NOW,
    }
}

/// The rows both stores end with.
#[derive(Debug, PartialEq, Eq)]
struct Rows {
    entries: Vec<(AuditEntry, String)>,
    checkpoints: Vec<Checkpoint>,
    anchors: Vec<StoredAnchor>,
}

fn answer(r: &Result<AuditEntry, AuditError>) -> String {
    match r {
        Ok(e) => format!("ok {} {} {}", e.seq, e.prev_hash, e.entry_hash),
        Err(e) => format!("err {e}"),
    }
}

fn pruned(r: Result<crate::sqlite::PruneOutcome, AuditError>) -> String {
    match r {
        Ok(o) => format!("ok {o:?}"),
        Err(e) => format!("err {e}"),
    }
}

/// Each op's answers, through the SQLite store.
fn run_sqlite(every: u64, file: bool, ops: &[Op]) -> (Vec<String>, Rows) {
    let (switch, issuer) = signer();
    let dir = tempfile::tempdir().unwrap();
    let log = if file {
        SqliteAudit::open(dir.path().join("audit.db")).unwrap()
    } else {
        SqliteAudit::open_in_memory().unwrap()
    }
    .with_checkpointing(issuer.detached_signer(), every)
    .with_inline_signer();
    let mut out = Vec::new();
    let mut next = 1u64;
    for (at, op) in ops.iter().enumerate() {
        match op {
            Op::Append { records, sync } => {
                let slack: Vec<bool> = records.iter().map(|(_, s)| *s).collect();
                let records: Vec<DecisionRecord> = records
                    .iter()
                    .map(|(k, _)| {
                        next += 1;
                        record(next, *k)
                    })
                    .collect();
                let results = {
                    let mut conn = log.inner.conn.lock().unwrap();
                    log.inner
                        .append_locked_with(&mut conn, records, *sync, &slack)
                };
                out.extend(results.iter().map(answer));
            }
            Op::Signer(up) => *switch.up.lock().unwrap() = *up,
            Op::PruneAt { through, recent } => out.push(pruned(log.prune_through(
                *through,
                None,
                &limits(*recent),
                prune_record(10_000 + at as u64),
            ))),
            Op::PruneAtCheckpoint { n, digest } => {
                let seqs: Vec<u64> = log
                    .with_connection(|c| {
                        let mut s = c.prepare("SELECT seq FROM checkpoints ORDER BY seq")?;
                        let rows = s.query_map([], |r| r.get::<_, i64>(0))?;
                        Ok(rows
                            .map(|r| r.map(|v| u64::try_from(v).unwrap()))
                            .collect::<Result<Vec<_>, _>>()?)
                    })
                    .unwrap();
                let through = if seqs.is_empty() {
                    0
                } else {
                    seqs[n % seqs.len()]
                };
                out.push(pruned(log.prune_through(
                    through,
                    digest.then(|| "ab".repeat(32)),
                    &limits(false),
                    prune_record(10_000 + at as u64),
                )));
            }
            Op::Finish => loop {
                let step = log.prune_step(2).unwrap();
                if step.through_seq.is_none() || step.done {
                    break;
                }
            },
        }
    }
    let rows = log
        .with_connection(|c| {
            let mut s = c.prepare(
                "SELECT seq, prev_hash, entry_hash, record_json FROM audit ORDER BY seq",
            )?;
            let entries = s
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?
                .map(|r| {
                    let (seq, prev_hash, entry_hash, json) = r?;
                    Ok((
                        AuditEntry::clear(
                            u64::try_from(seq).unwrap(),
                            prev_hash,
                            serde_json::from_str(&json).unwrap(),
                            entry_hash,
                        ),
                        json,
                    ))
                })
                .collect::<Result<Vec<_>, rusqlite::Error>>()?;
            let mut s = c.prepare(
                "SELECT seq, head_hash, at, kid, signature FROM checkpoints ORDER BY seq",
            )?;
            let checkpoints = s
                .query_map([], super::log::checkpoint_from_row)?
                .collect::<Result<Vec<_>, _>>()?;
            let mut s = c.prepare(
                "SELECT through_seq, through_hash, prune_seq, prune_entry_hash, \
                 previous_through_seq, archive_sha256, at, kid, signature, state, shipped_at \
                 FROM audit_anchors ORDER BY through_seq",
            )?;
            let anchors = s
                .query_map([], |r| {
                    let n = |i| r.get::<_, i64>(i).map(|v| u64::try_from(v).unwrap());
                    Ok(StoredAnchor {
                        anchor: Anchor {
                            through_seq: n(0)?,
                            through_hash: r.get(1)?,
                            prune_seq: n(2)?,
                            prune_entry_hash: r.get(3)?,
                            previous_through_seq: r
                                .get::<_, Option<i64>>(4)?
                                .map(|v| u64::try_from(v).unwrap()),
                            archive_sha256: r.get(5)?,
                            at: r.get(6)?,
                            kid: r.get(7)?,
                            signature: r.get(8)?,
                            tenant: None,
                        },
                        state: if r.get::<_, String>(9)? == "done" {
                            AnchorState::Done
                        } else {
                            AnchorState::Deleting
                        },
                        shipped_at: r.get(10)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Rows {
                entries,
                checkpoints,
                anchors,
            })
        })
        .unwrap();
    (out, rows)
}

/// The same ops through the engine over the store in memory.
fn run_memory(every: u64, ops: &[Op]) -> (Vec<String>, Rows) {
    let (switch, issuer) = signer();
    let signer = issuer.detached_signer();
    let mut chain = MemoryChain::default();
    let mut out = Vec::new();
    let mut next = 1u64;
    for (at, op) in ops.iter().enumerate() {
        match op {
            Op::Append { records, .. } => {
                let slack: Vec<bool> = records.iter().map(|(_, s)| *s).collect();
                let records: Vec<DecisionRecord> = records
                    .iter()
                    .map(|(k, _)| {
                        next += 1;
                        record(next, *k)
                    })
                    .collect();
                let results = chain.append(records, &slack, every, &signer);
                out.extend(results.iter().map(answer));
            }
            Op::Signer(up) => *switch.up.lock().unwrap() = *up,
            Op::PruneAt { through, recent } => out.push(pruned(chain.prune(
                every,
                &signer,
                *through,
                None,
                &limits(*recent),
                prune_record(10_000 + at as u64),
            ))),
            Op::PruneAtCheckpoint { n, digest } => {
                let seqs: Vec<u64> = chain.checkpoints.keys().copied().collect();
                let through = if seqs.is_empty() {
                    0
                } else {
                    seqs[n % seqs.len()]
                };
                out.push(pruned(chain.prune(
                    every,
                    &signer,
                    through,
                    digest.then(|| "ab".repeat(32)),
                    &limits(false),
                    prune_record(10_000 + at as u64),
                )));
            }
            Op::Finish => chain.finish_prune(),
        }
    }
    let rows = Rows {
        entries: chain.entries.into_values().collect(),
        checkpoints: chain.checkpoints.into_values().collect(),
        anchors: chain.anchors.into_values().collect(),
    };
    (out, rows)
}

fn config() -> proptest::test_runner::Config {
    proptest_seed::proptest_config(256)
}

proptest! {
    #![proptest_config(config())]

    /// The same ops give the same answers (entries and their hashes, errors, prune outcomes)
    /// and leave the same rows (entries, checkpoints, anchors) on both stores.
    #[test]
    fn the_engine_over_sqlite_and_over_memory_agree(
        every in prop_oneof![1 => Just(0u64), 6 => 1u64..6],
        file in prop::bool::weighted(0.125),
        ops in prop::collection::vec(op(), 1..40),
    ) {
        let (sqlite_out, sqlite_rows) = run_sqlite(every, file, &ops);
        let (memory_out, memory_rows) = run_memory(every, &ops);
        prop_assert_eq!(sqlite_out, memory_out);
        prop_assert_eq!(sqlite_rows, memory_rows);
    }
}

/// A fixed case of the property: the signer down at a boundary, an ordinary prefix written
/// up to the ordinary bound and the batch's slack record after it, a mixed batch split record
/// by record with its revocation written in the slack, the slack spent, a record that may not
/// use it refused, the signer back (the batch at the bound waits for it and is written), and
/// a prune made, finished, repeated and refused, with every answer as expected and both
/// stores alike. With `every` 3 and the newest checkpoint at 3, an ordinary record is written
/// up to seq 8 (3 + 3 + 3 - 1) and a slack record up to seq 11.
#[test]
fn a_fixed_run_agrees_on_both_stores() {
    use Kind::{Ordinary as O, Reload as L, Revocation as R};
    let append = |records: Vec<(Kind, bool)>, sync: bool| Op::Append { records, sync };
    let ops = vec![
        append(vec![(O, false), (O, false), (O, false)], false),
        append(vec![(O, false), (O, false)], false),
        Op::Signer(false),
        append(vec![(O, false), (O, false), (O, false), (R, true)], false),
        append(vec![(O, false), (R, true)], false),
        append(vec![(R, true), (R, true)], false),
        append(vec![(R, true)], false),
        append(vec![(L, true)], false),
        Op::Signer(true),
        append(vec![(O, false)], true),
        Op::PruneAtCheckpoint { n: 0, digest: true },
        Op::Finish,
        Op::PruneAtCheckpoint { n: 0, digest: true },
        Op::PruneAt {
            through: 2,
            recent: false,
        },
    ];
    let (sqlite_out, sqlite_rows) = run_sqlite(3, true, &ops);
    let (memory_out, memory_rows) = run_memory(3, &ops);
    let short: Vec<String> = sqlite_out
        .iter()
        .map(|a| a.split(' ').take(2).collect::<Vec<_>>().join(" "))
        .collect();
    let refused = "err checkpoint";
    assert_eq!(
        short,
        [
            "ok 1",
            "ok 2",
            "ok 3",
            "ok 4",
            "ok 5",
            // The checkpoint at 6 is owed and not signed: the ordinary records are written up
            // to the ordinary bound, and the revocation after them in the slack.
            "ok 6",
            "ok 7",
            "ok 8",
            "ok 9",
            // At the bound: the ordinary record is refused, the revocation written.
            refused,
            "ok 10",
            // The slack ends at 11.
            "ok 11",
            refused,
            refused,
            // A widening reload may not use the slack.
            refused,
            // The signer is back: the batch at the bound waits for it, the head is
            // checkpointed, and the record is written.
            "ok 12",
            "ok PruneOutcome",
            "ok PruneOutcome",
            "err prune",
        ]
    );
    assert!(
        sqlite_out[16].contains("already: false"),
        "{}",
        sqlite_out[16]
    );
    assert!(
        sqlite_out[17].contains("already: true"),
        "{}",
        sqlite_out[17]
    );
    assert!(
        sqlite_out[18].contains("audit_pruned"),
        "{}",
        sqlite_out[18]
    );
    let seqs: Vec<u64> = sqlite_rows.checkpoints.iter().map(|c| c.seq).collect();
    assert_eq!(seqs, [3, 11, 12, 13]);
    assert_eq!(sqlite_out, memory_out);
    assert_eq!(sqlite_rows, memory_rows);
}
