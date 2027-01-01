use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use attenuo_core::{Charge, DecisionRecord, LeaseId, LimitKind, TenantId};
use rusqlite::Connection;

use crate::approval::{Approval, ApprovalState};
use crate::audit_store::{AuditLog, AuditRetention};
use crate::budget::ChargeOutcome;
use crate::checkpoint::Checkpoint;
use crate::error::AuditError;
use crate::export::RecordFilter;
use crate::log::{AuditSink, ENTRY_HASH_VERSION};
use crate::query::{EntryFilter, Order};
use crate::store::{ApprovalStoreIn, LeaseRegistry, LeaseTree, RunLimits, RunState};

use super::connection::{
    open_connection, with_full_sync, Durability, Ticket, WriteGate, SYNC_FULL, SYNC_NORMAL,
};
use super::leases::SqliteLeaseStore;
use super::log::{SqliteAudit, ENTRY_COLUMNS};
use super::schema::RECORD_ID_EXPR;
use super::wal::{nears_checkpoint, WAL_WRITER_BACKSTOP_FRAMES};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DelegationChain, OriginatingUser, RecordKind,
    ToolCall,
};
use time::macros::datetime;

pub(super) fn record(i: i64) -> DecisionRecord {
    let at = datetime!(2026-10-23 12:00 UTC);
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "user:mudit".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: at,
            attributes: Default::default(),
        },
        AgentId::new("agent:planner"),
        CapabilitySet::from_iter([Capability::new("github", "*")]),
        at,
        time::Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let call = ToolCall::new("github", "read_file", serde_json::json!({ "i": i }));
    DecisionRecord::new(
        at + time::Duration::seconds(i),
        Decision::Allow,
        "policy_allow",
        &chain,
        &call,
        vec![],
    )
}

pub(super) fn issuer() -> attenuo_token::Issuer {
    attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    })
}

/// Wait for the signer's pass over what the log owes now (ADR-0037 section 6: checkpoints are
/// signed after the commit, by the signer's thread).
pub(super) fn settle(log: &SqliteAudit) {
    log.settle_checkpoints().unwrap();
}

fn synchronous(log: &SqliteAudit) -> i64 {
    log.with_connection(|c| Ok(c.query_row("PRAGMA synchronous", [], |r| r.get(0))?))
        .unwrap()
}

/// SR-50: at `durability = "normal"`, the commit that writes a signed checkpoint runs at
/// `synchronous=FULL` (2), the hook sees the checkpoint only after that commit, and the
/// connection is back at `NORMAL` (1) afterwards. Appends here run one at a time on the
/// caller's thread and each waits for the signer's pass, so the log's order is
/// deterministic.
///
/// Before ADR-0037 the boundary entry and its checkpoint were one commit at `FULL`
/// (`commit 3 synchronous=2`). Now the entry commits at the store's level and the signer's
/// commit of the checkpoint (`checkpoint 3`) runs at `FULL`, which syncs the WAL with every
/// frame before it, the entry's too; the hook comes after that commit, as before.
#[test]
fn checkpoint_commits_are_synced_before_the_hook_sr50() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    let log = SqliteAudit::open_with(dir.path().join("audit.db"), Durability::Normal)
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 3)
        .with_checkpoint_hook(move |cp| seen.lock().unwrap().push(format!("hook {}", cp.seq)))
        .with_probe(Arc::clone(&events));
    assert_eq!(synchronous(&log), SYNC_NORMAL);
    for i in 0..4 {
        log.append(record(i)).unwrap();
        settle(&log);
    }
    log.checkpoint_signed(datetime!(2026-10-23 13:00 UTC))
        .unwrap();
    // Asking again returns the stored checkpoint: no commit, no hook.
    log.checkpoint_signed(datetime!(2026-10-23 13:00 UTC))
        .unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        [
            "commit 1 synchronous=1",
            "commit 2 synchronous=1",
            "commit 3 synchronous=1",
            "checkpoint 3 synchronous=2",
            "hook 3",
            "commit 4 synchronous=1",
            "checkpoint 4 synchronous=2",
            "hook 4",
        ]
    );
    assert_eq!(synchronous(&log), SYNC_NORMAL);
    assert!(log.verify_chain().unwrap().ok);
}

/// SR-50, batched: a group commit that crosses a checkpoint commits once, at the store's
/// level (before ADR-0037 it was retried as a whole at `FULL`), every record of it gets its
/// entry, and the checkpoint the signer signs after it is committed at `FULL` before the hook
/// sees it.
#[test]
fn a_batch_crossing_a_checkpoint_is_committed_synced_sr50() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    let log = SqliteAudit::open_with(dir.path().join("audit.db"), Durability::Normal)
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 4)
        .with_checkpoint_hook(move |cp| seen.lock().unwrap().push(format!("hook {}", cp.seq)))
        .with_probe(Arc::clone(&events));
    let entries = log
        .inner
        .append_batch((0..6).map(record).collect(), false)
        .into_iter()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    assert_eq!(
        entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5, 6]
    );
    settle(&log);
    assert_eq!(
        *events.lock().unwrap(),
        [
            "commit 6 synchronous=1",
            "checkpoint 4 synchronous=2",
            "hook 4"
        ]
    );
    assert_eq!(synchronous(&log), SYNC_NORMAL);
    assert_eq!(log.len().unwrap(), 6);
}

/// Charges against lease `l1`: `calls` (max 100), and with `sum` a `sum` on `n`
/// (max `sum_max`) adding `amount`.
fn charges(sum: Option<(u64, u64)>) -> Vec<Charge> {
    let mut out = vec![Charge {
        hop: 0,
        cap: 0,
        lease: LeaseId::new("l1"),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 100,
        usage: false,
    }];
    if let Some((amount, max)) = sum {
        out.push(Charge {
            hop: 0,
            cap: 0,
            lease: LeaseId::new("l1"),
            kind: LimitKind::Sum,
            arg: Some("n".into()),
            value: None,
            amount,
            max,
            usage: false,
        });
    }
    out
}

/// A log and a lease store on one file at `durability`, both writing to `events`.
fn shared_file(
    dir: &tempfile::TempDir,
    durability: Durability,
    events: &Arc<Mutex<Vec<String>>>,
) -> (SqliteAudit, SqliteLeaseStore) {
    let path = dir.path().join("audit.db");
    let log = SqliteAudit::open_with(&path, durability)
        .unwrap()
        .with_probe(Arc::clone(events));
    let leases = SqliteLeaseStore::open_with(&path, durability)
        .unwrap()
        .with_probe(Arc::clone(events));
    (log, leases)
}

fn lease_synchronous(leases: &SqliteLeaseStore) -> i64 {
    leases
        .with_connection(|c| Ok(c.query_row("PRAGMA synchronous", [], |r| r.get(0))?))
        .unwrap()
}

/// Design 3.4 at `durability = "normal"`: a `sum` charge is synced before the call goes
/// on. `charge` syncs its own commit; `charge_sync_deferred` commits at `NORMAL` and says
/// so, and the decision's `append_synced` on the same file then commits at `FULL`, which
/// syncs the WAL holding both. A `calls`-only charge and a plain append are unchanged.
#[test]
fn a_deferred_sum_charge_is_synced_by_the_decision_append() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let (log, leases) = shared_file(&dir, Durability::Normal, &events);
    assert!(leases.sync_file().is_some());
    assert_eq!(leases.sync_file(), log.sync_file());
    let at = datetime!(2026-10-24 12:00 UTC);
    leases
        .register(&LeaseId::new("l1"), None, at + time::Duration::hours(1))
        .unwrap();
    let sum = charges(Some((1, 1000)));

    assert!(matches!(
        leases.charge("d1", &sum, at).unwrap(),
        ChargeOutcome::Charged { .. }
    ));
    let (outcome, owed) = leases.charge_sync_deferred("d2", &sum, at).unwrap();
    assert!(matches!(outcome, ChargeOutcome::Charged { .. }) && owed);
    log.append_synced(record(1)).unwrap();
    let (_, owed) = leases
        .charge_sync_deferred("d3", &charges(None), at)
        .unwrap();
    assert!(!owed, "a calls-only charge owes no sync");
    log.append(record(2)).unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        [
            "charge synchronous=2",
            "charge synchronous=1",
            "commit 1 synchronous=2",
            "charge synchronous=1",
            "commit 2 synchronous=1",
        ]
    );
    // Both connections are back at the store's level.
    assert_eq!(synchronous(&log), SYNC_NORMAL);
    assert_eq!(lease_synchronous(&leases), SYNC_NORMAL);
}

/// The deferred charge keeps the exhaustion check of `charge`: the re-check and the
/// writes stay in one transaction, a charge that would go over writes nothing and owes
/// no sync, and concurrent deferred charges never spend more than `max`.
#[test]
fn a_deferred_sum_charge_is_still_checked_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let (_log, leases) = shared_file(&dir, Durability::Normal, &events);
    let at = datetime!(2026-10-24 12:00 UTC);
    leases
        .register(&LeaseId::new("l1"), None, at + time::Duration::hours(1))
        .unwrap();
    let leases = Arc::new(leases);
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let leases = Arc::clone(&leases);
            std::thread::spawn(move || {
                (0..5)
                    .filter(|i| {
                        let id = format!("d{t}-{i}");
                        let (outcome, owed) = leases
                            .charge_sync_deferred(&id, &charges(Some((3, 30))), at)
                            .unwrap();
                        let charged = matches!(outcome, ChargeOutcome::Charged { .. });
                        assert_eq!(charged, owed, "{outcome:?}");
                        charged
                    })
                    .count()
            })
        })
        .collect();
    let charged: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
    assert_eq!(charged, 10, "30 / 3: exactly ten charges fit");
    assert_eq!(
        leases.budget_used(&charges(Some((0, 30)))).unwrap(),
        [10, 30]
    );
    // Only the charges that went through committed anything.
    assert_eq!(events.lock().unwrap().len(), 10);
}

/// Nothing is deferred where `charge` has no sync to skip: a store at `full` syncs every
/// commit, and an in-memory store has no file.
#[test]
fn full_and_in_memory_stores_never_defer_a_charge() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let (log, leases) = shared_file(&dir, Durability::Full, &events);
    let memory = SqliteLeaseStore::open_in_memory().unwrap();
    assert_eq!(memory.sync_file(), None);
    let at = datetime!(2026-10-24 12:00 UTC);
    for store in [&leases, &memory] {
        let (outcome, owed) = store
            .charge_sync_deferred("d1", &charges(Some((1, 10))), at)
            .unwrap();
        assert!(matches!(outcome, ChargeOutcome::Charged { .. }) && !owed);
    }
    log.append_synced(record(1)).unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        ["charge synchronous=2", "commit 1 synchronous=2"]
    );
}

/// Group commit: one record appended with `append_synced` makes its whole batch commit at
/// `FULL`, so one sync covers every record in it.
#[test]
fn a_batch_with_a_synced_record_commits_at_full() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = SqliteAudit::open_with(dir.path().join("audit.db"), Durability::Normal)
        .unwrap()
        .with_probe(Arc::clone(&events));
    for sync in [false, true] {
        let results = log.inner.append_batch((0..3).map(record).collect(), sync);
        assert!(results.iter().all(Result::is_ok));
    }
    assert_eq!(
        *events.lock().unwrap(),
        ["commit 3 synchronous=1", "commit 6 synchronous=2"]
    );
    assert_eq!(synchronous(&log), SYNC_NORMAL);
}

/// A store opened at `full` (or in memory) needs no extra step: one commit per append, and
/// the signer's one commit of the checkpoint, at the store's own level.
#[test]
fn full_and_in_memory_stores_commit_checkpoints_once_sr50() {
    let dir = tempfile::tempdir().unwrap();
    for log in [
        SqliteAudit::open_with(dir.path().join("audit.db"), Durability::Full).unwrap(),
        SqliteAudit::open_in_memory().unwrap(),
    ] {
        let events = Arc::new(Mutex::new(Vec::new()));
        let log = log
            .with_checkpointing(issuer().detached_signer(), 2)
            .with_probe(Arc::clone(&events));
        for i in 0..2 {
            log.append(record(i)).unwrap();
        }
        settle(&log);
        let level = synchronous(&log);
        assert_eq!(
            *events.lock().unwrap(),
            [
                format!("commit 1 synchronous={level}"),
                format!("commit 2 synchronous={level}"),
                format!("checkpoint 2 synchronous={level}"),
            ]
        );
    }
}

/// SR-51: the synced operation's result comes back even when lowering `synchronous`
/// afterwards fails (here because the operation left a transaction open, inside which
/// SQLite refuses to change it).
#[test]
fn a_failed_restore_does_not_replace_the_result_sr51() {
    let dir = tempfile::tempdir().unwrap();
    let mut conn = open_connection(&dir.path().join("x.db"), Durability::Normal).unwrap();
    let out = with_full_sync(&mut conn, Some(SYNC_NORMAL), |c| {
        c.execute_batch("BEGIN")?;
        Ok::<_, AuditError>(7)
    });
    assert_eq!(out.unwrap().unwrap(), 7);
    // The restore did fail: the connection is still at FULL.
    let level: i64 = conn
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .unwrap();
    assert_eq!(level, SYNC_FULL);
    // And a failure of the operation itself is returned as such.
    conn.execute_batch("ROLLBACK").unwrap();
    let out = with_full_sync(&mut conn, Some(SYNC_NORMAL), |_| {
        Err::<u64, _>(AuditError::UnknownLease("x".into()))
    });
    assert!(matches!(out, Ok(Err(AuditError::UnknownLease(_)))));
}

/// SR-51: `revoke` at `normal` answers with the revocation's result, commits at `FULL` and
/// goes back to `NORMAL`.
#[test]
fn revoke_returns_the_revocation_result_sr51() {
    let dir = tempfile::tempdir().unwrap();
    let store =
        SqliteLeaseStore::open_with(dir.path().join("leases.db"), Durability::Normal).unwrap();
    let now = datetime!(2026-10-23 12:00 UTC);
    let (a, b) = (LeaseId::new("a"), LeaseId::new("b"));
    store
        .register(&a, None, now + time::Duration::hours(1))
        .unwrap();
    store
        .register(&b, Some(&a), now + time::Duration::hours(1))
        .unwrap();
    assert_eq!(store.revoke(&a, "test", now).unwrap(), 2);
    assert!(matches!(
        store.revoke(&LeaseId::new("nope"), "test", now),
        Err(AuditError::UnknownLease(_))
    ));
    let level: i64 = store
        .with_connection(|c| Ok(c.query_row("PRAGMA synchronous", [], |r| r.get(0))?))
        .unwrap();
    assert_eq!(level, SYNC_NORMAL);
}

/// SR-20: a log written with the v1 entry hash (no `audit_meta` row, entries present) is
/// refused with a clear error; a new log records the construction.
#[test]
fn a_log_from_before_kind_and_chain_id_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE audit (seq INTEGER PRIMARY KEY, record_json TEXT NOT NULL)",
        )
        .unwrap();
    }
    let err = SqliteAudit::open(&path).unwrap_err().to_string();
    assert!(err.contains("`kind` and `chain_id`"), "{err}");
}

#[test]
fn a_log_with_v1_hashes_is_refused_sr20() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.db");
    {
        let log = SqliteAudit::open(&path).unwrap();
        log.append(record(0)).unwrap();
        log.with_connection(|c| Ok(c.execute("DROP TABLE audit_meta", [])?))
            .unwrap();
    }
    let err = SqliteAudit::open(&path).unwrap_err().to_string();
    assert!(err.contains("earlier attenuo"), "{err}");
    assert!(err.contains(ENTRY_HASH_VERSION), "{err}");
    let other = dir.path().join("other.db");
    {
        let log = SqliteAudit::open(&other).unwrap();
        log.with_connection(|c| {
            Ok(c.execute(
                "UPDATE audit_meta SET value = 'attenuo-audit-entry-v9' WHERE key = 'entry_hash'",
                [],
            )?)
        })
        .unwrap();
    }
    let err = SqliteAudit::open(&other).unwrap_err().to_string();
    assert!(err.contains("attenuo-audit-entry-v9"), "{err}");
    // Reopening a current log works, empty or not.
    let fresh = dir.path().join("fresh.db");
    SqliteAudit::open(&fresh).unwrap();
    let log = SqliteAudit::open(&fresh).unwrap();
    log.append(record(1)).unwrap();
    drop(log);
    assert_eq!(SqliteAudit::open(&fresh).unwrap().len().unwrap(), 1);
}

/// The writer's backstop on its own: with the background checkpointer stuck (the test
/// holds its connection, so every round blocks before its first checkpoint), appends keep
/// the WAL under `WAL_WRITER_BACKSTOP_FRAMES` plus one batch, because the writer
/// checkpoints and truncates it itself once a commit leaves that many frames.
#[test]
fn the_writer_checkpoints_itself_when_the_background_thread_cannot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let audit = SqliteAudit::open_with(&path, Durability::Normal)
        .unwrap()
        .with_wal_checkpoints(Duration::from_millis(1))
        .unwrap();
    let wal_path = {
        let mut p = path.as_os_str().to_owned();
        p.push("-wal");
        PathBuf::from(p)
    };
    let wal_size = || std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let page_size: i64 = audit
        .with_connection(|c| Ok(c.query_row("PRAGMA page_size", [], |r| r.get(0))?))
        .unwrap();
    let backstop = u64::try_from(WAL_WRITER_BACKSTOP_FRAMES * page_size).unwrap();

    // Park the background thread: it locks its own connection first thing in a round.
    let checkpointer = audit.wal.as_ref().unwrap();
    let parked = checkpointer.conn.lock().unwrap();

    let mut largest = 0;
    let mut truncations = 0;
    let mut i = 0;
    // Single-threaded appends: one commit each, so the WAL grows a few frames at a time
    // and the backstop fires with the WAL just past the threshold.
    while truncations < 2 {
        audit.append(record(i)).unwrap();
        i += 1;
        let size = wal_size();
        if size < largest / 2 {
            truncations += 1;
        }
        largest = largest.max(size);
        assert!(
            size < backstop + (16 << 20),
            "the WAL reached {} MB after {i} appends with the checkpointer parked",
            size >> 20
        );
        assert!(
            i < 100_000,
            "the backstop never fired ({} MB)",
            largest >> 20
        );
    }
    assert!(
        largest >= backstop,
        "the WAL was truncated before the backstop ({} MB)",
        largest >> 20
    );
    drop(parked);
    let report = audit.verify_chain().unwrap();
    assert!(report.ok);
    assert_eq!(report.entries, u64::try_from(i).unwrap());
}

// -----------------------------------------------------------------------------------------
// Queries for the admin API: `entries_matching`, lookups, checkpoint listing, the
// record-id index.
// -----------------------------------------------------------------------------------------

/// A record with the given fields, at `2026-10-23 12:00 UTC + i seconds`.
fn shaped(
    i: i64,
    kind: RecordKind,
    decision: Decision,
    agent: &str,
    lease: &str,
    tool: &str,
) -> DecisionRecord {
    let mut r = record(i);
    r.reason = match decision {
        Decision::Allow => "policy_allow".into(),
        Decision::Deny => "policy_deny".into(),
    };
    r.kind = kind;
    r.decision = decision;
    r.agents = vec![AgentId::new(agent)];
    r.leases = vec![LeaseId::new(lease)];
    r.chain_id = Some(lease.to_string());
    r.tool = tool.into();
    r.arguments_digest = format!("digest of {agent}");
    r
}

/// Twelve entries: seqs 1 to 12, at 12:00:01 to 12:00:12. Agents `l1` and `l10`, leases
/// `a_1` and `ab1` (an unescaped `_` would match both), tools `50%` and `50x`.
fn query_log() -> SqliteAudit {
    use Decision as D;
    use RecordKind as K;
    let log = SqliteAudit::open_in_memory().unwrap();
    let rows = [
        (K::Decision, D::Allow, "l1", "a_1", "50%"),
        (K::Decision, D::Deny, "l10", "ab1", "50x"),
        (K::Exchange, D::Allow, "l1", "a_1", "read_file"),
        (K::Decision, D::Deny, "l1", "a_1", "50%"),
        (K::LeaseRenew, D::Allow, "l10", "ab1", "read_file"),
        (K::Decision, D::Allow, "l10", "ab1", "50x"),
        (K::Admin, D::Allow, "l1", "a_1", "read_file"),
        (K::Decision, D::Deny, "l1", "ab1", "read_file"),
        (K::Decision, D::Allow, "l10", "a_1", "50%"),
        (K::Exchange, D::Allow, "l1", "ab1", "50x"),
        (K::Decision, D::Deny, "l10", "a_1", "read_file"),
        (K::Decision, D::Allow, "l1", "ab1", "50%"),
    ];
    for (i, (kind, decision, agent, lease, tool)) in rows.into_iter().enumerate() {
        log.append(shaped(
            i64::try_from(i).unwrap() + 1,
            kind,
            decision,
            agent,
            lease,
            tool,
        ))
        .unwrap();
    }
    log
}

fn seqs(log: &SqliteAudit, filter: &EntryFilter) -> Vec<u64> {
    log.entries_matching(1, u64::MAX, filter, Order::Ascending, 1000)
        .unwrap()
        .iter()
        .map(|e| e.seq)
        .collect()
}

#[test]
fn each_filter_returns_exactly_the_matching_entries() {
    let log = query_log();
    let all = log.range(1, 1000).unwrap();
    let filters = [
        EntryFilter {
            kinds: vec![RecordKind::Exchange, RecordKind::LeaseRenew],
            ..Default::default()
        },
        EntryFilter {
            decision: Some(Decision::Deny),
            ..Default::default()
        },
        EntryFilter {
            reason: Some("policy_allow".into()),
            ..Default::default()
        },
        EntryFilter {
            subject: Some("user:mudit".into()),
            ..Default::default()
        },
        EntryFilter {
            agent: Some(AgentId::new("l1")),
            ..Default::default()
        },
        EntryFilter {
            lease: Some(LeaseId::new("a_1")),
            ..Default::default()
        },
        EntryFilter {
            server: Some("github".into()),
            ..Default::default()
        },
        EntryFilter {
            tool: Some("50%".into()),
            ..Default::default()
        },
        EntryFilter {
            chain_id: Some("ab1".into()),
            ..Default::default()
        },
        EntryFilter {
            arguments_digest: Some("digest of l10".into()),
            ..Default::default()
        },
        EntryFilter {
            since: Some(datetime!(2026-10-23 12:00:04 UTC)),
            until: Some(datetime!(2026-10-23 12:00:09 UTC)),
            ..Default::default()
        },
        EntryFilter {
            kinds: vec![RecordKind::Decision],
            decision: Some(Decision::Allow),
            agent: Some(AgentId::new("l10")),
            ..Default::default()
        },
    ];
    for f in filters {
        let want: Vec<u64> = all
            .iter()
            .filter(|e| f.matches(&e.record))
            .map(|e| e.seq)
            .collect();
        assert!(!want.is_empty(), "{f:?} matches nothing in the fixture");
        assert_eq!(seqs(&log, &f), want, "{f:?}");
    }
    // Spot checks against the fixture table rather than against `matches`.
    let agent = |a: &str| EntryFilter {
        agent: Some(AgentId::new(a)),
        ..Default::default()
    };
    assert_eq!(seqs(&log, &agent("l1")), [1, 3, 4, 7, 8, 10, 12]);
    assert_eq!(seqs(&log, &agent("l10")), [2, 5, 6, 9, 11]);
    assert_eq!(seqs(&log, &agent("l")), Vec::<u64>::new());
    // `LIKE` ignores ASCII case; the exact check does not.
    assert_eq!(seqs(&log, &agent("L1")), Vec::<u64>::new());
    let window = EntryFilter {
        since: Some(datetime!(2026-10-23 12:00:04 UTC)),
        until: Some(datetime!(2026-10-23 12:00:09 UTC)),
        ..Default::default()
    };
    assert_eq!(seqs(&log, &window), [4, 5, 6, 7, 8]);
    let multi = EntryFilter {
        kinds: vec![RecordKind::Exchange, RecordKind::Admin],
        ..Default::default()
    };
    assert_eq!(seqs(&log, &multi), [3, 7, 10]);
    assert_eq!(seqs(&log, &EntryFilter::default()).len(), 12);
}

#[test]
fn percent_and_underscore_match_literally() {
    let log = query_log();
    let lease = |l: &str| EntryFilter {
        lease: Some(LeaseId::new(l)),
        ..Default::default()
    };
    assert_eq!(seqs(&log, &lease("a_1")), [1, 3, 4, 7, 9, 11]);
    assert_eq!(seqs(&log, &lease("ab1")), [2, 5, 6, 8, 10, 12]);
    assert_eq!(seqs(&log, &lease("a%")), Vec::<u64>::new());
    let tool = |t: &str| EntryFilter {
        tool: Some(t.into()),
        ..Default::default()
    };
    assert_eq!(seqs(&log, &tool("50%")), [1, 4, 9, 12]);
    assert_eq!(seqs(&log, &tool("50_")), Vec::<u64>::new());
    let agent = |a: &str| EntryFilter {
        agent: Some(AgentId::new(a)),
        ..Default::default()
    };
    assert_eq!(seqs(&log, &agent("l_")), Vec::<u64>::new());
    assert_eq!(seqs(&log, &agent("%")), Vec::<u64>::new());
}

#[test]
fn pages_cover_the_window_in_both_directions_without_gaps_or_repeats() {
    let log = query_log();
    let l1 = EntryFilter {
        agent: Some(AgentId::new("l1")),
        ..Default::default()
    };
    let want = seqs(&log, &l1);
    for limit in 1..=4 {
        // Ascending: each page starts after the last entry of the previous one.
        let (mut got, mut from) = (Vec::new(), 1);
        loop {
            let page = log
                .entries_matching(from, u64::MAX, &l1, Order::Ascending, limit)
                .unwrap();
            got.extend(page.iter().map(|e| e.seq));
            if page.len() < limit {
                break;
            }
            from = page.last().unwrap().seq + 1;
        }
        assert_eq!(got, want, "ascending, limit {limit}");
        // Descending: each page ends before the last (oldest) entry of the previous one.
        let (mut got, mut hi) = (Vec::new(), 12);
        loop {
            let page = log
                .entries_matching(1, hi, &l1, Order::Descending, limit)
                .unwrap();
            got.extend(page.iter().map(|e| e.seq));
            if page.len() < limit {
                break;
            }
            hi = page.last().unwrap().seq - 1;
        }
        got.reverse();
        assert_eq!(got, want, "descending, limit {limit}");
    }
    // The window bounds the scan.
    let some = log
        .entries_matching(5, 9, &EntryFilter::default(), Order::Descending, 100)
        .unwrap();
    assert_eq!(
        some.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [9, 8, 7, 6, 5]
    );
}

#[test]
fn range_filtered_keeps_its_meaning() {
    let log = query_log();
    let f = RecordFilter {
        kind: Some(RecordKind::Exchange),
        chain_id: None,
        ..Default::default()
    };
    let got: Vec<u64> = log
        .range_filtered(1, 12, &f, 100)
        .unwrap()
        .iter()
        .map(|e| e.seq)
        .collect();
    assert_eq!(got, [3, 10]);
    let unfiltered = log
        .range_filtered(1, 5, &RecordFilter::default(), 100)
        .unwrap();
    assert_eq!(unfiltered.len(), 5);
}

#[test]
fn lookups_by_seq_and_record_id() {
    let log = query_log();
    let e = log.entry_at(7).unwrap().unwrap();
    assert_eq!(e.seq, 7);
    assert!(log.entry_at(13).unwrap().is_none());
    assert!(log.entry_at(0).unwrap().is_none());
    assert!(log.entry_at(u64::MAX).unwrap().is_none());
    let id = e.record.id.to_string();
    assert_eq!(log.entry_by_record_id(&id).unwrap().unwrap().seq, 7);
    assert!(log
        .entry_by_record_id("00000000-0000-0000-0000-000000000000")
        .unwrap()
        .is_none());
    let plan: Vec<String> = log
        .with_connection(|c| {
            let sql =
                format!("EXPLAIN QUERY PLAN SELECT seq FROM audit WHERE {RECORD_ID_EXPR} = ?1");
            let mut stmt = c.prepare(&sql)?;
            let rows = stmt.query_map([&id], |r| r.get::<_, String>(3))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    assert!(
        plan.iter().any(|p| p.contains("audit_record_id_idx")),
        "{plan:?}"
    );
}

#[test]
fn checkpoints_are_listed_newest_first_without_signing() {
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 3);
    for i in 0..10 {
        log.append(record(i)).unwrap();
        settle(&log);
    }
    let count = || -> i64 {
        log.with_connection(|c| {
            Ok(c.query_row("SELECT COUNT(*) FROM checkpoints", [], |r| r.get(0))?)
        })
        .unwrap()
    };
    assert_eq!(count(), 3);
    let seqs = |v: Vec<Checkpoint>| v.iter().map(|c| c.seq).collect::<Vec<_>>();
    assert_eq!(
        seqs(log.checkpoints_before(u64::MAX, 10).unwrap()),
        [9, 6, 3]
    );
    assert_eq!(seqs(log.checkpoints_before(9, 1).unwrap()), [6]);
    assert!(log.checkpoints_before(3, 10).unwrap().is_empty());
    assert_eq!(log.checkpoint_covering(4).unwrap().unwrap().seq, 6);
    assert_eq!(log.checkpoint_covering(6).unwrap().unwrap().seq, 6);
    assert!(log.checkpoint_covering(10).unwrap().is_none());
    assert_eq!(count(), 3, "listing must not sign");
}

#[test]
fn first_entry_after_finds_the_next_one_of_a_kind() {
    let log = query_log();
    let next = |after| {
        log.first_entry_after(after, RecordKind::Exchange, "50x", &Decision::Allow)
            .unwrap()
            .map(|e| e.seq)
    };
    assert_eq!(next(0), Some(10));
    assert_eq!(next(10), None);
    let deny = log
        .first_entry_after(0, RecordKind::Exchange, "50x", &Decision::Deny)
        .unwrap();
    assert!(deny.is_none());
}

/// The record-id index is created when a log written without it is opened. It changes no
/// row (so no hash) and the log still verifies. A row with damaged JSON does not stop the
/// open; `verify` reports it as before.
#[test]
fn the_record_id_index_is_added_to_an_existing_log_without_touching_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("before-index.db");
    let dump = |log: &SqliteAudit| -> Vec<String> {
        log.with_connection(|c| {
            let sql = format!("SELECT {ENTRY_COLUMNS} FROM audit ORDER BY seq");
            let mut stmt = c.prepare(&sql)?;
            let rows = stmt.query_map([], |r| {
                let mut cols = Vec::new();
                for i in 0..18 {
                    cols.push(format!("{:?}", r.get_ref(i)?));
                }
                Ok(cols.join("|"))
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap()
    };
    let index_exists = |log: &SqliteAudit| -> bool {
        log.with_connection(|c| {
            Ok(c.query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master \
                 WHERE type = 'index' AND name = 'audit_record_id_idx')",
                [],
                |r| r.get(0),
            )?)
        })
        .unwrap()
    };
    let (before, id) = {
        let log = SqliteAudit::open(&path).unwrap();
        for i in 0..5 {
            log.append(record(i)).unwrap();
        }
        let id = log.entry_at(4).unwrap().unwrap().record.id.to_string();
        // Make the file look like one written before the index existed (and so before
        // schema versions, before the replay table of version 3, the subject issuer of 4, the
        // anchor table of 5, the resources table of 7, the cnf table of 8 and the export cursors of 9).
        log.with_connection(|c| {
            Ok(c.execute_batch(&(super::migrations::undo_tenant_column_sql() +
                "DROP INDEX audit_record_id_idx; DROP TABLE used_credentials; \
                 DROP TABLE audit_anchors; DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; \
                 ALTER TABLE lease_subjects DROP COLUMN issuer; PRAGMA user_version = 0;"),
            )?)
        })
        .unwrap();
        assert!(!index_exists(&log));
        (dump(&log), id)
    };
    let log = SqliteAudit::open(&path).unwrap();
    assert!(index_exists(&log));
    assert_eq!(dump(&log), before, "opening must not change any row");
    assert!(log.verify_chain().unwrap().ok);
    assert_eq!(log.entry_by_record_id(&id).unwrap().unwrap().seq, 4);
    // A row whose JSON was damaged while the index did not exist.
    log.with_connection(|c| {
        c.execute_batch(&(super::migrations::undo_tenant_column_sql() +
            "DROP INDEX audit_record_id_idx; DROP TABLE used_credentials; \
             DROP TABLE audit_anchors; DROP TABLE lease_resources; DROP TABLE lease_cnf; DROP TABLE audit_export_cursors; DROP TABLE run_span_counts; DROP TRIGGER run_spans_no_update; \
             ALTER TABLE lease_subjects DROP COLUMN issuer; \
             UPDATE audit SET record_json = '{not json' WHERE seq = 2; \
             PRAGMA user_version = 0;"),
        )?;
        Ok(())
    })
    .unwrap();
    drop(log);
    let log = SqliteAudit::open(&path).expect("a damaged row must not stop the open");
    assert!(index_exists(&log));
    assert_eq!(log.verify_chain().unwrap().first_bad_seq, Some(2));
}

fn gate_of(g: &WriteGate) -> Arc<Ticket> {
    g.0.clone().expect("a file-backed store has a write gate")
}

/// One gate per canonical file: the audit log and the lease store on one file share it
/// (also through another spelling of the path), stores on other files do not, and an
/// in-memory store has none.
#[test]
fn write_gate_is_shared_per_file_and_absent_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.db");
    let audit = SqliteAudit::open(&a).unwrap();
    let leases = SqliteLeaseStore::open(&a).unwrap();
    let spelled = SqliteLeaseStore::open(dir.path().join(".").join("a.db")).unwrap();
    let other = SqliteLeaseStore::open(dir.path().join("b.db")).unwrap();
    let shared = gate_of(&audit.inner.gate);
    assert!(Arc::ptr_eq(&shared, &gate_of(&leases.gate)));
    assert!(Arc::ptr_eq(&shared, &gate_of(&spelled.gate)));
    assert!(!Arc::ptr_eq(&shared, &gate_of(&other.gate)));
    assert!(SqliteLeaseStore::open_in_memory().unwrap().gate.0.is_none());
    assert!(SqliteAudit::open_in_memory()
        .unwrap()
        .inner
        .gate
        .0
        .is_none());
    assert!(SqliteAudit::open(":memory:")
        .unwrap()
        .inner
        .gate
        .0
        .is_none());
    // Once every store on a file is gone its gate goes too, and a new store gets a new one.
    let weak = Arc::downgrade(&shared);
    drop((shared, audit, leases, spelled));
    assert!(weak.upgrade().is_none());
    let again = SqliteLeaseStore::open(&a).unwrap();
    assert!(again.gate.0.is_some());
}

/// Writes on either connection wait for the gate; reads do not.
#[test]
fn writes_wait_for_the_gate_and_reads_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.db");
    let audit = Arc::new(SqliteAudit::open(&path).unwrap());
    let leases = Arc::new(SqliteLeaseStore::open(&path).unwrap());
    let at = datetime!(2026-10-23 12:00 UTC);
    leases.register(&LeaseId::new("l1"), None, at).unwrap();
    audit.append(record(1)).unwrap();

    let held = leases.gate.hold();
    let (done_tx, done) = mpsc::channel();
    let writers = [
        {
            let (leases, done_tx) = (leases.clone(), done_tx.clone());
            std::thread::spawn(move || {
                leases.renew(&LeaseId::new("l1"), at, at).unwrap();
                done_tx.send("renew").unwrap();
            })
        },
        {
            let (audit, done_tx) = (audit.clone(), done_tx.clone());
            std::thread::spawn(move || {
                audit.append(record(2)).unwrap();
                done_tx.send("append").unwrap();
            })
        },
    ];
    // Lease-store reads go through while the gate is held, even with a lease write
    // waiting for it (the lease store takes the gate before its connection).
    std::thread::sleep(Duration::from_millis(50));
    assert!(leases.get(&LeaseId::new("l1")).unwrap().is_some());
    assert!(leases.labels(&LeaseId::new("l1")).unwrap().is_empty());
    assert!(
        done.recv_timeout(Duration::from_millis(200)).is_err(),
        "a write went through while the gate was held"
    );
    drop(held);
    let mut finished: Vec<_> = (0..2)
        .map(|_| done.recv_timeout(Duration::from_secs(10)).unwrap())
        .collect();
    finished.sort_unstable();
    assert_eq!(finished, ["append", "renew"]);
    writers.into_iter().for_each(|w| w.join().unwrap());
    assert_eq!(audit.head().unwrap().unwrap().seq, 2);
}

/// The WAL sync ahead of a signed checkpoint is asked for once per checkpoint, by the
/// commit that brings the head within the lead of it, and never by the commit that writes
/// the checkpoint itself.
#[test]
fn nears_checkpoint_fires_once_per_checkpoint() {
    // One entry per commit, every 1,000, lead 32: only the commit of entry 968.
    let fired: Vec<u64> = (1..=3000)
        .filter(|&seq| nears_checkpoint(seq, seq, 1000, 32))
        .collect();
    assert_eq!(fired, [968, 1968, 2968]);
    // A batch that steps over the point fires; one that goes past the checkpoint does
    // not (it writes the checkpoint and syncs at FULL anyway).
    assert!(nears_checkpoint(960, 975, 1000, 32));
    assert!(!nears_checkpoint(960, 1000, 1000, 32));
    assert!(!nears_checkpoint(969, 990, 1000, 32));
    // The lead is capped at half the interval; off when the lead or `every` is 0.
    let fired: Vec<u64> = (1..=20)
        .filter(|&seq| nears_checkpoint(seq, seq, 10, 32))
        .collect();
    assert_eq!(fired, [5, 15]);
    assert!(!nears_checkpoint(968, 968, 1000, 0));
    assert!(!nears_checkpoint(968, 968, 0, 32));
}

/// The writer stuck (here: the test holds the connection, as a write stuck on a hung disk
/// would): every append fails within the append timeout instead of blocking, the ones the
/// writer had not taken are never written, and once the writer is free the chain goes on
/// from what it did commit, unforked.
#[test]
fn a_stuck_writer_times_appends_out_and_never_writes_withdrawn_ones() {
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_append_limits(64, Duration::from_millis(200)),
    );
    let held = log.inner.conn.lock().unwrap();
    let started = std::time::Instant::now();
    let appenders: Vec<_> = (1..=8)
        .map(|i| {
            let log = Arc::clone(&log);
            std::thread::spawn(move || (i, log.append(record(i))))
        })
        .collect();
    let results: Vec<_> = appenders.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "appends waited {:?}",
        started.elapsed()
    );
    let mut taken = Vec::new();
    for (i, r) in &results {
        match r {
            Err(AuditError::Overloaded(why)) if why.contains("did not take") => {}
            Err(AuditError::Overloaded(why)) if why.contains("did not commit") => taken.push(*i),
            other => panic!("append {i}: expected a timeout, got {other:?}"),
        }
    }
    assert_eq!(log.append_stats().timeouts, 8);
    assert_eq!(log.append_stats().queue_full, 0);
    drop(held);
    // The writer commits the batch it had taken (before or after this append, which may
    // commit inline) and drops the withdrawn jobs.
    let last = log.append(record(100)).unwrap();
    let want = taken.len() as u64 + 1;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while log.head().unwrap().map_or(0, |h| h.seq) < want {
        assert!(
            std::time::Instant::now() < deadline,
            "the writer never caught up"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let entries = log.range(1, 100).unwrap();
    let mut written: Vec<i64> = entries
        .iter()
        .map(|e| e.record.at.unix_timestamp() - datetime!(2026-10-23 12:00 UTC).unix_timestamp())
        .collect();
    written.sort_unstable();
    taken.push(100);
    taken.sort_unstable();
    assert_eq!(
        written, taken,
        "only the records the writer had taken, and the new one"
    );
    assert!(last.seq <= want);
    assert!(log.verify_chain().unwrap().ok);
}

/// A writer that does not drain fills its bounded queue, and further appends fail at once
/// (`queue_full`) rather than waiting.
#[test]
fn a_full_writer_queue_sheds_appends_at_once() {
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_append_limits(1, Duration::from_millis(300)),
    );
    let held = log.inner.conn.lock().unwrap();
    let appenders: Vec<_> = (1..=32)
        .map(|i| {
            let log = Arc::clone(&log);
            std::thread::spawn(move || log.append(record(i)))
        })
        .collect();
    for t in appenders {
        assert!(matches!(t.join().unwrap(), Err(AuditError::Overloaded(_))));
    }
    let stats = log.append_stats();
    assert_eq!(stats.queue_full + stats.timeouts, 32);
    // At most the batch the writer took and one queued job can wait; the rest are refused.
    assert!(stats.queue_full >= 1, "{stats:?}");
    drop(held);
    // Withdrawn jobs hold their queue slots until the writer drains them, which it does as
    // soon as it is free: appends succeed again shortly after.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match log.append(record(100)) {
            Ok(_) => break,
            Err(AuditError::Overloaded(_)) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("the writer did not recover: {e}"),
        }
    }
    assert!(log.verify_chain().unwrap().ok);
}

/// Under the default limits a busy writer still group-commits every append, in order.
#[test]
fn bounded_queue_keeps_group_commit_and_order() {
    let log = Arc::new(SqliteAudit::open_in_memory().unwrap());
    let appenders: Vec<_> = (0..16)
        .map(|t| {
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                (0..50)
                    .map(|i| log.append(record(t * 1000 + i)).unwrap().seq)
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    for t in appenders {
        let seqs = t.join().unwrap();
        // One thread's appends get increasing sequence numbers.
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
    }
    assert_eq!(log.head().unwrap().unwrap().seq, 800);
    assert_eq!(log.append_stats(), super::log::AppendStats::default());
    assert!(log.verify_chain().unwrap().ok);
}

/// A-1: on a file in WAL mode, queries run on their own read-only connection, so a long read
/// (here simulated by holding the reader's lock, as a verify walking a page does) never holds
/// up an append, and an append is visible to the next read.
#[test]
fn a_read_in_progress_does_not_hold_up_appends() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(SqliteAudit::open(dir.path().join("audit.db")).unwrap());
    log.append(record(0)).unwrap();
    let reading = log
        .reader
        .as_ref()
        .expect("a file in WAL mode has a reader")
        .lock();
    let (done, appended) = mpsc::channel();
    let writer = {
        let log = Arc::clone(&log);
        std::thread::spawn(move || {
            for i in 1..=20 {
                log.append(record(i)).unwrap();
            }
            done.send(()).unwrap();
        })
    };
    appended
        .recv_timeout(Duration::from_secs(10))
        .expect("appends commit while a read holds the reader connection");
    // Queries wait for the reader, not for the writer.
    let (asked, answered) = mpsc::channel();
    let counting = {
        let log = Arc::clone(&log);
        std::thread::spawn(move || asked.send(log.len().unwrap()).unwrap())
    };
    assert!(answered.recv_timeout(Duration::from_millis(100)).is_err());
    drop(reading);
    assert_eq!(answered.recv_timeout(Duration::from_secs(10)).unwrap(), 21);
    writer.join().unwrap();
    counting.join().unwrap();
    assert!(log.verify_chain().unwrap().ok);
    // The reader cannot write.
    let refused = log
        .reader
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .execute("DELETE FROM audit", []);
    assert!(refused.is_err(), "the reader connection is read-only");
    assert_eq!(log.len().unwrap(), 21);
}

/// An in-memory store has no second connection: its reads share the writer's.
#[test]
fn an_in_memory_store_reads_on_the_writer_connection() {
    let log = SqliteAudit::open_in_memory().unwrap();
    assert!(log.reader.is_none());
    log.append(record(0)).unwrap();
    assert_eq!(log.len().unwrap(), 1);
    assert!(log.verify_chain().unwrap().ok);
}

/// A verify walks the log as it was when it began, page by page: entries appended after its
/// snapshot are not walked, whatever page the walk is on when they land.
#[test]
fn a_paged_verify_stops_at_its_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let log = SqliteAudit::open(dir.path().join("audit.db")).unwrap();
    // More than two pages.
    let n = 2500;
    std::thread::scope(|s| {
        for t in 0..4 {
            let log = &log;
            s.spawn(move || {
                for i in (t..n).step_by(4) {
                    log.append(record(i)).unwrap();
                }
            });
        }
    });
    let (upper, _, _) = log.verify_snapshot().unwrap();
    assert_eq!(upper, n);
    let mut walk = log.entries_through(None, upper);
    let first = walk.next().unwrap().unwrap();
    assert_eq!(first.seq, 1);
    // Appends land while the walk is in its first page.
    for i in 0..50 {
        log.append(record(n + i)).unwrap();
    }
    let seqs: Vec<u64> = std::iter::once(Ok(first))
        .chain(walk)
        .map(|e| e.unwrap().seq)
        .collect();
    assert_eq!(seqs, (1..=2500).collect::<Vec<u64>>());
    let report = log.verify_chain().unwrap();
    assert!(report.ok);
    assert_eq!(report.entries, 2550);
}

/// A row that does not decode is reported at its seq by the paged walk too, and the walk
/// goes on past it.
#[test]
fn a_paged_verify_reports_a_corrupt_row_at_its_seq() {
    let dir = tempfile::tempdir().unwrap();
    let log = SqliteAudit::open(dir.path().join("audit.db")).unwrap();
    for i in 0..1500 {
        log.append(record(i)).unwrap();
    }
    log.with_connection(|c| {
        c.execute("UPDATE audit SET decision = 'deny' WHERE seq = 1200", [])?;
        Ok(())
    })
    .unwrap();
    let report = log.verify_chain().unwrap();
    assert!(!report.ok);
    assert_eq!(report.first_bad_seq, Some(1200));
}

/// SR-102: once the writer has taken a record, its caller waits for the true outcome, even
/// past the append timeout. Before the fix the caller gave up with `Overloaded` (and the
/// pipeline refunded the charge and gave the approval back) while the writer still committed
/// the record afterwards, so the log held an `allow` for a call that was denied.
#[test]
fn a_taken_append_is_waited_for_past_the_timeout_sr102() {
    use super::log::TakeGate;
    let gate = Arc::new(TakeGate::default());
    let timeout = Duration::from_millis(20);
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_append_limits(8, timeout)
            .with_take_gate(Arc::clone(&gate)),
    );
    log.never_inline();
    let (tx, rx) = mpsc::channel();
    let appender = {
        let log = Arc::clone(&log);
        std::thread::spawn(move || tx.send(log.append(record(1))).unwrap())
    };
    // The writer holds the record and has not committed it; the caller's deadline runs now.
    gate.wait_taken();
    let early = rx.recv_timeout(timeout * 10);
    // Let the writer go before any assertion, so a failure does not hang the drop.
    gate.release();
    match early {
        Err(mpsc::RecvTimeoutError::Timeout) => {}
        Ok(answer) => {
            appender.join().unwrap();
            let head = log.head().unwrap().map(|h| h.seq);
            panic!(
                "the caller gave up on a record the writer had taken ({answer:?}); \
                 the log head is now {head:?}"
            )
        }
        Err(e) => panic!("{e}"),
    }
    let entry = rx.recv().unwrap().expect("the caller learns the commit");
    appender.join().unwrap();
    assert_eq!(entry.seq, 1);
    assert_eq!(log.head().unwrap().map(|h| h.seq), Some(1));
    assert_eq!(log.append_stats().timeouts, 0);
    assert!(log.verify_chain().unwrap().ok);
}

/// SR-103: a database file the stores create is the owner's alone, and so are the `-wal`
/// and `-shm` files SQLite creates next to it (it gives them the database file's mode). The
/// lease store, on the same file, opens it the same way.
#[cfg(unix)]
#[test]
fn new_database_files_are_owner_only_sr103() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let log = SqliteAudit::open(&db).unwrap();
    let leases = SqliteLeaseStore::open(&db).unwrap();
    log.append(record(1)).unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", db.display()));
        assert_eq!(mode(&p), 0o600, "{}", p.display());
    }
    drop((log, leases));
}

/// SR-103: an existing database file keeps the mode an operator gave it (here group-readable,
/// for a backup user), and SQLite gives its `-wal` and `-shm` files the same.
#[cfg(unix)]
#[test]
fn an_existing_database_keeps_its_mode_sr103() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    drop(SqliteAudit::open(&db).unwrap());
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o640)).unwrap();
    let log = SqliteAudit::open(&db).unwrap();
    log.append(record(1)).unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", db.display()));
        assert_eq!(mode(&p), 0o640, "{}", p.display());
    }
}

/// The query plan of `sql` on `conn`, one `detail` per line.
fn plan_of(conn: &Connection, sql: &str) -> Vec<String> {
    let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
    let nulls = vec![rusqlite::types::Null; stmt.parameter_count()];
    let rows = stmt
        .query_map(rusqlite::params_from_iter(nulls), |r| r.get::<_, String>(3))
        .unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// The entry reads that gained the retained clause (ADR-0015) keep the index they used
/// without it: the clause only adds a lookup of the newest anchor on its primary key. Pinned
/// on the statements that run per request, and printed for every one.
#[test]
fn the_retained_clause_keeps_each_read_on_its_index() {
    use super::log::RETAINED;
    let log = SqliteAudit::open_in_memory().unwrap();
    let statements = [
        format!("SELECT {ENTRY_COLUMNS} FROM audit WHERE seq = ?1 AND {RETAINED}"),
        format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE originating_subject = ?1 AND {RETAINED} \
             ORDER BY seq DESC LIMIT ?2"
        ),
        format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE {RECORD_ID_EXPR} = ?1 AND {RETAINED} \
             ORDER BY seq"
        ),
        format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE kind = ?1 \
             AND tool IN (SELECT value FROM json_each(?2)) AND decision = ?3 \
             AND seq > ?4 AND {RETAINED} ORDER BY seq LIMIT 1"
        ),
        format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE chain_id = ?1 \
             AND kind IN ('root_token', 'exchange') AND {RETAINED} ORDER BY seq"
        ),
        format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE chain_digest = ?1 AND {RETAINED} ORDER BY seq"
        ),
        format!(
            "SELECT {ENTRY_COLUMNS} FROM audit WHERE seq >= ?1 AND {RETAINED} ORDER BY seq \
             LIMIT ?2"
        ),
    ];
    log.with_connection(|c| {
        for sql in &statements {
            let with = plan_of(c, sql);
            let without = plan_of(
                c,
                &sql.replace(&format!(" AND {RETAINED}"), "")
                    .replace(&format!(" WHERE {RETAINED}"), ""),
            );
            println!("{sql}\n  with:    {with:?}\n  without: {without:?}");
            // The first line is the read of `audit`: the same index with the clause as without
            // it, or a scan the clause turns into a search by seq.
            // The index is named before its constraints, which may gain `rowid>?`.
            let access = |l: &str| l.split(" (").next().unwrap_or(l).to_string();
            let main = access(&with[0]);
            assert!(
                main == access(&without[0])
                    || (without[0].starts_with("SCAN audit")
                        && main.contains("INTEGER PRIMARY KEY")),
                "{sql}: {with:?} vs {without:?}"
            );
            // The anchor lookup is one search on its primary key, never a scan.
            assert!(
                with.iter().any(|l| l.contains("audit_anchors")),
                "{sql}: {with:?}"
            );
            assert!(
                !with.iter().any(|l| l.starts_with("SCAN audit_anchors")),
                "{sql}: {with:?}"
            );
        }
        // The count keeps its covering index for the whole table.
        let len = plan_of(c, super::log::LEN_SQL);
        println!("{}\n  {len:?}", super::log::LEN_SQL);
        assert!(
            len.iter()
                .any(|l| l.starts_with("SCAN audit USING COVERING INDEX")),
            "{len:?}"
        );
        assert!(
            len.iter()
                .any(|l| l.starts_with("SEARCH audit USING INTEGER PRIMARY KEY (rowid<?)")),
            "{len:?}"
        );
        // Pinned: an entry by seq and a subject's newest entries.
        let by_seq = plan_of(c, &statements[0]);
        assert_eq!(
            by_seq[0],
            "SEARCH audit USING INTEGER PRIMARY KEY (rowid=?)"
        );
        let by_subject = plan_of(c, &statements[1]);
        assert!(
            by_subject[0].starts_with("SEARCH audit USING INDEX audit_subject_idx"),
            "{by_subject:?}"
        );
        Ok(())
    })
    .unwrap();
}

/// The live-run lookup of a prune runs one search of `audit_chain_id_idx` per root lease,
/// each stopping at the chain's first record, and does not read every record of every live
/// chain.
#[test]
fn the_live_run_lookup_is_one_index_search_per_root_lease() {
    let log = SqliteAudit::open_in_memory().unwrap();
    log.with_connection(|c| {
        let plan = plan_of(c, super::retention::LIVE_RUN_SQL);
        println!("{plan:?}");
        assert!(
            plan.iter()
                .any(|l| l.starts_with("CORRELATED SCALAR SUBQUERY")),
            "{plan:?}"
        );
        assert!(
            plan.iter()
                .any(|l| l
                    .starts_with("SEARCH a USING COVERING INDEX audit_chain_id_idx (chain_id=?)")),
            "{plan:?}"
        );
        assert!(!plan.iter().any(|l| l.contains("TEMP B-TREE")), "{plan:?}");
        Ok(())
    })
    .unwrap();
}

/// The JWKS-shaped key set of `issuers`, as the server publishes it.
pub(super) fn checkpoint_keys(
    issuers: &[&attenuo_token::Issuer],
) -> crate::checkpoint::CheckpointKeys {
    use base64::Engine as _;
    let keys: Vec<serde_json::Value> = issuers
        .iter()
        .map(|i| {
            let pem = i.public_key_pem();
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap();
            serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": i.key_id(),
                "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der[12..]),
            })
        })
        .collect();
    crate::checkpoint::CheckpointKeys::from_jwks(&serde_json::json!({ "keys": keys })).unwrap()
}

/// A swapped signer signs what comes after it; what was signed before keeps its `kid` and
/// verifies while that key stays in the set. `signing_kids` names both keys.
#[test]
fn a_swapped_checkpoint_signer_signs_from_then_on() {
    let (old, new) = (issuer(), issuer());
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(old.detached_signer(), 2);
    assert!(log.signing_kids().unwrap().is_empty());
    for i in 0..2 {
        log.append(record(i)).unwrap();
    }
    settle(&log);
    assert_eq!(log.checkpoint_signer_kid(), Some(old.key_id()));
    assert_eq!(
        log.set_checkpoint_signer(new.detached_signer()).unwrap(),
        old.key_id()
    );
    assert_eq!(log.checkpoint_signer_kid(), Some(new.key_id()));
    for i in 2..4 {
        log.append(record(i)).unwrap();
    }
    settle(&log);
    let kids: Vec<String> = log
        .checkpoints_between(0, 10)
        .unwrap()
        .into_iter()
        .map(|cp| cp.kid)
        .collect();
    assert_eq!(kids, [old.key_id(), new.key_id()]);
    assert_eq!(
        log.signing_kids().unwrap(),
        [old.key_id(), new.key_id()].into_iter().collect()
    );
    assert!(
        log.verify_chain_signed(&checkpoint_keys(&[&new, &old]))
            .unwrap()
            .ok
    );
    // Without the old key, its checkpoint is reported.
    assert!(
        !log.verify_chain_signed(&checkpoint_keys(&[&new]))
            .unwrap()
            .ok
    );
    let no_signer = SqliteAudit::open_in_memory().unwrap();
    assert!(matches!(
        no_signer.set_checkpoint_signer(new.detached_signer()),
        Err(AuditError::NoCheckpointSigner)
    ));
    assert_eq!(no_signer.checkpoint_signer_kid(), None);
}

/// An external signer (ADR-0035) for the tests below: an in-memory Ed25519 key that can be
/// switched to fail, or to answer with another key's signature.
pub(super) struct SwitchSigner {
    key: aws_lc_rs::signature::Ed25519KeyPair,
    other: aws_lc_rs::signature::Ed25519KeyPair,
    mode: Mutex<SwitchMode>,
    /// The deadline of the last [`attenuo_token::ExternalSigner::sign_by`] call.
    deadline: Mutex<Option<std::time::Instant>>,
}

#[derive(Clone, Copy)]
pub(super) enum SwitchMode {
    Good,
    Down,
    OtherKey,
    /// Signs, after this long (and takes no deadline: the issuer's budget check alone stops
    /// it being asked).
    Slow(Duration),
}

impl SwitchSigner {
    pub(super) fn new() -> Arc<Self> {
        let pair = || {
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let doc = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
        };
        Arc::new(Self {
            key: pair(),
            other: pair(),
            mode: Mutex::new(SwitchMode::Good),
            deadline: Mutex::new(None),
        })
    }

    pub(super) fn set(&self, mode: SwitchMode) {
        *self.mode.lock().unwrap() = mode;
    }
}

impl attenuo_token::ExternalSigner for SwitchSigner {
    fn backend(&self) -> &'static str {
        "switch"
    }
    fn public_key(&self) -> [u8; 32] {
        use aws_lc_rs::signature::KeyPair as _;
        self.key.public_key().as_ref().try_into().unwrap()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        match *self.mode.lock().unwrap() {
            SwitchMode::Good => Ok(self.key.sign(message).as_ref().to_vec()),
            SwitchMode::Slow(d) => {
                std::thread::sleep(d);
                Ok(self.key.sign(message).as_ref().to_vec())
            }
            SwitchMode::OtherKey => Ok(self.other.sign(message).as_ref().to_vec()),
            SwitchMode::Down => Err(attenuo_token::SignerError::new(
                "switch",
                attenuo_token::SignerErrorKind::Unavailable,
                "switched off",
            )),
        }
    }
    fn sign_by(
        &self,
        message: &[u8],
        deadline: std::time::Instant,
    ) -> Result<Vec<u8>, attenuo_token::SignerError> {
        *self.deadline.lock().unwrap() = Some(deadline);
        self.sign(message)
    }
}

/// ADR-0035, as amended by ADR-0037: with the key held by an external signer that gives no
/// usable signature (it is down, or answers with another key's signature), ordinary appends
/// are written until the tail reaches `every + min(64, every)` entries past the newest
/// checkpoint and refused after it, so the unsigned tail never passes that bound. Once the
/// signer is back the next append waits for it at the bound, the head is checkpointed (the
/// boundary was missed), the append is written, and the chain verifies.
#[test]
fn an_external_signer_that_fails_stops_the_log_at_the_checkpoint() {
    let switch = SwitchSigner::new();
    let external = attenuo_token::Issuer::with_external_signer(
        attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        },
        switch.clone(),
    )
    .unwrap();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(external.detached_signer(), 3);
    log.append(record(0)).unwrap();
    switch.set(SwitchMode::Down);
    // Every 3 and no checkpoint yet: the ordinary bound is 3 + 3 = 6, so seq 2 to 5 are
    // written without a signature, past the boundary at 3.
    for i in 1..5 {
        log.append(record(i)).unwrap();
    }
    for mode in [SwitchMode::Down, SwitchMode::OtherKey] {
        switch.set(mode);
        for _ in 0..2 {
            assert!(matches!(log.append(record(5)), Err(AuditError::Signer(_))));
            assert_eq!(log.len().unwrap(), 5);
        }
        assert!(matches!(
            log.checkpoint_signed(datetime!(2026-10-23 13:00 UTC)),
            Err(AuditError::Signer(_))
        ));
    }
    assert!(log.last_checkpoint().unwrap().is_none());
    switch.set(SwitchMode::Good);
    log.append(record(5)).unwrap();
    settle(&log);
    let cps = log.checkpoints_between(0, 10).unwrap();
    let seqs: Vec<(u64, String)> = cps.iter().map(|c| (c.seq, c.kid.clone())).collect();
    assert_eq!(seqs, [(5, external.key_id()), (6, external.key_id())]);
    assert!(
        log.verify_chain_signed(&checkpoint_keys(&[&external]))
            .unwrap()
            .ok
    );
}

/// The issuer of a [`SwitchSigner`], and a log checkpointed every `every` by it.
pub(super) fn switched_log(every: u64) -> (Arc<SwitchSigner>, attenuo_token::Issuer, SqliteAudit) {
    let (switch, external) = switched_issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(external.detached_signer(), every);
    (switch, external, log)
}

pub(super) fn switched_issuer() -> (Arc<SwitchSigner>, attenuo_token::Issuer) {
    let switch = SwitchSigner::new();
    let external = attenuo_token::Issuer::with_external_signer(
        attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        },
        switch.clone(),
    )
    .unwrap();
    (switch, external)
}

/// A record of the server's own (`attenuo`), as `audit_admin` writes it, of `kind` and `tool`.
pub(super) fn own_record(
    i: i64,
    kind: RecordKind,
    tool: &str,
    decision: Decision,
) -> DecisionRecord {
    let mut r = record(i);
    let call = ToolCall::new("attenuo", tool, serde_json::json!({ "i": i }));
    r.kind = kind;
    r.server = "attenuo".into();
    r.tool = call.tool.clone();
    r.arguments_digest = call.arguments_digest();
    r.decision = decision;
    r.chain_id = None;
    r.reason = "admin_action".into();
    r.originating_subject = "urn:attenuo:admin:ops".into();
    r
}

pub(super) fn revocation(i: i64) -> DecisionRecord {
    own_record(
        i,
        RecordKind::LeaseRevoke,
        "admin.lease.revoke",
        Decision::Allow,
    )
}

/// Which checkpoint the signer owes ([`crate::chain_engine::owed_in`]): the last multiple of
/// `every` at or below the head when the signer had not seen the head reach it, or the head
/// when it had (the boundary was missed: an outage, or a restart); one at most. Derived from
/// the store alone, whatever was appended since the signer last looked.
///
/// Before ADR-0037 this was `checkpoint_owed(before the batch, head, newest checkpoint,
/// every)`, a rule of the append's transaction; every case keeps its answer with `before`
/// read as the head the signer last saw, except `(3, 3, 0, 1)`: the old rule owed nothing to
/// a batch that appended nothing, while the store does owe a checkpoint there, and the
/// signer, which is level-triggered, signs it.
#[test]
fn a_batch_owes_one_checkpoint_at_its_last_boundary_or_its_head_after_a_gap() {
    use crate::chain_engine::memory::MemoryChain;
    use crate::chain_engine::{append_in, owed_in, ChainTx, SealedRun};
    // (observed, head, newest checkpoint, every) -> owed
    for (observed, head, last, every, owed) in [
        (0, 1, 0, 0, None),
        (0, 1, 0, 3, None),
        (2, 3, 0, 3, Some(3)),
        (1, 8, 0, 3, Some(6)),
        (5, 6, 3, 3, Some(6)),
        (3, 5, 3, 3, None),
        // A gap: the newest checkpoint is 6 entries back, every 4: sign the head at once.
        (5, 6, 0, 4, Some(6)),
        (4, 5, 0, 4, Some(5)),
        (4, 5, 4, 4, None),
        // A timer checkpoint between multiples covers the multiples before it...
        (150, 151, 150, 100, None),
        (199, 200, 150, 100, Some(200)),
        // ...but not the next one: a boundary past it with no checkpoint is owed at every
        // pass after it, at the head.
        (3, 4, 3, 4, Some(4)),
        (4, 5, 3, 4, Some(5)),
        (6, 7, 3, 4, Some(7)),
        (8, 9, 8, 4, None),
        // Nothing appended since the signer looked, and a checkpoint is owed: the head.
        (3, 3, 0, 1, Some(3)),
        // The signer never looked (a restart): a boundary at or below the head is missed.
        (u64::MAX, 7, 0, 3, Some(7)),
    ] {
        let mut chain = MemoryChain::default();
        let records = (1..=i64::try_from(head).unwrap())
            .map(|i| record(i).into())
            .collect();
        assert!(append_in(
            &mut chain,
            records,
            None,
            crate::chain_engine::Bound::Ordinary
        )
        .is_ok());
        if last > 0 {
            let hash = chain.entries[&last].0.entry_hash.clone();
            assert!(chain
                .insert_checkpoint_if_absent(&Checkpoint {
                    seq: last,
                    head_hash: hash,
                    at: "2026-10-23T12:00:00Z".into(),
                    kid: "k".into(),
                    signature: String::new(),
                    tenant: None,
                })
                .unwrap());
        }
        let observed = (observed != u64::MAX).then_some(observed);
        let (h, targets) = owed_in(&mut chain, every, observed, None, SealedRun::Refuse).unwrap();
        assert_eq!(h, head);
        assert!(targets.len() <= 1);
        assert_eq!(
            targets.first().map(|t| t.seq),
            owed,
            "{observed:?} {head} {last} {every}"
        );
    }
}

/// M-1, as amended by ADR-0037: a batch that reaches several boundaries owes only the last
/// one, and the signer signs only that one. The bound is counted from the newest checkpoint,
/// so after a timer checkpoint at 3 (every 4) one batch may run to seq 10, past the
/// boundaries 4 and 8. The chain verifies with those checkpoints alone.
#[test]
fn a_batch_across_several_boundaries_signs_only_the_last() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4);
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    log.checkpoint_signed(datetime!(2026-10-23 13:00 UTC))
        .unwrap();
    let entries = log
        .inner
        .append_batch((3..10).map(record).collect(), false)
        .into_iter()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 7);
    settle(&log);
    let seqs: Vec<u64> = log
        .checkpoints_between(0, 100)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect();
    assert_eq!(seqs, [3, 8]);
    for i in 10..12 {
        log.append(record(i)).unwrap();
    }
    settle(&log);
    let seqs: Vec<u64> = log
        .checkpoints_between(0, 100)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect();
    assert_eq!(seqs, [3, 8, 12]);
    assert!(
        log.verify_chain_signed(&checkpoint_keys(&[&issuer]))
            .unwrap()
            .ok
    );
}

/// M-1, as amended by ADR-0037: each signature has its own budget, and none is made inside
/// a transaction. A prune signs twice before its transaction (the "before" checkpoint and the
/// anchor); with a signer that takes 1.5 s each, both are within their budget, so the prune
/// is made, in about 3 s, more than one budget and less than two. Before ADR-0037 the prune
/// shared one 2.5 s budget among three signatures inside its transaction and failed here.
/// Its "after" checkpoint is the signer's, signed after the commit.
#[test]
fn a_prune_gives_each_signature_its_own_budget() {
    let (switch, _, log) = switched_log(4);
    for i in 0..5 {
        log.append(record(i)).unwrap();
    }
    settle(&log);
    switch.set(SwitchMode::Slow(Duration::from_millis(1_500)));
    let limits = crate::sqlite::PruneLimits {
        min_age: time::Duration::days(90),
        sink: None,
        now: datetime!(2027-06-01 00:00 UTC),
    };
    let started = std::time::Instant::now();
    let out = log
        .prune_through(4, None, &limits, |args| {
            let mut r = own_record(
                99,
                RecordKind::Admin,
                crate::checkpoint::PRUNE_TOOL,
                Decision::Allow,
            );
            r.arguments_digest =
                ToolCall::new("attenuo", crate::checkpoint::PRUNE_TOOL, args.clone())
                    .arguments_digest();
            r
        })
        .unwrap();
    let took = started.elapsed();
    assert!(!out.already);
    assert_eq!(out.checkpoint_before.map(|c| c.seq), Some(5));
    // Two signatures before the commit, the "after" checkpoint (a third) after it.
    assert!(took >= Duration::from_millis(3_000), "{took:?}");
    assert!(
        took < super::log::SIGNING_BUDGET * 2 + Duration::from_millis(2_000),
        "{took:?}"
    );
    settle(&log);
    assert_eq!(log.last_checkpoint().unwrap().unwrap().seq, 6);
    assert_eq!(log.pruned_through().unwrap(), Some(4));
}

/// ADR-0045 section 8: the records that a console account lost its access may use the slack,
/// also the one for a call that was refused, and so may those of a group that signed someone
/// out. The records that give access never may, nor the one of a new group.
#[test]
fn of_the_console_account_records_only_the_ones_that_take_access_away_may_use_the_slack() {
    use crate::sqlite::{
        ACCOUNT_DEACTIVATE_TOOL, ACCOUNT_DELETE_TOOL, ACCOUNT_REFUSED_CALL, GROUP_CHANGE_TOOL,
        GROUP_DELETE_TOOL,
    };
    let record = |tool: &str, reason: &str| {
        let mut r = own_record(3, RecordKind::Admin, tool, Decision::Allow);
        r.reason = reason.into();
        r
    };
    for (tool, reason, takes) in [
        (ACCOUNT_DEACTIVATE_TOOL, "admin_action", true),
        (ACCOUNT_DEACTIVATE_TOOL, ACCOUNT_REFUSED_CALL, true),
        (ACCOUNT_DEACTIVATE_TOOL, "policy_allow", false),
        (ACCOUNT_DELETE_TOOL, "admin_action", true),
        (ACCOUNT_DELETE_TOOL, ACCOUNT_REFUSED_CALL, false),
        (GROUP_CHANGE_TOOL, "admin_action", true),
        (GROUP_CHANGE_TOOL, ACCOUNT_REFUSED_CALL, true),
        (GROUP_CHANGE_TOOL, "policy_allow", false),
        (GROUP_DELETE_TOOL, "admin_action", true),
        (GROUP_DELETE_TOOL, ACCOUNT_REFUSED_CALL, false),
        ("admin.console.groups.create", "admin_action", false),
        ("admin.console.groups.create", ACCOUNT_REFUSED_CALL, false),
        ("admin.console.accounts.create", "admin_action", false),
        ("admin.console.accounts.activate", "admin_action", false),
        (
            "admin.console.accounts.activate",
            ACCOUNT_REFUSED_CALL,
            false,
        ),
    ] {
        let r = record(tool, reason);
        assert_eq!(crate::sqlite::slack_eligible(&r), takes, "{tool} {reason}");
        let mut denied = r;
        denied.decision = Decision::Deny;
        assert!(!crate::sqlite::slack_eligible(&denied), "{tool} {reason}");
    }
}

/// M-2: the checkpoint slack, as amended by ADR-0037. While the signer cannot sign, ordinary
/// records are written up to `every + min(64, every)` entries past the newest checkpoint;
/// past that only a revocation or keys reload appended with `append_with_slack` is written,
/// and only `min(64, every)` of them. Once the signer is back the head is checkpointed at once
/// (not the next multiple), and the chain verifies across the gap.
#[test]
fn the_checkpoint_slack_takes_only_admin_recovery_records_and_only_so_many() {
    let (switch, external, log) = switched_log(4);
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    switch.set(SwitchMode::Down);
    // Every 4 and no checkpoint: ordinary records are written up to seq 7 (4 + 4 - 1), past
    // the boundary at 4 that the signer cannot sign.
    for i in 3..7 {
        log.append(record(i)).unwrap();
    }
    assert!(log.last_checkpoint().unwrap().is_none());
    // Seq 8 is the bound: an ordinary record fails, through either door.
    assert!(matches!(log.append(record(3)), Err(AuditError::Signer(_))));
    assert!(matches!(
        log.append_with_slack(record(3)),
        Err(AuditError::Signer(_))
    ));
    // A revocation through the ordinary door fails too.
    assert!(matches!(
        log.append(revocation(3)),
        Err(AuditError::Signer(_))
    ));
    // Records of the server's own that are not a revocation or keys reload, or not allowed,
    // do not qualify.
    for r in [
        own_record(
            3,
            RecordKind::Admin,
            "admin.policies.reload",
            Decision::Allow,
        ),
        own_record(3, RecordKind::Admin, "admin.lease.revoke", Decision::Allow),
        own_record(
            3,
            RecordKind::LeaseRevoke,
            "admin.keys.reload",
            Decision::Allow,
        ),
        own_record(
            3,
            RecordKind::LeaseRevoke,
            "admin.lease.revoke",
            Decision::Deny,
        ),
        own_record(
            3,
            RecordKind::RootToken,
            "admin.lease.revoke",
            Decision::Allow,
        ),
        {
            let mut r = revocation(3);
            r.server = "github".into();
            r
        },
        // Not by an operator, or not an admin action.
        {
            let mut r = revocation(3);
            r.originating_subject = "user:mudit".into();
            r
        },
        {
            let mut r = revocation(3);
            r.originating_subject = "urn:attenuo:administrator".into();
            r
        },
        {
            let mut r = revocation(3);
            r.reason = "policy_allow".into();
            r
        },
    ] {
        assert!(!crate::sqlite::slack_eligible(&r), "{r:?}");
        assert!(matches!(
            log.append_with_slack(r),
            Err(AuditError::Signer(_))
        ));
    }
    assert_eq!(log.len().unwrap(), 7);
    // A revocation and a keys reload are taken, up to min(64, 4) = 4 past the bound: seq 8,
    // 9, 10 and 11.
    log.append_with_slack(revocation(3)).unwrap();
    log.append_with_slack(own_record(
        4,
        RecordKind::Admin,
        "admin.keys.reload",
        Decision::Allow,
    ))
    .unwrap();
    for i in 5..7 {
        log.append_with_slack(revocation(i)).unwrap();
    }
    assert_eq!(log.len().unwrap(), 11);
    assert!(matches!(
        log.append_with_slack(revocation(7)),
        Err(AuditError::Signer(_))
    ));
    assert_eq!(log.len().unwrap(), 11);
    assert!(log.last_checkpoint().unwrap().is_none());
    // Recovery: the head, 11, is checkpointed as soon as the signer answers, and the
    // ordinary append at seq 12 (a boundary) is written; its checkpoint follows.
    switch.set(SwitchMode::Good);
    log.append(record(8)).unwrap();
    settle(&log);
    assert_eq!(log.last_checkpoint().unwrap().unwrap().seq, 12);
    // Again: 13 to 19 are ordinary, past the boundary at 16; the slack takes 20 and 21. On
    // recovery seq 21, which is no multiple of 4, is checkpointed at once.
    switch.set(SwitchMode::Down);
    for i in 9..16 {
        log.append(record(i)).unwrap();
    }
    assert!(matches!(log.append(record(16)), Err(AuditError::Signer(_))));
    log.append_with_slack(revocation(16)).unwrap();
    log.append_with_slack(revocation(17)).unwrap();
    // A pass while the signer is down fails, and sees the head at 21.
    assert!(matches!(
        log.settle_checkpoints(),
        Err(AuditError::Signer(_))
    ));
    switch.set(SwitchMode::Good);
    settle(&log);
    let seqs: Vec<u64> = log
        .checkpoints_between(0, 100)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect();
    assert_eq!(seqs, [11, 12, 21]);
    let report = log
        .verify_chain_signed(&checkpoint_keys(&[&external]))
        .unwrap();
    assert!(report.ok, "{report:?}");
}

/// L-1 (third review), as amended by ADR-0037: the bound counts from the newest checkpoint,
/// whatever made it. Before, a checkpoint at the head made between boundaries (the timer's,
/// at seq 3 with every 4) did not move the slack, which counted from the missed boundary at 4
/// (seq 4 to 7). Now the timer's checkpoint is the newest one, and the tail past it is what
/// is unsigned: ordinary records are written up to seq 10 (3 + 4 + 4 - 1), past the missed
/// boundaries at 4 and 8, and the slack takes seq 11 to 14. That is the same bound past a
/// signed checkpoint as anywhere. Once the signer is back the head is checkpointed, and the
/// chain verifies.
#[test]
fn a_timer_checkpoint_between_boundaries_moves_the_bound() {
    let (switch, external, log) = switched_log(4);
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    assert_eq!(
        log.checkpoint_signed(datetime!(2026-10-23 13:00 UTC))
            .unwrap()
            .seq,
        3
    );
    switch.set(SwitchMode::Down);
    for i in 3..10 {
        log.append(record(i)).unwrap();
    }
    assert!(matches!(log.append(record(10)), Err(AuditError::Signer(_))));
    for i in 10..14 {
        log.append_with_slack(revocation(i)).unwrap();
    }
    assert_eq!(log.len().unwrap(), 14);
    assert!(matches!(
        log.append_with_slack(revocation(14)),
        Err(AuditError::Signer(_))
    ));
    assert!(matches!(log.append(record(14)), Err(AuditError::Signer(_))));
    assert_eq!(log.len().unwrap(), 14);
    assert_eq!(log.last_checkpoint().unwrap().unwrap().seq, 3);
    switch.set(SwitchMode::Good);
    log.append(record(14)).unwrap();
    settle(&log);
    // The head, 14, when the signer answered; then 15 is written, with no boundary.
    assert_eq!(log.last_checkpoint().unwrap().unwrap().seq, 14);
    assert_eq!(log.len().unwrap(), 15);
    let report = log
        .verify_chain_signed(&checkpoint_keys(&[&external]))
        .unwrap();
    assert!(report.ok, "{report:?}");
}

/// The reloads that only remove or narrow entries take the slack as a revocation does; the
/// policies reload never does.
#[test]
fn narrowing_reloads_may_use_the_slack() {
    for tool in [
        "admin.operators.reload",
        "admin.agents.reload",
        "admin.keys.reload",
    ] {
        let r = own_record(1, RecordKind::Admin, tool, Decision::Allow);
        assert!(crate::sqlite::slack_eligible(&r), "{tool}");
    }
    let r = own_record(1, RecordKind::Admin, "admin.budget.refund", Decision::Allow);
    assert!(!crate::sqlite::slack_eligible(&r));
    // `[admin] token` itself is an operator.
    let mut r = revocation(1);
    r.originating_subject = "urn:attenuo:admin".into();
    assert!(crate::sqlite::slack_eligible(&r));
}

/// The record of a revocation that revoked leases and then failed takes the slack as the record
/// of one that finished does; no other tool's or kind's record with that reason does.
#[test]
fn an_unfinished_revocation_may_use_the_slack() {
    const UNFINISHED: &str = "admin_action_unfinished";
    let mut r = revocation(1);
    r.reason = UNFINISHED.into();
    assert!(crate::sqlite::slack_eligible(&r));
    let mut other = r.clone();
    other.tool = "admin.console.revoke".into();
    assert!(!crate::sqlite::slack_eligible(&other));
    r.decision = Decision::Deny;
    assert!(!crate::sqlite::slack_eligible(&r));
    for tool in ["admin.keys.reload", "admin.lease.revoke"] {
        let mut r = own_record(1, RecordKind::Admin, tool, Decision::Allow);
        r.reason = UNFINISHED.into();
        assert!(!crate::sqlite::slack_eligible(&r), "{tool}");
    }
}

/// `checkpoint_signed` asks the external signer within the signing budget: the deadline it
/// passes is at most `SIGNING_BUDGET` from now.
#[test]
fn a_checkpoint_of_the_head_is_signed_within_the_budget() {
    let (switch, _, log) = switched_log(100);
    log.append(record(0)).unwrap();
    let asked = std::time::Instant::now();
    log.checkpoint_signed(datetime!(2026-10-23 13:00 UTC))
        .unwrap();
    let deadline = switch
        .deadline
        .lock()
        .unwrap()
        .expect("a deadline was given");
    assert!(deadline > asked);
    assert!(deadline <= std::time::Instant::now() + super::log::SIGNING_BUDGET);
}

/// SR-50 for a missed boundary: at `durability = "normal"`, the checkpoint of the head that
/// the signer makes after a gap (the boundary at 2 was missed while it was down) commits at
/// `synchronous=FULL`, as one at a boundary does.
#[test]
fn a_checkpoint_of_the_head_after_a_gap_is_synced_sr50() {
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let (switch, external) = switched_issuer();
    let log = SqliteAudit::open_with(dir.path().join("audit.db"), Durability::Normal)
        .unwrap()
        .with_checkpointing(external.detached_signer(), 2)
        .with_probe(Arc::clone(&events));
    log.append(record(0)).unwrap();
    switch.set(SwitchMode::Down);
    log.append(record(1)).unwrap();
    log.append(record(2)).unwrap();
    assert!(log.settle_checkpoints().is_err());
    switch.set(SwitchMode::Good);
    events.lock().unwrap().clear();
    settle(&log);
    assert_eq!(log.last_checkpoint().unwrap().unwrap().seq, 3);
    assert_eq!(*events.lock().unwrap(), ["checkpoint 3 synchronous=2"]);
    assert_eq!(synchronous(&log), SYNC_NORMAL);
}

/// M-2: in a batch, the slack is used only when every record in it may use it; a batch with
/// one ordinary record at the bound is retried one record at a time, and only the
/// revocations are written. Every 2: the ordinary bound is seq 3, the slack's seq 5.
#[test]
fn a_mixed_batch_at_a_boundary_writes_only_its_slack_records() {
    let (switch, _, log) = switched_log(2);
    log.append(record(0)).unwrap();
    switch.set(SwitchMode::Down);
    log.append(record(1)).unwrap();
    log.append(record(2)).unwrap();
    let results = log.inner.append_batch_with(
        vec![revocation(3), record(4), revocation(5)],
        false,
        &[true, false, true],
    );
    assert!(results[0].is_ok());
    assert!(matches!(results[1], Err(AuditError::Signer(_))));
    assert!(results[2].is_ok());
    assert_eq!(log.len().unwrap(), 5);
}

/// The slack follows the caller's flag too: an eligible record appended without it does not
/// take the slack, even in a batch with records that do.
#[test]
fn a_record_appended_without_the_slack_flag_does_not_take_it() {
    // Every 4: ordinary records are written up to seq 7; the batch runs from seq 8, in the
    // slack.
    let (switch, _, log) = switched_log(4);
    log.append(record(0)).unwrap();
    switch.set(SwitchMode::Down);
    for i in 1..7 {
        log.append(record(i)).unwrap();
    }
    let results = log.inner.append_batch_with(
        vec![revocation(7), revocation(8), revocation(9)],
        false,
        &[true, true, false],
    );
    assert!(results[0].is_ok());
    assert!(results[1].is_ok());
    // The last one was not appended with the slack.
    assert!(matches!(results[2], Err(AuditError::Signer(_))));
    assert_eq!(log.len().unwrap(), 9);
}

/// The signing budget is well under the SQLite busy timeout a lease revocation waits for, and
/// the slack is fixed at 64 at most.
#[test]
fn the_signing_budget_and_the_slack_are_bounded() {
    assert!(super::log::SIGNING_BUDGET * 2 <= super::connection::BUSY_TIMEOUT);
    assert_eq!(super::log::checkpoint_slack(1), 1);
    assert_eq!(super::log::checkpoint_slack(64), 64);
    assert_eq!(super::log::checkpoint_slack(1000), 64);
}

/// `audit backup` of a log with an external signer that went down: records written in the
/// checkpoint slack past the ordinary bound, a checkpoint of the head at a seq that is not a
/// multiple of `checkpoint_every` once the signer is back, and a timer checkpoint between
/// multiples. The copy holds the same entries and checkpoints, and verifies against the key.
#[test]
fn a_backup_keeps_slack_records_and_checkpoints_between_multiples() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let (switch, external) = switched_issuer();
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(external.detached_signer(), 4);
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    switch.set(SwitchMode::Down);
    for i in 3..7 {
        log.append(record(i)).unwrap();
    }
    assert!(matches!(log.append(record(7)), Err(AuditError::Signer(_))));
    for i in 7..10 {
        log.append_with_slack(revocation(i)).unwrap();
    }
    assert_eq!(log.len().unwrap(), 10);
    assert!(log.last_checkpoint().unwrap().is_none());
    switch.set(SwitchMode::Good);
    log.append(record(10)).unwrap();
    log.append(record(11)).unwrap();
    log.append(record(12)).unwrap();
    log.checkpoint_signed(datetime!(2026-11-30 12:00 UTC))
        .unwrap();
    log.append(record(13)).unwrap();
    settle(&log);

    let source = log.checkpoints_between(0, 100).unwrap();
    assert!(
        source.iter().any(|c| c.seq % 4 != 0),
        "a checkpoint between multiples: {:?}",
        source.iter().map(|c| c.seq).collect::<Vec<_>>()
    );

    let out = dir.path().join("copy.sqlite");
    let report = crate::sqlite::backup(&path, &out).unwrap();
    assert!(report.state.chain.ok, "{:?}", report.state.chain);
    assert!(report.consistent(), "{:?}", report.checkpoint_problems);
    let newest = source.last().unwrap();
    assert_eq!(
        report.newest_checkpoint,
        Some((newest.seq, newest.head_hash.clone()))
    );

    let copy = SqliteAudit::open(&out).unwrap();
    assert_eq!(copy.len().unwrap(), log.len().unwrap());
    assert_eq!(copy.checkpoints_between(0, 100).unwrap(), source);
    assert!(
        copy.verify_chain_signed(&checkpoint_keys(&[&external]))
            .unwrap()
            .ok
    );
}

// ---- `audit backup` guards (crate::sqlite::backup)

use super::backup::hooks as backup_hooks;
use super::BackupError;

/// A file-backed log of `n` entries, checkpointed every 4 by a good signer; closed again.
fn backup_source(dir: &std::path::Path, n: i64) -> (PathBuf, attenuo_token::Issuer) {
    let path = dir.join("audit.sqlite");
    let (_switch, issuer) = switched_issuer();
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4);
    for i in 0..n {
        log.append(record(i)).unwrap();
    }
    drop(log);
    (path, issuer)
}

fn refused_code(r: Result<crate::sqlite::BackupReport, BackupError>) -> &'static str {
    match r {
        Err(BackupError::Refused { code, .. }) => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn mismatches(r: Result<crate::sqlite::BackupReport, BackupError>) -> Vec<String> {
    match r {
        Err(BackupError::Mismatch { mismatches }) => mismatches,
        other => panic!("expected a mismatch, got {other:?}"),
    }
}

/// No file next to the database that SQLite or the writer reads is ever a backup's `out`,
/// however its directory or name is spelled, and nothing is created there.
#[test]
fn a_backup_refuses_the_databases_own_files() {
    let dir = tempfile::tempdir().unwrap();
    let (db, _) = backup_source(dir.path(), 2);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path(), &link).unwrap();
    let spellings = |name: &str| {
        vec![
            dir.path().join(name),
            dir.path().join(".").join(name),
            dir.path().join("sub").join("..").join(name),
            link.join(name),
        ]
    };
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    for name in [
        "audit.sqlite",
        "audit.sqlite-wal",
        "audit.sqlite-shm",
        "audit.sqlite-journal",
        "audit.sqlite.lock",
        "AUDIT.sqlite-Journal",
    ] {
        for out in spellings(name) {
            let existed = out.exists();
            assert_eq!(
                refused_code(crate::sqlite::backup(&db, &out)),
                "same_file",
                "{}",
                out.display()
            );
            assert_eq!(out.exists(), existed, "{}", out.display());
        }
    }
    // Another name in the same directory is fine.
    let ok = crate::sqlite::backup(&db, &dir.path().join("audit.sqlite-copy")).unwrap();
    assert!(ok.consistent());
}

/// A row changed behind the chain's back: the backup is written and kept as evidence, but is
/// not consistent (the CLI exits 2).
#[test]
fn a_backup_of_a_tampered_log_is_kept_but_not_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let (db, _) = backup_source(dir.path(), 5);
    Connection::open(&db)
        .unwrap()
        .execute(
            "UPDATE audit SET record_json = replace(record_json, 'agent:planner', 'agent:plannex') \
             WHERE seq = 2",
            [],
        )
        .unwrap();
    let out = dir.path().join("copy.sqlite");
    let report = crate::sqlite::backup(&db, &out).unwrap();
    assert!(!report.state.chain.ok, "{:?}", report.state.chain);
    assert!(!report.consistent());
    assert!(out.is_file());
}

#[test]
fn a_backup_refuses_a_file_that_is_not_attenuos_or_at_another_schema() {
    let dir = tempfile::tempdir().unwrap();
    // A SQLite file at the right version number, but not an audit log.
    let other = dir.path().join("other.sqlite");
    let conn = Connection::open(&other).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA journal_mode=WAL; CREATE TABLE t (a); PRAGMA user_version = {};",
        super::migrations::SCHEMA_VERSION
    ))
    .unwrap();
    drop(conn);
    assert_eq!(
        refused_code(crate::sqlite::backup(&other, &dir.path().join("a"))),
        "not_attenuo"
    );
    // An audit log one version behind (not migrated yet), and one ahead.
    let (db, _) = backup_source(dir.path(), 2);
    for version in [
        super::migrations::SCHEMA_VERSION - 1,
        super::migrations::SCHEMA_VERSION + 1,
    ] {
        Connection::open(&db)
            .unwrap()
            .execute_batch(&format!("PRAGMA user_version = {version};"))
            .unwrap();
        let out = dir.path().join(format!("v{version}"));
        assert_eq!(
            refused_code(crate::sqlite::backup(&db, &out)),
            "schema_version"
        );
        assert!(!out.exists());
    }
}

/// A file whose index disagrees with its table fails `PRAGMA integrity_check`: the copy is
/// refused and deleted.
#[test]
fn a_backup_that_fails_the_integrity_check_is_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let (db, _) = backup_source(dir.path(), 2);
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TABLE junk (a INTEGER, b INTEGER); CREATE INDEX junk_a ON junk(a); \
         INSERT INTO junk VALUES (1, 10), (2, 20);",
    )
    .unwrap();
    conn.execute_batch(
        "PRAGMA writable_schema = ON; \
         UPDATE sqlite_master SET sql = 'CREATE INDEX junk_a ON junk(b)' WHERE name = 'junk_a'; \
         PRAGMA writable_schema = OFF;",
    )
    .unwrap();
    drop(conn);
    let out = dir.path().join("copy.sqlite");
    let m = mismatches(crate::sqlite::backup(&db, &out));
    assert!(m.iter().any(|m| m.contains("integrity_check")), "{m:?}");
    assert!(!out.exists());
}

/// The copy must be the snapshot the marker was read in: a marker that differs from the
/// copy is a mismatch, and the copy is deleted.
#[test]
fn a_backup_whose_copy_differs_from_the_snapshot_is_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let (db, _) = backup_source(dir.path(), 3);
    backup_hooks::set(|seen| seen.add_entries(1));
    let out = dir.path().join("copy.sqlite");
    let r = crate::sqlite::backup(&db, &out);
    backup_hooks::clear();
    let m = mismatches(r);
    assert!(m.iter().any(|m| m.contains("snapshot had")), "{m:?}");
    assert!(!out.exists());
}

/// A writer that commits between the marker and the page copy: inside the one read
/// transaction the copy is still the snapshot the marker saw. Without the transaction the
/// copy would hold the new entry and differ from the marker.
#[test]
fn a_backup_copies_the_snapshot_its_marker_saw() {
    let dir = tempfile::tempdir().unwrap();
    let (db, issuer) = backup_source(dir.path(), 3);
    let writer = SqliteAudit::open(&db)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4);
    let mut once = Some(writer);
    backup_hooks::set(move |_| {
        if let Some(w) = once.take() {
            w.append(record(3)).unwrap();
        }
    });
    let out = dir.path().join("copy.sqlite");
    let r = crate::sqlite::backup(&db, &out);
    backup_hooks::clear();
    let report = r.unwrap();
    assert_eq!(report.state.entries, 3);
    assert!(report.consistent());
    let now: i64 = Connection::open(&db)
        .unwrap()
        .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(now, 4, "the writer committed during the backup");
}

/// The keyless checkpoint check: a stored checkpoint past the head, or naming another hash
/// than the entry at its seq, makes the backup inconsistent (the chain itself is fine).
#[test]
fn a_backup_finds_checkpoints_that_do_not_fit_the_entries() {
    let dir = tempfile::tempdir().unwrap();
    let (db, _) = backup_source(dir.path(), 7);
    let insert = |seq: i64, hash: &str| {
        Connection::open(&db)
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO checkpoints (seq, head_hash, at, kid, signature) \
                 VALUES (?1, ?2, '2026-11-30T00:00:00Z', 'k', 's')",
                rusqlite::params![seq, hash],
            )
            .unwrap();
    };
    let good = crate::sqlite::backup(&db, &dir.path().join("good")).unwrap();
    assert!(good.consistent(), "{:?}", good.checkpoint_problems);

    insert(10, &"ab".repeat(32));
    let past = crate::sqlite::backup(&db, &dir.path().join("past")).unwrap();
    assert!(past.state.chain.ok);
    assert!(!past.consistent());
    assert!(
        past.checkpoint_problems
            .iter()
            .any(|p| p.contains("seq 10 is past the head 7")),
        "{:?}",
        past.checkpoint_problems
    );

    Connection::open(&db)
        .unwrap()
        .execute("DELETE FROM checkpoints WHERE seq = 10", [])
        .unwrap();
    insert(4, &"cd".repeat(32));
    let other = crate::sqlite::backup(&db, &dir.path().join("other")).unwrap();
    assert!(
        other
            .checkpoint_problems
            .iter()
            .any(|p| p.contains("seq 4 names another hash")),
        "{:?}",
        other.checkpoint_problems
    );
}

/// A checkpoint whose seq or hash has another type than its column's is named, each on a line
/// of its own beside the others, and the copy is kept: a damaged file is what a copy is kept
/// as evidence of. The newest checkpoint is left out of the report when it is the one.
#[test]
fn a_backup_names_each_checkpoint_that_does_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let (db, _) = backup_source(dir.path(), 7);
    Connection::open(&db)
        .unwrap()
        .execute_batch(&format!(
            "DELETE FROM checkpoints; \
             INSERT INTO checkpoints (seq, head_hash, at, kid, signature) VALUES \
                 (2, '{hash}', 't', 'k', 's'), (4, x'00ff', 't', 'k', 's'), \
                 (6, '{hash}', 't', 'k', 's'), (7, x'00ff', 't', 'k', 's')",
            hash = "cd".repeat(32)
        ))
        .unwrap();
    let out = dir.path().join("copy");
    let r = crate::sqlite::backup(&db, &out).unwrap();
    assert_eq!(
        r.checkpoint_problems,
        [
            "the stored checkpoint at seq 2 names another hash than the entry at that seq",
            "the hash of the stored checkpoint at seq 4 is no text",
            "the stored checkpoint at seq 6 names another hash than the entry at that seq",
            "the hash of the stored checkpoint at seq 7 is no text",
        ]
    );
    assert_eq!(r.newest_checkpoint, None);
    assert!(!r.consistent());
    assert!(out.is_file());
}

/// What `integrity_check` finds is the answer also when the walk of the chains would fail on
/// the same damaged file.
#[test]
fn a_backup_reports_the_integrity_check_before_the_walk() {
    let dir = tempfile::tempdir().unwrap();
    let (db, _) = backup_source(dir.path(), 2);
    // A `chain_meta` row of a form no build writes: the table's own check refuses it, and
    // the walk cannot read it.
    Connection::open(&db)
        .unwrap()
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON; \
             INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash, base_seq) \
             VALUES ('acme', 3, 1, printf('%064d', 0), 0)",
        )
        .unwrap();
    let out = dir.path().join("copy.sqlite");
    let m = mismatches(crate::sqlite::backup(&db, &out));
    assert!(m.iter().any(|m| m.contains("integrity_check")), "{m:?}");
    assert!(!out.exists());
}

/// After a prune the checkpoints and the anchor fit: the anchor's checkpoint, its prune
/// record, and the checkpoints after it. A broken anchor link is found.
#[test]
fn a_backup_of_a_pruned_log_is_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let (_switch, issuer) = switched_issuer();
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4);
    for i in 0..9 {
        log.append(record(i)).unwrap();
    }
    let limits = crate::sqlite::PruneLimits {
        min_age: time::Duration::days(90),
        sink: None,
        now: datetime!(2027-06-01 00:00 UTC),
    };
    log.prune_through(4, None, &limits, |args| {
        let mut r = own_record(
            99,
            RecordKind::Admin,
            crate::checkpoint::PRUNE_TOOL,
            Decision::Allow,
        );
        r.arguments_digest = ToolCall::new("attenuo", crate::checkpoint::PRUNE_TOOL, args.clone())
            .arguments_digest();
        r
    })
    .unwrap();
    while !log.prune_step(100).unwrap().done {}
    log.append(record(10)).unwrap();
    assert!(
        log.verify_chain_signed(&checkpoint_keys(&[&issuer]))
            .unwrap()
            .ok
    );
    let report = crate::sqlite::backup(&path, &dir.path().join("copy")).unwrap();
    assert!(report.consistent(), "{:?}", report.checkpoint_problems);

    log.with_connection(|c| {
        c.execute("UPDATE audit_anchors SET previous_through_seq = 2", [])?;
        Ok(())
    })
    .unwrap();
    let broken = crate::sqlite::backup(&path, &dir.path().join("broken")).unwrap();
    assert!(
        broken
            .checkpoint_problems
            .iter()
            .any(|p| p.contains("previous_through_seq")),
        "{:?}",
        broken.checkpoint_problems
    );
}

/// Partial files of a backup to the same name whose process died are removed; those of a
/// live process and of other names are left. Where it cannot be told whether a process runs
/// (not Linux), all of them are left.
#[test]
fn a_backup_removes_stale_partial_files() {
    let dir = tempfile::tempdir().unwrap();
    let (db, _) = backup_source(dir.path(), 2);
    let dead = u32::MAX; // no such process
    let stale = [
        dir.path().join(format!(".copy.sqlite.partial-{dead}")),
        dir.path()
            .join(format!(".copy.sqlite.partial-{dead}-journal")),
    ];
    let kept = [
        dir.path().join(".copy.sqlite.partial-1"), // pid 1 runs
        dir.path().join(format!(".other.sqlite.partial-{dead}")),
        dir.path().join(format!(".copy.sqlite.partial-{dead}-x")),
    ];
    for p in stale.iter().chain(&kept) {
        std::fs::write(p, b"x").unwrap();
    }
    let report = crate::sqlite::backup(&db, &dir.path().join("copy.sqlite")).unwrap();
    // Only Linux can tell whether a process still runs; elsewhere nothing is removed.
    let mut want = if cfg!(target_os = "linux") {
        stale.to_vec()
    } else {
        Vec::new()
    };
    want.sort();
    let want: Vec<PathBuf> = want.iter().map(|p| super::fence::resolve(p)).collect();
    let got: Vec<PathBuf> = report
        .removed_partials
        .iter()
        .map(|p| super::fence::resolve(p))
        .collect();
    assert_eq!(got, want);
    assert!(stale
        .iter()
        .all(|p| p.exists() != cfg!(target_os = "linux")));
    assert!(kept.iter().all(|p| p.exists()));
}

/// The plans of the statements `add_spans` prepares, explained from the same constants: the
/// run's count by its primary key, the probe and the recount from the `(chain_id, seq)` index,
/// the oldest results in `seq` order from that index with no sort or temporary table (so the
/// rows come one result at a time and the read stops where the eviction does), and the writes
/// by key.
#[test]
fn add_spans_reads_and_writes_by_key_and_index() {
    use super::span_counts::{
        DELETE_COUNT, DELETE_RESULT, HAS_ROWS, INSERT_SPAN, OLDEST_RESULTS, READ_COUNT, RECOUNT,
        WRITE_COUNT,
    };
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let plan = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> Vec<String> {
        store
            .with_connection(|c| {
                let mut stmt = c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let rows = stmt
                    .query_map(params, |r| r.get::<_, String>(3))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
    };
    let run: &dyn rusqlite::ToSql = &"run";
    let seq: &dyn rusqlite::ToSql = &1_i64;
    let hash: &dyn rusqlite::ToSql = &vec![0_u8; 32];
    let t: &dyn rusqlite::ToSql = &"default";
    assert_eq!(
        plan(READ_COUNT, &[run, t]),
        ["SEARCH run_span_counts USING PRIMARY KEY (chain_id=?)"]
    );
    assert_eq!(
        plan(HAS_ROWS, &[run, t]),
        [
            "SCAN CONSTANT ROW",
            "SCALAR SUBQUERY 1",
            "SEARCH run_spans USING COVERING INDEX run_spans_seq_idx (chain_id=?)"
        ]
    );
    assert_eq!(
        plan(RECOUNT, &[run, t]),
        ["SEARCH run_spans USING COVERING INDEX run_spans_seq_idx (chain_id=?)"]
    );
    assert_eq!(
        plan(OLDEST_RESULTS, &[run, t]),
        ["SEARCH run_spans USING COVERING INDEX run_spans_seq_idx (chain_id=?)"]
    );
    // The tenant is the index's last column (migration 11), so one result's rows are found
    // by the whole index key.
    assert_eq!(
        plan(DELETE_RESULT, &[run, seq, t]),
        ["SEARCH run_spans USING COVERING INDEX run_spans_seq_idx (chain_id=? AND seq=? AND tenant=?)"]
    );
    assert_eq!(
        plan(DELETE_COUNT, &[run, t]),
        ["SEARCH run_span_counts USING PRIMARY KEY (chain_id=?)"]
    );
    // An insert has no plan rows; it must at least prepare against the schema.
    assert!(plan(INSERT_SPAN, &[run, hash, seq, t]).is_empty());
    assert!(plan(WRITE_COUNT, &[run, seq, t]).is_empty());
}

/// A database fault reads as it did before it was made backend-neutral: `sqlite error: `
/// and `rusqlite`'s text, with the `rusqlite` error as its source.
#[test]
fn a_database_fault_reads_as_an_sqlite_error_with_its_source() {
    let conn = Connection::open_in_memory().unwrap();
    let missing: AuditError = conn
        .execute("INSERT INTO nope VALUES (1)", [])
        .unwrap_err()
        .into();
    let none: AuditError = rusqlite::Error::QueryReturnedNoRows.into();
    for (e, text) in [
        (&missing, "no such table: nope"),
        (&none, "Query returned no rows"),
    ] {
        assert!(matches!(e, AuditError::Database(d) if d.backend() == "sqlite"));
        assert_eq!(e.to_string(), format!("sqlite error: {text}"));
        let source = std::error::Error::source(e).expect("a source");
        assert_eq!(source.to_string(), text);
        assert!(source.downcast_ref::<rusqlite::Error>().is_some());
    }
    let AuditError::Database(d) = &none else {
        unreachable!()
    };
    assert!(matches!(
        d.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::QueryReturnedNoRows)
    ));
}

/// The source of the SQLite store's statements as Rust reads its string literals: a `\` at a
/// line's end drops the line break and the next line's leading spaces.
fn store_source() -> String {
    let mut text = String::new();
    for src in [
        include_str!("leases.rs"),
        include_str!("budgets.rs"),
        include_str!("approvals.rs"),
        include_str!("tenant_retention.rs"),
    ] {
        let mut rest = src;
        while let Some(at) = rest.find("\\\n") {
            text.push_str(&rest[..at]);
            rest = rest[at + 2..].trim_start_matches([' ', '\t']);
        }
        text.push_str(rest);
    }
    text
}

/// ADR-0039, plan PR 3: the tenant filter keeps each hot statement of the SQLite store on the
/// index it used without it. The ids of leases, approvals and counters are unique across the
/// store, so a read by id searches its key and checks the tenant on the one row; the key of
/// `lease_sessions` starts with the tenant. The prune walks page through the rowid and skip
/// the rows of other tenants: each tenant's pass reads every tenant's rows of the table once
/// per sweep (the cost is in docs/design/server.md, migration 11). Each statement is checked against the
/// store's source, so a change to one there fails here until its plan is checked again.
#[test]
fn the_tenant_filter_keeps_each_hot_statement_on_its_index() {
    let source = store_source();
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "is_active and get: one lease by id",
            "SELECT parent, expires_at, revoked_at, revoke_reason FROM leases \
             WHERE id = ?1 AND tenant = ?2",
            &["SEARCH leases USING INDEX sqlite_autoindex_leases_1 (id=?)"],
        ),
        (
            "approval by id",
            "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE id = ?1 AND tenant = ?2",
            &["SEARCH approvals USING INDEX sqlite_autoindex_approvals_1 (id=?)"],
        ),
        (
            "budget charge: the counter",
            "SELECT used FROM budget_counters WHERE lease = ?1 AND cap = ?2 AND kind = ?3 \
             AND arg = ?4 AND value = ?5 AND tenant = ?6",
            &[
                "SEARCH budget_counters USING INDEX sqlite_autoindex_budget_counters_1 \
               (lease=? AND cap=? AND kind=? AND arg=? AND value=?)",
            ],
        ),
        (
            "budget refund: the counter written back",
            "UPDATE budget_counters SET used = ?6 WHERE lease = ?1 AND cap = ?2 AND kind = ?3 \
             AND arg = ?4 AND value = ?5 AND tenant = ?7",
            &[
                "SEARCH budget_counters USING INDEX sqlite_autoindex_budget_counters_1 \
               (lease=? AND cap=? AND kind=? AND arg=? AND value=?)",
            ],
        ),
        (
            "user window charge: the counter",
            "SELECT used FROM user_windows WHERE user = ?1 AND window_kind = ?2 \
             AND window_start = ?3 AND tool = ?4 AND measure = ?5 AND tenant = ?6",
            &["SEARCH user_windows USING PRIMARY KEY \
               (user=? AND window_kind=? AND window_start=? AND tool=? AND measure=?)"],
        ),
        (
            "session binding lookup",
            "SELECT server, chain_id, bound_at FROM lease_sessions WHERE tenant = ?1 \
             AND session = ?2 ORDER BY server",
            &[
                "SEARCH lease_sessions USING INDEX sqlite_autoindex_lease_sessions_1 \
               (tenant=? AND session=?)",
            ],
        ),
        (
            "prune walk: leases",
            "SELECT l.rowid, l.id, (l.parent IS NULL OR NOT EXISTS (SELECT 1 FROM leases p \
             WHERE p.id = l.parent AND p.tenant = l.tenant)), l.parent, l.expires_at, \
             l.revoked_at FROM leases l WHERE l.rowid > ?1 AND +l.tenant = ?3 \
             ORDER BY l.rowid LIMIT ?2",
            &[
                "SEARCH l USING INTEGER PRIMARY KEY (rowid>?)",
                "CORRELATED SCALAR SUBQUERY 1",
                "SEARCH p USING INDEX sqlite_autoindex_leases_1 (id=?)",
            ],
        ),
        (
            "tenant quota: live leases surely after now",
            "SELECT count(*) FROM leases WHERE tenant = ?1 AND expires_at >= ?2 \
             AND substr(expires_at, -1) = 'Z' AND revoked_at IS NULL",
            // A covering read since SQLite 3.55, here and in the first read of the next
            // statement: the index holds every column the statement names once its own
            // `WHERE revoked_at IS NULL` stands for that term.
            &[
                "SEARCH leases USING COVERING INDEX leases_tenant_expiry_idx (tenant=? AND expires_at>?)",
            ],
        ),
        (
            "tenant quota: live leases of the second of now, and not in UTC",
            "SELECT expires_at FROM leases WHERE tenant = ?1 AND expires_at >= ?2 \
             AND expires_at < ?3 AND substr(expires_at, -1) = 'Z' AND revoked_at IS NULL \
             UNION ALL SELECT expires_at FROM leases \
             INDEXED BY leases_tenant_offset_idx WHERE tenant = ?1 \
             AND substr(expires_at, -1) <> 'Z' AND revoked_at IS NULL",
            &[
                "COMPOUND QUERY",
                "LEFT-MOST SUBQUERY",
                "SEARCH leases USING COVERING INDEX leases_tenant_expiry_idx (tenant=? AND expires_at>? AND expires_at<?)",
                "UNION ALL",
                "SEARCH leases USING INDEX leases_tenant_offset_idx (tenant=?)",
            ],
        ),
        (
            "tenant quota: pending approvals surely after now",
            "SELECT count(*) FROM approvals a JOIN leases l \
             ON l.id = a.lease AND l.tenant = a.tenant \
             WHERE a.tenant = ?1 AND a.state = 'pending' AND a.expires_at >= ?2 \
             AND substr(a.expires_at, -1) = 'Z' AND l.revoked_at IS NULL",
            &[
                "SEARCH a USING INDEX approvals_tenant_pending_idx (tenant=? AND expires_at>?)",
                "SEARCH l USING INDEX sqlite_autoindex_leases_1 (id=?)",
            ],
        ),
        (
            "tenant quota: pending approvals of the second of now, and not in UTC",
            "SELECT a.expires_at FROM approvals a JOIN leases l \
         ON l.id = a.lease AND l.tenant = a.tenant \
         WHERE a.tenant = ?1 AND a.state = 'pending' AND a.expires_at >= ?2 \
         AND a.expires_at < ?3 AND substr(a.expires_at, -1) = 'Z' AND l.revoked_at IS NULL \
         UNION ALL SELECT a.expires_at FROM approvals a JOIN leases l \
         ON l.id = a.lease AND l.tenant = a.tenant \
         WHERE a.tenant = ?1 AND a.state = 'pending' AND substr(a.expires_at, -1) <> 'Z' \
         AND l.revoked_at IS NULL",
            &[
                "COMPOUND QUERY",
                "LEFT-MOST SUBQUERY",
                "SEARCH a USING INDEX approvals_tenant_pending_idx (tenant=? AND expires_at>? AND expires_at<?)",
                "SEARCH l USING INDEX sqlite_autoindex_leases_1 (id=?)",
                "UNION ALL",
                "SEARCH a USING INDEX approvals_tenant_pending_offset_idx (tenant=?)",
                "SEARCH l USING INDEX sqlite_autoindex_leases_1 (id=?)",
            ],
        ),
        (
            "prune walk: a lease's children",
            "SELECT l.id, l.expires_at, l.revoked_at, EXISTS (SELECT 1 FROM leases c \
             WHERE c.parent = l.id AND +c.tenant = l.tenant) FROM leases l \
             INDEXED BY leases_parent_idx WHERE l.parent = ?1 AND l.tenant = ?4 \
             AND l.rowid > coalesce((SELECT rowid FROM leases WHERE id = ?2 AND tenant = ?4), 0) \
             ORDER BY l.rowid",
            &[
                "SEARCH l USING INDEX leases_parent_idx (parent=? AND rowid>?)",
                "SCALAR SUBQUERY 2",
                "SEARCH leases USING INDEX sqlite_autoindex_leases_1 (id=?)",
                "CORRELATED SCALAR SUBQUERY 1",
                "SEARCH c USING INDEX leases_parent_idx (parent=?)",
            ],
        ),
        (
            "prune walk: session bindings, on the rowid and with no sort",
            "SELECT s.rowid, l.expires_at, l.revoked_at FROM lease_sessions s \
             LEFT JOIN leases l ON l.id = s.chain_id AND l.tenant = s.tenant \
             WHERE s.rowid > ?1 AND +s.tenant = ?3 ORDER BY s.rowid LIMIT ?2",
            &[
                "SEARCH s USING INTEGER PRIMARY KEY (rowid>?)",
                "SEARCH l USING INDEX sqlite_autoindex_leases_1 (id=?) LEFT-JOIN",
            ],
        ),
        (
            "prune walk: budget charges",
            "SELECT rowid, decision_id FROM budget_charges WHERE rowid > ?1 AND tenant = ?3 \
             ORDER BY rowid LIMIT ?2",
            &["SEARCH budget_charges USING INTEGER PRIMARY KEY (rowid>?)"],
        ),
        (
            "prune walk: budget counters",
            "SELECT b.rowid, EXISTS (SELECT 1 FROM leases l WHERE l.id = b.lease \
             AND l.tenant = b.tenant) OR EXISTS (SELECT 1 FROM budget_charges c \
             WHERE c.lease = b.lease AND c.tenant = b.tenant) FROM budget_counters b \
             WHERE b.rowid > ?1 AND b.tenant = ?3 ORDER BY b.rowid LIMIT ?2",
            &[
                "SEARCH b USING INTEGER PRIMARY KEY (rowid>?)",
                "CORRELATED SCALAR SUBQUERY 1",
                "SEARCH l USING INDEX sqlite_autoindex_leases_1 (id=?)",
                "CORRELATED SCALAR SUBQUERY 2",
                "SEARCH c USING INDEX budget_charges_counter_idx (lease=?)",
            ],
        ),
        (
            "pending approvals of one run (the per-run cap), by the run",
            "SELECT a.expires_at FROM approvals a JOIN leases l \
         ON l.id = a.lease AND l.tenant = a.tenant \
         WHERE a.chain_id = ?1 AND +a.tenant = ?2 AND a.state = 'pending' AND l.revoked_at IS NULL",
            &[
                "SEARCH a USING INDEX approvals_call_idx (chain_id=?)",
                "SEARCH l USING INDEX sqlite_autoindex_leases_1 (id=?)",
            ],
        ),
        (
            "approvals listing: the floor of a slice, below a position",
            "SELECT min(position) FROM (SELECT position FROM approvals \
             WHERE position < ?1 ORDER BY position DESC LIMIT ?2)",
            &[
                "CO-ROUTINE (subquery-1)",
                "SEARCH approvals USING INTEGER PRIMARY KEY (rowid<?)",
                "SEARCH (subquery-1)",
            ],
        ),
        (
            "approvals listing: one slice, down from a position to its floor",
            "SELECT {APPROVAL_COLUMNS}, position FROM approvals \
             WHERE position < ?1 AND position >= ?2 AND +tenant = ?3 \
             AND (?4 IS NULL OR chain_id = ?4) AND (?5 IS NULL OR state = ?5) \
             ORDER BY position DESC LIMIT ?6",
            &["SEARCH approvals USING INTEGER PRIMARY KEY (rowid>? AND rowid<?)"],
        ),
        (
            "tenant retention: the first record of a live run, by the root leases",
            "SELECT MIN((SELECT a.seq FROM tenant_audit a \
                 WHERE a.tenant = ?1 AND a.chain_id = l.id ORDER BY a.seq LIMIT 1)) \
                 FROM leases l WHERE +l.tenant = ?1 AND l.parent IS NULL",
            &[
                "SEARCH l USING INDEX leases_parent_idx (parent=?)",
                "CORRELATED SCALAR SUBQUERY 1",
                "SEARCH a USING COVERING INDEX tenant_audit_chain_id_idx (tenant=? AND chain_id=?)",
            ],
        ),
        (
            "prune walk: approvals",
            "SELECT a.rowid, a.created_at, a.decided_at, a.expires_at, EXISTS (SELECT 1 \
             FROM leases l WHERE l.tenant = a.tenant AND (l.id = a.lease OR l.id = a.chain_id)) \
             FROM approvals a WHERE a.rowid > ?1 AND +a.tenant = ?3 ORDER BY a.rowid LIMIT ?2",
            &[
                "SEARCH a USING INTEGER PRIMARY KEY (rowid>?)",
                "CORRELATED SCALAR SUBQUERY 1",
                "SEARCH l USING INDEX sqlite_autoindex_leases_1 (id=?)",
            ],
        ),
    ];
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    for (what, sql, want) in cases {
        assert!(
            source.contains(sql),
            "{what}: not in the store's source: {sql}"
        );
        let sql = sql.replace("{APPROVAL_COLUMNS}", super::approvals::APPROVAL_COLUMNS);
        let got = store.with_connection(|c| Ok(plan_of(c, &sql))).unwrap();
        assert_eq!(&got, want, "{what}");
        assert!(
            !got.iter()
                .any(|l| l.starts_with("SCAN") || l.contains("TEMP B-TREE")),
            "{what}: {got:?}"
        );
    }
    // The subtree walk of a revocation (`subtree_ids!`, built with `concat!`): the root by its
    // id, then each level by `leases_parent_idx`.
    let subtree = "SELECT id FROM leases WHERE revoked_at IS NULL AND +tenant = ?2 AND id IN (\
         WITH RECURSIVE sub(id) AS ( SELECT id FROM leases WHERE id = ?1 AND tenant = ?2 UNION \
         SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id AND +l.tenant = ?2 ) \
         SELECT id FROM sub)";
    for piece in [
        "SELECT id FROM leases WHERE revoked_at IS NULL AND +tenant = ?2 AND id IN (",
        "SELECT id FROM leases WHERE id = ?1 AND tenant = ?2 ",
        "SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id AND +l.tenant = ?2 ",
    ] {
        assert!(source.contains(piece), "not in the store's source: {piece}");
    }
    // The statements around the subtree walk (a revocation, its count and its rows): each
    // finds the walk's ids by the key of `id`, never by an index of the tenant.
    let walk = "SEARCH l USING INDEX leases_parent_idx (parent=?)";
    let by_id = "SEARCH leases USING INDEX sqlite_autoindex_leases_1 (id=?)";
    let around: [(&str, &str); 3] = [
        (
            "UPDATE leases SET revoked_at = ?3, revoke_reason = ?4 \
             WHERE revoked_at IS NULL AND +tenant = ?2 AND id IN (",
            "",
        ),
        (
            "SELECT COUNT(*) FROM leases WHERE revoked_at IS NULL AND +tenant = ?2 AND id IN (",
            "",
        ),
        (
            "SELECT id, parent, expires_at, revoked_at, revoke_reason FROM leases \
             WHERE +tenant = ?2 AND id IN (",
            "LIMIT ?3",
        ),
    ];
    for (outer, limit) in around {
        assert!(source.contains(outer), "not in the store's source: {outer}");
        let sql = format!(
            "{outer}WITH RECURSIVE sub(id) AS ( SELECT id FROM leases WHERE id = ?1 \
             AND tenant = ?2 UNION SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id \
             AND +l.tenant = ?2 {limit}) SELECT id FROM sub)"
        );
        let got = store.with_connection(|c| Ok(plan_of(c, &sql))).unwrap();
        assert_eq!(
            got,
            [
                by_id,
                "LIST SUBQUERY 3",
                "MATERIALIZE sub",
                "SETUP",
                by_id,
                "RECURSIVE STEP",
                "SCAN sub",
                walk,
                "SCAN sub"
            ],
            "{outer}"
        );
    }
    // A list of ids, however long (`parents` reads 200 at a time, `rows_in` 64): by the key
    // of `id`. An index that starts with the tenant and holds every lease would take a long
    // list (64 ids or more); those of schema 16 are partial, so none can.
    for (outer, sizes) in [(
        "SELECT id, parent FROM leases WHERE tenant = ?1 AND id IN (",
        &[1_usize, 64, 200][..],
    )] {
        assert!(source.contains(outer), "not in the store's source: {outer}");
        for &n in sizes {
            let sql = format!("{outer}{})", vec!["?"; n].join(","));
            let got = store.with_connection(|c| Ok(plan_of(c, &sql))).unwrap();
            assert_eq!(got, [by_id], "{outer} {n} ids");
        }
    }
    // The lease check of every request reads each lease with its binding: both by their key.
    let check = "SELECT l.id, l.parent, l.expires_at, l.revoked_at, l.revoke_reason, \
                 b.binding FROM leases l LEFT JOIN lease_bindings b \
                 ON b.id = l.id AND b.tenant = l.tenant \
                 WHERE l.tenant = ?1 AND l.id IN (";
    assert!(source.contains(check), "not in the store's source: {check}");
    for n in [1_usize, 64] {
        let sql = format!("{check}{})", vec!["?"; n].join(","));
        let got = store.with_connection(|c| Ok(plan_of(c, &sql))).unwrap();
        assert_eq!(
            got,
            [
                "SEARCH l USING INDEX sqlite_autoindex_leases_1 (id=?)",
                "SEARCH b USING INDEX sqlite_autoindex_lease_bindings_1 (id=?) LEFT-JOIN"
            ],
            "{n} ids"
        );
    }
    // The statements that read a run's approvals, or the tenant's pending ones (the partial
    // index of schema 16), and sort them, rather than read every approval of the store.
    for (what, sql, search) in [
        (
            "the pending approvals, oldest first",
            "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE state = 'pending' AND tenant = ?2 \
             ORDER BY rowid LIMIT ?1",
            "SEARCH approvals USING INDEX approvals_tenant_pending_idx (tenant=?)",
        ),
        (
            "approvals listing: of one run",
            "SELECT {APPROVAL_COLUMNS}, position FROM approvals \
             WHERE chain_id = ?1 AND +tenant = ?2 AND +position < ?3 \
             AND (?4 IS NULL OR state = ?4) ORDER BY position DESC LIMIT ?5",
            "SEARCH approvals USING INDEX approvals_call_idx (chain_id=?)",
        ),
        (
            "approvals listing: the pending ones",
            "SELECT {APPROVAL_COLUMNS}, position FROM approvals \
             WHERE state = 'pending' AND tenant = ?1 AND +position < ?2 \
             ORDER BY position DESC LIMIT ?3",
            "SEARCH approvals USING INDEX approvals_tenant_pending_idx (tenant=?)",
        ),
    ] {
        assert!(
            source.contains(sql),
            "{what}: not in the store's source: {sql}"
        );
        let sql = sql.replace("{APPROVAL_COLUMNS}", super::approvals::APPROVAL_COLUMNS);
        let got = store.with_connection(|c| Ok(plan_of(c, &sql))).unwrap();
        assert_eq!(got, [search, "USE TEMP B-TREE FOR ORDER BY"], "{what}");
    }
    // The counts that choose between those two and the walk: from the index alone, no row of
    // the table. The subquery is a step of its own (its `LIMIT` keeps it one), and the scan is
    // of what it yields.
    for (what, sql, search) in [
        (
            "approvals listing: the rows of one run, up to a cap",
            "SELECT count(*) FROM (SELECT 1 FROM approvals WHERE chain_id = ?1 LIMIT ?2)",
            "SEARCH approvals USING COVERING INDEX approvals_call_idx (chain_id=?)",
        ),
        (
            "approvals listing: the pending rows, up to a cap",
            "SELECT count(*) FROM (SELECT 1 FROM approvals \
             WHERE state = 'pending' AND tenant = ?1 LIMIT ?2)",
            "SEARCH approvals USING COVERING INDEX approvals_tenant_pending_idx (tenant=?)",
        ),
    ] {
        assert!(
            source.contains(sql),
            "{what}: not in the store's source: {sql}"
        );
        let got = store.with_connection(|c| Ok(plan_of(c, sql))).unwrap();
        let want = ["CO-ROUTINE (subquery-1)", search, "SCAN (subquery-1)"];
        assert_eq!(got, want, "{what}");
    }
    let got = store.with_connection(|c| Ok(plan_of(c, subtree))).unwrap();
    assert!(
        got.contains(&"SEARCH l USING INDEX leases_parent_idx (parent=?)".to_string())
            && got
                .iter()
                .filter(|l| l.starts_with("SEARCH leases USING INDEX sqlite_autoindex_leases_1"))
                .count()
                == 2
            && !got
                .iter()
                .any(|l| l.contains("SCAN leases") || l.contains("SCAN l ")),
        "{got:?}"
    );
}

/// Each store of a server can have what it deletes overwritten: a connection's own setting.
#[test]
fn a_store_overwrites_what_it_deletes_once_told_to() {
    let setting = |conn: &Connection| -> i64 {
        conn.pragma_query_value(None, "secure_delete", |r| r.get(0))
            .unwrap()
    };
    let off = |conn: &Connection| {
        conn.pragma_update_and_check(None, "secure_delete", "OFF", |_| Ok(()))
            .unwrap();
        assert_eq!(setting(conn), 0);
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sqlite");
    let log = SqliteAudit::open(&path).unwrap();
    let store = SqliteLeaseStore::open(&path).unwrap();
    off(&log.inner.conn.lock().unwrap());
    off(&store.conn.lock().unwrap());
    log.secure_delete().unwrap();
    store.secure_delete().unwrap();
    assert_eq!(setting(&log.inner.conn.lock().unwrap()), 1);
    assert_eq!(setting(&store.conn.lock().unwrap()), 1);
}

/// The tenants of [`listing_store`]: `low` has only the oldest rows, `none` has no row.
const LISTING_TENANTS: [&str; 5] = ["default", "alpha", "beta", "low", "none"];

fn listing_tenant(name: &str) -> TenantId {
    match name {
        "default" => TenantId::default_tenant(),
        name => TenantId::parse(name).unwrap(),
    }
}

/// A store with `n` approvals of several tenants, runs and states in a mixed order, and a
/// position missing here and there; the first 40 rows are the only ones of the tenant `low`.
/// Runs have the same names in every tenant, so that only the tenant filter tells them apart.
/// With it, each approval's tenant and position and the approval as a read by id gives it,
/// newest first.
fn listing_store(n: usize) -> (SqliteLeaseStore, Vec<(TenantId, u64, Approval)>) {
    let store = SqliteLeaseStore::open_in_memory().unwrap();
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: datetime!(2026-10-23 12:00 UTC),
            attributes: Default::default(),
        },
        AgentId::new("agent:planner"),
        CapabilitySet::from_iter([Capability::new("github", "*")]),
        datetime!(2026-10-23 12:00 UTC),
        time::Duration::hours(1),
        LeaseId::new("r0"),
    )
    .unwrap();
    let chain = serde_json::to_string(&chain).unwrap();
    // A fixed sequence of numbers with no period the slices could fall in step with.
    let mut x = 12_345_u64;
    let mut pick = |of: usize| {
        x = x
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(x >> 33).unwrap() % of
    };
    let mut kept = Vec::new();
    store
        .with_connection(|c| {
            let tx = c.transaction()?;
            for i in 0..n {
                let tenant = if i < 40 {
                    "low"
                } else {
                    LISTING_TENANTS[pick(3)]
                };
                let id = format!("a{i}");
                let state = ["pending", "granted", "declined", "consumed"][pick(4)];
                // One expiry in three is not in UTC: `approvals_tenant_pending_offset_idx`
                // holds those pending rows alone.
                let expires = [
                    "2026-10-23T12:10:00Z",
                    "2026-10-23T12:20:00Z",
                    "2026-10-23T14:10:00+02:00",
                ][pick(3)];
                tx.execute(
                    "INSERT INTO approvals (id, chain_id, lease, call_hash, server, tool, \
                     arguments, labels, decision_id, chain, created_at, expires_at, state, tenant) \
                     VALUES (?1, ?2, ?2, ?3, 'github', 'delete_repo', '{}', '[]', 'd', ?4, \
                     '2026-10-23T12:00:00Z', ?5, ?6, ?7)",
                    rusqlite::params![
                        id,
                        format!("r{}", pick(3)),
                        format!("h{}", pick(5)),
                        chain,
                        expires,
                        state,
                        tenant
                    ],
                )?;
                if pick(9) == 0 {
                    tx.execute("DELETE FROM approvals WHERE id = ?1", [&id])?;
                } else {
                    kept.push((listing_tenant(tenant), tx.last_insert_rowid(), id));
                }
            }
            tx.commit()?;
            Ok(())
        })
        .unwrap();
    let rows = kept
        .into_iter()
        .rev()
        .map(|(t, pos, id)| {
            let a = ApprovalStoreIn::approval(&store, &t, &id).unwrap().unwrap();
            (t, u64::try_from(pos).unwrap(), a)
        })
        .collect();
    (store, rows)
}

/// What the listing must answer: `rows` (newest first) filtered one by one.
fn listing_wanted(
    rows: &[(TenantId, u64, Approval)],
    tenant: &TenantId,
    chain: Option<&LeaseId>,
    state: Option<ApprovalState>,
    before: Option<u64>,
    limit: usize,
) -> Vec<(u64, Approval)> {
    rows.iter()
        .filter(|(t, pos, a)| {
            t == tenant
                && chain.is_none_or(|c| a.chain_id == *c)
                && state.is_none_or(|s| a.state == s)
                && before.is_none_or(|b| *pos < b)
        })
        .take(limit)
        .map(|(_, pos, a)| (*pos, a.clone()))
        .collect()
}

const LISTING_STATES: [Option<ApprovalState>; 5] = [
    None,
    Some(ApprovalState::Pending),
    Some(ApprovalState::Granted),
    Some(ApprovalState::Declined),
    Some(ApprovalState::Consumed),
];

/// The approvals listing answers as a filter over every row does, for each way it finds its
/// rows (a run's index, the pending index, slices of the table), whatever the slice size and
/// however many rows an index may be read for.
#[test]
fn the_approvals_listing_is_a_filter_over_every_row() {
    let (store, rows) = listing_store(160);
    let newest = rows[0].1;
    let befores = [
        None,
        Some(0),
        Some(1),
        Some(2),
        Some(30),
        Some(rows[60].1),
        Some(newest),
        Some(newest + 1),
        Some(u64::MAX),
    ];
    let chains = [None, Some("r0"), Some("r2"), Some("unknown")].map(|c| c.map(LeaseId::new));
    let mut listed = 0;
    for tenant in LISTING_TENANTS.map(listing_tenant) {
        for state in LISTING_STATES {
            for before in befores {
                for limit in [0, 1, 7, usize::MAX] {
                    for chain in &chains {
                        let chain = chain.as_ref();
                        let want = listing_wanted(&rows, &tenant, chain, state, before, limit);
                        let got = ApprovalStoreIn::approvals(
                            &store, &tenant, chain, state, before, limit,
                        )
                        .unwrap();
                        assert_eq!(
                            got, want,
                            "{tenant:?} {chain:?} {state:?} before {before:?} limit {limit}"
                        );
                        listed += got.len();
                    }
                    let from = before.map_or(i64::MAX, |b| i64::try_from(b).unwrap_or(i64::MAX));
                    for chain in &chains {
                        let chain = chain.as_ref();
                        let want: Vec<(u64, String)> =
                            listing_wanted(&rows, &tenant, chain, state, before, limit)
                                .into_iter()
                                .map(|(pos, a)| (pos, a.id))
                                .collect();
                        let ids = |rows: Vec<super::approvals::Listed>| -> Vec<(u64, String)> {
                            rows.into_iter().map(|(pos, row)| (pos, row.id)).collect()
                        };
                        let what = format!(
                            "{tenant:?} {chain:?} {state:?} before {before:?} limit {limit}"
                        );
                        for cap in [0, 1, 7] {
                            let got = store
                                .list_approvals(&tenant, chain, state, from, limit, cap)
                                .unwrap();
                            assert_eq!(ids(got), want, "{what} index rows {cap}");
                        }
                        // One row at a time is slow, and once from the top crosses every row.
                        let slices = if before.is_none() {
                            &[1, 7, 64][..]
                        } else {
                            &[7, 64]
                        };
                        for &slice in slices {
                            let got = store
                                .list_in_slices(&tenant, chain, state, from, limit, slice)
                                .unwrap();
                            assert_eq!(ids(got), want, "{what} slice {slice}");
                        }
                    }
                }
            }
        }
    }
    assert!(listed > 2_000, "the cases list rows: {listed}");
}

/// The same over more rows than one slice of the store's own size passes: a tenant whose few
/// rows are under all the others', one with rows all over, and one with none.
#[test]
fn the_approvals_listing_crosses_the_stores_own_slices() {
    let (store, rows) = listing_store(3_500);
    assert!(rows.len() > 3_000, "{}", rows.len());
    for tenant in ["alpha", "low", "none"].map(listing_tenant) {
        for state in LISTING_STATES {
            for before in [None, Some(rows[1_500].1)] {
                for limit in [1, 501, usize::MAX] {
                    let got =
                        ApprovalStoreIn::approvals(&store, &tenant, None, state, before, limit)
                            .unwrap();
                    let want = listing_wanted(&rows, &tenant, None, state, before, limit);
                    assert!(
                        got == want,
                        "{tenant:?} {state:?} before {before:?} limit {limit}: {} rows, not {}",
                        got.len(),
                        want.len()
                    );
                }
            }
        }
    }
}

/// Set `store` to count the gaps between the slices of its next listing in `gaps`, and to do
/// work on the store from another thread in each: write a lease, read it back, and create an
/// approval row for the tenant `low`.
fn work_in_each_gap(store: &Arc<SqliteLeaseStore>, gaps: &Arc<Mutex<usize>>) {
    let (own, gaps) = (Arc::clone(store), Arc::clone(gaps));
    store.after_next_listing_slice(move || {
        let n = {
            let mut n = gaps.lock().unwrap();
            *n += 1;
            *n
        };
        let (tx, rx) = mpsc::channel();
        let other = Arc::clone(&own);
        std::thread::spawn(move || {
            let lease = LeaseId::new(format!("gap{n}"));
            let done = other
                .register(&lease, None, datetime!(2099-01-01 0:00 UTC))
                .and_then(|()| other.get(&lease))
                .and_then(|row| {
                    other.with_connection(|c| {
                        Ok(c.execute(
                            "INSERT INTO approvals (id, chain_id, lease, call_hash, server, tool, \
                             arguments, labels, decision_id, chain, created_at, expires_at, state, \
                             tenant) SELECT 'gap' || ?1, chain_id, lease, call_hash, server, tool, \
                             arguments, labels, decision_id, chain, created_at, expires_at, state, \
                             'low' FROM approvals LIMIT 1",
                            [n.to_string()],
                        )?)
                    })?;
                    Ok(row.is_some())
                });
            let _ = tx.send(done);
        });
        // The listing waits here for that work, so with the lock held it would never be done.
        let done = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the store is free between two slices");
        assert!(done.unwrap());
        work_in_each_gap(&own, &gaps);
    });
}

/// The page `tenant` gets from `store` while another thread works in every gap, which must be
/// what a filter over `rows` gives, and how many gaps there were. Afterwards the rows the gaps
/// added are gone.
fn gaps_of_listing(
    store: &Arc<SqliteLeaseStore>,
    rows: &[(TenantId, u64, Approval)],
    tenant: &TenantId,
    chain: Option<&LeaseId>,
    state: Option<ApprovalState>,
    limit: usize,
) -> usize {
    let gaps = Arc::new(Mutex::new(0));
    work_in_each_gap(store, &gaps);
    let got = ApprovalStoreIn::approvals(&**store, tenant, chain, state, None, limit).unwrap();
    let want = listing_wanted(rows, tenant, chain, state, None, limit);
    assert!(
        got == want,
        "{tenant:?} {chain:?} {state:?}: {} rows, not {}",
        got.len(),
        want.len()
    );
    // Drop the hook, which holds the store, and the rows the gaps added.
    store.after_next_listing_slice(|| {});
    store
        .with_connection(|c| {
            c.execute("DELETE FROM approvals WHERE id LIKE 'gap%'", [])?;
            c.execute("DELETE FROM leases WHERE id LIKE 'gap%'", [])?;
            Ok(())
        })
        .unwrap();
    let n = *gaps.lock().unwrap();
    n
}

/// The listing gives the connection back between slices: work of another thread that needs it
/// runs to its end in every gap, and what it writes does not change the page.
#[test]
fn the_approvals_listing_leaves_the_store_free_between_slices() {
    let (store, rows) = listing_store(3_500);
    let store = Arc::new(store);
    let slices = rows.len().div_ceil(1_000);
    assert_eq!(slices, 4);
    for (tenant, limit, want) in [("none", 50, slices), ("low", 500, slices), ("alpha", 5, 1)] {
        let gaps = gaps_of_listing(&store, &rows, &listing_tenant(tenant), None, None, limit);
        assert_eq!(gaps, want, "{tenant}");
    }
}

/// Set `store` to wait, at the start of each slice of its next listing and with the lock held,
/// until another caller waits for the connection, and to put in `seen` how often `got` says the
/// other caller had it by then.
fn note_each_slice(
    store: &Arc<SqliteLeaseStore>,
    got: &Arc<std::sync::atomic::AtomicUsize>,
    seen: &Arc<Mutex<Vec<usize>>>,
) {
    let (own, got, seen) = (Arc::clone(store), Arc::clone(got), Arc::clone(seen));
    store.in_next_listing_slice(move || {
        let by = std::time::Instant::now() + Duration::from_secs(30);
        while own.conn.waiting() == 0 {
            assert!(
                std::time::Instant::now() < by,
                "no caller came for the lock"
            );
            std::thread::yield_now();
        }
        seen.lock()
            .unwrap()
            .push(got.load(std::sync::atomic::Ordering::SeqCst));
        note_each_slice(&own, &got, &seen);
    });
}

/// A caller that waits for the connection when a slice of the listing ends has it before the
/// next slice begins, in every gap of the walk, when it is the only one that waits. The lock is
/// not fair, so releasing it between slices would leave that to the machine.
#[test]
fn a_caller_that_waits_has_the_connection_before_the_next_slice() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    let (store, rows) = listing_store(3_500);
    let store = Arc::new(store);
    let (over, got) = (AtomicBool::new(false), Arc::new(AtomicUsize::new(0)));
    let seen = Arc::new(Mutex::new(Vec::new()));
    // Slices of 50 rows, and a tenant with no row: the walk passes the whole table.
    let slices = rows.len().div_ceil(50);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !over.load(SeqCst) {
                // Counted with the lock held, so a slice that begins after it sees the count.
                let counted = store.with_connection(|_| {
                    got.fetch_add(1, SeqCst);
                    Ok(())
                });
                if counted.is_err() {
                    break;
                }
                std::thread::yield_now();
            }
        });
        note_each_slice(&store, &got, &seen);
        let none = listing_tenant("none");
        let page = store.list_in_slices(&none, None, None, i64::MAX, 50, 50);
        over.store(true, SeqCst);
        assert!(page.unwrap().is_empty());
    });
    // Drop the hook, which holds the store.
    store.in_next_listing_slice(|| {});
    let seen = seen.lock().unwrap();
    // One more hold than slices: the one that finds the table at its end.
    assert_eq!(seen.len(), slices + 1);
    let served = seen.windows(2).filter(|w| w[1] > w[0]).count();
    assert_eq!(
        served, slices,
        "the other caller had the connection in {seen:?}"
    );
}

/// A run, and a tenant's pending set, of more than 2,000 approvals is listed in slices, with
/// the store free between them; with one approval fewer it is read by its index at once.
#[test]
fn a_run_or_a_pending_set_over_the_cap_leaves_the_store_free() {
    let (store, mut rows) = listing_store(3_500);
    let alpha = listing_tenant("alpha");
    let big = LeaseId::new("big");
    let pending = Some(ApprovalState::Pending);
    // 2,001 rows from the middle of the table are the run `big` and all that alpha has pending.
    store
        .with_connection(|c| {
            let tx = c.transaction()?;
            tx.execute(
                "UPDATE approvals SET state = 'granted' \
                 WHERE tenant = 'alpha' AND state = 'pending'",
                [],
            )?;
            for (i, (t, _, a)) in rows.iter_mut().enumerate() {
                if (500..2_501).contains(&i) {
                    *t = alpha.clone();
                    a.chain_id = big.clone();
                    a.state = ApprovalState::Pending;
                    tx.execute(
                        "UPDATE approvals SET tenant = 'alpha', chain_id = 'big', \
                         state = 'pending' WHERE id = ?1",
                        [&a.id],
                    )?;
                } else if *t == alpha && a.state == ApprovalState::Pending {
                    a.state = ApprovalState::Granted;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .unwrap();
    let store = Arc::new(store);
    let lists = [(Some(&big), None), (Some(&big), pending), (None, pending)];
    for (chain, state) in lists {
        let gaps = gaps_of_listing(&store, &rows, &alpha, chain, state, usize::MAX);
        assert_eq!(gaps, 4, "2,001 rows: {chain:?} {state:?}");
    }
    let (_, _, gone) = rows.remove(2_500);
    store
        .with_connection(|c| Ok(c.execute("DELETE FROM approvals WHERE id = ?1", [&gone.id])?))
        .unwrap();
    for (chain, state) in lists {
        let gaps = gaps_of_listing(&store, &rows, &alpha, chain, state, usize::MAX);
        assert_eq!(gaps, 0, "2,000 rows: {chain:?} {state:?}");
    }
}

/// Whether the listing `list` walks the table of `store`.
fn walks(store: &SqliteLeaseStore, list: impl FnOnce()) -> bool {
    let walked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&walked);
    store.after_next_listing_slice(move || {
        seen.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    list();
    walked.load(std::sync::atomic::Ordering::SeqCst)
}

/// A run's list and the list of pending approvals are read by their index, not by the walk:
/// no slice of it runs, also for a tenant with no such row.
#[test]
fn the_approvals_listing_walks_the_table_only_where_no_index_serves() {
    let (store, _) = listing_store(160);
    let run = LeaseId::new("r1");
    let pending = Some(ApprovalState::Pending);
    let granted = Some(ApprovalState::Granted);
    for (chain, state, want) in [
        (Some(&run), None, false),
        (Some(&run), pending, false),
        (Some(&run), granted, false),
        (None, pending, false),
        (None, granted, true),
        (None, None, true),
    ] {
        for tenant in LISTING_TENANTS.map(listing_tenant) {
            let walked = walks(&store, || {
                ApprovalStoreIn::approvals(&store, &tenant, chain, state, None, 50).unwrap();
            });
            assert_eq!(walked, want, "{tenant:?} {chain:?} {state:?}");
        }
    }
}

/// The index of a run or of a pending set is read when it has as many rows as the cap or
/// fewer, and the table is walked when it has one more. The counts stop where they are told.
#[test]
fn the_approvals_listing_walks_for_a_run_or_a_pending_set_over_the_cap() {
    use super::approvals::{count_of_pending, count_of_run};
    let (store, rows) = listing_store(160);
    let run = LeaseId::new("r1");
    let alpha = listing_tenant("alpha");
    let pending = Some(ApprovalState::Pending);
    let count = |keep: &dyn Fn(&(TenantId, u64, Approval)) -> bool| {
        i64::try_from(rows.iter().filter(|r| keep(r)).count()).unwrap()
    };
    // The run's rows are counted in every tenant, since the names of the runs are shared here.
    let of_run = count(&|r| r.2.chain_id == run);
    let of_pending = count(&|r| r.0 == alpha && r.2.state == ApprovalState::Pending);
    assert!(of_run > 10 && of_pending > 5, "{of_run} {of_pending}");
    for (chain, state, n) in [
        (Some(&run), None, of_run),
        (Some(&run), pending, of_run),
        (None, pending, of_pending),
    ] {
        for (cap, want) in [(0, true), (n - 1, true), (n, false), (n + 1, false)] {
            let walked = walks(&store, || {
                store
                    .list_approvals(&alpha, chain, state, i64::MAX, 50, cap)
                    .unwrap();
            });
            assert_eq!(walked, want, "{chain:?} {state:?}: {n} rows, cap {cap}");
        }
    }
    store
        .with_connection(|c| {
            for most in [0, 1, 5, i64::MAX] {
                assert_eq!(count_of_run(c, &run, most)?, of_run.min(most));
                assert_eq!(count_of_pending(c, "alpha", most)?, of_pending.min(most));
            }
            Ok(())
        })
        .unwrap();
}
