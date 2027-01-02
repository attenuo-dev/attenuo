//! Compacting the database file offline (`attenuo audit compact`, `attenuo_audit::compact`):
//! a pruned file shrinks and every store reads back the same, cursors and positions included;
//! a dry run changes no byte; and each refusal (the file in use, too little free space, another
//! schema version, a corrupt file, a broken chain, a table whose rowids `VACUUM` may renumber)
//! leaves the file as it was. A change slipped in after `VACUUM` fails the check after it.

mod common;

use std::path::{Path, PathBuf};

use attenuo_audit::HopLimit;
use attenuo_audit::{
    compact, Approval, ApprovalState, ApprovalStore, AuditLog, AuditRetention, AuditSink,
    CheckpointKeys, CompactError, CompactOptions, EntryFilter, LeaseRegistry, LeaseTree, NewNotice,
    NodeMarker, NoticeOutbox, Order, PruneLimits, ReplayOutcome, ReplayStore, RunLabel, RunLimits,
    RunState, SqliteAudit, SqliteLeaseStore, WriterFence, AFTER_VACUUM_STEPS, PRUNE_TOOL,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::windows::window_charges;
use attenuo_core::Limits;
use attenuo_core::{
    Charge, Decision, DecisionRecord, LeaseId, LimitKind, RecordKind, ToolCall, WindowKind,
};
use attenuo_token::{Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::{chain, record, t0, user};
use rusqlite::Connection;
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

/// Entries written before the prune, and the boundary (a checkpoint every 10).
const ENTRIES: usize = 1500;
const THROUGH: u64 = 1400;

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

fn keys(issuer: &Issuer) -> CheckpointKeys {
    let keys: Vec<Value> = issuer
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                   "kid": kid, "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    CheckpointKeys::from_jwks(&json!({ "keys": keys })).unwrap()
}

fn now() -> OffsetDateTime {
    t0() + Duration::days(200)
}

/// The prune record, as the server writes it.
fn prune_record(arguments: &Value) -> DecisionRecord {
    let call = ToolCall::new("attenuo", PRUNE_TOOL, arguments.clone());
    DecisionRecord {
        id: uuid::Uuid::new_v4(),
        at: now(),
        kind: RecordKind::Admin,
        chain_id: None,
        decision: Decision::Allow,
        reason: "admin_action".into(),
        originating_subject: "urn:attenuo:admin".into(),
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: attenuo_core::digest::sha256_json(&Value::Null),
        leases: Vec::new(),
        server: "attenuo".into(),
        tool: call.tool.clone(),
        arguments_digest: call.arguments_digest(),
        session_id: None,
        policy_ids: Vec::new(),
        policy_source: None,
        dpop_bound: false,
        cert_bound: false,
        decision_id: None,
        result: None,
        labels: None,
        approval: None,
        budget: None,
        usage: None,
        search: None,
        id_jag_ceiling: None,
        upstream_credential: None,
        single_writer: None,
        tenant: None,
        tenancy: None,
        access: None,
        encryption: None,
    }
}

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn approval(n: u32) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id("r0"),
        lease: id("r1"),
        call_hash: format!("h{n}"),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site", "n": n}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("d-gated-{n}"),
        chain: chain("alice", ("r0", "r1")),
        created_at: now(),
        expires_at: now() + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn calls(lease: &str, max: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max,
        usage: false,
    }
}

fn fp(text: &str) -> Fingerprint {
    Fingerprint::of(FingerprintKind::Leaf, text)
}

const SESSION: &str = "5e55101100000000000000000000000000000000000000000000000000000001";

/// A log of [`ENTRIES`] entries pruned through [`THROUGH`] (the deletes done), then leases,
/// approvals with a gap in their positions, run limits, per-user windows, spans, run labels,
/// sessions, hop limits, outbox notices, credential markers and the DPoP marker, with some
/// rows deleted again so the tables have gaps. Every store is closed on return.
fn populated(path: &Path, issuer: &Issuer) {
    let log = SqliteAudit::open(path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 10);
    for i in 0..ENTRIES {
        log.append(record(i)).unwrap();
    }
    let limits = PruneLimits {
        min_age: Duration::days(90),
        sink: None,
        now: now(),
    };
    log.prune_through(THROUGH, Some("ab".repeat(32)), &limits, prune_record)
        .unwrap();
    loop {
        let step = log.prune_step(500).unwrap();
        if step.through_seq.is_none() || step.done {
            break;
        }
    }
    // A few entries after the prune, and a checkpoint over the head.
    for i in 0..15 {
        log.append(record(ENTRIES + i)).unwrap();
    }
    log.checkpoint_signed(now()).unwrap();

    let store = SqliteLeaseStore::open(path).unwrap();
    let exp = now() + Duration::hours(1);
    store.register(&id("r0"), None, exp).unwrap();
    for i in 1..30 {
        let parent = id(&format!("r{}", (i - 1) / 3));
        store
            .register(&id(&format!("r{i}")), Some(&parent), exp)
            .unwrap();
    }
    store.bind(&id("r0"), "chain-digest-r0").unwrap();
    store
        .record_originating_user(&id("r0"), "https://idp.example", "alice")
        .unwrap();
    store.record_subject(&id("r4"), "bob").unwrap();
    store.revoke(&id("r9"), "test", now()).unwrap();
    store
        .record_session(SESSION, "github", &id("r0"), now())
        .unwrap();
    store
        .add_label(
            &id("r0"),
            &RunLabel {
                source: "github/read_file".into(),
                decision_id: "d-label".into(),
                seq: 1405,
                at: now(),
                left_out: false,
            },
        )
        .unwrap();
    store
        .add_spans(&id("r0"), 1406, &[fp("pay xx00evil"), fp("shared value")])
        .unwrap();
    store
        .record_hop_limits(
            &id("r1"),
            &[HopLimit {
                cap: 0,
                server: "banking".into(),
                tool: "send_money".into(),
                limits: Limits::default().with_calls(30),
            }],
        )
        .unwrap();
    for n in 0..12 {
        store
            .charge(&format!("d-{n}"), &[calls("r1", 30)], now())
            .unwrap();
    }
    store.refund("d-3", now()).unwrap();
    let call = ToolCall::new("bank", "send_money", json!({"amount": 5}));
    let windows = window_charges(
        &user("alice"),
        &call,
        Some("amount"),
        &WindowKind::ALL,
        now(),
    );
    store
        .charge_windowed("d-w", &[], &windows, now(), false)
        .unwrap();
    for n in 1..=9 {
        store.create_approval(&approval(n)).unwrap();
    }
    // A gap in the positions, in the middle and at the end.
    store.remove_approval(&approval(4).id).unwrap();
    store.remove_approval(&approval(9).id).unwrap();
    for n in 1..=6 {
        store
            .outbox_insert(
                NewNotice {
                    event_id: &format!("evt-{n}"),
                    kind: "approval.pending",
                    approval_id: &approval(n).id,
                    body: format!("{{\"n\":{n}}}").as_bytes(),
                },
                now(),
            )
            .unwrap();
    }
    let first = store.outbox_open(1).unwrap()[0].id;
    store.outbox_delivered(first + 1, now()).unwrap();
    assert_eq!(
        store
            .use_all_once(
                &[("iss\njti-1", 4_000_000_000), ("iss\njti-2", 4_000_000_000)],
                1_000,
                100
            )
            .unwrap(),
        ReplayOutcome::Recorded
    );
    store.extend_dpop_max_iat(4_000_000_000).unwrap();
    for i in 0..6 {
        store
            .bind(&id(&format!("r{}", 20 + i)), &format!("chain-digest-{i}"))
            .unwrap();
    }
    // Gaps in the implicit rowids, as deletes leave them: a lease (a leaf), a binding and a
    // charge in the middle of their tables. `VACUUM` must not close them.
    store
        .with_connection(|c| {
            c.execute_batch(
                "DELETE FROM leases WHERE id = 'r28';
                 DELETE FROM lease_bindings WHERE id = 'r22';
                 DELETE FROM budget_charges WHERE decision_id = 'd-5';",
            )?;
            Ok(())
        })
        .unwrap();
}

/// What the stores answer, through their normal APIs, as text.
fn reads(path: &Path, issuer: &Issuer) -> Vec<String> {
    let log = SqliteAudit::open(path).unwrap();
    let store = SqliteLeaseStore::open(path).unwrap();
    let mut out = Vec::new();
    let mut push = |what: &str, v: String| out.push(format!("{what}: {v}"));

    push(
        "verify",
        format!("{:?}", log.verify_chain_signed(&keys(issuer)).unwrap()),
    );
    push("len", format!("{:?}", log.len().unwrap()));
    push("first", format!("{:?}", log.first_retained_seq().unwrap()));
    push("head", format!("{:?}", log.head().unwrap()));
    push("anchor", format!("{:?}", log.newest_anchor().unwrap()));
    push(
        "anchors",
        format!("{:?}", log.anchors_before(u64::MAX, 10).unwrap()),
    );
    let entries = log.range(0, 1_000_000).unwrap();
    push("range", format!("{entries:?}"));
    for e in entries.iter().step_by(7) {
        let rid = e.record.id.to_string();
        push(
            "by id",
            format!("{:?}", log.entry_by_record_id(&rid).unwrap().map(|e| e.seq)),
        );
        push(
            "at",
            format!("{:?}", log.entry_at(e.seq).unwrap().map(|e| e.entry_hash)),
        );
        push(
            "covering",
            format!("{:?}", log.checkpoint_covering(e.seq).unwrap()),
        );
    }
    // Paging as `GET /admin/audit` pages, both ways, five entries a page.
    for order in [Order::Ascending, Order::Descending] {
        let (mut lo, mut hi) = (0u64, u64::MAX);
        loop {
            let page = log
                .entries_matching(lo, hi, &EntryFilter::default(), order, 5)
                .unwrap();
            push(
                "page",
                format!("{:?}", page.iter().map(|e| e.seq).collect::<Vec<_>>()),
            );
            let Some(last) = page.last() else { break };
            match order {
                Order::Ascending => lo = last.seq + 1,
                Order::Descending => hi = last.seq - 1,
            }
            if page.len() < 5 {
                break;
            }
        }
    }
    let mut before = u64::MAX;
    loop {
        let page = log.checkpoints_before(before, 4).unwrap();
        push("checkpoints", format!("{page:?}"));
        match page.last() {
            Some(c) if page.len() == 4 => before = c.seq,
            _ => break,
        }
    }

    for i in 0..30 {
        let l = id(&format!("r{i}"));
        push("lease", format!("{:?}", store.get(&l).unwrap()));
        push("binding", format!("{:?}", store.binding(&l).unwrap()));
        push("subject", format!("{:?}", store.subject(&l).unwrap()));
        push("user", format!("{:?}", store.originating_user(&l).unwrap()));
        push("hops", format!("{:?}", store.hop_limits(&l).unwrap()));
        push(
            "summary",
            format!("{:?}", store.budget_summary(&l).unwrap()),
        );
    }
    push(
        "tree",
        format!("{:?}", store.subtree(&id("r0"), 100).unwrap()),
    );
    push(
        "tree capped",
        format!("{:?}", store.subtree(&id("r0"), 7).unwrap()),
    );
    push(
        "sessions",
        format!("{:?}", store.sessions(SESSION).unwrap()),
    );
    push("labels", format!("{:?}", store.labels(&id("r0")).unwrap()));
    push(
        "spans",
        format!(
            "{:?}",
            store
                .find_spans(&id("r0"), &[fp("shared value"), fp("absent")])
                .unwrap()
        ),
    );
    push(
        "used",
        format!("{:?}", store.budget_used(&[calls("r1", 30)]).unwrap()),
    );
    let call = ToolCall::new("bank", "send_money", json!({"amount": 5}));
    let windows = window_charges(
        &user("alice"),
        &call,
        Some("amount"),
        &WindowKind::ALL,
        now(),
    );
    push(
        "windows",
        format!("{:?}", store.window_used(&windows).unwrap()),
    );
    // Approvals as `GET /admin/approvals` pages them: by position, two a page.
    let mut cursor = None;
    loop {
        let page = store.approvals(None, None, cursor, 2).unwrap();
        push(
            "approvals",
            format!(
                "{:?}",
                page.iter()
                    .map(|(p, a)| (*p, a.id.clone()))
                    .collect::<Vec<_>>()
            ),
        );
        match page.last() {
            Some((p, _)) if page.len() == 2 => cursor = Some(*p),
            _ => break,
        }
    }
    push(
        "approval",
        format!("{:?}", store.approval(&approval(5).id).unwrap()),
    );
    push(
        "pending",
        format!("{:?}", store.pending_approvals(100).unwrap()),
    );
    push("outbox", format!("{:?}", store.outbox_open(100).unwrap()));
    push(
        "outbox last",
        format!("{:?}", store.outbox_last_open_id().unwrap()),
    );
    push(
        "outbox id",
        format!("{:?}", store.outbox_open_id("evt-5").unwrap()),
    );
    push("dpop", format!("{:?}", store.dpop_max_iat().unwrap()));
    out
}

/// The rowid of every row of the tables whose rowid is not an `INTEGER PRIMARY KEY`.
fn implicit_rowids(path: &Path) -> Vec<(String, Vec<i64>)> {
    let conn = Connection::open(path).unwrap();
    [
        "leases",
        "lease_bindings",
        "lease_subjects",
        "lease_sessions",
        "run_labels",
        "budget_counters",
        "budget_charges",
        "budget_meta",
        "hop_limits",
        "user_window_charges",
        "audit_meta",
    ]
    .iter()
    .map(|t| {
        let rows: Vec<i64> = conn
            .prepare(&format!("SELECT rowid FROM {t} ORDER BY rowid"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        ((*t).to_string(), rows)
    })
    .collect()
}

fn options() -> CompactOptions {
    CompactOptions::default().busy_timeout(std::time::Duration::from_millis(200))
}

fn refused(r: Result<attenuo_audit::CompactReport, CompactError>) -> (&'static str, String) {
    match r {
        Err(CompactError::Refused { code, detail }) => (code, detail),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The database file and its `-wal`, byte for byte (`None` for a missing file).
fn bytes(path: &Path) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    (
        std::fs::read(path).unwrap(),
        std::fs::read(PathBuf::from(wal)).ok(),
    )
}

fn small_file(dir: &Path, issuer: &Issuer) -> PathBuf {
    let path = dir.join("audit.sqlite");
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 10);
    for i in 0..30 {
        log.append(record(i)).unwrap();
    }
    path
}

// --- the round trip --------------------------------------------------------------------------

/// A pruned, populated file gets smaller, its free pages go to zero, and every store answers
/// exactly as before through its normal APIs: the log verifies with the keys, every page of
/// entries, checkpoints and approvals is the same, as are the lease tree, the run limits, the
/// windows, the spans, the outbox and the markers. Every implicit rowid is kept. New rows
/// continue where the old ones stopped: the next seq, approval position and outbox id are
/// above every earlier one, also above the positions freed by deletes.
#[test]
fn a_pruned_populated_file_shrinks_and_reads_back_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let issuer = issuer();
    populated(&path, &issuer);
    let before = reads(&path, &issuer);
    let rowids = implicit_rowids(&path);
    for table in ["leases", "lease_bindings", "budget_charges"] {
        let ids = &rowids.iter().find(|(t, _)| t == table).unwrap().1;
        assert!(
            ids.windows(2).any(|w| w[1] != w[0] + 1),
            "{table} has a gap to keep: {ids:?}"
        );
    }
    assert!(
        before
            .iter()
            .any(|l| l.starts_with("verify: SignedVerifyReport") && l.contains("ok: true")),
        "{:?}",
        before[0]
    );

    let report = compact(&path, options()).unwrap();
    assert!(!report.dry_run);
    let after_state = report.after.as_ref().unwrap();
    assert!(
        report.before.free_bytes > 1_000_000,
        "{:?}",
        report.before.free_bytes
    );
    assert_eq!(after_state.free_bytes, 0);
    assert!(
        report.disk_bytes_after < report.disk_bytes_before,
        "{report:?}"
    );
    assert!(report.bytes_returned() > 1_000_000, "{report:?}");
    let len = std::fs::metadata(&path).unwrap().len();
    assert_eq!(len, report.disk_bytes_after);
    assert_eq!(after_state.file_bytes, len);
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    assert!(std::fs::metadata(PathBuf::from(wal)).map_or(true, |m| m.len() == 0));
    assert_eq!(report.before.pruned_through, Some(THROUGH));
    assert_eq!(report.before.head_seq, after_state.head_seq);
    assert_eq!(report.before.tables, after_state.tables);
    assert!(report.before.chain.ok);

    assert_eq!(implicit_rowids(&path), rowids);
    let after = reads(&path, &issuer);
    assert_eq!(before.len(), after.len());
    for (b, a) in before.iter().zip(&after) {
        assert_eq!(b, a);
    }

    // New rows continue above every earlier one.
    let log = SqliteAudit::open(&path).unwrap();
    let head = log.head().unwrap().unwrap().seq;
    let next = log.append(record(9_999)).unwrap();
    assert_eq!(next.seq, head + 1);
    let store = SqliteLeaseStore::open(&path).unwrap();
    store.create_approval(&approval(10)).unwrap();
    let positions: Vec<u64> = store
        .approvals(None, None, None, 100)
        .unwrap()
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(
        positions,
        vec![10, 8, 7, 6, 5, 3, 2, 1],
        "9 and 4 are never given again"
    );
    let last = store.outbox_last_open_id().unwrap().unwrap();
    let added = store
        .outbox_insert(
            NewNotice {
                event_id: "evt-7",
                kind: "approval.pending",
                approval_id: &approval(10).id,
                body: b"{}",
            },
            now(),
        )
        .unwrap()
        .unwrap();
    assert!(added > last);
    assert_eq!(
        store
            .use_all_once(&[("iss\njti-1", 4_000_000_000)], 2_000, 100)
            .unwrap(),
        ReplayOutcome::Replayed,
        "a credential redeemed before the compaction stays redeemed"
    );
}

/// A dry run takes the locks and runs the checks before `VACUUM`, reports what it would free,
/// and leaves the file and its WAL byte for byte as they were.
#[test]
fn a_dry_run_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let issuer = issuer();
    populated(&path, &issuer);
    let was = bytes(&path);
    let report = compact(&path, options().dry_run(true)).unwrap();
    assert!(report.dry_run);
    assert!(report.after.is_none());
    assert!(report.before.free_bytes > 1_000_000);
    assert_eq!(report.bytes_returned(), 0);
    assert_eq!(report.disk_bytes_after, report.disk_bytes_before);
    assert_eq!(bytes(&path), was);
}

/// A dry run, or a refusal, on a file whose WAL still holds commits (a server that was killed)
/// leaves the WAL alone too: closing would otherwise copy it into the file.
#[test]
fn a_dry_run_leaves_a_wal_with_frames_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    // Commits that stay in the WAL: a connection that never checkpoints, forgotten, not closed.
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "PRAGMA wal_autocheckpoint=0; INSERT INTO hop_limits (lease, limits) VALUES ('w', '[]');",
    )
    .unwrap();
    std::mem::forget(conn);
    // The forgotten connection still holds its lock, as a killed process would not: take a
    // copy of both files, as they would be on disk after the kill.
    let copy = dir.path().join("copy.sqlite");
    std::fs::copy(&path, &copy).unwrap();
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let mut copy_wal = copy.as_os_str().to_owned();
    copy_wal.push("-wal");
    std::fs::copy(PathBuf::from(&wal), PathBuf::from(&copy_wal)).unwrap();
    let was = bytes(&copy);
    assert!(was.1.as_ref().is_some_and(|w| !w.is_empty()));
    compact(&copy, options().dry_run(true)).unwrap();
    assert_eq!(bytes(&copy), was);
    // So does a refusal.
    let (code, _) = refused(compact(&copy, options().with_free_space_probe(|_| Ok(0))));
    assert_eq!(code, "disk_space");
    assert_eq!(bytes(&copy), was);
    // And the real run takes the WAL in and truncates it.
    let report = compact(&copy, options()).unwrap();
    assert_eq!(report.before.entries, 30);
    assert!(bytes(&copy).1.is_none_or(|w| w.is_empty()));
}

/// A dry run, or a refusal, on a file with an empty WAL next to it (SQLite leaves one when the
/// last connection to close was read-only, as a stopped server's can be) leaves that WAL in
/// place, and one on a file with no WAL leaves none: neither makes nor deletes a file.
#[test]
fn a_dry_run_leaves_an_empty_wal_and_makes_none() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    assert!(!wal.exists(), "the store deleted its WAL when it closed");
    let was = bytes(&path);
    compact(&path, options().dry_run(true)).unwrap();
    assert_eq!(bytes(&path), was);
    // The empty WAL a read-only connection leaves when it closes last.
    let writer = Connection::open(&path).unwrap();
    let reader =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM hop_limits", [], |r| r.get(0))
        .unwrap();
    drop(writer);
    drop(reader);
    let was = bytes(&path);
    assert_eq!(was.1.as_deref(), Some(&[][..]), "an empty WAL is left");
    compact(&path, options().dry_run(true)).unwrap();
    assert_eq!(bytes(&path), was);
    let (code, _) = refused(compact(&path, options().with_free_space_probe(|_| Ok(0))));
    assert_eq!(code, "disk_space");
    assert_eq!(bytes(&path), was);
}

// --- refusals ----------------------------------------------------------------------------------

/// Another connection with a write under way: refused, nothing changed.
#[test]
fn refused_while_another_connection_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let other = Connection::open(&path).unwrap();
    other
        .execute_batch(
            "BEGIN IMMEDIATE; UPDATE audit_meta SET value = value WHERE key = 'entry_hash';",
        )
        .unwrap();
    let was = std::fs::read(&path).unwrap();
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "in_use");
    assert!(
        detail.contains("the database is in use; stop the server first"),
        "{detail}"
    );
    other.execute_batch("COMMIT").unwrap();
    drop(other);
    assert_eq!(std::fs::read(&path).unwrap(), was);
}

/// Another connection that has read the file and sits idle, no transaction open: refused too,
/// because in WAL mode it keeps a shared lock until it closes. So is an idle store of this
/// crate (what a running server holds), even without the fence.
#[test]
fn refused_while_an_idle_connection_has_the_file_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let other = Connection::open(&path).unwrap();
    let n: i64 = other
        .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 30);
    assert_eq!(refused(compact(&path, options())).0, "in_use");
    drop(other);

    let store = SqliteLeaseStore::open(&path).unwrap();
    assert_eq!(refused(compact(&path, options())).0, "in_use");
    drop(store);
    let log = SqliteAudit::open(&path).unwrap();
    assert_eq!(refused(compact(&path, options())).0, "in_use");
    drop(log);
    compact(&path, options()).unwrap();
}

/// The single-writer fence that a running server holds, idle or not: refused, naming the lock.
#[test]
fn refused_while_the_fence_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let fence = WriterFence::acquire(&path).unwrap();
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "in_use");
    assert!(detail.contains("audit.sqlite.lock"), "{detail}");
    drop(fence);
    compact(&path, options()).unwrap();
}

/// The limit of the check, pinned: a connection that was opened but has not read anything
/// holds no lock and cannot be seen, so the compaction runs. It then reads the compacted file
/// correctly once it starts.
#[test]
fn a_connection_that_has_read_nothing_is_not_seen() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let other = Connection::open(&path).unwrap();
    compact(&path, options()).unwrap();
    let n: i64 = other
        .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 30);
}

/// Too little free space for the copy `VACUUM` writes: refused with the numbers.
#[test]
fn refused_when_free_space_is_short() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let was = std::fs::read(&path).unwrap();
    let (code, detail) = refused(compact(
        &path,
        options().with_free_space_probe(|_| Ok(4096)),
    ));
    assert_eq!(code, "disk_space");
    assert!(detail.contains("bytes needed"), "{detail}");
    assert!(detail.contains("4096 bytes available"), "{detail}");
    assert_eq!(std::fs::read(&path).unwrap(), was);
    // A probe that fails is a refusal too, not a guess.
    let (code, _) = refused(compact(
        &path,
        options().with_free_space_probe(|_| Err(std::io::Error::other("no statvfs"))),
    ));
    assert_eq!(code, "disk_space");
    // Enough space: it runs.
    compact(&path, options().with_free_space_probe(|_| Ok(u64::MAX))).unwrap();
}

/// A file at another schema version is refused, older or newer: nothing is migrated here.
#[test]
fn refused_at_another_schema_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    for v in [
        attenuo_audit::SCHEMA_VERSION - 1,
        attenuo_audit::SCHEMA_VERSION + 1,
    ] {
        Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", v)
            .unwrap();
        let was = std::fs::read(&path).unwrap();
        let (code, detail) = refused(compact(&path, options()));
        assert_eq!(code, "schema_version");
        assert!(detail.contains(&format!("schema version {v}")), "{detail}");
        assert_eq!(std::fs::read(&path).unwrap(), was);
    }
}

/// A file whose `min_reader_version` is above the record format this build reads (it may
/// hold records this build cannot read) is refused by compaction, backup, the open of the
/// audit log and the open of the lease store, and nothing is written. A file at the format this
/// build reads opens, and takes a record of that format on the default chain and on a tenant's
/// chain. While the file says 1, a record of that format is refused on both chains.
#[test]
fn refused_when_the_file_needs_a_newer_reader() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    {
        // A plain log refuses a record of format 2 while the file says 1.
        let log = SqliteAudit::open(&path).unwrap();
        let mut r = record(50);
        r.access = Some(access());
        match log.append(r) {
            Err(attenuo_audit::AuditError::FormatGate {
                needed: 2,
                min_reader_version: 1,
            }) => {}
            other => panic!("expected the format gate, got {other:?}"),
        }
        // A tenant's chain too, and nothing is written to it.
        let acme = scoped(log);
        let mut r = record(52);
        r.access = Some(access());
        match acme.append(r) {
            Err(attenuo_audit::AuditError::FormatGate {
                needed: 2,
                min_reader_version: 1,
            }) => {}
            other => panic!("expected the format gate, got {other:?}"),
        }
        assert!(acme.head().unwrap().is_none());
    }
    let reader = attenuo_audit::READER_VERSION;
    let needs = |path: &Path, v: u32| {
        Connection::open(path)
            .unwrap()
            .execute_batch(&format!(
                "UPDATE audit_meta SET value = '{v}' WHERE key = 'min_reader_version'"
            ))
            .unwrap();
    };
    let served = dir.path().join("served.sqlite");
    std::fs::copy(&path, &served).unwrap();
    needs(&path, reader + 1);
    let was = bytes(&path);

    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "schema_version");
    assert!(detail.contains("min_reader_version"), "{detail}");
    match attenuo_audit::backup(&path, &dir.path().join("copy.sqlite")) {
        Err(attenuo_audit::BackupError::Refused { code, detail }) => {
            assert_eq!(code, "schema_version");
            assert!(detail.contains("min_reader_version"), "{detail}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!dir.path().join("copy.sqlite").exists());
    let err = SqliteAudit::open(&path).unwrap_err().to_string();
    assert!(err.contains("min_reader_version"), "{err}");
    let err = attenuo_audit::SqliteLeaseStore::open(&path)
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(err.contains("min_reader_version"), "{err}");
    assert_eq!(bytes(&path), was);

    // At this build's own format.
    needs(&served, reader);
    let log = SqliteAudit::open(&served).unwrap();
    let head = log.head().unwrap().unwrap();
    let mut r = record(51);
    r.access = Some(access());
    let e = log.append(r.clone()).unwrap();
    assert_eq!(e.seq, head.seq + 1);
    assert_eq!(e.record, r);
    assert_eq!(log.range(e.seq, 1).unwrap()[0].record.access, r.access);
    assert!(log.verify_chain().unwrap().ok);
    // And on a tenant's chain.
    let acme = scoped(log);
    let mut r = record(53);
    r.access = Some(access());
    let e = acme.append(r).unwrap();
    assert_eq!(e.seq, 1);
    assert!(e.record.access.is_some());
    assert!(acme.verify_chain().unwrap().ok);
}

/// The log's handle on the chain of tenant `acme`.
fn scoped(log: SqliteAudit) -> attenuo_audit::TenantScoped<SqliteAudit> {
    attenuo_audit::TenantScoped::new(
        attenuo_core::TenantId::parse("acme").unwrap(),
        std::sync::Arc::new(log),
    )
}

fn access() -> attenuo_core::AccessInfo {
    attenuo_core::AccessInfo {
        tenant: "acme".into(),
        reason: "support case".into(),
        expires_at: t0() + Duration::hours(1),
        tenant_record_id: uuid::Uuid::from_u128(1),
        platform_record_id: uuid::Uuid::from_u128(2),
    }
}

/// A file whose `integrity_check` is not `ok` is refused.
#[test]
fn refused_on_a_corrupt_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let (root, page_size): (i64, i64) = {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        (
            conn.query_row(
                "SELECT rootpage FROM sqlite_master WHERE name = 'audit_at_idx'",
                [],
                |r| r.get(0),
            )
            .unwrap(),
            conn.query_row("PRAGMA page_size", [], |r| r.get(0))
                .unwrap(),
        )
    };
    // Zero the index's root page: the schema and the tables still read.
    let mut file = std::fs::read(&path).unwrap();
    let start = usize::try_from((root - 1) * page_size).unwrap();
    let end = start + usize::try_from(page_size).unwrap();
    file[start..end].fill(0);
    std::fs::write(&path, &file).unwrap();
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "integrity");
    assert!(detail.contains("integrity_check"), "{detail}");
    assert_eq!(std::fs::read(&path).unwrap(), file);
}

/// An entry changed in place: the chain does not verify, and the freed pages may be evidence.
#[test]
fn refused_on_a_broken_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "UPDATE audit SET record_json = replace(record_json, 'policy_', 'policy-') \
             WHERE seq = 4",
        )
        .unwrap();
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "chain_broken");
    assert!(detail.contains("first bad seq 4"), "{detail}");
}

/// A tenant's chain is walked too (multi-tenancy plan PR 5, part 5c): a file whose default
/// chain verifies but whose tenant chain is broken is refused by name, and a tenant chain
/// pruned through an anchor is walked from that anchor and compacts as it was.
#[test]
fn a_tenant_chain_is_walked_too() {
    use attenuo_audit::{AuditChainsIn, ChainOptions};
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    let issuer = issuer();
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let pruned = |dir: &Path| {
        let path = small_file(dir, &issuer);
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2);
        log.start_checkpoint_signer();
        for i in 0..6 {
            log.chain_append(&acme, record(i), plain).unwrap();
        }
        log.chain_settle_checkpoints(&acme).unwrap();
        let r = log.chain_retention(&acme).unwrap();
        r.prune_through_expecting(
            2,
            None,
            &Default::default(),
            &PruneLimits {
                min_age: Duration::days(90),
                sink: None,
                now: now(),
            },
            &prune_record,
        )
        .unwrap();
        while !r.prune_step(100).unwrap().done {}
        drop(r);
        drop(log);
        path
    };

    let dir = tempfile::tempdir().unwrap();
    let path = pruned(dir.path());
    let report = compact(&path, options()).unwrap();
    let after = report.after.as_ref().unwrap();
    let walks = &after.tenant_chains;
    assert_eq!(walks.len(), 1, "{walks:?}");
    assert_eq!(walks[0].tenant, "acme");
    assert!(walks[0].chain.ok, "{walks:?}");
    assert_eq!(walks[0].chain.unauthenticated_start, Some(2));
    assert_eq!(&report.before.tenant_chains, walks);

    let dir = tempfile::tempdir().unwrap();
    let path = pruned(dir.path());
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "DROP TRIGGER tenant_audit_no_update; \
             UPDATE tenant_audit SET record_json = replace(record_json, 'policy_', 'policy-') \
             WHERE tenant = 'acme' AND seq = 5",
        )
        .unwrap();
    let before = bytes(&path);
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "chain_broken");
    assert!(detail.contains("tenant `acme`"), "{detail}");
    assert!(detail.contains("first bad seq 5"), "{detail}");
    assert_eq!(bytes(&path), before, "a refusal leaves the file as it was");
}

/// The platform chain, which is kept beside the tenants' under a name no tenant can have, is
/// walked as itself: a file that holds it compacts and backs up, and a break in it is refused
/// by name.
#[test]
fn the_platform_chain_is_walked_too() {
    use attenuo_audit::{AuditChainsIn, ChainOptions};
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer);
    {
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2);
        log.start_checkpoint_signer();
        for tenant in [
            attenuo_core::TenantId::platform(),
            attenuo_core::TenantId::parse("acme").unwrap(),
        ] {
            for i in 0..4 {
                log.chain_append(&tenant, record(i), plain).unwrap();
            }
            log.chain_settle_checkpoints(&tenant).unwrap();
        }
    }
    let report = compact(&path, options()).unwrap();
    let walks = &report.after.as_ref().unwrap().tenant_chains;
    assert_eq!(
        walks
            .iter()
            .map(|w| (w.tenant.as_str(), w.chain.ok, w.chain.entries))
            .collect::<Vec<_>>(),
        [("acme", true, 4), ("platform", true, 4)]
    );
    let copy = attenuo_audit::backup(&path, &dir.path().join("copy.sqlite")).unwrap();
    assert!(copy.consistent(), "{copy:?}");
    assert_eq!(&copy.state.tenant_chains, walks);

    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "DROP TRIGGER tenant_audit_no_update; \
             UPDATE tenant_audit SET record_json = replace(record_json, 'policy_', 'policy-') \
             WHERE tenant = 'platform' AND seq = 3",
        )
        .unwrap();
    let before = bytes(&path);
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "chain_broken");
    assert!(
        detail.contains("the hash chain of the platform does not verify (first bad seq 3)"),
        "{detail}"
    );
    assert_eq!(bytes(&path), before, "a refusal leaves the file as it was");
    let copy = attenuo_audit::backup(&path, &dir.path().join("broken.sqlite")).unwrap();
    assert!(!copy.consistent());
    assert_eq!(copy.checkpoint_problems, Vec::<String>::new());
}

/// A backup holds the checkpoints and anchors of every chain against that chain's own entries,
/// and names the chain of each that does not fit.
#[test]
fn a_backup_checks_the_checkpoints_and_anchors_of_every_chain() {
    use attenuo_audit::{AuditChainsIn, ChainOptions};
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer);
    let platform = attenuo_core::TenantId::platform();
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    {
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2);
        log.start_checkpoint_signer();
        for tenant in [&platform, &acme] {
            // A checkpoint of the chain before its first entry names the chain's genesis.
            log.chain_checkpoint_signed(tenant, now()).unwrap();
            for i in 0..6 {
                log.chain_append(tenant, record(i), plain).unwrap();
            }
            log.chain_settle_checkpoints(tenant).unwrap();
        }
        let r = log.chain_retention(&acme).unwrap();
        r.prune_through_expecting(
            2,
            None,
            &Default::default(),
            &PruneLimits {
                min_age: Duration::days(90),
                sink: None,
                now: now(),
            },
            &prune_record,
        )
        .unwrap();
        while !r.prune_step(100).unwrap().done {}
    }
    let problems = |name: &str| {
        let r = attenuo_audit::backup(&path, &dir.path().join(name)).unwrap();
        assert!(r.state.chain.ok);
        assert!(r.state.tenant_chains.iter().all(|c| c.chain.ok), "{r:?}");
        assert_eq!(r.consistent(), r.checkpoint_problems.is_empty());
        r.checkpoint_problems
    };
    assert_eq!(problems("whole.sqlite"), Vec::<String>::new());

    // The file's own guards refuse these rows, so whoever wrote them dropped the guards.
    let hash = "ab".repeat(32);
    let c = Connection::open(&path).unwrap();
    let guards: Vec<String> = c
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = 'trigger' AND tbl_name = 'tenant_checkpoints'",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for g in guards {
        c.execute_batch(&format!("DROP TRIGGER {g}")).unwrap();
    }
    c.execute_batch(&format!(
        "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) VALUES \
             ('platform', 9, '{hash}', 't', 'k', 's'), \
             ('platform', 5, '{hash}', 't', 'k', 's'); \
         UPDATE tenant_checkpoints SET head_hash = '{hash}' WHERE tenant = 'acme' AND seq = 2"
    ))
    .unwrap();
    drop(c);
    assert_eq!(
        problems("planted.sqlite"),
        [
            "tenant `acme`: the checkpoint at seq 2 names another hash than the anchor through it",
            "the platform: the stored checkpoint at seq 5 names another hash than the entry at \
             that seq",
            "the platform: a stored checkpoint at seq 9 is past the head 6 (the log is shorter \
             than what was signed)",
        ]
    );
}

/// The default chain is kept in tables of its own, so a chain named `default` among the
/// tenants' is none of attenuo's: no reader takes it for the default chain or for a tenant's.
/// A compact is refused by name and leaves the file, and a backup keeps the copy and names it.
#[test]
fn a_chain_named_default_among_the_tenants_is_no_chain() {
    use attenuo_audit::{AuditChainsIn, ChainOptions};
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer);
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    {
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 2);
        log.start_checkpoint_signer();
        for i in 0..4 {
            log.chain_append(&acme, record(i), plain).unwrap();
        }
        log.chain_settle_checkpoints(&acme).unwrap();
    }
    // The file's own guards refuse the name, so whoever wrote it dropped the guards.
    let c = Connection::open(&path).unwrap();
    for table in ["chain_meta", "tenant_audit", "tenant_checkpoints"] {
        let guards: Vec<String> = c
            .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?1")
            .unwrap()
            .query_map([table], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for g in guards {
            c.execute_batch(&format!("DROP TRIGGER {g}")).unwrap();
        }
        // The table of the chains' forms refuses the name by a check of its own, which the
        // integrity check of the file would name first.
        let change = match table {
            "chain_meta" => "DELETE FROM chain_meta".to_owned(),
            _ => format!("UPDATE {table} SET tenant = 'default'"),
        };
        assert!(c.execute(&change, []).unwrap() > 0, "{table} has no row");
    }
    drop(c);

    let before = bytes(&path);
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "chain_broken");
    assert!(
        detail.contains("tenant `default` does not verify (first bad seq 1)"),
        "{detail}"
    );
    assert_eq!(bytes(&path), before, "a refusal leaves the file as it was");

    let copy = dir.path().join("copy.sqlite");
    let r = attenuo_audit::backup(&path, &copy).unwrap();
    assert!(copy.exists() && !r.consistent());
    assert!(r.state.chain.ok);
    let walks = &r.state.tenant_chains;
    assert_eq!(walks.len(), 1, "{walks:?}");
    assert_eq!(walks[0].tenant, "default");
    assert_eq!(walks[0].chain.first_bad_seq, Some(1));
    assert_eq!(
        r.checkpoint_problems,
        ["tenant `default`: no chain is kept under this name"]
    );
}

/// A table `VACUUM` may give new rowids (no `INTEGER PRIMARY KEY`, no index) is refused by
/// name. None of attenuo's own tables is one; this one was added by hand.
#[test]
fn refused_with_a_table_whose_rowids_may_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE extra (note TEXT); INSERT INTO extra VALUES ('x');")
        .unwrap();
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "rowid_unsafe");
    assert!(detail.contains("extra"), "{detail}");
}

/// A missing file is an error and is not created.
#[test]
fn a_missing_file_is_not_created() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nope.sqlite");
    assert!(matches!(
        compact(&path, options()),
        Err(CompactError::Failed(_))
    ));
    assert!(!path.exists());
}

// --- the check after VACUUM ----------------------------------------------------------------

/// Anything that differs after `VACUUM` is a post-check failure naming it: a row of a table,
/// the head of the log, the schema.
#[test]
fn a_change_after_vacuum_fails_the_check() {
    let issuer = issuer();
    for (sql, want) in [
        (
            "UPDATE audit_meta SET value = 'x' WHERE key = 'entry_hash'",
            "table audit_meta",
        ),
        ("DELETE FROM audit WHERE seq = 30", "head was"),
        ("CREATE INDEX extra_idx ON audit(server)", "schema was"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = small_file(dir.path(), &issuer);
        let sql = sql.to_string();
        let err = compact(
            &path,
            options().after_vacuum(move |c| c.execute_batch(&sql)),
        )
        .unwrap_err();
        let CompactError::PostCheck { mismatches } = &err else {
            panic!("expected a post-check failure, got {err:?}");
        };
        assert!(
            mismatches.iter().any(|m| m.contains(want)),
            "{want}: {mismatches:?}"
        );
        let text = err.to_string();
        assert!(text.contains("restore the backup"), "{text}");
    }
}

/// A rowid that moved is a difference, not only a changed value: the digest reads every rowid.
#[test]
fn a_moved_rowid_fails_the_check() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let err = compact(
        &path,
        options().after_vacuum(|c| c.execute_batch("UPDATE budget_meta SET rowid = rowid + 100")),
    )
    .unwrap_err();
    let CompactError::PostCheck { mismatches } = &err else {
        panic!("expected a post-check failure, got {err:?}");
    };
    assert!(
        mismatches.iter().any(|m| m.contains("table budget_meta")),
        "{mismatches:?}"
    );
}

/// A failure at any step once `VACUUM` committed is `Unverified`, which names the step and
/// asks for the backup: the file was rewritten and could not be checked.
#[test]
fn a_failure_after_vacuum_is_unverified() {
    let issuer = issuer();
    for step in AFTER_VACUUM_STEPS {
        let dir = tempfile::tempdir().unwrap();
        let path = small_file(dir.path(), &issuer);
        let err = compact(&path, options().fail_after_vacuum_at(step)).unwrap_err();
        let CompactError::Unverified { step: at, .. } = &err else {
            panic!("{step}: expected Unverified, got {err:?}");
        };
        assert_eq!(at, step);
        let text = err.to_string();
        assert!(text.contains("VACUUM rewrote the file"), "{text}");
        assert!(text.contains("restore the backup"), "{text}");
    }
}

/// A file not in WAL mode is refused before anything else: the server never leaves one, and
/// the in-use check relies on WAL mode.
#[test]
fn refused_when_not_in_wal_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let mode: String = Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    let was = std::fs::read(&path).unwrap();
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "not_wal");
    assert!(detail.contains("journal mode `delete`"), "{detail}");
    assert_eq!(std::fs::read(&path).unwrap(), was);
}

/// A column named like the rowid hides that name; the digest reads the rowid through a name
/// that is not hidden, and a table whose columns hide all three is refused.
#[test]
fn a_column_named_like_the_rowid() {
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE shadow (_rowid_ TEXT, note TEXT);
             CREATE INDEX shadow_idx ON shadow(note);
             INSERT INTO shadow VALUES ('a', 'x'), ('b', 'y');",
        )
        .unwrap();
    // `rowid` still reads the rowid: a moved one is caught.
    let err = compact(
        &path,
        options().after_vacuum(|c| c.execute_batch("UPDATE shadow SET rowid = rowid + 100")),
    )
    .unwrap_err();
    assert!(
        matches!(&err, CompactError::PostCheck { mismatches } if mismatches.iter().any(|m| m.contains("table shadow"))),
        "{err:?}"
    );

    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE hidden (_rowid_ TEXT, rowid TEXT, oid TEXT);
             CREATE INDEX hidden_idx ON hidden(oid);",
        )
        .unwrap();
    let (code, detail) = refused(compact(&path, options()));
    assert_eq!(code, "rowid_unsafe");
    assert!(
        detail.contains("hidden (its columns hide every name of the rowid)"),
        "{detail}"
    );
}

/// The accounts and groups of console operators (schema 22) are in a compacted file and in a
/// backup, row for row, the change counter and the join settings with them: a blocked person
/// stays blocked in both.
#[test]
fn a_compaction_and_a_backup_carry_the_accounts_and_groups() {
    use attenuo_audit::{
        AccountBounds, AccountCreate, AccountUpdate, ConsoleAccountStore, ConsoleLimits,
        ConsoleSessionStore, JoinSettings, NewAccount, NewGroup, UnknownAccounts,
    };
    const IDP: &str = "https://idp.example";
    let limits = ConsoleLimits {
        idle_seconds: 900,
        touch_every_seconds: 60,
        clock_step_seconds: 60,
        max_sessions: 4,
        max_sessions_per_subject: 2,
    };
    let bounds = AccountBounds {
        sessions: limits,
        max_accounts: 10,
        max_groups: 10,
        max_members: 10,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    {
        let store = SqliteLeaseStore::open(&path).unwrap();
        let settings = JoinSettings {
            issuer: IDP.into(),
            client_id: "attenuo-console".into(),
            join_claim: "oid".into(),
            unknown_accounts: UnknownAccounts::Refuse,
        };
        store
            .console_apply_join_settings(Some(&settings), &limits, 1_000)
            .unwrap();
        let ids: Vec<String> = ["ann", "bob"]
            .iter()
            .map(|who| {
                let new = NewAccount {
                    external_id: format!("ext-{who}"),
                    user_name: Some(format!("{who}@corp.example")),
                    active: true,
                    refused: false,
                    seen_last_change: None,
                };
                match store
                    .console_create_account(IDP, &new, &bounds, 1_000)
                    .unwrap()
                {
                    AccountCreate::Created { account, .. } => account.id,
                    other => panic!("{other:?}"),
                }
            })
            .collect();
        let group = NewGroup {
            display_name: "Admins".into(),
            external_id: Some("ext-g".into()),
            members: ids.clone(),
            refused: false,
            unread_members: false,
        };
        store
            .console_create_group(IDP, &group, &bounds, 1_000)
            .unwrap();
        let off = AccountUpdate {
            active: vec![false],
            ..AccountUpdate::default()
        };
        store
            .console_update_account(IDP, &ids[0], &off, &bounds, 1_000)
            .unwrap()
            .unwrap();
    }
    let rows = |path: &Path| -> Vec<String> {
        let conn = rusqlite::Connection::open(path).unwrap();
        [
            "SELECT id || state || held || last_change || user_name_key FROM console_accounts \
             ORDER BY id",
            "SELECT id || display_name || external_id || incomplete FROM console_groups",
            "SELECT group_id || account_id FROM console_group_members ORDER BY account_id",
            "SELECT id || change_counter || unknown_change || cancel_counter || issuer || client_id || join_claim \
             || unknown_accounts FROM console_scim_state",
        ]
        .iter()
        .flat_map(|sql| {
            let mut stmt = conn.prepare(sql).unwrap();
            let found = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
            found.collect::<Result<Vec<_>, _>>().unwrap()
        })
        .collect()
    };
    let before = rows(&path);
    assert_eq!(before.len(), 2 + 1 + 2 + 1, "{before:?}");
    assert!(before.iter().any(|r| r.contains("inactive")), "{before:?}");
    let copy = dir.path().join("copy.sqlite");
    attenuo_audit::sqlite::backup(&path, &copy).unwrap();
    assert_eq!(rows(&copy), before, "the backup");
    compact(&path, options()).unwrap();
    assert_eq!(rows(&path), before, "the compacted file");
}

/// The delegated token keys are in a compacted file and in a backup, row for row: a withdrawn
/// key stays withdrawn in both, and a key in force keeps its certificate.
#[test]
fn a_compaction_and_a_backup_carry_the_delegated_token_keys() {
    use attenuo_audit::DelegatedKeysIn;
    let dir = tempfile::tempdir().unwrap();
    let issuer = issuer();
    let path = small_file(dir.path(), &issuer);
    let tenant = attenuo_core::TenantId::default_tenant();
    let kids: Vec<String> = {
        let store = SqliteLeaseStore::open(&path).unwrap();
        (0..2)
            .map(|n| {
                let row = common::delegated::row(&issuer, &tenant, t0());
                assert!(store.insert_delegated_key(&tenant, &row).unwrap());
                if n == 0 {
                    store.withdraw_delegated_keys(&tenant, t0()).unwrap();
                }
                row.kid
            })
            .collect()
    };
    let rows = |path: &Path| {
        let store = SqliteLeaseStore::open(path).unwrap();
        [0, 1].map(|i| store.delegated_key(&tenant, &kids[i]).unwrap().unwrap())
    };
    let before = rows(&path);
    assert_eq!(
        before.each_ref().map(|r| r.withdrawn_at),
        [Some(t0()), None]
    );
    let copy = dir.path().join("copy.sqlite");
    attenuo_audit::sqlite::backup(&path, &copy).unwrap();
    assert_eq!(rows(&copy), before, "the backup");
    compact(&path, options()).unwrap();
    assert_eq!(rows(&path), before, "the compacted file");
}

/// The connections of users are in a compacted file and in a backup, row for row and with the
/// order of the sign-ins: each opens there under the tenant's keys, one that needs a sign-in stays
/// so, and a later sign-in gets a place after every one before it. The deleted ones are in
/// neither, and what the files hold of a user or a token is sealed.
#[test]
fn a_compaction_and_a_backup_carry_the_connections_of_users() {
    use attenuo_audit::value_seal::testing::TestSealing;
    use attenuo_audit::UserConnectionsIn;
    use common::connections::{credential, id, user};
    let dir = tempfile::tempdir().unwrap();
    let issuer = issuer();
    let path = small_file(dir.path(), &issuer);
    let t = &attenuo_core::TenantId::default_tenant();
    let keys = std::sync::Arc::new(TestSealing::default());
    let open = |path: &Path| {
        SqliteLeaseStore::open(path)
            .unwrap()
            .with_value_sealing(keys.clone())
    };
    let gone = {
        let store = open(&path);
        let put = |who: &str| {
            store
                .put_user_connection(t, id(), "github", &user(who), &credential(who), t0())
                .unwrap()
                .at
        };
        put("stays");
        let _ = store
            .mark_connection_sign_in_needed(t, &put("marked"), t0())
            .unwrap();
        let gone = put("gone");
        assert!(store.delete_connection(t, &gone.id).unwrap().is_some());
        gone.id
    };
    let rows = |path: &Path| -> Vec<String> {
        let conn = Connection::open(path).unwrap();
        let sql = "SELECT concat_ws('|', tenant, id, provider, user_tag, user_info, credential, \
                   state, version, created_at, updated_at, position) FROM user_connections \
                   ORDER BY position";
        let mut stmt = conn.prepare(sql).unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    };
    let before = rows(&path);
    assert_eq!(before.len(), 2);
    let copy = dir.path().join("copy.sqlite");
    attenuo_audit::sqlite::backup(&path, &copy).unwrap();
    compact(&path, options()).unwrap();
    for (what, path) in [("the backup", &copy), ("the compacted file", &path)] {
        assert_eq!(rows(path), before, "{what}");
        let store = open(path);
        let read = |who: &str| store.user_connection(t, "github", &user(who)).unwrap();
        let kept = read("stays").unwrap().credential.unwrap();
        assert_eq!(kept.token(), "stays", "{what}");
        assert!(read("marked").unwrap().credential.is_none(), "{what}");
        assert!(read("gone").is_none(), "{what}");
        store
            .put_user_connection(t, id(), "github", &user("new"), &credential("new"), t0())
            .unwrap();
        // The third place was that of the deleted one.
        assert!(rows(path)[2].ends_with("|4"), "{what}");
    }
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(32).any(|w| w == gone.as_bytes()));
}

/// The note of what the checkpoint sink took is in a compacted file and in a backup, so a server
/// on either goes on from it.
#[test]
fn a_compaction_and_a_backup_carry_the_notes_of_deliveries() {
    use attenuo_audit::AuditChainsIn;
    let dir = tempfile::tempdir().unwrap();
    let issuer = issuer();
    let path = small_file(dir.path(), &issuer);
    let default = [attenuo_core::TenantId::default_tenant()];
    let open = |path: &Path| {
        let log = SqliteAudit::open(path).unwrap();
        log.with_delivery_sink("a-sink")
    };
    let newest = {
        let log = open(&path);
        let cp = log.checkpoints_before(u64::MAX, 1).unwrap().remove(0);
        log.chain_note_delivered(&default[0], cp.seq, &cp.head_hash, now())
            .unwrap();
        cp.seq
    };
    let noted = |path: &Path| {
        let mut owed = open(path).chains_owed(&default, &keys(&issuer)).unwrap();
        let owed = owed.remove(0).unwrap();
        assert!(owed.checkpoint.is_none(), "{owed:?}");
        owed.delivered
    };
    assert_eq!(noted(&path), Some(newest));
    let copy = dir.path().join("copy.sqlite");
    attenuo_audit::sqlite::backup(&path, &copy).unwrap();
    assert_eq!(noted(&copy), Some(newest), "the backup");
    compact(&path, options()).unwrap();
    assert_eq!(noted(&path), Some(newest), "the compacted file");
}

/// The key history is in a compacted file and in a backup, row for row and in its order.
#[test]
fn a_compaction_and_a_backup_carry_the_key_history() {
    use attenuo_audit::KeyHistoryIn;
    use common::history::{row, tokens_row};
    let dir = tempfile::tempdir().unwrap();
    let path = small_file(dir.path(), &issuer());
    let tenants = [
        attenuo_core::TenantId::default_tenant(),
        attenuo_core::TenantId::platform(),
    ];
    {
        let log = SqliteAudit::open(&path).unwrap();
        log.add_key_history(&tenants[0], &[row(1, 1), tokens_row(2, 2)])
            .unwrap();
        log.add_key_history(&tenants[0], &[row(3, 3)]).unwrap();
        log.add_key_history(&tenants[1], &[row(1, 4)]).unwrap();
    }
    let rows = |path: &Path| {
        let log = SqliteAudit::open(path).unwrap();
        tenants.each_ref().map(|t| log.key_history(t).unwrap())
    };
    let before = rows(&path);
    assert_eq!(before.each_ref().map(Vec::len), [3, 1]);
    let copy = dir.path().join("copy.sqlite");
    attenuo_audit::sqlite::backup(&path, &copy).unwrap();
    assert_eq!(rows(&copy), before, "the backup");
    compact(&path, options()).unwrap();
    assert_eq!(rows(&path), before, "the compacted file");
}
