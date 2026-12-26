//! A golden run of the append and prune paths: a fixed sequence of batches, checkpoint
//! boundaries, signer failures, slack records and prunes on a file at `durability = "normal"`,
//! with a deterministic key. The rows it leaves (entries, checkpoints, anchors), the answer of
//! every step, the `synchronous` level of the commit of every batch, checkpoint of the head
//! and prune (a refused or repeated prune commits nothing; the steps that delete the pruned
//! rows are not probed), every hook call and every call of the signer (with the budget it was
//! asked under) are compared with recorded values, so that a change to any byte or step shows.
//! They were recorded on the code from before the chain engine (`chain_engine.rs`) was split
//! out, and again when the checkpoints moved out of the append's transaction (ADR-0037
//! section 6; see [`GOLDEN_EVENTS`] for what changed). `golden_edge_tests.rs` covers the
//! edges this run does not reach.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain, LeaseId,
    OriginatingUser, RecordKind, ToolCall,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::macros::datetime;
use time::OffsetDateTime;

use super::log::SqliteAudit;
use crate::audit_store::{AuditLog, AuditRetention};
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::prune::{PruneExpect, PruneLimits, SinkProgress};

type Events = Arc<Mutex<Vec<String>>>;

/// What the signer does on the next call.
#[derive(Clone, Copy)]
enum Mode {
    Good,
    Down,
}

/// An external signer with a fixed key that logs every call into the run's events: the
/// SHA-256 of what it is asked to sign and which budget (deadline) it was asked under, by
/// order of first use.
struct GoldenSigner {
    key: ring::signature::Ed25519KeyPair,
    mode: Mutex<Mode>,
    deadlines: Mutex<Vec<Instant>>,
    events: Events,
}

impl attenuo_token::ExternalSigner for GoldenSigner {
    fn backend(&self) -> &'static str {
        "golden"
    }
    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        use ring::signature::KeyPair as _;
        attenuo_token::VerifyingKey::from_ed25519(
            self.key.public_key().as_ref().try_into().unwrap(),
        )
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        let mode = *self.mode.lock().unwrap();
        match mode {
            Mode::Good => Ok(self.key.sign(message).as_ref().to_vec()),
            Mode::Down => Err(attenuo_token::SignerError::new(
                "golden",
                attenuo_token::SignerErrorKind::Unavailable,
                "switched off",
            )),
        }
    }
    fn sign_by(
        &self,
        message: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, attenuo_token::SignerError> {
        let budget = {
            let mut seen = self.deadlines.lock().unwrap();
            let at = seen.iter().position(|d| *d == deadline).unwrap_or_else(|| {
                seen.push(deadline);
                seen.len() - 1
            });
            // Every signature is asked with at most `SIGNING_BUDGET` left.
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(left <= super::log::SIGNING_BUDGET, "{left:?}");
            at
        };
        let digest = hex::encode(&Sha256::digest(message)[..8]);
        let mode = match *self.mode.lock().unwrap() {
            Mode::Good => "good",
            Mode::Down => "down",
        };
        self.events
            .lock()
            .unwrap()
            .push(format!("sign {digest} budget {budget} {mode}"));
        self.sign(message)
    }
}

fn record(i: u64) -> DecisionRecord {
    let at = datetime!(2026-10-23 12:00 UTC);
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "user:golden".into(),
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
    let mut r = DecisionRecord::new(
        at + time::Duration::seconds(i64::try_from(i).unwrap()),
        Decision::Allow,
        "policy_allow",
        &chain,
        &call,
        vec![],
    );
    r.id = uuid::Uuid::from_u128(u128::from(i));
    r
}

/// A record of the server's own, as `audit_admin` writes it.
fn own(i: u64, kind: RecordKind, tool: &str) -> DecisionRecord {
    let mut r = record(i);
    let call = ToolCall::new("attenuo", tool, serde_json::json!({ "i": i }));
    r.kind = kind;
    r.server = "attenuo".into();
    r.tool = call.tool.clone();
    r.arguments_digest = call.arguments_digest();
    r.chain_id = None;
    r.reason = "admin_action".into();
    r.originating_subject = "urn:attenuo:admin:ops".into();
    r
}

fn revocation(i: u64) -> DecisionRecord {
    own(i, RecordKind::LeaseRevoke, "admin.lease.revoke")
}

const NOW: OffsetDateTime = datetime!(2026-10-24 00:00 UTC);

fn prune_record(arguments: &Value) -> DecisionRecord {
    let call = ToolCall::new("attenuo", crate::checkpoint::PRUNE_TOOL, arguments.clone());
    let mut r = own(9_000, RecordKind::Admin, crate::checkpoint::PRUNE_TOOL);
    r.at = NOW;
    r.arguments_digest = call.arguments_digest();
    r.originating_subject = "urn:attenuo:admin".into();
    r
}

/// The prune record of the second prune: [`prune_record`] with another record id.
fn second_prune_record(arguments: &Value) -> DecisionRecord {
    let mut r = prune_record(arguments);
    r.id = uuid::Uuid::from_u128(9_001);
    r
}

fn limits() -> PruneLimits {
    PruneLimits {
        min_age: time::Duration::ZERO,
        sink: None,
        now: NOW,
    }
}

fn seqs(r: &[Result<AuditEntry, AuditError>]) -> String {
    r.iter()
        .map(|e| match e {
            Ok(e) => format!("ok {}", e.seq),
            Err(e) => format!("err {e}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Every row of the tables the append and the prune write, in key order, one line each.
fn rows(log: &SqliteAudit) -> String {
    log.with_connection(|c| {
        let mut out = String::new();
        for (table, key) in [
            ("audit", "seq"),
            ("checkpoints", "seq"),
            ("audit_anchors", "through_seq"),
        ] {
            let mut stmt = c.prepare(&format!("SELECT * FROM {table} ORDER BY {key}"))?;
            let n = stmt.column_count();
            let mut q = stmt.query([])?;
            while let Some(row) = q.next()? {
                let mut line = format!("{table}:");
                for i in 0..n {
                    let v: rusqlite::types::Value = row.get(i)?;
                    line.push_str(&format!(" {v:?}"));
                }
                out.push_str(&line);
                out.push('\n');
            }
        }
        Ok(out)
    })
    .unwrap()
}

/// The run: returns the events (answers, commits, hooks, signer calls) and the rows.
fn golden_run() -> (String, String) {
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let signer = Arc::new(GoldenSigner {
        key: ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap(),
        mode: Mutex::new(Mode::Good),
        deadlines: Mutex::new(Vec::new()),
        events: events.clone(),
    });
    let issuer = attenuo_token::Issuer::with_external_signer(
        attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        },
        signer.clone(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (events.clone(), events.clone());
    let log = SqliteAudit::open(dir.path().join("audit.db"))
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 4)
        .with_checkpoint_hook(move |cp| {
            a.lock()
                .unwrap()
                .push(format!("hook checkpoint {} at {}", cp.seq, cp.at))
        })
        .with_anchor_hook(move |an| {
            b.lock().unwrap().push(format!(
                "hook anchor {} prune {}",
                an.through_seq, an.prune_seq
            ))
        })
        .with_probe(events.clone())
        .with_inline_signer();
    let set = |m: Mode| *signer.mode.lock().unwrap() = m;
    let note = |what: &str, out: String| {
        events.lock().unwrap().push(format!("{what}: {out}"));
    };
    let batch = |what: &str, records: Vec<DecisionRecord>, sync: bool, slack: &[bool]| {
        let out = {
            let mut conn = log.inner.conn.lock().unwrap();
            log.inner
                .append_locked_with(&mut conn, records, sync, slack)
        };
        note(what, seqs(&out));
    };

    // Seq 1 to 3, then the boundary at 4 on its own.
    batch(
        "three",
        vec![record(1), record(2), record(3)],
        false,
        &[false; 3],
    );
    batch("boundary 4", vec![record(4)], false, &[false]);
    batch(
        "five to seven",
        vec![record(5), record(6), record(7)],
        false,
        &[false; 3],
    );
    // The signer is down from the boundary 8 on. The ordinary bound is 4 + 4 + 4 = 12
    // unsigned entries past the checkpoint at 4: seq 8 to 11 are written, and the pass after
    // their commit fails.
    set(Mode::Down);
    batch(
        "eight to eleven",
        vec![record(8), record(9), record(10), record(11)],
        false,
        &[false; 4],
    );
    // At the ordinary bound: a batch with one ordinary record waits once for the signer
    // (down) and is retried record by record; the revocation gets through in the slack.
    batch(
        "mixed at 12",
        vec![record(12), revocation(13)],
        false,
        &[false, true],
    );
    batch(
        "slack 13 to 15",
        vec![revocation(14), revocation(15), revocation(16)],
        false,
        &[true; 3],
    );
    batch("slack spent", vec![revocation(17)], false, &[true]);
    batch(
        "not eligible",
        vec![own(18, RecordKind::Admin, "admin.policies.reload")],
        false,
        &[true],
    );
    batch("synced, down", vec![record(19)], true, &[false]);
    let cp = log.checkpoint_signed(NOW);
    note("checkpoint, down", format!("{:?}", cp.map(|c| c.seq)));
    // Back: the next batch at the bound waits for the signer, which checkpoints the head
    // (the boundaries 8 and 12 were missed), and is written.
    set(Mode::Good);
    batch("back at 16", vec![record(20)], false, &[false]);
    batch(
        "17 to 21",
        (21..26).map(record).collect(),
        false,
        &[false; 5],
    );
    batch("synced 22", vec![record(26)], true, &[false]);
    let cp = log.checkpoint_signed(NOW);
    note("checkpoint head", format!("{:?}", cp.map(|c| c.seq)));
    let cp = log.checkpoint_if_new(NOW);
    note(
        "checkpoint if new",
        format!("{:?}", cp.map(|c| c.map(|c| c.seq))),
    );

    // Prunes: refusals first, then one that commits.
    let prune_with = |what: &str,
                      through: u64,
                      digest: Option<&str>,
                      limits: &PruneLimits,
                      make: fn(&Value) -> DecisionRecord| {
        let out = log.prune_through(through, digest.map(str::to_string), limits, make);
        note(
            what,
            match out {
                Ok(o) => format!(
                    "anchor {} prune {} before {:?} after {:?} already {}",
                    o.anchor.anchor.through_seq,
                    o.anchor.anchor.prune_seq,
                    o.checkpoint_before.map(|c| c.seq),
                    o.checkpoint_after.map(|c| c.seq),
                    o.already
                ),
                Err(e) => format!("err {e}"),
            },
        );
    };
    let prune = |what: &str, through: u64, digest: Option<&str>, limits: &PruneLimits| {
        prune_with(what, through, digest, limits, prune_record);
    };
    prune("not at a checkpoint", 5, Some("aa"), &limits());
    prune(
        "too recent",
        4,
        Some("aa"),
        &PruneLimits {
            min_age: time::Duration::days(3650),
            ..limits()
        },
    );
    prune(
        "sink behind",
        4,
        Some("aa"),
        &PruneLimits {
            sink: Some(SinkProgress {
                degraded: false,
                delivered_through: Some(3),
            }),
            ..limits()
        },
    );
    let wrong = log.prune_through_expecting(
        4,
        Some("aa".into()),
        &PruneExpect {
            from: Some(2),
            through_hash: None,
        },
        &limits(),
        &prune_record,
    );
    note(
        "archive mismatch",
        format!("{:?}", wrong.map(|o| o.already)),
    );
    log.fail_prune_at_step(3);
    prune("fails at step 3", 4, Some("aa"), &limits());
    log.fail_prune_at_step(0);
    set(Mode::Down);
    prune("signer down", 4, Some("aa"), &limits());
    set(Mode::Good);
    prune("first prune", 4, Some("aa"), &limits());
    prune("in progress", 16, Some("bb"), &limits());
    loop {
        let step = log.prune_step(3).unwrap();
        note("step", format!("{step:?}"));
        if step.through_seq.is_none() || step.done {
            break;
        }
    }
    prune("repeat", 4, Some("aa"), &limits());
    prune("conflict", 4, Some("cc"), &limits());
    prune("already pruned", 3, Some("aa"), &limits());
    batch(
        "after the prune",
        vec![record(27), record(28)],
        false,
        &[false; 2],
    );
    // A prune whose head has no checkpoint signs twice before its transaction, each within
    // its own budget; the signer signs the "after" checkpoint after the commit.
    // Its record has an id of its own: a record id is in a chain once (schema 21).
    prune_with("second prune", 16, None, &limits(), second_prune_record);
    batch("last", vec![record(29)], false, &[false]);

    let events = events.lock().unwrap().join("\n");
    (events, rows(&log))
}

/// Recorded on the code from before the chain engine was split out, and recorded again when
/// the checkpoints moved out of the append's transaction (ADR-0037 section 6), with the run
/// changed to reach the same rules under the new bounds. What changed, by kind of line:
///
/// - `commit N synchronous=1` for a batch that crosses a boundary (it was `=2`): the batch
///   commits at the store's level; the signer's `checkpoint N synchronous=2` follows, before
///   the hook, and syncs the batch's entries with it (SR-50).
/// - `sign ...` after the commit it signs for, not before it; each signature has its own
///   budget, so the `budget` indices count signatures.
/// - The answers at the bound: an ordinary record is refused at 12 unsigned entries past
///   the checkpoint at 4 (it was the boundary 8), a slack record at 16 (it was 11).
/// - A prune signs its "before" checkpoint and its anchor before `prune N`, and the signer
///   signs the "after" checkpoint after it (`sign`, `checkpoint P synchronous=2`, its hook).
///
/// The bytes of a checkpoint signed at a boundary did not change: `sign cdddb507ff967f97`
/// (the boundary 4) and `sign 82d16b627180fe7d` (the boundary 8, signer down) sign the same
/// messages as before, and the anchor and the checkpoints of a prune sign the prune's time.
///
/// Recorded again for schema 21, where a record id is in a chain once: the second prune's
/// record has an id of its own, so the two signatures over the chain past it
/// (`budget 19` and `budget 20`) and the rows' digest changed; nothing else did.
const GOLDEN_EVENTS: &[&str] = &[
    "commit 3 synchronous=1",
    "three: ok 1, ok 2, ok 3",
    "commit 4 synchronous=1",
    "sign cdddb507ff967f97 budget 0 good",
    "checkpoint 4 synchronous=2",
    "hook checkpoint 4 at 2026-10-23T12:00:04Z",
    "boundary 4: ok 4",
    "commit 7 synchronous=1",
    "five to seven: ok 5, ok 6, ok 7",
    "commit 11 synchronous=1",
    "sign 82d16b627180fe7d budget 1 down",
    "eight to eleven: ok 8, ok 9, ok 10, ok 11",
    "sign 526b1447cc1d2f9d budget 2 down",
    "commit 12 synchronous=1",
    "sign 91c775f7d3fb3943 budget 3 down",
    "mixed at 12: err checkpoint not signed: golden signer: the backend is unavailable: switched off, ok 12",
    "commit 15 synchronous=1",
    "sign 434f8543655750a3 budget 4 down",
    "slack 13 to 15: ok 13, ok 14, ok 15",
    "sign 434f8543655750a3 budget 5 down",
    "slack spent: err checkpoint not signed: golden signer: the backend is unavailable: switched off",
    "sign 434f8543655750a3 budget 6 down",
    "not eligible: err checkpoint not signed: golden signer: the backend is unavailable: switched off",
    "sign 434f8543655750a3 budget 7 down",
    "synced, down: err checkpoint not signed: golden signer: the backend is unavailable: switched off",
    "sign 434f8543655750a3 budget 8 down",
    "checkpoint, down: Err(Signer(SignerError { backend: \"golden\", kind: Unavailable, detail: \"switched off\" }))",
    "sign 434f8543655750a3 budget 9 good",
    "checkpoint 15 synchronous=2",
    "hook checkpoint 15 at 2026-10-23T12:00:16Z",
    "commit 16 synchronous=1",
    "sign ce1a815d82b9df7f budget 10 good",
    "checkpoint 16 synchronous=2",
    "hook checkpoint 16 at 2026-10-23T12:00:20Z",
    "back at 16: ok 16",
    "commit 21 synchronous=1",
    "sign 0535839f11f76e9b budget 11 good",
    "checkpoint 20 synchronous=2",
    "hook checkpoint 20 at 2026-10-23T12:00:24Z",
    "17 to 21: ok 17, ok 18, ok 19, ok 20, ok 21",
    "commit 22 synchronous=2",
    "synced 22: ok 22",
    "sign 1201d0d9c39bf2ae budget 12 good",
    "checkpoint 22 synchronous=2",
    "hook checkpoint 22 at 2026-10-24T00:00:00Z",
    "checkpoint head: Ok(22)",
    "checkpoint if new: Ok(None)",
    "not at a checkpoint: err prune refused (prune_not_at_checkpoint): seq 5 has no signed checkpoint that matches its entry; ask GET /admin/audit/prune/plan for a boundary at a checkpoint",
    "too recent: err prune refused (prune_too_recent): the entry at seq 4 was written at 2026-10-23T12:00:04Z, less than [audit.retention] min_age_seconds (315360000) ago",
    "sink behind: err prune refused (sink_behind): [audit.sink] has not delivered a checkpoint at or after seq 4 (delivered through 3); try again once it has",
    "archive mismatch: Err(PruneRefused { guard: ArchiveMismatch, detail: \"the archive starts at seq 2, but the log starts at seq 1: the entries before seq 2 would be pruned without being archived\" })",
    "sign 3222946327e3a67d budget 13 good",
    "fails at step 3: err audit storage error: prune step 3 failed on purpose",
    "sign 3222946327e3a67d budget 14 down",
    "signer down: err checkpoint not signed: golden signer: the backend is unavailable: switched off",
    "sign 3222946327e3a67d budget 15 good",
    "prune 4 synchronous=2",
    "hook anchor 4 prune 23",
    "sign faa70b1a199d5062 budget 16 good",
    "checkpoint 23 synchronous=2",
    "hook checkpoint 23 at 2026-10-24T00:00:00Z",
    "first prune: anchor 4 prune 23 before Some(22) after Some(23) already false",
    "in progress: err prune refused (prune_in_progress): the prune through seq 4 is still deleting its rows; try again once it is done",
    "step: PruneStep { through_seq: Some(4), deleted: 3, done: false }",
    "step: PruneStep { through_seq: Some(4), deleted: 1, done: true }",
    "repeat: anchor 4 prune 23 before Some(22) after Some(23) already true",
    "conflict: err prune refused (prune_conflict): the log was already pruned through seq 4 with another archive_sha256",
    "already pruned: err prune refused (audit_pruned): the log is already pruned through seq 4; its first retained seq is 5",
    "commit 25 synchronous=1",
    "sign f5de16012a4398d4 budget 17 good",
    "checkpoint 24 synchronous=2",
    "hook checkpoint 24 at 2026-10-23T12:00:27Z",
    "after the prune: ok 24, ok 25",
    "sign 0ba1246236e24092 budget 18 good",
    "sign 44efd8f3158aa069 budget 19 good",
    "prune 16 synchronous=2",
    "hook checkpoint 25 at 2026-10-24T00:00:00Z",
    "hook anchor 16 prune 26",
    "sign 578d1b17d9d69ed0 budget 20 good",
    "checkpoint 26 synchronous=2",
    "hook checkpoint 26 at 2026-10-24T00:00:00Z",
    "second prune: anchor 16 prune 26 before Some(25) after Some(26) already false",
    "commit 27 synchronous=1",
    "last: ok 27",
];

/// SHA-256 of [`rows`] at the end of the run, recorded on the same code.
const GOLDEN_ROWS_SHA256: &str = "4c12a696c1deb0252477a8a9b95c68ea4e50011d85461357099f0d4eb69e3078";

#[test]
fn the_append_and_prune_paths_write_the_golden_bytes() {
    let (events, rows) = golden_run();
    let digest = hex::encode(Sha256::digest(rows.as_bytes()));
    if std::env::var_os("ATTENUO_PRINT_GOLDEN").is_some() {
        println!("EVENTS\n{events}\nROWS\n{rows}\nROWS SHA-256 {digest}");
    }
    assert_eq!(events.lines().collect::<Vec<_>>(), GOLDEN_EVENTS);
    assert_eq!(digest, GOLDEN_ROWS_SHA256, "rows:\n{rows}");
}
