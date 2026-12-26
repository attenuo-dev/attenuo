//! A second golden run of the append and prune paths, for the edges the first one
//! (`golden_tests.rs`) does not reach: database faults in the middle of a batch and after a
//! checkpoint is signed, empty batches, `every = 0` and no checkpointing, the slack's cap,
//! batches with one record the slack does not cover, every prune guard and the order between
//! two that both apply, export cursors with `max_lag_records`, `PruneExpect` against the log
//! and against a stored prune, conflicts, a corrupt checkpoint, a failure at each prune step,
//! signer failures at the second and third signature of a prune, and the signing budget
//! measured while another connection holds SQLite's write lock. The signer's passes run
//! inline ([`SqliteAudit::with_inline_signer`]), so that every run is the same.
//!
//! Each run writes one section of events: the answer of every step with a digest of the rows
//! it leaves (entries, checkpoints, anchors, export cursors and the `synchronous` level),
//! every commit of a batch or a prune with its `synchronous` level, every hook call, and every
//! call of the signer with the budget it was asked under. The expected sections, in
//! `golden_edge_events.txt`, were recorded on the code from before the chain engine
//! (`chain_engine.rs`) was split out, and recorded again when the checkpoints moved out of
//! the append's transaction (ADR-0037 section 6), with the runs changed to reach the same
//! edges under the new bounds: an ordinary record is refused at `every + min(64, every)`
//! unsigned entries, a slack record at `every + 2 x min(64, every)`. The kinds of lines that
//! changed are listed on `golden_tests::GOLDEN_EVENTS`; besides those, an empty batch commits
//! nothing (`commit 0` is gone), a checkpoint that cannot be inserted no longer fails the
//! append (the entries commit, the signer's pass fails, and the log stops at its bound), and
//! the "after" checkpoint of a prune that the signer does not sign leaves the prune made
//! without it (the next pass signs it). The prune of `live run at the boundary` keeps the
//! bytes it had: its "before" and "after" checkpoints and its anchor are those recorded
//! before the change. Recorded again for schema 21: the `back` batch of the runs at
//! `every 3` writes a record with an id of its own (a record id is in a chain once), which
//! changes the signature over it and the digest after it, and the export cursors have a
//! `blind_key_wrapped` column, which changes the digests of the prune guards' rows; nothing
//! else changed. Set `ATTENUO_PRINT_GOLDEN` to print the runs.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain, LeaseId,
    OriginatingUser, RecordKind, ToolCall,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::macros::datetime;
use time::OffsetDateTime;

use super::log::{SqliteAudit, SIGNING_BUDGET};
use super::{Durability, ExportSinkSpec, ExportStart};
use crate::audit_store::{AuditExportCursors, AuditRetention};
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::prune::{PruneExpect, PruneLimits, SinkProgress};

/// The expected events of every run, one section per run, each headed `=== <name>`.
const GOLDEN: &str = include_str!("golden_edge_events.txt");

type Events = Arc<Mutex<Vec<String>>>;

/// How long [`while_locked`] holds the write lock.
const HELD: Duration = Duration::from_millis(1500);

/// What the signer does on the next call.
#[derive(Clone, Copy)]
enum Mode {
    Good,
    Down,
}

/// An external signer with a fixed key that logs every call into the run's events: the
/// SHA-256 of what it is asked to sign and which budget (deadline) it was asked under, by
/// order of first use. `plan` overrides `mode` for the next calls, one entry per call.
struct GoldenSigner {
    key: ring::signature::Ed25519KeyPair,
    mode: Mutex<Mode>,
    plan: Mutex<VecDeque<bool>>,
    deadlines: Mutex<Vec<Instant>>,
    /// Also note whether the budget was whole when the signer was asked ([`while_locked`]).
    measure: AtomicBool,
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
        let mut mode = *self.mode.lock().unwrap();
        if let Some(ok) = self.plan.lock().unwrap().pop_front() {
            mode = if ok { Mode::Good } else { Mode::Down };
        }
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
            assert!(left <= SIGNING_BUDGET, "{left:?}");
            if self.measure.load(Ordering::SeqCst) {
                // The budget starts once the write lock is held: a second of leeway either
                // way. A budget started before the lock wait would have lost `HELD` to it.
                let whole = left + Duration::from_millis(1000) > SIGNING_BUDGET;
                self.events.lock().unwrap().push(format!(
                    "budget left: {}",
                    if whole { "whole" } else { "short" }
                ));
            }
            at
        };
        let digest = hex::encode(&Sha256::digest(message)[..8]);
        let planned = self.plan.lock().unwrap().front().copied();
        let mode = match (planned, *self.mode.lock().unwrap()) {
            (Some(true), _) | (None, Mode::Good) => "good",
            _ => "down",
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

fn recs(r: std::ops::Range<u64>) -> Vec<DecisionRecord> {
    r.map(record).collect()
}

/// A record of chain `lease`.
fn record_of(i: u64, lease: &str) -> DecisionRecord {
    let mut r = record(i);
    r.chain_id = Some(lease.to_string());
    r
}

/// A record whose insert the `boom` trigger aborts.
fn boom(i: u64) -> DecisionRecord {
    let mut r = record(i);
    r.tool = "boom".into();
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

/// A revocation: the slack covers it.
fn revocation(i: u64) -> DecisionRecord {
    own(i, RecordKind::LeaseRevoke, "admin.lease.revoke")
}

const NOW: OffsetDateTime = datetime!(2026-10-24 00:00 UTC);

fn prune_record(arguments: &Value, id: u64) -> DecisionRecord {
    let call = ToolCall::new("attenuo", crate::checkpoint::PRUNE_TOOL, arguments.clone());
    let mut r = own(9_000, RecordKind::Admin, crate::checkpoint::PRUNE_TOOL);
    r.at = NOW;
    r.arguments_digest = call.arguments_digest();
    r.originating_subject = "urn:attenuo:admin".into();
    r.id = uuid::Uuid::from_u128(u128::from(id));
    r
}

fn limits() -> PruneLimits {
    PruneLimits {
        min_age: time::Duration::ZERO,
        sink: None,
        now: NOW,
    }
}

fn too_recent() -> PruneLimits {
    PruneLimits {
        min_age: time::Duration::days(3650),
        ..limits()
    }
}

fn sink(degraded: bool, delivered_through: Option<u64>) -> PruneLimits {
    PruneLimits {
        sink: Some(SinkProgress {
            degraded,
            delivered_through,
        }),
        ..limits()
    }
}

fn expect(from: Option<u64>, through_hash: Option<&str>) -> PruneExpect {
    PruneExpect {
        from,
        through_hash: through_hash.map(str::to_string),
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

/// Every row of the tables the append and the prune write, in key order, one line each, and
/// the connection's `synchronous` level.
fn rows(log: &SqliteAudit) -> String {
    log.with_connection(|c| {
        let mut out = String::new();
        for (table, key) in [
            ("audit", "seq"),
            ("checkpoints", "seq"),
            ("audit_anchors", "through_seq"),
            ("audit_export_cursors", "name"),
        ] {
            let mut stmt = c.prepare(&format!("SELECT * FROM {table} ORDER BY {key}"))?;
            let n = stmt.column_count();
            let mut q = stmt.query([])?;
            while let Some(row) = q.next()? {
                let mut line = format!("{table}:");
                for i in 0..n {
                    match row.get::<_, rusqlite::types::Value>(i)? {
                        rusqlite::types::Value::Blob(b) => {
                            line.push_str(&format!(" blob{}", b.len()));
                        }
                        v => line.push_str(&format!(" {v:?}")),
                    }
                }
                out.push_str(&line);
                out.push('\n');
            }
        }
        let sync: i64 = c.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
        out.push_str(&format!("synchronous {sync}\n"));
        Ok(out)
    })
    .unwrap()
}

enum Store {
    /// A file at `durability = "normal"`.
    Normal,
    /// A file at `durability = "full"`.
    Full,
    Memory,
}

/// One run: a store with the golden signer, and its events.
struct Run {
    events: Events,
    signer: Arc<GoldenSigner>,
    log: SqliteAudit,
    dir: tempfile::TempDir,
}

impl Run {
    fn new(name: &str, store: Store, every: Option<u64>) -> Self {
        let events: Events = Arc::new(Mutex::new(vec![format!("=== {name}")]));
        let signer = Arc::new(GoldenSigner {
            key: ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap(),
            mode: Mutex::new(Mode::Good),
            plan: Mutex::new(VecDeque::new()),
            deadlines: Mutex::new(Vec::new()),
            measure: AtomicBool::new(false),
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
        let path = dir.path().join("audit.db");
        let mut log = match store {
            Store::Normal => SqliteAudit::open(path).unwrap(),
            Store::Full => SqliteAudit::open_with(path, Durability::Full).unwrap(),
            Store::Memory => SqliteAudit::open_in_memory().unwrap(),
        };
        if let Some(every) = every {
            let (a, b) = (events.clone(), events.clone());
            log = log
                .with_checkpointing(issuer.detached_signer(), every)
                .with_checkpoint_hook(move |cp| {
                    a.lock()
                        .unwrap()
                        .push(format!("hook checkpoint {} at {}", cp.seq, cp.at));
                })
                .with_anchor_hook(move |an| {
                    b.lock().unwrap().push(format!(
                        "hook anchor {} prune {}",
                        an.through_seq, an.prune_seq
                    ));
                });
        }
        let log = log.with_probe(events.clone()).with_inline_signer();
        Run {
            events,
            signer,
            log,
            dir,
        }
    }

    fn set(&self, m: Mode) {
        *self.signer.mode.lock().unwrap() = m;
    }

    /// The signer's answers for the next calls (`true` signs), before `mode` applies again.
    fn plan(&self, p: &[bool]) {
        *self.signer.plan.lock().unwrap() = p.iter().copied().collect();
    }

    /// Note a step's answer with a digest of the rows it leaves.
    fn note(&self, what: &str, out: &str) {
        let digest = hex::encode(&Sha256::digest(rows(&self.log).as_bytes())[..8]);
        self.events
            .lock()
            .unwrap()
            .push(format!("{what}: {out} [rows {digest}]"));
        self.signer.plan.lock().unwrap().clear();
    }

    /// One batch through the writer's commit (with its retry record by record and its synced
    /// re-run); `slack` flags the records the caller allows in the checkpoint slack.
    fn batch(&self, what: &str, records: Vec<DecisionRecord>, sync: bool, slack: &[bool]) {
        let out = {
            let mut conn = self.log.inner.conn.lock().unwrap();
            self.log
                .inner
                .append_locked_with(&mut conn, records, sync, slack)
        };
        self.note(what, &seqs(&out));
    }

    fn sql(&self, what: &str, sql: &str) {
        let r = self
            .log
            .with_connection(|c| Ok(c.execute_batch(sql)?))
            .map_err(|e| e.to_string());
        self.note(what, &format!("{r:?}"));
    }

    fn prune_x(
        &self,
        what: &str,
        through: u64,
        digest: Option<&str>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        id: u64,
    ) {
        let out = self.log.prune_through_expecting(
            through,
            digest.map(str::to_string),
            expect,
            limits,
            &move |a: &Value| prune_record(a, id),
        );
        let s = match out {
            Ok(o) => format!("{o:?}"),
            Err(e) => {
                // The error's text and its variant's name. The variant for a database fault
                // was `Sqlite` before the chain engine and is `Database` since.
                let debug = format!("{e:?}");
                let variant = debug
                    .split(['(', '{', ' '])
                    .next()
                    .unwrap_or("")
                    .replace("Sqlite", "Database");
                format!("err {e} / {variant}")
            }
        };
        self.note(what, &s);
    }

    fn prune(&self, what: &str, through: u64, digest: Option<&str>, limits: &PruneLimits) {
        self.prune_x(
            what,
            through,
            digest,
            &PruneExpect::default(),
            limits,
            9_000_u64.wrapping_add(through),
        );
    }

    /// Run the deleting prune's steps until it is done.
    fn finish(&self) {
        loop {
            let step = self.log.prune_step(3).unwrap();
            self.note("step", &format!("{step:?}"));
            if step.through_seq.is_none() || step.done {
                break;
            }
        }
    }

    /// Hold SQLite's write lock on the run's file from another connection for [`HELD`], and
    /// run `f` meanwhile: it waits in the busy handler for the lock. The signer notes the
    /// budget it is asked under.
    fn while_locked(&self, f: impl FnOnce(&Self)) {
        let path = self.dir.path().join("audit.db");
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let c = rusqlite::Connection::open(path).unwrap();
            c.execute_batch("BEGIN IMMEDIATE").unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(HELD);
            c.execute_batch("COMMIT").unwrap();
        });
        rx.recv().unwrap();
        self.signer.measure.store(true, Ordering::SeqCst);
        f(self);
        self.signer.measure.store(false, Ordering::SeqCst);
        holder.join().unwrap();
    }

    fn events(self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

/// Compare the runs' events with their sections of [`GOLDEN`].
fn check(runs: Vec<Vec<String>>) {
    if std::env::var_os("ATTENUO_PRINT_GOLDEN").is_some() {
        let all: Vec<String> = runs.iter().map(|r| r.join("\n")).collect();
        println!("\nGOLDEN-EDGE\n{}\nEND-GOLDEN-EDGE", all.join("\n"));
    }
    for got in runs {
        let head = &got[0];
        let want: Vec<&str> = GOLDEN
            .split_inclusive('\n')
            .map(|l| l.trim_end_matches('\n'))
            .skip_while(|l| *l != head.as_str())
            .enumerate()
            .take_while(|(i, l)| *i == 0 || !l.starts_with("=== "))
            .map(|(_, l)| l)
            .collect();
        assert!(!want.is_empty(), "no golden section `{head}`");
        assert_eq!(got, want, "run `{head}`:\n{}", got.join("\n"));
    }
}

#[test]
fn database_faults_in_the_middle_of_a_batch_and_the_slack() {
    let r = Run::new(
        "append faults, normal file, every 4",
        Store::Normal,
        Some(4),
    );
    r.sql(
        "trigger",
        "CREATE TRIGGER boom BEFORE INSERT ON audit WHEN NEW.tool = 'boom' \
         BEGIN SELECT RAISE(ABORT, 'boom'); END",
    );
    r.batch("empty", vec![], false, &[]);
    r.batch("empty synced", vec![], true, &[]);
    // An entry insert fails: the batch rolls back and is retried record by record.
    r.batch(
        "fault in the middle",
        vec![record(1), boom(2), record(3)],
        false,
        &[false; 3],
    );
    r.batch("fault alone", vec![boom(4)], false, &[false]);
    r.batch(
        "fault at the boundary",
        vec![record(5), boom(6), record(7), record(8)],
        false,
        &[false; 4],
    );
    r.batch("fault synced", vec![boom(9), record(10)], true, &[false; 2]);
    // The checkpoint insert fails after the checkpoint is signed.
    r.sql(
        "no checkpoint can be inserted",
        "CREATE TRIGGER nocp BEFORE INSERT ON checkpoints \
         BEGIN SELECT RAISE(ABORT, 'no checkpoint'); END",
    );
    r.batch("to 7", recs(11..12), false, &[false; 1]);
    r.batch("checkpoint insert fails", recs(13..16), false, &[false; 3]);
    r.batch(
        "checkpoint insert fails, one",
        recs(16..17),
        false,
        &[false],
    );
    r.batch(
        "checkpoint insert fails, slack",
        vec![revocation(17)],
        false,
        &[true],
    );
    r.batch(
        "checkpoint insert fails, synced",
        recs(18..19),
        true,
        &[false],
    );
    r.sql("remove it", "DROP TRIGGER nocp");
    r.batch("crosses two boundaries", recs(19..29), false, &[false; 10]);
    r.batch(
        "slack flags short",
        vec![revocation(126), revocation(127)],
        false,
        &[true],
    );
    r.batch("slack flags empty", vec![revocation(128)], false, &[]);
    // The signer is down: what the slack takes and what it does not. The newest checkpoint
    // is at 24: an ordinary record is written up to seq 31 (4 + 4 past the boundary), a
    // slack record up to seq 35 (4 more).
    r.set(Mode::Down);
    r.batch("down between boundaries", recs(29..30), false, &[false]);
    r.batch(
        "down, to the ordinary bound",
        recs(130..135),
        false,
        &[false; 5],
    );
    r.batch(
        "down at boundary, eligible but not flagged",
        vec![revocation(30)],
        false,
        &[false],
    );
    r.batch(
        "down at boundary, all flagged, one not eligible",
        vec![revocation(31), record(32), revocation(33)],
        false,
        &[true; 3],
    );
    r.batch(
        "down, eligible flagged then unflagged",
        vec![revocation(34), revocation(35)],
        false,
        &[true, false],
    );
    r.batch("down, synced slack", vec![revocation(36)], true, &[true]);
    r.batch("down, one more", vec![revocation(39)], false, &[true]);
    r.batch(
        "down, too many at once",
        vec![revocation(40), revocation(41)],
        false,
        &[true; 2],
    );
    // The signer would answer the second call: the batch's one wait gets the failed pass, and
    // the batch is refused, not retried.
    r.set(Mode::Good);
    r.plan(&[false, true]);
    r.batch(
        "fails once, refused at the bound",
        vec![record(42), record(43)],
        false,
        &[false; 2],
    );
    r.batch("back", recs(44..45), false, &[false]);
    r.batch("after", recs(45..50), true, &[false; 5]);
    check(vec![r.events()]);
}

#[test]
fn appends_on_a_full_file_in_memory_and_without_checkpoints() {
    let mut runs = Vec::new();
    for (name, store) in [("full file", Store::Full), ("memory", Store::Memory)] {
        let r = Run::new(&format!("append, {name}, every 3"), store, Some(3));
        r.batch("two", recs(1..3), false, &[false; 2]);
        r.batch("boundary", recs(3..4), false, &[false]);
        r.batch("synced boundary", recs(4..7), true, &[false; 3]);
        r.set(Mode::Down);
        // The newest checkpoint is at 6: an ordinary record is written up to seq 11, a slack
        // record up to seq 14.
        r.batch(
            "down mixed",
            vec![
                record(7),
                revocation(8),
                record(9),
                revocation(10),
                record(11),
                record(12),
                revocation(13),
                revocation(14),
                revocation(15),
                revocation(16),
            ],
            false,
            &[
                false, true, false, true, false, false, true, true, true, true,
            ],
        );
        r.set(Mode::Good);
        // `record(14)` with an id of its own: `revocation(14)` above has its id, and a record
        // id is in a chain once (schema 21).
        let mut back = record(14);
        back.id = uuid::Uuid::from_u128(1_014);
        r.batch("back", vec![back], false, &[false]);
        runs.push(r.events());
    }

    let r = Run::new("append, every 0", Store::Normal, Some(0));
    r.batch("a", recs(1..6), false, &[false; 5]);
    r.set(Mode::Down);
    r.batch("b", recs(6..8), true, &[true; 2]);
    runs.push(r.events());

    let r = Run::new("append, no checkpointing", Store::Normal, None);
    r.batch("a", recs(1..6), false, &[false; 5]);
    r.batch("b", vec![record(6), boom(7)], true, &[true; 2]);
    runs.push(r.events());

    // every = 1: the slack is one record.
    let r = Run::new("every 1", Store::Normal, Some(1));
    r.batch("three", recs(1..4), false, &[false; 3]);
    r.set(Mode::Down);
    r.batch("down, the ordinary one", recs(100..101), false, &[false]);
    r.batch(
        "slack of one",
        vec![revocation(4), revocation(5)],
        false,
        &[true; 2],
    );
    r.batch("spent", vec![revocation(6)], false, &[true]);
    r.set(Mode::Good);
    r.batch("back", recs(7..9), false, &[false; 2]);
    runs.push(r.events());
    check(runs);
}

#[test]
fn the_slack_is_capped_at_64_records() {
    // every 100: an ordinary record is written up to seq 163 (100 + 64 - 1), a slack record
    // up to seq 227 (64 more).
    let r = Run::new("slack cap, every 100", Store::Normal, Some(100));
    r.batch("1..=99", recs(1..100), false, &[false; 99]);
    r.set(Mode::Down);
    r.batch("100..=163", recs(100..164), false, &[false; 64]);
    let mut i = 200;
    for n in [1_u64, 30, 32, 1, 1, 2, 1] {
        let b: Vec<_> = (i..i + n).map(revocation).collect();
        i += n;
        let flags = vec![true; b.len()];
        r.batch(&format!("{n} in the slack"), b, false, &flags);
    }
    r.set(Mode::Good);
    r.batch("back", recs(500..501), false, &[false]);
    r.batch("to 300", recs(501..573), false, &[false; 72]);
    check(vec![r.events()]);
}

#[test]
fn every_prune_guard_in_order_and_every_prune_step() {
    let r = Run::new("prune guards", Store::Normal, Some(4));
    for i in 1..15 {
        r.batch(&format!("r{i}"), recs(i..i + 1), false, &[false]);
    }
    r.prune("through 0", 0, None, &limits());
    r.prune("past the head", 16, None, &limits());
    r.prune("huge", u64::MAX, None, &limits());
    // A live run, alone and with each guard after it.
    r.sql(
        "lease",
        "INSERT INTO leases (id, parent, expires_at) \
         VALUES ('l1', NULL, '2030-01-01T00:00:00Z')",
    );
    r.prune("live run", 4, None, &limits());
    r.prune("live run, and too recent", 4, None, &too_recent());
    r.prune("live run, and the sink behind", 4, None, &sink(true, None));
    r.prune("live run, not at a checkpoint", 5, None, &limits());
    r.sql("lease gone", "DELETE FROM leases");
    // The sink.
    r.prune("sink none", 4, None, &sink(false, None));
    r.prune("sink degraded", 4, None, &sink(true, Some(100)));
    r.prune("sink short", 8, None, &sink(false, Some(7)));
    // Export cursors, one strict and one with max_lag_records.
    let reg = r.log.export_register(
        &[
            ExportSinkSpec {
                name: "strict".into(),
                max_lag_records: None,
                start: ExportStart::Beginning,
            },
            ExportSinkSpec {
                name: "lag".into(),
                max_lag_records: Some(8),
                start: ExportStart::Beginning,
            },
        ],
        NOW,
    );
    r.note("register", &format!("{:?}", reg.map(|v| v.len())));
    r.prune("export behind", 4, None, &limits());
    r.prune(
        "export behind, sink behind too",
        4,
        None,
        &sink(false, Some(3)),
    );
    r.prune_x(
        "export behind, archive mismatch too",
        4,
        None,
        &expect(Some(3), None),
        &limits(),
        1,
    );
    r.sql(
        "strict gone",
        "DELETE FROM audit_export_cursors WHERE name = 'strict'",
    );
    r.prune("lag lets 4", 8, None, &limits());
    // Expectations against the log.
    r.prune_x("expect from", 4, None, &expect(Some(2), None), &limits(), 2);
    r.prune_x(
        "expect hash",
        4,
        None,
        &expect(Some(1), Some("00")),
        &limits(),
        3,
    );
    // Each step fails in turn.
    for step in 1..=6 {
        r.log.fail_prune_at_step(step);
        r.prune(
            &format!("fails at {step}"),
            4,
            Some("aa"),
            &sink(false, Some(4)),
        );
    }
    r.log.fail_prune_at_step(0);
    // The signer fails at the second signature (the anchor): nothing is written.
    r.plan(&[true, false]);
    r.prune("anchor not signed", 4, Some("aa"), &limits());
    // A database fault at the anchor row.
    r.sql(
        "trigger",
        "CREATE TRIGGER noanchor BEFORE INSERT ON audit_anchors \
         BEGIN SELECT RAISE(ABORT, 'no anchor'); END",
    );
    r.prune("anchor insert fails", 4, Some("aa"), &limits());
    r.sql("trigger gone", "DROP TRIGGER noanchor");
    // A checkpoint at the head that disagrees with the log.
    r.sql(
        "bad head checkpoint",
        "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
         VALUES (14, 'x', '2026-10-23T12:00:00Z', 'k', 's')",
    );
    r.prune("corrupt", 4, Some("aa"), &limits());
    r.sql("gone", "DELETE FROM checkpoints WHERE seq = 14");
    // The signer fails at the third signature, the "after" checkpoint, which is signed after
    // the prune's commit: the prune is made, without it; the next pass signs it.
    r.plan(&[true, true, false]);
    r.prune(
        "first, after not signed",
        4,
        Some("aa"),
        &sink(false, Some(4)),
    );
    // Repeats, checked against the stored prune.
    r.prune_x(
        "repeat, expect ok",
        4,
        Some("aa"),
        &expect(Some(1), None),
        &limits(),
        4,
    );
    r.prune_x(
        "repeat, expect from",
        4,
        Some("aa"),
        &expect(Some(2), None),
        &limits(),
        5,
    );
    r.prune_x(
        "repeat, expect hash",
        4,
        Some("aa"),
        &expect(None, Some("00")),
        &limits(),
        6,
    );
    r.prune_x(
        "conflict, expect from",
        4,
        Some("bb"),
        &expect(Some(2), None),
        &limits(),
        7,
    );
    // No digest after a prune made with one.
    r.prune("conflict", 4, None, &limits());
    r.prune(
        "repeat while deleting, sink behind",
        4,
        Some("aa"),
        &sink(true, None),
    );
    r.prune("in progress", 8, None, &limits());
    r.prune("in progress, below", 3, None, &limits());
    r.finish();
    r.prune("anchor not shipped", 8, None, &sink(false, Some(100)));
    r.prune("anchor not shipped, no sink", 9, None, &limits());
    let m = r.log.mark_anchor_shipped(4, NOW);
    r.note("shipped", &format!("{m:?}"));
    r.prune_x(
        "expect from after a prune",
        8,
        None,
        &expect(Some(1), None),
        &sink(false, Some(8)),
        8,
    );
    r.prune_x(
        "second",
        8,
        None,
        &expect(Some(5), None),
        &sink(false, Some(8)),
        9,
    );
    r.finish();
    r.batch("more", recs(100..103), false, &[false; 3]);
    r.prune("already", 6, None, &limits());
    r.prune("repeat of the first", 4, Some("aa"), &limits());
    check(vec![r.events()]);
}

#[test]
fn prunes_on_a_full_file_and_in_memory_and_a_live_run_at_the_boundary() {
    let mut runs = Vec::new();
    for (name, store) in [("full file", Store::Full), ("memory", Store::Memory)] {
        let r = Run::new(&format!("prune, {name}"), store, Some(2));
        for i in 1..6 {
            r.batch(&format!("r{i}"), recs(i..i + 1), false, &[false]);
        }
        r.set(Mode::Down);
        r.prune("down", 2, None, &limits());
        r.set(Mode::Good);
        r.prune("made", 2, None, &limits());
        r.finish();
        r.prune("made again at the head", 6, None, &limits());
        r.prune("through the prune record", 7, None, &limits());
        r.finish();
        r.batch("on an emptied log", recs(6..8), false, &[false; 2]);
        runs.push(r.events());
    }

    // A run whose first record is exactly at the boundary is live.
    let lease = |id: &str, parent: &str| {
        format!(
            "INSERT INTO leases (id, parent, expires_at) \
             VALUES ('{id}', {parent}, '2030-01-01T00:00:00Z')"
        )
    };
    let r = Run::new("live run at the boundary", Store::Normal, Some(2));
    r.batch("one", recs(1..2), false, &[false]);
    r.batch("two", vec![record_of(2, "lx")], false, &[false]);
    r.batch("three", vec![record_of(3, "ly")], false, &[false]);
    r.batch("four", recs(4..5), false, &[false]);
    r.sql("lease ly", &lease("ly", "NULL"));
    r.prune("live after the boundary", 2, None, &too_recent());
    r.sql("lease lx", &lease("lx", "NULL"));
    r.prune("live at the boundary", 2, None, &limits());
    r.sql("lx gone", "DELETE FROM leases WHERE id = 'lx'");
    r.sql("child lease", &lease("l1", "'ly'"));
    r.prune("live after the boundary, made", 2, None, &limits());
    runs.push(r.events());
    check(runs);
}

/// The signing budget starts when a signature is asked, never before a wait for the write
/// lock: with another connection holding the lock for [`HELD`], a batch's checkpoint is signed
/// after its commit got the lock, and a prune signs before it takes the lock, and the signer
/// is still asked with about the whole budget left.
#[test]
fn the_signing_budget_starts_behind_the_write_lock() {
    let r = Run::new("budget behind a held lock", Store::Normal, Some(2));
    r.batch("one", recs(1..2), false, &[false]);
    r.while_locked(|r| r.batch("boundary behind the lock", recs(2..3), false, &[false]));
    r.batch("three", recs(3..4), false, &[false]);
    r.while_locked(|r| {
        r.batch(
            "synced boundary behind the lock",
            recs(4..5),
            true,
            &[false],
        );
    });
    r.batch("five", recs(5..6), false, &[false]);
    r.while_locked(|r| r.prune("prune behind the lock", 2, None, &limits()));
    check(vec![r.events()]);
}
