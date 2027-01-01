//! A tenant's chain whose pass of the checkpoint signer failed: the signer looks at it again by
//! itself until it is signed or owes nothing, also when the last pass left it out and failed at
//! nothing; and a chain that lost its key meanwhile keeps no pass running. And for the default
//! chain: what a caller is told when another pass follows the one that served it. The same tests
//! for SQLite are in `src/sqlite/tenant_signer_tests.rs` and `src/sqlite/signer_tests.rs`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_audit::{AuditChainsIn, AuditError, AuditLog, AuditSink, PostgresAudit};
use attenuo_core::TenantId;
use attenuo_token::{ExternalSigner, Issuer, SignerError};

use crate::audit::{issuer, log as unsigned, now, signed, sql, switched_issuer, Switch};
use crate::common::record;
use crate::tenant_chain::{ready, t, PLAIN};
use crate::{eventually, Schema};

/// A log with a checkpoint every three entries, where each tenant has a key of its own, and
/// `own` is that of `tenant`. Its signer runs, and no tenant has a chain yet.
fn with_key(schema: &Schema, own: &Issuer, tenant: &TenantId) -> PostgresAudit {
    let log = signed(schema, &issuer(), 3).with_chains_per_pass(1);
    log.chains_require_own_keys();
    log.chain_set_signer(tenant, Some(own.detached_signer()))
        .unwrap();
    log.append(record(0)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    log
}

fn write(log: &PostgresAudit, tenant: &TenantId, rows: std::ops::Range<usize>) {
    for i in rows {
        log.chain_append(tenant, record(i), PLAIN).unwrap();
    }
}

fn seqs(log: &PostgresAudit, tenant: &TenantId) -> Vec<u64> {
    let all = log.chain_checkpoints_between(tenant, 0, u64::MAX).unwrap();
    all.iter().map(|cp| cp.seq).collect()
}

/// The passes that run by themselves in a time in which a signer that looks again every second
/// does so twice. The one that runs now may end in it on a slow machine, so one says nothing.
fn passes_in_a_while(log: &PostgresAudit) -> u64 {
    std::thread::sleep(Duration::from_millis(300));
    let before = log.signer_passes();
    std::thread::sleep(Duration::from_millis(2_500));
    log.signer_passes() - before
}

/// A pass serves one chain. The one of `a-down` fails, the next serves `d-good` and fails at
/// nothing. When the key of `a-down` answers again its checkpoint is signed, though nothing
/// asks for a pass.
#[test]
fn a_chain_the_last_pass_left_out_is_signed_when_its_key_is_back() {
    let test = "a_chain_the_last_pass_left_out_is_signed_when_its_key_is_back";
    let Some(schema) = ready(test) else {
        return;
    };
    let (switch, own) = switched_issuer();
    let (a, d) = (t("a-down"), t("d-good"));
    let log = with_key(&schema, &own, &a);
    log.chain_set_signer(&d, Some(issuer().detached_signer()))
        .unwrap();
    switch.set_down(true);
    // Another handle writes: it asks this one for nothing.
    let writer = unsigned(&schema);
    write(&writer, &a, 0..3);
    write(&writer, &d, 0..3);
    log.append(record(1)).unwrap();
    let _ = log.checkpoint_signed(now());
    assert!(eventually(|| seqs(&log, &d) == [3]));
    assert!(seqs(&log, &a).is_empty() && log.signer_state().0);
    switch.set_down(false);
    assert!(eventually(|| seqs(&log, &a) == [3]));
    assert!(eventually(|| log.signer_state() == (false, None)));
    assert!(passes_in_a_while(&log) <= 1);
}

/// The key of a chain that failed is taken away: that is no failure of the signer, and no pass
/// runs for it. With a key again it is signed.
#[test]
fn a_failed_chain_that_lost_its_key_keeps_no_pass_running() {
    let Some(schema) = ready("a_failed_chain_that_lost_its_key_keeps_no_pass_running") else {
        return;
    };
    let (switch, own) = switched_issuer();
    let a = t("a-down");
    let log = with_key(&schema, &own, &a);
    switch.set_down(true);
    write(&log, &a, 0..3);
    assert!(eventually(|| log.signer_state().0));
    log.chain_set_signer(&a, None).unwrap();
    assert!(eventually(|| log.signer_state() == (false, None)));
    assert!(passes_in_a_while(&log) <= 1);
    let r = log.chain_settle_checkpoints(&a);
    assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
    assert!(!log.signer_state().0);
    switch.set_down(false);
    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    log.chain_settle_checkpoints(&a).unwrap();
    assert_eq!(seqs(&log, &a), [3]);
}

type Job = Box<dyn FnOnce() + Send>;

/// The key of `under`, which does what it was given once before it signs.
struct First {
    under: Arc<Switch>,
    job: Mutex<Option<Job>>,
}

impl ExternalSigner for First {
    fn backend(&self) -> &'static str {
        self.under.backend()
    }

    fn public_key(&self) -> [u8; 32] {
        self.under.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        let job = self.job.lock().unwrap().take();
        if let Some(job) = job {
            job();
        }
        self.under.sign(message)
    }
}

/// The key of `a-down` goes while the pass that left it out signs for `d-good`, and that pass
/// fails at nothing. The signer looks again all the same, and counts as failing no more.
#[test]
fn a_key_that_goes_during_a_pass_leaves_no_failure() {
    let Some(schema) = ready("a_key_that_goes_during_a_pass_leaves_no_failure") else {
        return;
    };
    let (switch, own) = switched_issuer();
    let (a, d) = (t("a-down"), t("d-good"));
    let log = Arc::new(with_key(&schema, &own, &a));
    let first = Arc::new(First {
        under: switched_issuer().0,
        job: Mutex::new(None),
    });
    let of_d = own.config().clone();
    let of_d = Issuer::with_external_signer(of_d, first.clone()).unwrap();
    log.chain_set_signer(&d, Some(of_d.detached_signer()))
        .unwrap();
    switch.set_down(true);
    let (keys, gone) = (log.clone(), a.clone());
    let (tell, failing) = std::sync::mpsc::channel();
    *first.job.lock().unwrap() = Some(Box::new(move || {
        tell.send(keys.signer_state().0).unwrap();
        keys.chain_set_signer(&gone, None).unwrap();
    }));
    // Another handle writes, so one pass serves `a-down`, and the next, at once, `d-good`.
    let writer = unsigned(&schema);
    write(&writer, &a, 0..3);
    write(&writer, &d, 0..3);
    log.append(record(1)).unwrap();
    let _ = log.checkpoint_signed(now());
    assert!(eventually(|| seqs(&log, &d) == [3]));
    assert_eq!(failing.try_recv(), Ok(true));
    assert!(eventually(|| log.signer_state() == (false, None)));
}

/// A checkpoint of a head that owes none is asked for and fails, and so does a pass for a
/// chain with no record. Each failure ends by itself: the next pass finds that nothing is owed,
/// and does not ask the key.
#[test]
fn a_failure_of_a_chain_that_owes_nothing_ends() {
    let Some(schema) = ready("a_failure_of_a_chain_that_owes_nothing_ends") else {
        return;
    };
    let (switch, own) = switched_issuer();
    let a = t("acme");
    let log = with_key(&schema, &own, &a);
    let away = |from: &str, to: &str| {
        let rename = format!("ALTER TABLE {from} RENAME TO {to}");
        sql(&schema, &rename).unwrap();
    };
    // The list of the chains does not read this table; the read of one chain does.
    away("tenant_checkpoints", "tenant_checkpoints_away");
    let r = log.chain_settle_checkpoints(&a);
    assert!(matches!(r, Err(AuditError::Storage(_))), "{r:?}");
    away("tenant_checkpoints_away", "tenant_checkpoints");
    assert!(eventually(|| log.signer_state() == (false, None)));

    write(&log, &a, 0..1);
    switch.set_down(true);
    let r = log.chain_checkpoint_signed(&a, now());
    assert!(matches!(r, Err(AuditError::Signer(_))), "{r:?}");
    assert!(eventually(|| log.signer_state() == (false, None)));
    assert!(passes_in_a_while(&log) <= 1);
}

/// A chain is stopped at a row that does not hold together, and then loses its key. The caller
/// who asks for it is told that it has no key, but the signer still counts as failing: the row
/// is no matter of the key. No pass runs for it meanwhile.
#[test]
fn a_chain_with_a_bad_row_stays_failing_without_its_key() {
    let Some(schema) = ready("a_chain_with_a_bad_row_stays_failing_without_its_key") else {
        return;
    };
    let (own, a) = (issuer(), t("acme"));
    // The next look is far away, or the pass after this one would sign the head.
    let log = with_key(&schema, &own, &a).with_signer_retry_every(Duration::from_secs(3600));
    let writer = unsigned(&schema);
    write(&writer, &a, 0..5);
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         UPDATE tenant_audit SET entry_hash = repeat('0', 64) WHERE tenant = 'acme' AND seq = 3",
    )
    .unwrap();
    let r = log.chain_settle_checkpoints(&a).unwrap_err().to_string();
    assert!(r.contains("corrupt audit entry at seq 3"), "{r}");
    log.chain_set_signer(&a, None).unwrap();
    // From here on a pass that ran for this chain alone would run within a second.
    let log = log.with_signer_retry_every(Duration::from_secs(1));
    for _ in 0..2 {
        let r = log.chain_settle_checkpoints(&a);
        assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
        let stats = log.signer_stats();
        assert_eq!((stats.failing, stats.refused_rows), (true, 1));
    }
    assert!(passes_in_a_while(&log) <= 1);
    // With its key again its head is signed, as the pass after the first would have done.
    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    log.chain_settle_checkpoints(&a).unwrap();
    assert_eq!(seqs(&log, &a), [5]);
    assert!(!log.signer_stats().failing);
}

/// The same for a row with a null where the store writes none: the read of the row fails, as it
/// does when the database cannot be read, but this failure stays when the key goes.
#[test]
fn a_chain_with_a_row_that_cannot_be_read_stays_failing_without_its_key() {
    let test = "a_chain_with_a_row_that_cannot_be_read_stays_failing_without_its_key";
    let Some(schema) = ready(test) else {
        return;
    };
    let (own, a) = (issuer(), t("acme"));
    let log = with_key(&schema, &own, &a);
    write(&unsigned(&schema), &a, 0..5);
    sql(
        &schema,
        "ALTER TABLE tenant_audit ALTER COLUMN reason DROP NOT NULL",
    )
    .unwrap();
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         UPDATE tenant_audit SET reason = NULL WHERE tenant = 'acme' AND seq = 3",
    )
    .unwrap();
    let r = log.chain_settle_checkpoints(&a).unwrap_err().to_string();
    assert!(r.contains("error deserializing column"), "{r}");
    log.chain_set_signer(&a, None).unwrap();
    for _ in 0..2 {
        let r = log.chain_settle_checkpoints(&a);
        assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
        assert!(log.signer_state().0);
    }
    assert!(passes_in_a_while(&log) <= 1);
    assert!(seqs(&log, &a).is_empty());
}

/// The signer is stopped for a row of a chain that changed after it was written: it stays
/// stopped, and says so, when that chain loses its key.
#[test]
fn a_changed_row_stops_the_signer_without_the_key_of_its_chain_too() {
    let test = "a_changed_row_stops_the_signer_without_the_key_of_its_chain_too";
    let Some(schema) = ready(test) else {
        return;
    };
    let (own, a) = (issuer(), t("acme"));
    let log = with_key(&schema, &own, &a);
    write(&log, &a, 0..2);
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         UPDATE tenant_audit SET entry_hash = repeat('0', 64) WHERE tenant = 'acme' AND seq = 2",
    )
    .unwrap();
    let r = log.chain_checkpoint_signed(&a, now());
    assert!(
        matches!(r, Err(AuditError::SignerLatched { seq: 2 })),
        "{r:?}"
    );
    log.chain_set_signer(&a, None).unwrap();
    let r = log.chain_settle_checkpoints(&a);
    assert!(
        matches!(r, Err(AuditError::SignerLatched { seq: 2 })),
        "{r:?}"
    );
    assert_eq!(log.signer_state(), (true, Some(2)));
}

/// A key that answers nothing until the test ends, not even at the deadline it is given.
struct Silent {
    under: Arc<Switch>,
    ends: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl ExternalSigner for Silent {
    fn backend(&self) -> &'static str {
        self.under.backend()
    }

    fn public_key(&self) -> [u8; 32] {
        self.under.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        let _ = self.ends.lock().unwrap().recv();
        self.under.sign(message)
    }
}

/// The heads of more chains than one pass serves are asked for, and the key of the first never
/// answers: the call ends within its one budget, with an answer for each chain.
#[test]
fn the_heads_of_many_chains_have_one_budget() {
    let Some(schema) = ready("the_heads_of_many_chains_have_one_budget") else {
        return;
    };
    let (ends, wait) = std::sync::mpsc::channel();
    let silent = Silent {
        under: switched_issuer().0,
        ends: Mutex::new(wait),
    };
    let config = issuer().config().clone();
    let own = Issuer::with_external_signer(config, Arc::new(silent)).unwrap();
    let log = signed(&schema, &issuer(), 100);
    let writer = unsigned(&schema);
    let chains: Vec<TenantId> = (0..40).map(|i| t(&format!("chain-{i:02}"))).collect();
    for chain in &chains {
        write(&writer, chain, 0..1);
    }
    // The store's own key would sign for a chain with none of its own.
    log.chains_require_own_keys();
    let mut keys = vec![own];
    keys.resize_with(chains.len(), issuer);
    for (chain, own) in chains.iter().zip(&keys) {
        log.chain_set_signer(chain, Some(own.detached_signer()))
            .unwrap();
    }
    let began = std::time::Instant::now();
    let answers = log.chains_checkpoint_heads(&chains, now()).unwrap();
    let took = began.elapsed();
    assert!(took < attenuo_audit::SIGNING_BUDGET * 2, "{took:?}");
    assert_eq!(answers.len(), chains.len());
    assert!(answers[0].is_err(), "{:?}", answers[0]);
    drop(ends);
}

/// What `ask` is told when the key is down, or not, as `first` says in the pass that serves it and
/// as `then` says in the next one, which ends before the caller looks for its answer.
fn told_after_another_pass(
    test: &str,
    (first, then): (bool, bool),
    ask: impl FnOnce(&PostgresAudit) -> Result<(), AuditError>,
) -> Option<Result<(), AuditError>> {
    let schema = ready(test)?;
    let (switch, key) = switched_issuer();
    let log = Arc::new(signed(&schema, &key, 2));
    // The signer has looked at the empty log: of what follows it signs the boundaries.
    log.settle_checkpoints().unwrap();
    switch.set_down(first);
    // A boundary is owed, and the head is past it.
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    let (asked, (ran, done)) = (log.clone(), std::sync::mpsc::channel());
    log.once_a_pass_is_asked(move |own| {
        let ended = |pass: u64, down: bool| {
            let end = || asked.signer_passes() >= pass && asked.signer_state().0 == down;
            assert!(eventually(end), "no pass ended with the key down: {down}");
        };
        ended(own, first);
        switch.set_down(then);
        // The next boundary is owed. What is owed since the failure is signed without one.
        if then {
            asked.append(record(3)).unwrap();
        }
        ended(own + 1, then);
        ran.send(()).unwrap();
    });
    let told = ask(&log);
    done.try_recv().expect("the other pass ended first");
    Some(told)
}

/// A caller is told what the pass that served it answered. Another pass ends before the caller
/// looks, with another answer: a failure takes no checkpoint back that is stored, and a pass that
/// fails at nothing hides no failure.
#[test]
fn a_caller_is_told_what_its_own_pass_answered() {
    let test = "a_caller_is_told_what_its_own_pass_answered";
    let head = |log: &PostgresAudit| log.checkpoint_signed(now()).map(drop);
    let settle = |log: &PostgresAudit| log.settle_checkpoints();
    let down = |r: &Result<(), AuditError>| {
        matches!(r, Err(AuditError::Signer(e))
            if e.kind == attenuo_token::SignerErrorKind::Unavailable)
    };
    for ask in [&head as &dyn Fn(&PostgresAudit) -> _, &settle] {
        let Some(signed) = told_after_another_pass(test, (false, true), ask) else {
            return;
        };
        assert!(signed.is_ok(), "{signed:?}");
        let failed = told_after_another_pass(test, (true, false), ask).unwrap();
        assert!(down(&failed), "{failed:?}");
    }
}
