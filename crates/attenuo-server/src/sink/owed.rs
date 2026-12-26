//! What each chain still owes the checkpoint sink, read from the log and queued by a job of its
//! own: a chain's newest checkpoint and the anchors of its prunes that no delivery is known of
//! ([`attenuo_audit::AuditChainsIn::chains_owed`]).
//!
//! **Why.** A checkpoint is queued in memory when it is signed. One that was not delivered when
//! its node stopped, lost the lead or stopped serving its tenant is in no queue any more, and
//! an idle chain signs no later one that would cover it. The sink then holds less of the chain
//! than the log signed, so the rollback check, which compares the log with the sink, would not
//! see the loss of the entries in between.
//!
//! **When.** At once when the node starts to serve (a start, or a takeover) and every
//! [`EVERY`] after that, in the term served, behind the fence. So a read that failed, a
//! checkpoint signed inside a takeover and a tenant that is served again need no path of their
//! own.
//!
//! **Which chains.** The default chain; with tenancy on, the platform chain and the chain of
//! every tenant served with keys now. They are taken a page at a time in that order, tenants by
//! name, and the next page waits until the queues have settled what the last one put in them,
//! at most [`SETTLE`]: after an outage of the sink the chains do not all start to send at once,
//! and a receiver that refuses one chain does not hold up the others for long.
//!
//! **What is sent once.** Nothing that the chain's queue holds in this term. An item that was
//! delivered in this term, whose record could not be written, is recorded again and not sent
//! again. On SQLite the record of a checkpoint is a note in the log's file
//! (`attenuo_audit::AuditChainsIn::chain_note_delivered`). When it is lost, or names no
//! checkpoint the chain holds, the newest one is sent once more; a second copy of one is harmless
//! (`attenuo_audit::cross_check`).

use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::{BackgroundJob, ShippedAnchor, ShippedCheckpoint};
use attenuo_core::TenantId;

use super::{CheckpointSink, Mark, Put, QueueItem as _, Shipped, Term};
use crate::cluster::{Job, JobTimer, Scope};
use crate::state::AppState;

/// How often the chains are looked at in a term.
pub(super) const EVERY: Duration = Duration::from_secs(60);

/// How long the next page waits, at most, for the items of the last one to be delivered.
const SETTLE: Duration = Duration::from_secs(10);

/// How often that wait looks at the queues.
const SETTLE_POLL: Duration = Duration::from_millis(50);

/// How long one page writes the records of deliveries again, at most.
const RECORD_MAX: Duration = Duration::from_secs(5);

/// Tenants' chains of one page.
const PAGE: usize = 256;

/// Tenants that one log line names, at most.
const NAMED_MAX: usize = 8;

/// How the job is paced: tests make it shorter.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pace {
    pub(crate) every: Duration,
    pub(crate) settle: Duration,
    pub(crate) page: usize,
    /// How long one page writes the records of deliveries again, at most.
    pub(crate) record: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            every: EVERY,
            settle: SETTLE,
            page: PAGE,
            record: RECORD_MAX,
        }
    }
}

/// An item this job queued: its chain (`None`: the default chain) and what it ships.
type Queued = (Option<String>, Mark);

/// Run the job until `stop` resolves (see the module docs). `stop` is looked at between the
/// pages and while one settles, never while the store is read.
pub(crate) async fn owed_ticks(
    state: Arc<AppState>,
    pace: Pace,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    let mut timer = JobTimer::new(pace.every, &state.leadership);
    // A node that serves already, as the only node of a store does, waits for no tick. A
    // takeover's reload can take long, and goes on without this wait.
    tokio::select! {
        biased;
        () = &mut stop => return,
        () = state.leadership.ensure_ready() => {}
    }
    let mut now = state.leadership.serving();
    loop {
        let term = match now.take() {
            Some(term) => term,
            None => tokio::select! {
                biased;
                () = &mut stop => return,
                scope = timer.next(&state.leadership) => match scope {
                    Some(Scope::Term { term, epoch }) => (term, epoch),
                    _ => continue,
                },
            },
        };
        state.leadership.counters().job_ran(Job::SinkOwed);
        for page in pages(&state, pace.page) {
            if state.leadership.serving() != Some(term) {
                break;
            }
            // A task of its own: a panic ends one page, not the job.
            let page = tokio::spawn(queue_page(state.clone(), page, term, pace.record));
            let queued = page.await.unwrap_or_else(|e| {
                tracing::error!(error = %e, "[audit.sink] a run ended early: tried again within a minute");
                Vec::new()
            });
            tokio::select! {
                biased;
                () = &mut stop => return,
                () = settled(&state, &queued, term) => {}
                () = tokio::time::sleep(pace.settle) => {}
            }
        }
    }
}

/// The chains to look at now, a page at a time: the default chain and the platform chain, then
/// the tenants' by name.
fn pages(state: &AppState, size: usize) -> Vec<Vec<TenantId>> {
    let mut first = vec![TenantId::default_tenant()];
    if state.tenancy().is_none() {
        return vec![first];
    }
    first.push(TenantId::platform());
    let others = state.tenants().others();
    let tenants: Vec<TenantId> = others
        .entries
        .keys()
        .filter(|n| crate::tenancy::workers::runs(state, &others, n))
        .filter_map(|n| TenantId::parse(n).ok())
        .collect();
    std::iter::once(first)
        .chain(tenants.chunks(size.max(1)).map(<[_]>::to_vec))
        .collect()
}

/// Read what the chains of `page` owe in `term`, and queue it. A chain whose read failed is
/// read again at the next run.
async fn queue_page(
    state: Arc<AppState>,
    page: Vec<TenantId>,
    term: Term,
    record: Duration,
) -> Vec<Queued> {
    let scope = Some(Scope::Term {
        term: term.0,
        epoch: term.1,
    });
    let work = state
        .blocking(move |s| BackgroundJob::Delivery.run(|| read_and_queue(s, &page, term, record)));
    crate::cluster::scoped(scope, work).await
}

fn read_and_queue(
    state: &AppState,
    page: &[TenantId],
    term: Term,
    record: Duration,
) -> Vec<Queued> {
    let Some(sink) = &state.checkpoint_sink else {
        return Vec::new();
    };
    let keys = state.tenants().default_tenant().keys();
    let read = state
        .unscoped_audit()
        .chains_owed(page, &keys.checkpoint_keys);
    let chains = match read {
        Ok(chains) => chains,
        Err(e) => {
            // One term's fence refuses the read once another node leads.
            if state.leadership.serving() == Some(term) {
                tracing::error!(
                    error = %e,
                    chains = page.len(),
                    "[audit.sink] what the log holds for the sink could not be read: tried again \
                     within a minute"
                );
            }
            return Vec::new();
        }
    };
    let (mut queued, mut again) = (Vec::new(), Vec::new());
    let mut failed = Vec::new();
    for (tenant, owed) in page.iter().zip(chains) {
        // Turned off since the page was chosen: it is shipped nothing more.
        if !served(state, tenant) {
            sink.retire_lane(tenant.as_str());
            continue;
        }
        match owed {
            Ok(owed) => {
                if let Some(seq) = owed.delivered {
                    sink.handle().noted_through(tenant, seq);
                }
                queue_chain(sink, owed, term, &mut queued, &mut again);
                // Turned off between that look and the push: its lane was stopped, and a push
                // starts one again. The tenants in force change before their lanes are stopped,
                // so either side sees the other.
                if !served(state, tenant) {
                    sink.retire_lane(tenant.as_str());
                }
            }
            Err(e) => failed.push((tenant, e)),
        }
    }
    // Last, and for a bounded time: a record is signed, and a signer may be slow or gone. What
    // is left is still owed at the next run.
    let until = std::time::Instant::now() + record;
    for item in again {
        if std::time::Instant::now() >= until || state.leadership.serving() != Some(term) {
            break;
        }
        sink.handle().record_again(&item);
    }
    // A term that ended meanwhile fails the reads of its chains.
    if state.leadership.serving() != Some(term) {
        failed.clear();
    }
    if let Some((_, first)) = failed.first() {
        let named: Vec<&str> = failed
            .iter()
            .take(NAMED_MAX)
            .map(|(t, _)| t.as_str())
            .collect();
        tracing::error!(
            error = %first,
            chains = ?named,
            more_chains = failed.len() - named.len(),
            "[audit.sink] what these chains hold for the sink could not be read (the error is \
             the first one's): tried again within a minute"
        );
    }
    if !queued.is_empty() {
        tracing::info!(
            items = queued.len(),
            "[audit.sink] queued what the log holds and no delivery is known of"
        );
    }
    queued
}

/// Whether the chain of `tenant` is shipped: always the default chain and the platform's.
fn served(state: &AppState, tenant: &TenantId) -> bool {
    tenant.is_default()
        || tenant.is_platform()
        || crate::tenancy::workers::runs(state, &state.tenants().others(), tenant.as_str())
}

/// Queue what one chain owes: its anchors, oldest first, then its newest checkpoint. What this
/// term delivered already goes to `again`, to be recorded.
fn queue_chain(
    sink: &CheckpointSink,
    owed: attenuo_audit::ChainOwed,
    term: Term,
    queued: &mut Vec<Queued>,
    again: &mut Vec<Shipped>,
) {
    let handle = sink.handle();
    let url = sink.public_url();
    let anchors = owed
        .anchors
        .iter()
        .map(|a| Shipped::Anchor(ShippedAnchor::new(&a.anchor, url.clone())));
    let checkpoint = owed
        .checkpoint
        .iter()
        .map(|cp| Shipped::Checkpoint(ShippedCheckpoint::new(cp, url.clone())));
    for item in anchors.chain(checkpoint) {
        let of = (item.tenant().map(str::to_owned), item.mark());
        match (handle.push_owed(item.clone(), term), of) {
            (Put::Queued, (tenant, Some(mark))) => queued.push((tenant, mark)),
            (Put::Delivered, _) => again.push(item),
            _ => {}
        }
    }
}

/// Resolves when none of `queued` waits any more: each was delivered, or its term or its lane
/// is gone.
async fn settled(state: &AppState, queued: &[Queued], term: Term) {
    let Some(sink) = &state.checkpoint_sink else {
        return;
    };
    let handle = sink.handle();
    while state.leadership.serving() == Some(term)
        && queued
            .iter()
            .any(|(tenant, mark)| handle.holds(tenant.as_deref(), mark, term))
    {
        tokio::time::sleep(SETTLE_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{Config, TenancySection};

    /// Tenancy on over a SQLite store in `root`, with the tenants `alpha` and `off` (not
    /// enabled), and a file sink.
    fn config(root: &std::path::Path) -> Config {
        for d in ["tenants/alpha", "tenants/off", "keys", "store"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let tenant = |name: &str, more: &str| {
            std::fs::write(
                root.join("tenants")
                    .join(name)
                    .join(crate::tenancy::spec::TENANT_FILE),
                format!("display_name = \"{name}\"\n{more}"),
            )
            .unwrap();
        };
        tenant("alpha", "");
        tenant("off", "enabled = false\n");
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo\"\n\
             private_key_pem_path = {:?}\n[audit]\ncheckpoint_every = 1000\n",
            root.join("issuer.pem").display().to_string()
        ))
        .unwrap();
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(root.join("tenants")),
            keys_directory: Some(root.join("keys")),
            egress_allow: vec!["10.0.0.0/8".into()],
            ..TenancySection::default()
        });
        crate::tenancy::platform::platform_tests::pending_sqlite_for_tests(
            &mut config,
            &root.join("store"),
        );
        config
    }

    /// A start whose sink is the file `lines`.
    fn start(config: &Config, lines: &std::path::Path) -> Arc<AppState> {
        let mut config = config.clone();
        let sink = format!(
            "kind = \"file\"\npath = {:?}\n",
            lines.display().to_string()
        );
        config.audit.sink = Some(toml::from_str(&sink).unwrap());
        Arc::new(AppState::from_config(&config).unwrap())
    }

    /// How often each checkpoint is in the file `lines`, or in the one of its name that a
    /// tenant's chain has, by its chain ("" for the default one) and seq.
    fn shipped(lines: &std::path::Path) -> BTreeMap<(String, u64), usize> {
        let (dir, name) = (lines.parent().unwrap(), lines.file_name().unwrap());
        let mut out = BTreeMap::new();
        for of in ["", "alpha", "off", "platform"] {
            let text = std::fs::read_to_string(dir.join(of).join(name)).unwrap_or_default();
            for l in text.lines() {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                let c = &v["checkpoint"];
                assert_eq!(c["tenant"].as_str().unwrap_or_default(), of);
                let seq = c["seq"].as_u64().unwrap();
                *out.entry((of.to_owned(), seq)).or_default() += 1;
            }
        }
        out
    }

    /// Two records on the default chain and on `alpha`'s, a checkpoint after each.
    fn write_two(state: &AppState) {
        let alpha = TenantId::parse("alpha").unwrap();
        let log = state.unscoped_audit();
        let record = || {
            crate::routes::admin_record(
                &crate::operators::AdminIdentity::legacy(),
                "admin.policies.reload",
                attenuo_core::Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                serde_json::json!({}),
                state.now(),
            )
        };
        let opts = attenuo_audit::ChainOptions {
            slack: false,
            synced: false,
        };
        for _ in 0..2 {
            log.append(record()).unwrap();
            log.checkpoint_signed(state.now()).unwrap();
            log.chain_append(&alpha, record(), opts).unwrap();
            log.chain_checkpoint_signed(&alpha, state.now()).unwrap();
        }
    }

    /// Drop `state`, and wait until its file is free for the next start.
    async fn close(state: Arc<AppState>) {
        let released = state.released();
        drop(state);
        tokio::time::timeout(Duration::from_secs(20), released)
            .await
            .expect("something holds the state");
    }

    /// Whether the log of `state` owes no chain of these tests a checkpoint.
    fn owes_none(state: &AppState) -> bool {
        let all = [
            TenantId::default_tenant(),
            TenantId::parse("alpha").unwrap(),
            TenantId::platform(),
        ];
        let keys = state.tenants().default_tenant().keys();
        let read = state
            .unscoped_audit()
            .chains_owed(&all, &keys.checkpoint_keys);
        read.unwrap()
            .into_iter()
            .all(|o| o.unwrap().checkpoint.is_none())
    }

    /// The job of [`owed_ticks`] on `state`, run until it was at it four times, the file `lines`
    /// holds each checkpoint of `want`, and each delivery is noted.
    async fn run_until_shipped(
        state: &Arc<AppState>,
        lines: &std::path::Path,
        want: &[(String, u64)],
    ) {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let pace = Pace {
            every: Duration::from_millis(50),
            ..Pace::default()
        };
        let job = tokio::spawn(owed_ticks(state.clone(), pace, async move {
            let _ = stopped.await;
        }));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let runs = || state.leadership.counters().job_runs(Job::SinkOwed);
        while !want.iter().all(|n| shipped(lines).contains_key(n))
            || !owes_none(state)
            || runs() < 4
        {
            let now = tokio::time::Instant::now();
            assert!(now < deadline, "{want:?}: {:?}", shipped(lines));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        stop.send(()).unwrap();
        job.await.unwrap();
    }

    /// The newest checkpoint of the default chain, of `alpha`'s and of the platform's.
    fn newest(state: &AppState) -> [(String, u64); 3] {
        let log = state.unscoped_audit();
        let of =
            |tenant: &TenantId| log.chain_checkpoints_before(tenant, u64::MAX, 1).unwrap()[0].seq;
        [
            (
                String::new(),
                log.checkpoints_before(u64::MAX, 1).unwrap()[0].seq,
            ),
            ("alpha".into(), of(&TenantId::parse("alpha").unwrap())),
            ("platform".into(), of(&TenantId::platform())),
        ]
    }

    /// How far the sink of `state` is known to be on each chain of `of`.
    fn known(state: &AppState, of: &[(String, u64)]) -> Vec<(String, u64)> {
        let sink = state.checkpoint_sink.as_ref().unwrap();
        of.iter()
            .filter_map(|(chain, _)| {
                let tenant = (!chain.is_empty()).then_some(chain.as_str());
                Some((chain.clone(), sink.delivered_through_in(tenant)?))
            })
            .collect()
    }

    /// A start ships the newest checkpoint of each chain that no delivery to its sink is noted
    /// of: the default chain's, the platform chain's and those of the tenants served, once each
    /// and though nothing new is signed. The next start on the same sink ships none of them
    /// again, and knows how far the sink is, which a prune asks for.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_ships_what_no_delivery_is_noted_of_and_the_next_one_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let config = config(&root);

        let first = root.join("first.jsonl");
        let state = start(&config, &first);
        write_two(&state);
        run_until_shipped(&state, &first, &newest(&state)).await;
        close(state).await;

        // Another sink: it has none of them.
        let lines = root.join("second.jsonl");
        let state = start(&config, &lines);
        let want = newest(&state);
        run_until_shipped(&state, &lines, &want).await;
        let of = shipped(&lines);
        for n in &want {
            assert_eq!(of.get(n), Some(&1), "{n:?}: {of:?}");
        }
        assert!(!of.contains_key(&("alpha".to_owned(), 1)), "{of:?}");
        assert_eq!(known(&state, &want), want);
        close(state).await;

        let state = start(&config, &lines);
        assert_eq!(newest(&state), want, "the start signed nothing new");
        assert_eq!(known(&state, &want), []);
        run_until_shipped(&state, &lines, &[]).await;
        assert_eq!(shipped(&lines), of);
        assert_eq!(known(&state, &want), want);
    }

    /// A note that was lost while the server runs is written again, with nothing sent; one lost
    /// before a start has the newest checkpoint sent once more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_note_is_written_again() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let config = config(&root);
        let lines = root.join("lines.jsonl");
        let file = config.audit.sqlite_path.clone();
        let notes = |sql: &str| -> i64 {
            let conn = rusqlite::Connection::open(&file).unwrap();
            conn.busy_timeout(Duration::from_secs(5)).unwrap();
            if !sql.is_empty() {
                conn.execute_batch(sql).unwrap();
            }
            let count = "SELECT count(*) FROM sink_notes";
            conn.query_row(count, [], |r| r.get(0)).unwrap()
        };
        let state = start(&config, &lines);
        write_two(&state);
        let want = newest(&state);
        run_until_shipped(&state, &lines, &want).await;
        assert_eq!(notes(""), 3);
        let of = shipped(&lines);
        assert_eq!(notes("DELETE FROM sink_notes"), 0);
        run_until_shipped(&state, &lines, &want).await;
        assert_eq!(notes(""), 3);
        assert_eq!(shipped(&lines), of);
        close(state).await;

        assert_eq!(notes("DELETE FROM sink_notes WHERE tenant = 'alpha'"), 2);
        let state = start(&config, &lines);
        assert_eq!(newest(&state), want, "the start signed nothing new");
        run_until_shipped(&state, &lines, &want).await;
        assert_eq!(notes(""), 3);
        let mut twice = of;
        *twice.get_mut(&want[1]).unwrap() += 1;
        assert_eq!(shipped(&lines), twice);
    }

    /// The anchors ("anchor", by their prune's record) and checkpoints in the file `lines`, in
    /// the order they were written.
    fn in_order(lines: &std::path::Path) -> Vec<(&'static str, u64)> {
        let text = std::fs::read_to_string(lines).unwrap_or_default();
        text.lines()
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                match v["anchor"]["prune_seq"].as_u64() {
                    Some(seq) => ("anchor", seq),
                    None => ("checkpoint", v["checkpoint"]["seq"].as_u64().unwrap()),
                }
            })
            .collect()
    }

    /// The process stopped after a prune's commit and before its hooks: the start ships the
    /// anchor before the checkpoint of the prune's record, which the signer's first pass stores
    /// and hands over, on the default chain and on a tenant's. The start goes on only when the
    /// sink has that checkpoint of both, and the job that ships what is owed does not run here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_ships_the_anchor_a_stop_left_before_the_signers_checkpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let mut config = config(&root);
        let alpha = TenantId::parse("alpha").unwrap();
        let state = start(&config, &root.join("first.jsonl"));
        write_two(&state);
        let limits = attenuo_audit::PruneLimits {
            min_age: time::Duration::ZERO,
            sink: None,
            now: state.now(),
        };
        let record = |arguments: &serde_json::Value| {
            crate::routes::admin_record(
                &crate::operators::AdminIdentity::legacy(),
                attenuo_audit::PRUNE_TOOL,
                attenuo_core::Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                arguments.clone(),
                state.now(),
            )
        };
        let log = state.unscoped_audit();
        let through = log.checkpoints_before(u64::MAX, 2).unwrap()[1].seq;
        let expect = attenuo_audit::PruneExpect::default();
        let of_default = log
            .prune_through_expecting(through, None, &expect, &limits, &record)
            .unwrap();
        let of_alpha = log
            .chain_retention(&alpha)
            .unwrap()
            .prune_through_expecting(1, None, &expect, &limits, &record)
            .unwrap();
        let prunes = [of_default, of_alpha].map(|p| p.anchor.anchor.prune_seq);
        close(state).await;
        // As the stop leaves the file: no checkpoint of the prunes' records, and no anchor sent.
        // The triggers that refuse such a change are put back after it.
        let file = rusqlite::Connection::open(&config.audit.sqlite_path).unwrap();
        let triggers: Vec<(String, String)> = file
            .prepare(
                "SELECT name, sql FROM sqlite_master \
                 WHERE type = 'trigger' AND tbl_name IN \
                 ('tenant_checkpoints', 'audit_anchors', 'tenant_audit_anchors')",
            )
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for (name, _) in &triggers {
            file.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
        }
        file.execute_batch(&format!(
            "DELETE FROM checkpoints WHERE seq >= {}; \
             DELETE FROM tenant_checkpoints WHERE tenant = 'alpha' AND seq >= {}; \
             UPDATE audit_anchors SET shipped_at = NULL; \
             UPDATE tenant_audit_anchors SET shipped_at = NULL;",
            prunes[0], prunes[1]
        ))
        .unwrap();
        for (_, sql) in &triggers {
            file.execute_batch(sql).unwrap();
        }
        drop(file);

        let files = [
            root.join("second.jsonl"),
            root.join("alpha").join("second.jsonl"),
        ];
        let sent = files.clone();
        crate::state::AUDIT_FOR_TESTS.set(Some(Box::new(move |_| {
            let end = std::time::Instant::now() + Duration::from_secs(20);
            let has = |(file, prune): (&std::path::PathBuf, &u64)| {
                in_order(file).contains(&("checkpoint", *prune))
            };
            while !sent.iter().zip(&prunes).all(has) {
                let got = sent.each_ref().map(|f| in_order(f));
                assert!(std::time::Instant::now() < end, "{prunes:?}: {got:?}");
                std::thread::sleep(Duration::from_millis(5));
            }
        })));
        // So that the first pass takes the tenant's chain too: it does when the chain has a
        // checkpoint to come by its number of records.
        config.audit.checkpoint_every = 1;
        let state = start(&config, &files[0]);
        for (file, prune) in files.iter().zip(prunes) {
            let got = in_order(file);
            let at = |kind| got.iter().position(|s| *s == (kind, prune));
            assert!(at("anchor").is_some(), "{got:?}");
            assert!(at("anchor") < at("checkpoint"), "{got:?}");
        }
        // Recorded as shipped, also what was delivered before the start was over.
        let owed = [TenantId::default_tenant(), alpha];
        let keys = state.tenants().default_tenant().keys();
        let end = std::time::Instant::now() + Duration::from_secs(20);
        let recorded = || {
            let read = state
                .unscoped_audit()
                .chains_owed(&owed, &keys.checkpoint_keys);
            let mut read = read.unwrap().into_iter();
            read.all(|o| o.unwrap().anchors.is_empty())
        };
        while !recorded() {
            assert!(std::time::Instant::now() < end, "not recorded");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        close(state).await;
    }

    /// Wait for the run after the next `n`.
    async fn runs(state: &AppState, n: u64) {
        let runs = || state.leadership.counters().job_runs(Job::SinkOwed);
        let (until, end) = (
            runs() + n,
            std::time::Instant::now() + Duration::from_secs(20),
        );
        while runs() <= until {
            assert!(std::time::Instant::now() < end, "{} of {until}", runs());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// What was delivered in the term and is still read as owed is recorded again at each run,
    /// for a bounded time, and a panic on the way ends that page only.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panic_ends_one_page_and_not_the_job() {
        for (record, again) in [(RECORD_MAX, true), (Duration::ZERO, false)] {
            let tmp = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(tmp.path()).unwrap();
            let state = start(&config(&root), &root.join("lines.jsonl"));
            let recorded = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let of_job = recorded.clone();
            let sink = state.checkpoint_sink.as_ref().unwrap();
            sink.on_delivered_instead(move |_| {
                let on = std::thread::current();
                if !on.name().unwrap_or_default().contains("sink") {
                    of_job.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    panic!("a record made to panic by a test");
                }
            });
            write_two(&state);
            let pace = Pace {
                every: Duration::from_millis(20),
                record,
                ..Pace::default()
            };
            let job = tokio::spawn(owed_ticks(state.clone(), pace, std::future::pending()));
            runs(&state, 5).await;
            let times = recorded.load(std::sync::atomic::Ordering::SeqCst);
            assert_eq!(times > 1, again, "{times}");
            assert!(!job.is_finished());
            job.abort();
        }
    }

    /// A tenant turned off after its page was chosen has no lane once the page is queued,
    /// also when a push that came after its lane was stopped has started it again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tenant_turned_off_meanwhile_keeps_no_lane() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let state = start(&config(&root), &root.join("lines.jsonl"));
        let sink = state.checkpoint_sink.as_ref().unwrap();
        for tenant in ["alpha", "off"] {
            sink.handle().push(&attenuo_audit::Checkpoint {
                seq: 1,
                head_hash: "ab".repeat(32),
                at: "2026-10-23T00:00:00Z".into(),
                kid: "k1".into(),
                signature: "sig".into(),
                tenant: Some(tenant.into()),
            });
        }
        let page: Vec<TenantId> = [
            TenantId::default_tenant(),
            TenantId::platform(),
            TenantId::parse("alpha").unwrap(),
            TenantId::parse("off").unwrap(),
        ]
        .into();
        let term = state.leadership.serving().unwrap();
        queue_page(state.clone(), page, term, RECORD_MAX).await;
        assert_eq!(sink.lane_tenants(), ["alpha", "platform"]);
    }

    /// A stop ends the job while a takeover's reload still runs.
    #[tokio::test]
    async fn a_stop_does_not_wait_for_a_takeover() {
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = ":memory:".into();
        let state = AppState::from_config_with_leadership(
            &cfg,
            attenuo_core::clock::system_clock(),
            crate::cluster::Leadership::manual(Some(1)),
        )
        .unwrap();
        let state = Arc::new(state);
        state
            .leadership
            .install_takeover(Box::new(|_| Box::pin(std::future::pending())));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let job = owed_ticks(state.clone(), Pace::default(), async move {
            let _ = stopped.await;
        });
        tokio::pin!(job);
        let early = tokio::time::timeout(Duration::from_millis(200), &mut job).await;
        assert!(early.is_err(), "it waits for the takeover");
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), job)
            .await
            .expect("it waits no longer after the stop");
        assert_eq!(state.leadership.counters().job_runs(Job::SinkOwed), 0);
    }
}
